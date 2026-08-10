use crate::trace::{
    BridgePosition, BridgeRegion, Compression, TraceResult, WiringConstraint, WiringConstraintKind,
};
use anyhow::{Context, Result, ensure};
use flock_core::circuit::{Cell, Circuit, WireClasses};
use flock_core::field::F128;
use flock_core::r1cs::{BlockR1cs, SparseBinaryMatrix, WitnessLayout};
use flock_core::schedule::{IoWord, Registry, TableType};
use flock_core::union::SlotWitnessDest;
use flock_prover::r1cs_hashes::sha2;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

const SHA_SCHEMA_WORDS: [usize; 8] = [0, 1, 4, 5, 6, 7, 2, 3];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ShaWord {
    compression: u32,
    word: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteBinding {
    Source(ShaWord, u8),
    Constant(u8),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RouteTemplate {
    inputs: u8,
    lanes: [u8; 16],
}

const PRIVATE_ROUTE_INPUT: u32 = 1 << 31;

#[derive(Clone, Copy, Debug)]
struct RouteInput(u32);

#[derive(Clone, Debug)]
struct RouteInvocation {
    input_start: u32,
    input_count: u8,
    output: ShaWord,
}

#[derive(Debug)]
pub struct CircuitGraph {
    pub compressions: Vec<Compression>,
    pub registry: Registry,
    pub r1cs: Vec<BlockR1cs>,
    pub counts: Vec<usize>,
    pub public: Vec<F128>,
    circuit: Circuit,
    route_rows: Vec<Vec<RouteInvocation>>,
    route_inputs: Vec<RouteInput>,
    pub route_gate_count: usize,
}

pub struct VerifierCircuitGraph {
    pub registry: Registry,
    pub r1cs: Vec<BlockR1cs>,
    pub counts: Vec<usize>,
    pub public: Vec<F128>,
    pub circuit: Circuit,
    pub compression_count: usize,
    pub route_gate_count: usize,
}

impl CircuitGraph {
    pub fn compile(traces: Vec<TraceResult>) -> Result<Self> {
        let compression_count = traces.iter().map(|trace| trace.compressions.len()).sum();
        compile_graph(
            traces.into_iter().map(Ok::<_, anyhow::Error>),
            compression_count,
        )
    }

    pub fn compile_streaming<I>(traces: I, compression_count: usize) -> Result<Self>
    where
        I: IntoIterator<Item = Result<TraceResult>>,
    {
        compile_graph(traces, compression_count)
    }

    pub fn circuit(&self) -> &Circuit {
        &self.circuit
    }

    pub fn into_verifier(self) -> Result<VerifierCircuitGraph> {
        let Self {
            compressions,
            registry,
            r1cs,
            counts,
            public,
            circuit,
            route_rows,
            route_inputs,
            route_gate_count,
        } = self;
        let compression_count = compressions.len();
        drop(compressions);
        drop(route_rows);
        drop(route_inputs);
        Ok(VerifierCircuitGraph {
            registry,
            r1cs,
            counts,
            public,
            circuit,
            compression_count,
            route_gate_count,
        })
    }

    pub fn route_witness(
        &self,
        route_type: usize,
        nu: usize,
    ) -> (Vec<F128>, Vec<F128>, Vec<F128>, Vec<u8>) {
        let r1cs = &self.r1cs[route_type + 1];
        let rows = &self.route_rows[route_type];
        let capacity = 1usize << nu;
        let words = 1usize << (r1cs.m - 7);
        let mut z = vec![F128::ZERO; words];
        let input_count = r1cs.const_pin.expect("route gate has a pin") / 128 - 1;
        let output_col = input_count;
        for (row, invocation) in rows.iter().enumerate() {
            let inputs = invocation_inputs(&self.route_inputs, invocation);
            debug_assert_eq!(inputs.len(), input_count);
            for (column, input) in inputs.iter().enumerate() {
                z[column * capacity + row] = self.route_input_value(input);
            }
            z[output_col * capacity + row] = sha_word_value(&self.compressions, invocation.output);
            let pin_word = r1cs.const_pin.unwrap() / 128;
            z[pin_word * capacity + row] = F128::ONE;
        }
        // On a valid route the selected input bytes equal the destination,
        // hence A equals Z. B is one on every live input/output constraint.
        let mut a = z.clone();
        let mut b = vec![F128::ZERO; words];
        let all_ones = F128::new(u64::MAX, u64::MAX);
        for column in 0..=output_col {
            for row in 0..rows.len() {
                b[column * capacity + row] = all_ones;
            }
        }
        let pin_word = r1cs.const_pin.unwrap() / 128;
        for row in 0..rows.len() {
            a[pin_word * capacity + row] = F128::ONE;
            b[pin_word * capacity + row] = F128::ONE;
        }
        let stripe = batch_major_lincheck_stripe(&z, capacity, rows.len(), r1cs.k());
        (z, a, b, stripe)
    }

    pub fn route_witness_into(
        &self,
        route_type: usize,
        nu: usize,
        destination: SlotWitnessDest<'_>,
    ) -> Vec<u8> {
        let r1cs = &self.r1cs[route_type + 1];
        let rows = &self.route_rows[route_type];
        let capacity = 1usize << nu;
        let input_count = r1cs.const_pin.expect("route gate has a pin") / 128 - 1;
        let output_col = input_count;
        for (row, invocation) in rows.iter().enumerate() {
            for (column, input) in invocation_inputs(&self.route_inputs, invocation)
                .iter()
                .enumerate()
            {
                let value = self.route_input_value(input);
                destination.z[column * capacity + row] = value;
                destination.a[column * capacity + row] = value;
                destination.b[column * capacity + row] = F128::new(u64::MAX, u64::MAX);
            }
            let value = sha_word_value(&self.compressions, invocation.output);
            destination.z[output_col * capacity + row] = value;
            destination.a[output_col * capacity + row] = value;
            destination.b[output_col * capacity + row] = F128::new(u64::MAX, u64::MAX);
            let pin_word = r1cs.const_pin.unwrap() / 128;
            destination.z[pin_word * capacity + row] = F128::ONE;
            destination.a[pin_word * capacity + row] = F128::ONE;
            destination.b[pin_word * capacity + row] = F128::ONE;
        }
        batch_major_lincheck_stripe(destination.z, capacity, rows.len(), r1cs.k())
    }

    fn route_input_value(&self, input: &RouteInput) -> F128 {
        let sha_endpoint_count = self.compressions.len() * 8;
        let endpoint = (input.0 & !PRIVATE_ROUTE_INPUT) as usize;
        if endpoint < sha_endpoint_count {
            let Endpoint::Sha(word) = endpoint_from_index(endpoint as u32, sha_endpoint_count)
            else {
                unreachable!()
            };
            sha_word_value(&self.compressions, word)
        } else {
            self.public[endpoint - sha_endpoint_count]
        }
    }
}

fn compile_graph<I>(traces: I, compression_count: usize) -> Result<CircuitGraph>
where
    I: IntoIterator<Item = Result<TraceResult>>,
{
    ensure!(compression_count != 0, "empty compression graph");
    let timing = std::env::var_os("FLOCKROOT_TIMING").is_some();
    let mut phase = Instant::now();
    let mut compressions = Vec::with_capacity(compression_count);
    let mut public = Vec::<F128>::new();
    let mut public_indices = HashMap::<F128, usize>::new();
    let sha_endpoint_count = compression_count
        .checked_mul(8)
        .context("SHA endpoint count overflow")?;
    ensure!(
        sha_endpoint_count < PRIVATE_ROUTE_INPUT as usize,
        "too many SHA endpoints"
    );
    let mut direct_edges = Vec::<(u32, u32)>::new();
    let mut route_specs = Vec::<(RouteTemplate, RouteInvocation)>::new();
    let mut route_inputs = Vec::<RouteInput>::new();
    let mut compression_offset = 0u32;
    for trace in traces {
        let trace = trace?;
        let trace_compression_count = trace.compressions.len();
        // Output bindings are added after a hash graph has been built. Keep
        // this small late set aside, then merge it with the already ordered
        // input-word constraints to preserve the canonical ShaWord order.
        let mut late = BTreeMap::<ShaWord, [Option<ByteBinding>; 16]>::new();
        for constraint in &trace.constraints {
            let (destination, destination_byte, binding) =
                constraint_binding(constraint, compression_offset);
            if matches!(destination.word, 2 | 3) {
                set_lane(
                    late.entry(destination).or_insert([None; 16]),
                    destination_byte,
                    binding,
                )?;
            }
        }
        let mut late = late.into_iter().peekable();
        let mut current = None::<(ShaWord, [Option<ByteBinding>; 16])>;
        for constraint in &trace.constraints {
            let (destination, destination_byte, binding) =
                constraint_binding(constraint, compression_offset);
            if matches!(destination.word, 2 | 3) {
                continue;
            }
            if current
                .as_ref()
                .is_some_and(|(word, _)| *word != destination)
            {
                let (word, lanes) = current.take().unwrap();
                finish_destination_in_order(
                    word,
                    lanes,
                    &mut late,
                    &mut public,
                    &mut public_indices,
                    &mut direct_edges,
                    &mut route_specs,
                    &mut route_inputs,
                    sha_endpoint_count,
                )?;
            }
            let (word, lanes) = current.get_or_insert((destination, [None; 16]));
            ensure!(
                *word == destination,
                "SHA constraints are not grouped by destination word"
            );
            set_lane(lanes, destination_byte, binding)?;
        }
        if let Some((word, lanes)) = current.take() {
            finish_destination_in_order(
                word,
                lanes,
                &mut late,
                &mut public,
                &mut public_indices,
                &mut direct_edges,
                &mut route_specs,
                &mut route_inputs,
                sha_endpoint_count,
            )?;
        }
        for (word, lanes) in late {
            finish_destination(
                word,
                lanes,
                &mut public,
                &mut public_indices,
                &mut direct_edges,
                &mut route_specs,
                &mut route_inputs,
                sha_endpoint_count,
            )?;
        }
        compressions.extend(trace.compressions);
        compression_offset = compression_offset
            .checked_add(trace_compression_count.try_into()?)
            .context("compression offset overflow")?;
    }
    ensure!(
        compression_offset as usize == compression_count,
        "compression count mismatch"
    );
    if timing {
        eprintln!(
            "  graph destinations: {:.3}s ({} routes, {} direct, {} public)",
            phase.elapsed().as_secs_f64(),
            route_specs.len(),
            direct_edges.len(),
            public.len(),
        );
        log_graph_memory("destinations");
    }

    phase = Instant::now();
    let mut templates = route_specs
        .iter()
        .map(|(template, _)| template.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    templates.sort_by_key(|template| (std::cmp::Reverse(route_k_log(template)), template.clone()));
    let template_indices = templates
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, template)| (template, index))
        .collect::<HashMap<_, _>>();
    let mut route_rows = vec![Vec::new(); templates.len()];
    for (template, invocation) in route_specs {
        let index = template_indices[&template];
        route_rows[index].push(invocation);
    }
    if timing {
        eprintln!(
            "  graph route grouping: {:.3}s ({} templates)",
            phase.elapsed().as_secs_f64(),
            templates.len(),
        );
        log_graph_memory("route grouping");
    }

    phase = Instant::now();
    let max_count = compressions
        .len()
        .max(route_rows.iter().map(Vec::len).max().unwrap_or(0))
        .max(8);
    let nu = max_count.next_power_of_two().trailing_zeros() as usize;
    let sha_r1cs = sha2::build_block_r1cs(nu);
    let mut r1cs = vec![sha_r1cs.clone()];
    r1cs.extend(
        templates
            .iter()
            .map(|template| build_route_r1cs(template, nu)),
    );
    let mut types = Vec::with_capacity(r1cs.len());
    types.push(TableType::from_block_r1cs(&sha_r1cs).with_io_schema(sha_schema()));
    for (template, relation) in templates.iter().zip(r1cs.iter().skip(1)) {
        let mut schema = (0..usize::from(template.inputs))
            .map(IoWord::input)
            .collect::<Vec<_>>();
        // Routing expresses equality constraints, not an execution schedule.
        // Mark every exposed word as an input so equality between two SHA
        // outputs is legal; the R1CS relation still pins the route output.
        schema.push(IoWord::input(usize::from(template.inputs)));
        types.push(TableType::from_block_r1cs(relation).with_io_schema(schema));
    }
    let registry = Registry::new(types, nu);
    ensure!(
        registry.types()[0].k_log == sha2::K_LOG,
        "SHA table reordered"
    );
    let counts = std::iter::once(compressions.len())
        .chain(route_rows.iter().map(Vec::len))
        .collect::<Vec<_>>();
    if timing {
        eprintln!(
            "  graph relation setup: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
        log_graph_memory("relation setup");
    }

    phase = Instant::now();
    let gate_slots = registry
        .types()
        .iter()
        .map(|ty| ty.io_schema.len())
        .sum::<usize>();
    let public_cell =
        |index: usize| Cell::new(gate_slots + (index >> nu), index & ((1usize << nu) - 1));
    debug_assert_eq!(sha_endpoint_count, compressions.len() * 8);
    let endpoint_capacity = sha_endpoint_count
        .checked_add(public.len())
        .context("endpoint count overflow")?;
    ensure!(
        endpoint_capacity <= u32::MAX as usize,
        "too many wiring endpoints"
    );
    let mut endpoint_parent = vec![u32::MAX; endpoint_capacity];
    let mut active_endpoints = Vec::<u32>::new();
    for &(source, destination) in &direct_edges {
        let source_id = intern_endpoint_dense(
            endpoint_from_index(source, sha_endpoint_count),
            sha_endpoint_count,
            &mut endpoint_parent,
            &mut active_endpoints,
        );
        let destination_id = intern_endpoint_dense(
            endpoint_from_index(destination, sha_endpoint_count),
            sha_endpoint_count,
            &mut endpoint_parent,
            &mut active_endpoints,
        );
        union_endpoints(&mut endpoint_parent, source_id, destination_id);
    }
    for rows in &route_rows {
        for invocation in rows {
            for input in invocation_inputs(&route_inputs, invocation) {
                if let Some(source) = route_source(input, sha_endpoint_count) {
                    intern_endpoint_dense(
                        source,
                        sha_endpoint_count,
                        &mut endpoint_parent,
                        &mut active_endpoints,
                    );
                }
            }
        }
    }
    for &index in &active_endpoints {
        endpoint_root(&mut endpoint_parent, index);
    }
    let mut root_group = vec![u32::MAX; endpoint_parent.len()];
    let mut group_sizes = Vec::<usize>::new();
    for &index in &active_endpoints {
        let root = endpoint_parent[index as usize] as usize;
        let group = if root_group[root] == u32::MAX {
            root_group[root] = group_sizes.len().try_into()?;
            group_sizes.push(0);
            group_sizes.len() - 1
        } else {
            root_group[root] as usize
        };
        group_sizes[group] += 1;
    }
    for rows in &route_rows {
        for invocation in rows {
            for input in invocation_inputs(&route_inputs, invocation) {
                let Some(source) = route_source(input, sha_endpoint_count) else {
                    continue;
                };
                let source_id = endpoint_index(source, sha_endpoint_count);
                let root = endpoint_parent[source_id] as usize;
                group_sizes[root_group[root] as usize] += 1;
            }
            let destination = Endpoint::Sha(invocation.output);
            let destination_id = endpoint_index(destination, sha_endpoint_count);
            if endpoint_parent[destination_id] != u32::MAX {
                let root = endpoint_parent[destination_id] as usize;
                group_sizes[root_group[root] as usize] += 1;
            }
        }
    }
    let output_only_count = route_rows
        .iter()
        .flatten()
        .filter(|invocation| {
            let destination_id =
                endpoint_index(Endpoint::Sha(invocation.output), sha_endpoint_count);
            endpoint_parent[destination_id] == u32::MAX
        })
        .count();
    let mut group_class = vec![u32::MAX; group_sizes.len()];
    let retained_group_count = group_sizes.iter().filter(|&&size| size > 1).count();
    let class_count = output_only_count + retained_group_count;
    let mut wire_offsets = Vec::with_capacity(class_count + 1);
    wire_offsets.push(0u32);
    for _ in 0..output_only_count {
        wire_offsets.push(
            wire_offsets
                .last()
                .unwrap()
                .checked_add(2)
                .context("wire offset overflow")?,
        );
    }
    for (group, &size) in group_sizes.iter().enumerate() {
        if size > 1 {
            group_class[group] = (wire_offsets.len() - 1).try_into()?;
            wire_offsets.push(
                wire_offsets
                    .last()
                    .unwrap()
                    .checked_add(size.try_into()?)
                    .context("wire offset overflow")?,
            );
        }
    }
    let mut wire_cells = vec![0usize; *wire_offsets.last().unwrap() as usize];
    let mut wire_cursors = wire_offsets[..class_count].to_vec();
    let cell_index = |cell: Cell| (cell.slot << nu) | cell.row;
    for &index in &active_endpoints {
        let root = endpoint_parent[index as usize] as usize;
        let group = root_group[root] as usize;
        let class = group_class[group];
        if class == u32::MAX {
            continue;
        }
        let cursor = &mut wire_cursors[class as usize];
        wire_cells[*cursor as usize] = cell_index(endpoint_cell(
            endpoint_from_index(index, sha_endpoint_count),
            &public_cell,
        ));
        *cursor += 1;
    }

    let mut output_class = 0usize;
    let mut route_slot_base = 8usize;
    for (route_type, rows) in route_rows.iter().enumerate() {
        for (row, invocation) in rows.iter().enumerate() {
            let inputs = invocation_inputs(&route_inputs, invocation);
            for (input_col, input) in inputs.iter().enumerate() {
                let Some(source) = route_source(input, sha_endpoint_count) else {
                    continue;
                };
                let source_id = endpoint_index(source, sha_endpoint_count);
                let root = endpoint_parent[source_id] as usize;
                let group = root_group[root] as usize;
                let class = group_class[group];
                ensure!(class != u32::MAX, "route source has no wire class");
                let cursor = &mut wire_cursors[class as usize];
                wire_cells[*cursor as usize] =
                    cell_index(Cell::new(route_slot_base + input_col, row));
                *cursor += 1;
            }
            let destination = Endpoint::Sha(invocation.output);
            let output_cell = Cell::new(route_slot_base + inputs.len(), row);
            let destination_id = endpoint_index(destination, sha_endpoint_count);
            if endpoint_parent[destination_id] != u32::MAX {
                let root = endpoint_parent[destination_id] as usize;
                let group = root_group[root] as usize;
                let class = group_class[group];
                ensure!(class != u32::MAX, "route output has no wire class");
                let cursor = &mut wire_cursors[class as usize];
                wire_cells[*cursor as usize] = cell_index(output_cell);
                *cursor += 1;
            } else {
                let cursor = &mut wire_cursors[output_class];
                wire_cells[*cursor as usize] = cell_index(output_cell);
                wire_cells[*cursor as usize + 1] =
                    cell_index(endpoint_cell(destination, &public_cell));
                *cursor += 2;
                output_class += 1;
            }
        }
        route_slot_base += registry.types()[route_type + 1].io_schema.len();
    }
    ensure!(
        output_class == output_only_count,
        "output wire count mismatch"
    );
    ensure!(
        wire_cursors
            .iter()
            .zip(wire_offsets.iter().skip(1))
            .all(|(cursor, end)| cursor == end),
        "wire class size mismatch"
    );
    let wires = WireClasses::from_flat(wire_offsets, wire_cells)
        .map_err(|error| anyhow::anyhow!("invalid flat SHA routing wires: {error:?}"))?;
    let circuit = Circuit::new_indexed(&registry, counts.clone(), public.len(), wires)
        .map_err(|error| anyhow::anyhow!("invalid SHA routing circuit: {error:?}"))?;
    if timing {
        eprintln!(
            "  graph wiring: {:.3}s ({} classes, {} endpoints)",
            phase.elapsed().as_secs_f64(),
            circuit.wires().len(),
            active_endpoints.len(),
        );
        log_graph_memory("wiring");
    }
    let route_gate_count = route_rows.iter().map(Vec::len).sum();
    Ok(CircuitGraph {
        compressions,
        registry,
        r1cs,
        counts,
        public,
        circuit,
        route_rows,
        route_inputs,
        route_gate_count,
    })
}

fn log_graph_memory(label: &str) {
    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let rss = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .map(str::trim)
            .unwrap_or("unknown");
        eprintln!("  graph memory {label}: rss={rss}");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Sha(ShaWord),
    Public(usize),
}

fn endpoint_cell(endpoint: Endpoint, public_cell: impl Fn(usize) -> Cell) -> Cell {
    match endpoint {
        Endpoint::Sha(word) => sha_cell(word),
        Endpoint::Public(i) => public_cell(i),
    }
}

fn route_source(input: &RouteInput, sha_endpoint_count: usize) -> Option<Endpoint> {
    if input.0 & PRIVATE_ROUTE_INPUT != 0 {
        None
    } else {
        Some(endpoint_from_index(input.0, sha_endpoint_count))
    }
}

fn endpoint_index(endpoint: Endpoint, sha_endpoint_count: usize) -> usize {
    match endpoint {
        Endpoint::Sha(word) => word.compression as usize * 8 + usize::from(word.word),
        Endpoint::Public(index) => sha_endpoint_count + index,
    }
}

fn packed_endpoint(endpoint: Endpoint, sha_endpoint_count: usize) -> Result<u32> {
    let index = endpoint_index(endpoint, sha_endpoint_count);
    ensure!(
        index < PRIVATE_ROUTE_INPUT as usize,
        "too many routing endpoints"
    );
    Ok(index.try_into()?)
}

fn endpoint_from_index(index: u32, sha_endpoint_count: usize) -> Endpoint {
    let index = index as usize;
    if index < sha_endpoint_count {
        Endpoint::Sha(ShaWord {
            compression: (index / 8) as u32,
            word: (index % 8) as u8,
        })
    } else {
        Endpoint::Public(index - sha_endpoint_count)
    }
}

fn intern_endpoint_dense(
    endpoint: Endpoint,
    sha_endpoint_count: usize,
    parent: &mut [u32],
    active: &mut Vec<u32>,
) -> u32 {
    let index = endpoint_index(endpoint, sha_endpoint_count);
    if parent[index] == u32::MAX {
        parent[index] = index as u32;
        active.push(index as u32);
    }
    index as u32
}

fn endpoint_root(parent: &mut [u32], mut index: u32) -> u32 {
    while parent[index as usize] != index {
        parent[index as usize] = parent[parent[index as usize] as usize];
        index = parent[index as usize];
    }
    index
}

fn union_endpoints(parent: &mut [u32], a: u32, b: u32) {
    let a = endpoint_root(parent, a);
    let b = endpoint_root(parent, b);
    if a != b {
        parent[b as usize] = a;
    }
}

fn sha_schema() -> Vec<IoWord> {
    vec![
        IoWord::input(0),
        IoWord::input(1),
        IoWord::input(4),
        IoWord::input(5),
        IoWord::input(6),
        IoWord::input(7),
        IoWord::input(2),
        IoWord::input(3),
    ]
}

fn sha_cell(word: ShaWord) -> Cell {
    let slot = SHA_SCHEMA_WORDS
        .iter()
        .position(|candidate| *candidate == usize::from(word.word))
        .unwrap();
    Cell::new(slot, word.compression as usize)
}

fn build_route_r1cs(template: &RouteTemplate, nu: usize) -> BlockR1cs {
    let input_bits = usize::from(template.inputs) * 128;
    let output_base = input_bits;
    let pin = output_base + 128;
    let useful_bits = pin + 1;
    let k_log = useful_bits.next_power_of_two().trailing_zeros() as usize;
    let k = 1usize << k_log;
    let mut a_rows = vec![Vec::new(); k];
    let mut b_rows = vec![Vec::new(); k];
    for bit in 0..input_bits {
        a_rows[bit].push(bit);
        b_rows[bit].push(pin);
    }
    for lane in 0..16 {
        let encoded = usize::from(template.lanes[lane]);
        let input = encoded / 16;
        let source_lane = encoded % 16;
        for bit in 0..8 {
            let row = output_base + lane * 8 + bit;
            a_rows[row].push(input * 128 + source_lane * 8 + bit);
            b_rows[row].push(pin);
        }
    }
    a_rows[pin].push(pin);
    b_rows[pin].push(pin);
    let identity = (0..k).map(|i| vec![i]).collect::<Vec<_>>();
    BlockR1cs {
        m: nu + k_log,
        k_log,
        k_skip: 6,
        useful_bits,
        a_0: SparseBinaryMatrix {
            num_rows: k,
            num_cols: k,
            rows: a_rows,
        },
        b_0: SparseBinaryMatrix {
            num_rows: k,
            num_cols: k,
            rows: b_rows,
        },
        c_0: SparseBinaryMatrix {
            num_rows: k,
            num_cols: k,
            rows: identity,
        },
        layout: WitnessLayout::BatchMajor,
        const_pin: Some(pin),
        digest_cache: Default::default(),
        csc_cache: Default::default(),
    }
}

fn route_k_log(template: &RouteTemplate) -> usize {
    (usize::from(template.inputs) * 128 + 129)
        .next_power_of_two()
        .trailing_zeros() as usize
}

fn direct_source(lanes: &[Option<ByteBinding>; 16]) -> Option<ShaWord> {
    let source = match lanes[0]? {
        ByteBinding::Source(word, 0) => word,
        _ => return None,
    };
    lanes.iter().enumerate().all(|(lane, binding)| {
        matches!(binding, Some(ByteBinding::Source(word, byte)) if *word == source && usize::from(*byte) == lane)
    }).then_some(source)
}

fn direct_constant(lanes: &[Option<ByteBinding>; 16]) -> Option<F128> {
    let mut bytes = [0u8; 16];
    for (lane, binding) in lanes.iter().enumerate() {
        match binding {
            Some(ByteBinding::Constant(value)) => bytes[lane] = *value,
            _ => return None,
        }
    }
    Some(f128_from_bytes(bytes))
}

fn finish_destination(
    destination: ShaWord,
    lanes: [Option<ByteBinding>; 16],
    public: &mut Vec<F128>,
    public_indices: &mut HashMap<F128, usize>,
    direct_edges: &mut Vec<(u32, u32)>,
    route_specs: &mut Vec<(RouteTemplate, RouteInvocation)>,
    route_inputs: &mut Vec<RouteInput>,
    sha_endpoint_count: usize,
) -> Result<()> {
    if let Some(source) = direct_source(&lanes) {
        direct_edges.push((
            packed_endpoint(Endpoint::Sha(source), sha_endpoint_count)?,
            packed_endpoint(Endpoint::Sha(destination), sha_endpoint_count)?,
        ));
        return Ok(());
    }
    if let Some(value) = direct_constant(&lanes) {
        let index = intern_public(public, public_indices, value);
        direct_edges.push((
            packed_endpoint(Endpoint::Public(index), sha_endpoint_count)?,
            packed_endpoint(Endpoint::Sha(destination), sha_endpoint_count)?,
        ));
        return Ok(());
    }

    let mut source_words = [ShaWord {
        compression: 0,
        word: 0,
    }; 16];
    let mut source_count = 0usize;
    for binding in lanes.iter().flatten() {
        if let ByteBinding::Source(word, _) = binding
            && !source_words[..source_count].contains(word)
        {
            source_words[source_count] = *word;
            source_count += 1;
        }
    }
    let sources = &mut source_words[..source_count];
    sources.sort_unstable();
    let input_start: u32 = route_inputs.len().try_into()?;
    for &source in sources.iter() {
        route_inputs.push(RouteInput(packed_endpoint(
            Endpoint::Sha(source),
            sha_endpoint_count,
        )?));
    }
    let constant_index = if lanes
        .iter()
        .any(|lane| matches!(lane, Some(ByteBinding::Constant(_))))
    {
        let mut bytes = [0u8; 16];
        for (lane, binding) in lanes.iter().enumerate() {
            if let Some(ByteBinding::Constant(value)) = binding {
                bytes[lane] = *value;
            }
        }
        let index = intern_public(public, public_indices, f128_from_bytes(bytes));
        route_inputs.push(RouteInput(packed_endpoint(
            Endpoint::Public(index),
            sha_endpoint_count,
        )?));
        Some(u8::try_from(route_inputs.len() - 1 - input_start as usize)?)
    } else {
        None
    };
    let passthrough = u8::try_from(route_inputs.len() - input_start as usize)?;
    route_inputs.push(RouteInput(
        packed_endpoint(Endpoint::Sha(destination), sha_endpoint_count)? | PRIVATE_ROUTE_INPUT,
    ));
    let input_count = u8::try_from(route_inputs.len() - input_start as usize)?;

    let mut template_lanes = [0u8; 16];
    for (lane, binding) in lanes.iter().enumerate() {
        let (input, source_byte) = match binding {
            Some(ByteBinding::Source(word, byte)) => {
                (u8::try_from(sources.binary_search(word).unwrap())?, *byte)
            }
            Some(ByteBinding::Constant(_)) => (constant_index.unwrap(), lane as u8),
            None => (passthrough, lane as u8),
        };
        template_lanes[lane] = input * 16 + source_byte;
    }
    route_specs.push((
        RouteTemplate {
            inputs: input_count,
            lanes: template_lanes,
        },
        RouteInvocation {
            input_start,
            input_count,
            output: destination,
        },
    ));
    Ok(())
}

fn finish_destination_in_order(
    destination: ShaWord,
    lanes: [Option<ByteBinding>; 16],
    late: &mut std::iter::Peekable<
        std::collections::btree_map::IntoIter<ShaWord, [Option<ByteBinding>; 16]>,
    >,
    public: &mut Vec<F128>,
    public_indices: &mut HashMap<F128, usize>,
    direct_edges: &mut Vec<(u32, u32)>,
    route_specs: &mut Vec<(RouteTemplate, RouteInvocation)>,
    route_inputs: &mut Vec<RouteInput>,
    sha_endpoint_count: usize,
) -> Result<()> {
    while late.peek().is_some_and(|(word, _)| *word < destination) {
        let (word, lanes) = late.next().unwrap();
        finish_destination(
            word,
            lanes,
            public,
            public_indices,
            direct_edges,
            route_specs,
            route_inputs,
            sha_endpoint_count,
        )?;
    }
    ensure!(
        late.peek().is_none_or(|(word, _)| *word != destination),
        "duplicate late SHA destination word"
    );
    finish_destination(
        destination,
        lanes,
        public,
        public_indices,
        direct_edges,
        route_specs,
        route_inputs,
        sha_endpoint_count,
    )
}

fn intern_public(
    public: &mut Vec<F128>,
    public_indices: &mut HashMap<F128, usize>,
    value: F128,
) -> usize {
    if let Some(&index) = public_indices.get(&value) {
        return index;
    }
    let index = public.len();
    public.push(value);
    public_indices.insert(value, index);
    index
}

fn invocation_inputs<'a>(
    inputs: &'a [RouteInput],
    invocation: &RouteInvocation,
) -> &'a [RouteInput] {
    let start = invocation.input_start as usize;
    &inputs[start..start + usize::from(invocation.input_count)]
}

fn set_lane(lanes: &mut [Option<ByteBinding>; 16], byte: u8, binding: ByteBinding) -> Result<()> {
    let slot = &mut lanes[usize::from(byte)];
    ensure!(
        slot.is_none() || *slot == Some(binding),
        "conflicting SHA byte constraints"
    );
    *slot = Some(binding);
    Ok(())
}

fn stock_position_with_offset(position: BridgePosition, offset: u32) -> (ShaWord, u8) {
    let (mut word, byte) = stock_position(position);
    word.compression += offset;
    (word, byte)
}

fn constraint_binding(
    constraint: &WiringConstraint,
    compression_offset: u32,
) -> (ShaWord, u8, ByteBinding) {
    match constraint.kind() {
        WiringConstraintKind::Equal(source, destination) => {
            let (source_word, source_byte) = stock_position_with_offset(source, compression_offset);
            let (destination_word, destination_byte) =
                stock_position_with_offset(destination, compression_offset);
            (
                destination_word,
                destination_byte,
                ByteBinding::Source(source_word, source_byte),
            )
        }
        WiringConstraintKind::Constant(position, value) => {
            let (word, byte) = stock_position_with_offset(position, compression_offset);
            (word, byte, ByteBinding::Constant(value))
        }
    }
}

fn stock_position(position: BridgePosition) -> (ShaWord, u8) {
    let (word_base, byte) = match position.region {
        BridgeRegion::HashInput => (0, position.byte),
        BridgeRegion::HashOutput => (2, position.byte),
        BridgeRegion::Message => (4, position.byte),
    };
    let semantic = usize::from(byte);
    let word = word_base + semantic / 16;
    let within_u32 = semantic % 4;
    let physical_byte = (semantic / 4) * 4 + (3 - within_u32);
    (
        ShaWord {
            compression: position.compression,
            word: word as u8,
        },
        (physical_byte % 16) as u8,
    )
}

fn sha_word_value(compressions: &[Compression], word: ShaWord) -> F128 {
    let (h, message) = &compressions[word.compression as usize];
    let output;
    let words: &[u32] = match word.word {
        0 | 1 => h,
        2 | 3 => {
            output = sha2::sha256_compress(h, message);
            &output
        }
        4..=7 => message,
        _ => unreachable!(),
    };
    let offset = match word.word {
        0..=3 => usize::from(word.word % 2) * 4,
        4..=7 => usize::from(word.word - 4) * 4,
        _ => unreachable!(),
    };
    F128::new(
        u64::from(words[offset]) | (u64::from(words[offset + 1]) << 32),
        u64::from(words[offset + 2]) | (u64::from(words[offset + 3]) << 32),
    )
}

fn f128_from_bytes(bytes: [u8; 16]) -> F128 {
    F128::new(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..].try_into().unwrap()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_constants_are_interned_by_value() {
        let mut public = Vec::new();
        let mut indices = HashMap::new();
        let a = F128::new(1, 2);
        let b = F128::new(3, 4);
        assert_eq!(intern_public(&mut public, &mut indices, a), 0);
        assert_eq!(intern_public(&mut public, &mut indices, b), 1);
        assert_eq!(intern_public(&mut public, &mut indices, a), 0);
        assert_eq!(public, vec![a, b]);
    }
}

fn batch_major_lincheck_stripe(z: &[F128], capacity: usize, count: usize, k: usize) -> Vec<u8> {
    let mut stripe = vec![0u8; capacity * k / 8];
    for byte_row in 0..count.div_ceil(8) {
        for word in 0..k / 128 {
            let lanes_lo = std::array::from_fn(|lane| {
                let row = byte_row * 8 + lane;
                if row < count {
                    z[word * capacity + row].lo
                } else {
                    0
                }
            });
            let lanes_hi = std::array::from_fn(|lane| {
                let row = byte_row * 8 + lane;
                if row < count {
                    z[word * capacity + row].hi
                } else {
                    0
                }
            });
            let base = byte_row * k + word * 128;
            flock_core::bits::transpose_8_u64s_to_64_bytes(&lanes_lo, &mut stripe[base..base + 64]);
            flock_core::bits::transpose_8_u64s_to_64_bytes(
                &lanes_hi,
                &mut stripe[base + 64..base + 128],
            );
        }
    }
    stripe
}
