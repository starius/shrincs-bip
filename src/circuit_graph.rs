use crate::trace::{BridgePosition, BridgeRegion, Compression, TraceResult, WiringConstraint};
use anyhow::{Result, ensure};
use flock_core::circuit::{Cell, Circuit};
use flock_core::field::F128;
use flock_core::r1cs::{BlockR1cs, SparseBinaryMatrix, WitnessLayout};
use flock_core::schedule::{IoWord, Registry, TableType};
use flock_core::union::SlotWitnessDest;
use flock_prover::r1cs_hashes::sha2;
use std::collections::{BTreeMap, BTreeSet, HashMap};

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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RouteTemplate {
    inputs: u8,
    lanes: [u8; 16],
}

#[derive(Clone, Debug)]
enum RouteInput {
    Sha(ShaWord),
    Public(usize),
    PrivatePassthrough(ShaWord),
}

#[derive(Clone, Debug)]
struct RouteInvocation {
    inputs: Vec<RouteInput>,
    output: ShaWord,
}

#[derive(Debug)]
pub struct CircuitGraph {
    pub compressions: Vec<Compression>,
    pub registry: Registry,
    pub r1cs: Vec<BlockR1cs>,
    pub counts: Vec<usize>,
    pub public: Vec<F128>,
    wires: Vec<Vec<Cell>>,
    route_rows: Vec<Vec<RouteInvocation>>,
    pub route_gate_count: usize,
}

impl CircuitGraph {
    pub fn compile(traces: &[TraceResult]) -> Result<Self> {
        let mut compressions = Vec::new();
        let mut constraints = Vec::new();
        for trace in traces {
            let offset: u32 = compressions.len().try_into()?;
            compressions.extend_from_slice(&trace.compressions);
            constraints.extend(
                trace
                    .constraints
                    .iter()
                    .cloned()
                    .map(|constraint| offset_constraint(constraint, offset)),
            );
        }
        compile_graph(compressions, &constraints)
    }

    pub fn circuit(&self) -> Result<Circuit> {
        Circuit::new(
            &self.registry,
            self.counts.clone(),
            self.public.len(),
            self.wires.clone(),
        )
        .map_err(|error| anyhow::anyhow!("invalid SHA routing circuit: {error:?}"))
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
            debug_assert_eq!(invocation.inputs.len(), input_count);
            for (column, input) in invocation.inputs.iter().enumerate() {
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
            for (column, input) in invocation.inputs.iter().enumerate() {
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
        match input {
            RouteInput::Sha(word) | RouteInput::PrivatePassthrough(word) => {
                sha_word_value(&self.compressions, *word)
            }
            RouteInput::Public(index) => self.public[*index],
        }
    }
}

fn compile_graph(
    compressions: Vec<Compression>,
    constraints: &[WiringConstraint],
) -> Result<CircuitGraph> {
    ensure!(!compressions.is_empty(), "empty compression graph");
    let mut destinations = HashMap::<ShaWord, [Option<ByteBinding>; 16]>::new();
    for constraint in constraints {
        match *constraint {
            WiringConstraint::Equal(source, destination) => {
                let (source_word, source_byte) = stock_position(source);
                let (destination_word, destination_byte) = stock_position(destination);
                set_binding(
                    &mut destinations,
                    destination_word,
                    destination_byte,
                    ByteBinding::Source(source_word, source_byte),
                )?;
            }
            WiringConstraint::Constant(position, value) => {
                let (word, byte) = stock_position(position);
                set_binding(&mut destinations, word, byte, ByteBinding::Constant(value))?;
            }
        }
    }

    let mut public = Vec::<F128>::new();
    let mut direct_edges = Vec::<(Endpoint, Endpoint)>::new();
    let mut route_specs = Vec::<(RouteTemplate, RouteInvocation)>::new();
    let mut destinations = destinations.into_iter().collect::<Vec<_>>();
    destinations.sort_unstable_by_key(|(word, _)| *word);
    for (destination, lanes) in destinations {
        if let Some(source) = direct_source(&lanes) {
            direct_edges.push((Endpoint::Sha(source), Endpoint::Sha(destination)));
            continue;
        }
        if let Some(value) = direct_constant(&lanes) {
            let index = public.len();
            public.push(value);
            direct_edges.push((Endpoint::Public(index), Endpoint::Sha(destination)));
            continue;
        }

        let mut source_set = BTreeSet::<ShaWord>::new();
        for binding in lanes.iter().flatten() {
            if let ByteBinding::Source(word, _) = binding {
                source_set.insert(*word);
            }
        }
        let sources = source_set
            .iter()
            .copied()
            .enumerate()
            .map(|(index, word)| Ok((word, u8::try_from(index)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut inputs = source_set
            .iter()
            .copied()
            .map(RouteInput::Sha)
            .collect::<Vec<_>>();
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
            let index = public.len();
            public.push(f128_from_bytes(bytes));
            inputs.push(RouteInput::Public(index));
            Some((inputs.len() - 1) as u8)
        } else {
            None
        };
        let passthrough = inputs.len() as u8;
        inputs.push(RouteInput::PrivatePassthrough(destination));

        let mut template_lanes = [0u8; 16];
        for (lane, binding) in lanes.iter().enumerate() {
            let (input, source_byte) = match binding {
                Some(ByteBinding::Source(word, byte)) => (sources[word], *byte),
                Some(ByteBinding::Constant(_)) => (constant_index.unwrap(), lane as u8),
                None => (passthrough, lane as u8),
            };
            template_lanes[lane] = input * 16 + source_byte;
        }
        route_specs.push((
            RouteTemplate {
                inputs: inputs.len().try_into()?,
                lanes: template_lanes,
            },
            RouteInvocation {
                inputs,
                output: destination,
            },
        ));
    }

    let mut templates = route_specs
        .iter()
        .map(|(template, _)| template.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    templates.sort_by_key(|template| (std::cmp::Reverse(route_k_log(template)), template.clone()));
    let mut route_rows = vec![Vec::new(); templates.len()];
    for (template, invocation) in route_specs {
        let index = templates
            .iter()
            .position(|candidate| candidate == &template)
            .unwrap();
        route_rows[index].push(invocation);
    }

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

    let gate_slots = registry
        .types()
        .iter()
        .map(|ty| ty.io_schema.len())
        .sum::<usize>();
    let public_cell =
        |index: usize| Cell::new(gate_slots + (index >> nu), index & ((1usize << nu) - 1));
    let mut edges = direct_edges
        .into_iter()
        .map(|(a, b)| {
            (
                endpoint_cell(a, public_cell, nu),
                endpoint_cell(b, public_cell, nu),
            )
        })
        .collect::<Vec<_>>();
    let mut route_slot_base = 8usize;
    for (route_type, rows) in route_rows.iter().enumerate() {
        for (row, invocation) in rows.iter().enumerate() {
            for (input_col, input) in invocation.inputs.iter().enumerate() {
                match input {
                    RouteInput::Sha(word) => {
                        edges.push((sha_cell(*word), Cell::new(route_slot_base + input_col, row)))
                    }
                    RouteInput::Public(index) => edges.push((
                        public_cell(*index),
                        Cell::new(route_slot_base + input_col, row),
                    )),
                    RouteInput::PrivatePassthrough(_) => {}
                }
            }
            edges.push((
                Cell::new(route_slot_base + invocation.inputs.len(), row),
                sha_cell(invocation.output),
            ));
        }
        route_slot_base += registry.types()[route_type + 1].io_schema.len();
    }
    let wires = edge_components(edges);
    let route_gate_count = route_rows.iter().map(Vec::len).sum();
    Ok(CircuitGraph {
        compressions,
        registry,
        r1cs,
        counts,
        public,
        wires,
        route_rows,
        route_gate_count,
    })
}

#[derive(Clone, Copy)]
enum Endpoint {
    Sha(ShaWord),
    Public(usize),
}

fn endpoint_cell(endpoint: Endpoint, public_cell: impl Fn(usize) -> Cell, _nu: usize) -> Cell {
    match endpoint {
        Endpoint::Sha(word) => sha_cell(word),
        Endpoint::Public(i) => public_cell(i),
    }
}

fn edge_components(edges: Vec<(Cell, Cell)>) -> Vec<Vec<Cell>> {
    let mut cells = HashMap::<Cell, usize>::with_capacity(edges.len());
    let mut values = Vec::<Cell>::new();
    let mut parent = Vec::<usize>::new();
    fn intern(
        cell: Cell,
        cells: &mut HashMap<Cell, usize>,
        values: &mut Vec<Cell>,
        parent: &mut Vec<usize>,
    ) -> usize {
        if let Some(&index) = cells.get(&cell) {
            return index;
        }
        let index = values.len();
        cells.insert(cell, index);
        values.push(cell);
        parent.push(index);
        index
    }
    fn root(parent: &mut [usize], mut index: usize) -> usize {
        while parent[index] != index {
            parent[index] = parent[parent[index]];
            index = parent[index];
        }
        index
    }
    for (a, b) in edges {
        let ia = intern(a, &mut cells, &mut values, &mut parent);
        let ib = intern(b, &mut cells, &mut values, &mut parent);
        let ra = root(&mut parent, ia);
        let rb = root(&mut parent, ib);
        if ra != rb {
            parent[rb] = ra;
        }
    }
    let mut groups = HashMap::<usize, Vec<Cell>>::new();
    for (index, cell) in values.into_iter().enumerate() {
        let key = root(&mut parent, index);
        groups.entry(key).or_default().push(cell);
    }
    let mut components = groups
        .into_values()
        .filter(|group| group.len() > 1)
        .collect::<Vec<_>>();
    for component in &mut components {
        component.sort_unstable();
    }
    components.sort_unstable_by_key(|component| component[0]);
    components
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

fn set_binding(
    destinations: &mut HashMap<ShaWord, [Option<ByteBinding>; 16]>,
    word: ShaWord,
    byte: u8,
    binding: ByteBinding,
) -> Result<()> {
    let slot = &mut destinations.entry(word).or_insert([None; 16])[usize::from(byte)];
    ensure!(
        slot.is_none() || *slot == Some(binding),
        "conflicting SHA byte constraints"
    );
    *slot = Some(binding);
    Ok(())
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

fn offset_constraint(constraint: WiringConstraint, offset: u32) -> WiringConstraint {
    let shift = |mut position: BridgePosition| {
        position.compression += offset;
        position
    };
    match constraint {
        WiringConstraint::Equal(a, b) => WiringConstraint::Equal(shift(a), shift(b)),
        WiringConstraint::Constant(position, value) => {
            WiringConstraint::Constant(shift(position), value)
        }
    }
}
