use anyhow::{Context, Result, ensure};
use clap::Parser;
use flockroot_shrincs::shrincs::STATELESS_SIGNATURE_SIZE;
use flockroot_shrincs::trace::{
    BridgePosition, BridgeRegion, CommittedTaprootOpening, TraceResult, WiringConstraintKind,
    build_stateful_committed_trace, build_stateless_committed_trace,
};
use flockroot_shrincs::{
    BatchStatement,
    protocol::{pq_leaf, tap_tweak, taproot_tree_root},
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Classify byte wiring in SHRINCS SHA-256 traces")]
struct Args {
    #[arg(long)]
    vector: PathBuf,
    #[arg(long, default_value_t = 0)]
    tap_depth: usize,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Statements {
    One(BatchStatement),
    Many(Vec<BatchStatement>),
}

impl Statements {
    fn into_vec(self) -> Vec<BatchStatement> {
        match self {
            Self::One(item) => vec![item],
            Self::Many(items) => items,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct WordPosition {
    compression: u32,
    word: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LocalByte {
    word: u8,
    byte: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RouteTemplate {
    source_word: u8,
    map: Vec<(u8, u8)>,
}

fn local_byte(position: BridgePosition) -> LocalByte {
    let (word_base, byte) = match position.region {
        BridgeRegion::HashInput => (0, position.byte),
        BridgeRegion::HashOutput => (2, position.byte),
        BridgeRegion::Message => (4, position.byte),
    };
    let semantic = usize::from(byte);
    let word = word_base + semantic / 16;
    let within_u32 = semantic % 4;
    let physical_byte = (semantic / 4) * 4 + (3 - within_u32);
    LocalByte {
        word: word as u8,
        byte: (physical_byte % 16) as u8,
    }
}

fn word_position(position: BridgePosition) -> WordPosition {
    WordPosition {
        compression: position.compression,
        word: local_byte(position).word,
    }
}

fn analyze(trace: &TraceResult) {
    let mut equal_groups = BTreeMap::<(WordPosition, WordPosition), Vec<(u8, u8)>>::new();
    let mut constants = BTreeMap::<WordPosition, Vec<(u8, u8)>>::new();
    let mut equal_bytes = 0usize;
    let mut constant_bytes = 0usize;

    for constraint in &trace.constraints {
        match constraint.kind() {
            WiringConstraintKind::Equal(source, destination) => {
                equal_bytes += 1;
                let source_local = local_byte(source);
                let destination_local = local_byte(destination);
                equal_groups
                    .entry((word_position(source), word_position(destination)))
                    .or_default()
                    .push((source_local.byte, destination_local.byte));
            }
            WiringConstraintKind::Constant(position, value) => {
                constant_bytes += 1;
                constants
                    .entry(word_position(position))
                    .or_default()
                    .push((local_byte(position).byte, value));
            }
        }
    }

    let direct_map = (0u8..16).map(|byte| (byte, byte)).collect::<Vec<_>>();
    let mut direct_groups = 0usize;
    let mut direct_bytes = 0usize;
    let mut route_templates = BTreeSet::new();
    let mut routes_by_compression = BTreeMap::<u32, BTreeSet<RouteTemplate>>::new();
    let mut residual_groups = 0usize;
    let mut residual_bytes = 0usize;
    for ((source, _destination), mut map) in equal_groups {
        map.sort_unstable();
        map.dedup();
        if map == direct_map {
            direct_groups += 1;
            direct_bytes += 16;
            continue;
        }
        residual_groups += 1;
        residual_bytes += map.len();
        let template = RouteTemplate {
            source_word: source.word,
            map,
        };
        route_templates.insert(template.clone());
        routes_by_compression
            .entry(source.compression)
            .or_default()
            .insert(template);
    }

    let full_constant_words = constants
        .values()
        .filter(|items| {
            let mut bytes = items.iter().map(|item| item.0).collect::<Vec<_>>();
            bytes.sort_unstable();
            bytes.dedup();
            bytes == (0u8..16).collect::<Vec<_>>()
        })
        .count();
    let max_routes = routes_by_compression
        .values()
        .map(BTreeSet::len)
        .max()
        .unwrap_or(0);
    let template_ids = route_templates
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, template)| (template, index))
        .collect::<BTreeMap<_, _>>();
    let route_sets = routes_by_compression.values().fold(
        BTreeMap::<Vec<usize>, usize>::new(),
        |mut histogram, routes| {
            let ids = routes
                .iter()
                .map(|route| template_ids[route])
                .collect::<Vec<_>>();
            *histogram.entry(ids).or_default() += 1;
            histogram
        },
    );
    let route_histogram = routes_by_compression.values().fold(
        BTreeMap::<usize, usize>::new(),
        |mut histogram, routes| {
            *histogram.entry(routes.len()).or_default() += 1;
            histogram
        },
    );

    println!("compressions={}", trace.compressions.len());
    println!("constraints={}", trace.constraints.len());
    println!("equal_bytes={equal_bytes}");
    println!("constant_bytes={constant_bytes}");
    println!("direct_word_groups={direct_groups}");
    println!("direct_word_bytes={direct_bytes}");
    println!("residual_groups={residual_groups}");
    println!("residual_bytes={residual_bytes}");
    println!("full_constant_words={full_constant_words}");
    println!("unique_route_templates={}", route_templates.len());
    println!("max_route_templates_per_compression={max_routes}");
    println!("route_count_histogram={route_histogram:?}");
    println!("route_set_count={}", route_sets.len());
    for (routes, count) in route_sets {
        println!("route_set={routes:?} compressions={count}");
    }
    for (index, template) in route_templates.iter().enumerate() {
        println!(
            "route_template_{index}=source_word:{} map:{:?}",
            template.source_word, template.map
        );
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(args.tap_depth <= 128, "Taproot depth exceeds 128");
    let statements: Statements = serde_json::from_slice(
        &std::fs::read(&args.vector).with_context(|| format!("read {}", args.vector.display()))?,
    )
    .with_context(|| format!("parse {}", args.vector.display()))?;
    let statements = statements.into_vec();
    ensure!(!statements.is_empty(), "empty vector");

    for (index, statement) in statements.iter().enumerate() {
        let internal_key = [0x42; 32];
        let tap_path = (0..args.tap_depth)
            .map(|depth| {
                let mut sibling = [0u8; 32];
                sibling[24..].copy_from_slice(&(depth as u64 + 1).to_be_bytes());
                sibling
            })
            .collect::<Vec<_>>();
        let (root, tap_path_order) = taproot_tree_root(&pq_leaf(&statement.public_key), &tap_path);
        let tweak = tap_tweak(&internal_key, &root);
        let opening = CommittedTaprootOpening {
            internal_key: &internal_key,
            tap_tweak: &tweak,
            tap_path: &tap_path,
            tap_path_order: &tap_path_order,
            bind_tap_tweak: true,
        };
        let trace = if statement.signature.bytes.len() == STATELESS_SIGNATURE_SIZE {
            build_stateless_committed_trace(
                &statement.public_key,
                opening,
                &statement.message,
                Some(&statement.signature),
                None,
            )?
        } else {
            build_stateful_committed_trace(
                &statement.public_key,
                opening,
                &statement.message,
                Some(&statement.signature),
                None,
            )?
        };
        println!("statement={index}");
        analyze(&trace);
    }
    Ok(())
}
