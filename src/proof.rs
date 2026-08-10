use crate::circuit_graph::CircuitGraph;
use crate::shrincs::{
    HASH_SIZE, SPHX_LAYER_COUNT, STATELESS_SIGNATURE_SIZE, ShrincsPublicKey, SignatureMetadata,
    StatefulSignature,
};
use crate::trace::{
    CommittedTaprootOpening, TraceResult, WiringConstraint, WiringConstraintKind,
    build_stateful_committed_trace, build_stateful_trace, build_stateless_committed_trace,
    build_stateless_trace,
};
use anyhow::{Context, Result, ensure};
use flock_core::challenger::{Challenger, FsChallenger};
use flock_core::field::F128;
use flock_core::pcs::ligerito::LigeritoProfile;
use flock_core::pcs::{Commitment, PcsParams};
use flock_core::proof::R1csProofCircuitLigerito;
use flock_core::union::UnionInstance;
use flock_prover::prover::UnionSlotProverInput;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const TRANSCRIPT_DOMAIN: &[u8] = b"flockroot-shrincs-circuit-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchStatement {
    pub public_key: ShrincsPublicKey,
    #[serde(with = "crate::shrincs::hex_vec")]
    pub message: Vec<u8>,
    pub signature: StatefulSignature,
}

#[derive(Clone, Debug)]
pub(crate) struct CommittedKeyStatement {
    pub public_key: ShrincsPublicKey,
    pub internal_key: [u8; 32],
    pub tap_tweak: [u8; 32],
    pub tap_path: Vec<[u8; 32]>,
    pub tap_path_order: Vec<u8>,
    pub message: Vec<u8>,
    pub signature: StatefulSignature,
}

#[derive(Clone, Debug)]
pub(crate) struct CommittedKeyPublicStatement {
    pub internal_key: [u8; 32],
    pub tap_tweak: [u8; 32],
    pub tap_path_order: Vec<u8>,
    pub message: Vec<u8>,
}

#[derive(Clone, Copy)]
struct CommittedPublicInput<'a> {
    internal_key: &'a [u8; 32],
    tap_tweak: &'a [u8; 32],
    tap_path_order: &'a [u8],
}

#[derive(Clone, Copy)]
struct CommittedPrivateInput<'a> {
    tap_path: &'a [[u8; 32]],
}

#[derive(Clone, Copy, Debug)]
enum BatchMode {
    PublicKey,
    CommittedKey,
}

impl BatchMode {
    fn version(self) -> u8 {
        match self {
            Self::PublicKey => 3,
            Self::CommittedKey => 7,
        }
    }

    fn transcript_label(self) -> &'static [u8] {
        match self {
            Self::PublicKey => b"flockroot-public-keys-v1",
            Self::CommittedKey => b"flockroot-committed-keys-v3",
        }
    }
}

#[derive(Clone, Copy)]
struct BatchPublicInput<'a> {
    public_key: Option<&'a ShrincsPublicKey>,
    taproot_opening: Option<CommittedPublicInput<'a>>,
    message: &'a [u8],
}

struct BatchProverInput<'a> {
    public: BatchPublicInput<'a>,
    private_opening: Option<CommittedPrivateInput<'a>>,
    public_key: &'a ShrincsPublicKey,
    signature: &'a StatefulSignature,
}

#[derive(Default)]
struct TraceCacheStats {
    hits: AtomicUsize,
    misses: AtomicUsize,
}

#[cfg(test)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WiringProof {
    pub rounds: Vec<(F128, F128)>,
    pub z_at_point: F128,
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct SparseWeights {
    len: usize,
    entries: Vec<(usize, F128)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchProof {
    pub version: u8,
    #[serde(with = "compact_metadata")]
    pub metadata: Vec<SignatureMetadata>,
    pub compression_count: u32,
    pub commitment: Commitment,
    pub proof: R1csProofCircuitLigerito,
}

impl BatchProof {
    pub fn metadata_wire_size(&self) -> usize {
        let tag_bytes = self.metadata.len().div_ceil(8);
        let payload = self
            .metadata
            .iter()
            .map(|item| match item {
                SignatureMetadata::Stateful(item) => {
                    1 + usize::from(item.leaf_depth).div_ceil(8) + 16
                }
                SignatureMetadata::Stateless(_) => 32 + SPHX_LAYER_COUNT * HASH_SIZE,
            })
            .sum::<usize>();
        8 + 3 + tag_bytes + payload
    }
}

mod compact_metadata {
    use super::*;
    use crate::shrincs::{FXMSS_HEIGHT, StatefulMetadata, StatelessMetadata};
    use serde::{Deserialize, Deserializer, Serializer};

    const VERSION: u8 = 0;

    pub fn serialize<S: Serializer>(
        metadata: &[SignatureMetadata],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let count: u16 = metadata
            .len()
            .try_into()
            .map_err(serde::ser::Error::custom)?;
        let tag_bytes = metadata.len().div_ceil(8);
        let mut encoded = Vec::with_capacity(3 + tag_bytes + metadata.len() * 18);
        encoded.push(VERSION);
        encoded.extend_from_slice(&count.to_le_bytes());
        encoded.resize(3 + tag_bytes, 0);

        for (index, item) in metadata.iter().enumerate() {
            if matches!(item, SignatureMetadata::Stateless(_)) {
                encoded[3 + index / 8] |= 1 << (index % 8);
            }
        }
        for item in metadata {
            match item {
                SignatureMetadata::Stateful(item) => {
                    if usize::from(item.leaf_depth) > FXMSS_HEIGHT {
                        return Err(serde::ser::Error::custom(
                            "stateful leaf depth exceeds limit",
                        ));
                    }
                    let index_bytes = usize::from(item.leaf_depth).div_ceil(8);
                    if item.leaf_depth < 64 && item.leaf_index >= (1u64 << item.leaf_depth) {
                        return Err(serde::ser::Error::custom(
                            "stateful leaf index exceeds depth",
                        ));
                    }
                    encoded.push(item.leaf_depth);
                    encoded.extend_from_slice(&item.leaf_index.to_be_bytes()[8 - index_bytes..]);
                    encoded.extend_from_slice(&item.grind_digest);
                }
                SignatureMetadata::Stateless(item) => {
                    encoded.extend_from_slice(&item.message_digest);
                    for message in &item.layer_messages {
                        encoded.extend_from_slice(message);
                    }
                }
            }
        }
        serializer.serialize_bytes(&encoded)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<SignatureMetadata>, D::Error> {
        let encoded = Vec::<u8>::deserialize(deserializer)?;
        if encoded.len() < 3 || encoded[0] != VERSION {
            return Err(serde::de::Error::custom("invalid compact metadata header"));
        }
        let count = usize::from(u16::from_le_bytes([encoded[1], encoded[2]]));
        let tag_bytes = count.div_ceil(8);
        if encoded.len() < 3 + tag_bytes {
            return Err(serde::de::Error::custom("truncated compact metadata tags"));
        }
        if count % 8 != 0 && tag_bytes != 0 {
            let used = count % 8;
            if encoded[3 + tag_bytes - 1] >> used != 0 {
                return Err(serde::de::Error::custom(
                    "nonzero compact metadata tag padding",
                ));
            }
        }

        let tags = &encoded[3..3 + tag_bytes];
        let mut cursor = 3 + tag_bytes;
        let mut metadata = Vec::with_capacity(count);
        for index in 0..count {
            let stateless = (tags[index / 8] >> (index % 8)) & 1 == 1;
            if stateless {
                let size = 32 + SPHX_LAYER_COUNT * HASH_SIZE;
                let end = cursor
                    .checked_add(size)
                    .ok_or_else(|| serde::de::Error::custom("compact metadata overflow"))?;
                if end > encoded.len() {
                    return Err(serde::de::Error::custom("truncated stateless metadata"));
                }
                let message_digest = encoded[cursor..cursor + 32].try_into().unwrap();
                cursor += 32;
                let mut layer_messages = [[0u8; HASH_SIZE]; SPHX_LAYER_COUNT];
                for message in &mut layer_messages {
                    message.copy_from_slice(&encoded[cursor..cursor + HASH_SIZE]);
                    cursor += HASH_SIZE;
                }
                metadata.push(SignatureMetadata::Stateless(StatelessMetadata {
                    message_digest,
                    layer_messages,
                }));
            } else {
                if cursor >= encoded.len() {
                    return Err(serde::de::Error::custom(
                        "truncated stateful metadata depth",
                    ));
                }
                let leaf_depth = encoded[cursor];
                cursor += 1;
                if usize::from(leaf_depth) > FXMSS_HEIGHT {
                    return Err(serde::de::Error::custom(
                        "stateful leaf depth exceeds limit",
                    ));
                }
                let index_bytes = usize::from(leaf_depth).div_ceil(8);
                let end = cursor
                    .checked_add(index_bytes + 16)
                    .ok_or_else(|| serde::de::Error::custom("compact metadata overflow"))?;
                if end > encoded.len() {
                    return Err(serde::de::Error::custom("truncated stateful metadata"));
                }
                if leaf_depth % 8 != 0
                    && index_bytes != 0
                    && encoded[cursor] >> (leaf_depth % 8) != 0
                {
                    return Err(serde::de::Error::custom(
                        "stateful leaf index exceeds depth",
                    ));
                }
                let mut leaf_index_bytes = [0u8; 8];
                leaf_index_bytes[8 - index_bytes..]
                    .copy_from_slice(&encoded[cursor..cursor + index_bytes]);
                cursor += index_bytes;
                let leaf_index = u64::from_be_bytes(leaf_index_bytes);
                let grind_digest = encoded[cursor..cursor + 16].try_into().unwrap();
                cursor += 16;
                metadata.push(SignatureMetadata::Stateful(StatefulMetadata {
                    leaf_index,
                    counter: 0,
                    leaf_depth,
                    grind_digest,
                }));
            }
        }
        if cursor != encoded.len() {
            return Err(serde::de::Error::custom("trailing compact metadata bytes"));
        }
        Ok(metadata)
    }
}

pub fn prove_batch(statements: &[BatchStatement]) -> Result<BatchProof> {
    prove_batch_with_profile(statements, LigeritoProfile::Fast)
}

pub fn prove_batch_with_profile(
    statements: &[BatchStatement],
    profile: LigeritoProfile,
) -> Result<BatchProof> {
    let inputs = statements
        .iter()
        .map(|statement| BatchProverInput {
            public: BatchPublicInput {
                public_key: Some(&statement.public_key),
                taproot_opening: None,
                message: &statement.message,
            },
            private_opening: None,
            public_key: &statement.public_key,
            signature: &statement.signature,
        })
        .collect::<Vec<_>>();
    prove_batch_inner(&inputs, BatchMode::PublicKey, profile)
}

pub(crate) fn prove_committed_key_batch_with_profile(
    statements: &[CommittedKeyStatement],
    profile: LigeritoProfile,
) -> Result<BatchProof> {
    for statement in statements {
        ensure!(
            statement.tap_path.len() == statement.tap_path_order.len(),
            "Taproot path/order length mismatch"
        );
        ensure!(
            statement.tap_path_order.iter().all(|order| *order <= 1),
            "invalid Taproot path order bit"
        );
    }
    let inputs = statements
        .iter()
        .map(|statement| BatchProverInput {
            public: BatchPublicInput {
                public_key: None,
                taproot_opening: Some(CommittedPublicInput {
                    internal_key: &statement.internal_key,
                    tap_tweak: &statement.tap_tweak,
                    tap_path_order: &statement.tap_path_order,
                }),
                message: &statement.message,
            },
            private_opening: Some(CommittedPrivateInput {
                tap_path: &statement.tap_path,
            }),
            public_key: &statement.public_key,
            signature: &statement.signature,
        })
        .collect::<Vec<_>>();
    prove_batch_inner(&inputs, BatchMode::CommittedKey, profile)
}

pub(crate) fn partition_committed_key_batches(
    statements: &[CommittedKeyStatement],
    max_compressions: usize,
) -> Result<Vec<Range<usize>>> {
    ensure!(max_compressions != 0, "zero compression batch limit");
    let counts = statements
        .par_iter()
        .map(|statement| {
            let input = BatchProverInput {
                public: BatchPublicInput {
                    public_key: None,
                    taproot_opening: Some(CommittedPublicInput {
                        internal_key: &statement.internal_key,
                        tap_tweak: &statement.tap_tweak,
                        tap_path_order: &statement.tap_path_order,
                    }),
                    message: &statement.message,
                },
                private_opening: Some(CommittedPrivateInput {
                    tap_path: &statement.tap_path,
                }),
                public_key: &statement.public_key,
                signature: &statement.signature,
            };
            Ok(build_trace(&input)?.compressions.len())
        })
        .collect::<Result<Vec<_>>>()?;

    let mut ranges = Vec::new();
    let mut start = 0;
    let mut batch_compressions = 0usize;
    for (index, count) in counts.into_iter().enumerate() {
        if index != start && batch_compressions + count > max_compressions {
            ranges.push(start..index);
            start = index;
            batch_compressions = 0;
        }
        batch_compressions = batch_compressions
            .checked_add(count)
            .context("compression count overflow")?;
    }
    if start != statements.len() {
        ranges.push(start..statements.len());
    }
    Ok(ranges)
}

fn prove_batch_inner(
    inputs: &[BatchProverInput<'_>],
    mode: BatchMode,
    profile: LigeritoProfile,
) -> Result<BatchProof> {
    let prove_started = Instant::now();
    let timing = std::env::var_os("FLOCKROOT_TIMING").is_some();
    ensure!(!inputs.is_empty(), "empty SHRINCS batch");
    let trace_started = Instant::now();
    let trace_cache = std::env::var_os("FLOCKROOT_TRACE_CACHE_DIR").map(PathBuf::from);
    if let Some(directory) = trace_cache.as_deref() {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("create trace cache {}", directory.display()))?;
    }
    let cache_stats = TraceCacheStats::default();
    let traces = inputs
        .par_iter()
        .map(|input| load_or_build_trace(input, trace_cache.as_deref(), &cache_stats))
        .collect::<Result<Vec<_>>>()?;
    let (_, _, mut metadata) = combine_traces(&traces)?;
    normalize_private_metadata(&mut metadata);
    let graph = CircuitGraph::compile(traces)?;
    let compression_count: u32 = graph.compressions.len().try_into()?;
    let union = UnionInstance::new(&graph.registry, graph.counts.clone());
    let pcs_params = circuit_pcs_params(&union, profile);
    let circuit = graph.circuit();
    if timing {
        eprintln!(
            "flockroot circuit setup: {:.3}s, {} compressions, {} route gates, {} route types, dense m={}",
            trace_started.elapsed().as_secs_f64(),
            graph.compressions.len(),
            graph.route_gate_count,
            graph.r1cs.len() - 1,
            union.dense_m(),
        );
        eprintln!(
            "flockroot circuit digest: {}",
            hex::encode(circuit.digest())
        );
        eprintln!(
            "flockroot public digest: {}",
            hex::encode(hash_f128(&graph.public))
        );
    }

    let mut slots = Vec::with_capacity(graph.r1cs.len());
    slots.push(UnionSlotProverInput::in_place(
        |destination| {
            flock_prover::r1cs_hashes::sha2::generate_witness_batch_major_partial_into(
                &graph.compressions,
                graph.registry.nu(),
                destination,
            )
        },
        graph.r1cs[0].csc_lincheck_circuit(),
    ));
    for route_type in 0..graph.r1cs.len() - 1 {
        let graph_ref = &graph;
        slots.push(UnionSlotProverInput::in_place(
            move |destination| {
                graph_ref.route_witness_into(route_type, graph_ref.registry.nu(), destination)
            },
            graph.r1cs[route_type + 1].csc_lincheck_circuit(),
        ));
    }
    let public = inputs.iter().map(|input| input.public).collect::<Vec<_>>();
    let mut challenger = FsChallenger::new(TRANSCRIPT_DOMAIN);
    bind_public_batch(&mut challenger, &public, &metadata, mode);
    let (proof, commitment, _) = flock_prover::prover::prove_fast_ligerito_jagged_union_circuit(
        &union,
        circuit,
        &graph.public,
        &pcs_params,
        slots,
        Vec::new(),
        &mut challenger,
    );
    if timing {
        eprintln!(
            "flockroot total proof: {:.3}s",
            prove_started.elapsed().as_secs_f64()
        );
    }
    Ok(BatchProof {
        version: mode.version(),
        metadata,
        compression_count,
        commitment,
        proof,
    })
}

fn circuit_pcs_params(union: &UnionInstance<'_>, profile: LigeritoProfile) -> PcsParams {
    PcsParams {
        m: union.dense_m(),
        log_inv_rate: profile.log_inv_rate(),
        log_batch_size: 6,
        profile,
        num_lanes: union.commit_lanes(6),
        merkle_hash: Default::default(),
    }
}

fn hash_f128(values: &[F128]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for value in values {
        hasher.update(value.lo.to_le_bytes());
        hasher.update(value.hi.to_le_bytes());
    }
    hasher.finalize().into()
}

#[cfg(any())]
fn prove_batch_inner_old(
    inputs: &[BatchProverInput<'_>],
    mode: BatchMode,
    profile: LigeritoProfile,
) -> Result<BatchProof> {
    let prove_started = Instant::now();
    let timing = std::env::var_os("FLOCKROOT_TIMING").is_some();
    ensure!(!inputs.is_empty(), "empty SHRINCS batch");
    let trace_started = Instant::now();
    let trace_cache = std::env::var_os("FLOCKROOT_TRACE_CACHE_DIR").map(PathBuf::from);
    if let Some(directory) = trace_cache.as_deref() {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("create trace cache {}", directory.display()))?;
    }
    let cache_stats = TraceCacheStats::default();
    let traces = inputs
        .par_iter()
        .map(|input| load_or_build_trace(input, trace_cache.as_deref(), &cache_stats))
        .collect::<Result<Vec<_>>>()?;
    if trace_cache.is_some() || std::env::var_os("FLOCKROOT_TIMING").is_some() {
        eprintln!(
            "flockroot trace preparation: {:.3}s, {} cache hits, {} cache misses",
            trace_started.elapsed().as_secs_f64(),
            cache_stats.hits.load(Ordering::Relaxed),
            cache_stats.misses.load(Ordering::Relaxed),
        );
    }
    let (compressions, constraints, mut metadata) = combine_traces(&traces)?;
    normalize_private_metadata(&mut metadata);
    let compression_count: u32 = compressions
        .len()
        .try_into()
        .context("too many SHA-256 compressions")?;
    let setup = BridgeSetup::with_profile(compressions.len(), profile);
    let spill_dir = std::env::var_os("FLOCKROOT_SPILL_DIR").map(PathBuf::from);

    if timing {
        eprintln!(
            "flockroot relation setup: {:.3}s, {} compressions, {} slots, m={}",
            trace_started.elapsed().as_secs_f64(),
            compressions.len(),
            setup.slots,
            setup.r1cs.m,
        );
    }

    let mut challenger = FsChallenger::new(TRANSCRIPT_DOMAIN);
    let public = inputs.iter().map(|input| input.public).collect::<Vec<_>>();
    bind_public_batch(&mut challenger, &public, &metadata, mode);

    let (commitment, checks, retained_pcs, mut retained_witness) =
        if let Some(directory) = spill_dir.as_deref() {
            let phase = Instant::now();
            let z_packed = setup.build_z_packed(&compressions);
            debug_assert!(
                setup.r1cs.satisfies_packed(&z_packed),
                "generated bridge witness does not satisfy R1CS"
            );
            let retained_witness = SpilledWitness::write(directory, &z_packed)?;
            drop(z_packed);
            if timing {
                eprintln!(
                    "flockroot witness build/spill: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let (commitment, prover_data) = {
                let mapped_z = retained_witness.map()?;
                pcs::commit(mapped_z.as_slice(), &setup.pcs_params)
            };
            let retained_pcs = if std::env::var_os("FLOCKROOT_RECOMPUTE_PCS").is_some() {
                drop(prover_data);
                RetainedPcs::Recompute(directory.to_owned())
            } else {
                RetainedPcs::Spilled(SpilledProverData::write(directory, prover_data)?)
            };
            if timing {
                eprintln!(
                    "flockroot commit/spill: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let a_packed = setup.build_a_packed(&compressions);
            let spilled_a = SpilledF128::write(directory, "flock-a-", &a_packed)?;
            drop(a_packed);
            if timing {
                eprintln!(
                    "flockroot A build/spill: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let b_packed = setup.build_b_packed(&compressions);
            let spilled_b = SpilledF128::write(directory, "flock-b-", &b_packed)?;
            drop(b_packed);
            if timing {
                eprintln!(
                    "flockroot B build/spill: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let z_lincheck = {
                let mapped_z = retained_witness.map()?;
                setup.build_lincheck(mapped_z.as_slice())
            };
            let spilled_lincheck = SpilledBytes::write(directory, "flock-lincheck-", &z_lincheck)?;
            drop(z_lincheck);
            if timing {
                eprintln!(
                    "flockroot lincheck build/spill: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let mapped_z = retained_witness.map()?;
            let mapped_a = spilled_a.map()?;
            let mapped_b = spilled_b.map()?;
            let mapped_lincheck = spilled_lincheck.map()?;
            let checks = flock_prover::prover::prove_fast_checks_after_commit_borrowed(
                &setup.r1cs,
                &commitment,
                mapped_z.as_slice(),
                mapped_a.as_slice(),
                mapped_b.as_slice(),
                mapped_lincheck.as_slice(),
                setup.r1cs.csc_lincheck_circuit(),
                &mut challenger,
            );
            drop((mapped_z, mapped_a, mapped_b, mapped_lincheck));
            drop((spilled_a, spilled_b, spilled_lincheck));
            flock_core::scratch::clear();
            if timing {
                eprintln!(
                    "flockroot zerocheck/lincheck: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }
            (
                commitment,
                checks,
                retained_pcs,
                RetainedWitness::Spilled(retained_witness),
            )
        } else {
            let phase = Instant::now();
            let (z_packed, a_packed, b_packed, z_lincheck) = setup.build_witness_ab(&compressions);
            debug_assert!(
                setup.r1cs.satisfies_packed(&z_packed),
                "generated bridge witness does not satisfy R1CS"
            );
            if timing {
                eprintln!(
                    "flockroot witness/A/B build: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let (commitment, prover_data) = pcs::commit(&z_packed, &setup.pcs_params);
            if timing {
                eprintln!(
                    "flockroot commitment: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }

            let phase = Instant::now();
            let owned_checks = flock_prover::prover::prove_fast_checks_after_commit(
                &setup.r1cs,
                &commitment,
                z_packed,
                a_packed,
                b_packed,
                z_lincheck,
                setup.r1cs.csc_lincheck_circuit(),
                &mut challenger,
            );
            if timing {
                eprintln!(
                    "flockroot zerocheck/lincheck: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }
            let flock_prover::prover::ProveChecks {
                zc_proof,
                lc_proof,
                ab,
                c,
                z_packed,
                s_hat_v_ab,
                s_hat_v_c,
            } = owned_checks;
            (
                commitment,
                flock_prover::prover::ProveCheckArtifacts {
                    zc_proof,
                    lc_proof,
                    ab,
                    c,
                    s_hat_v_ab,
                    s_hat_v_c,
                },
                RetainedPcs::Memory(prover_data),
                RetainedWitness::Memory(z_packed),
            )
        };

    let phase = Instant::now();
    challenger.observe_label(b"flockroot-wiring-v0");
    let rho = challenger.sample_f128();
    let witness_len = setup.slots * crate::trace::BRIDGE_BLOCK_WORDS;
    let (weights, target) = build_wiring_weights(witness_len, &constraints, rho)?;
    if timing {
        eprintln!(
            "flockroot wiring weights: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
    }

    let phase = Instant::now();
    let wiring_witness = match &mut retained_witness {
        RetainedWitness::Memory(witness) => std::mem::take(witness),
        RetainedWitness::Spilled(witness) => witness.load()?,
    };
    let (wiring, wiring_point) = prove_wiring(weights, wiring_witness, target, &mut challenger);
    if timing {
        eprintln!(
            "flockroot wiring proof: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
    }
    let wiring_claim = PackedDirectClaim {
        point: wiring_point.clone(),
        value: wiring.z_at_point,
        eq_ind: DirectEqInd::EqPoint(wiring_point),
    };
    let retained_pcs = match retained_pcs {
        RetainedPcs::Recompute(directory) => {
            let phase = Instant::now();
            let (recomputed, prover_data) = match &retained_witness {
                RetainedWitness::Memory(_) => {
                    let witness = setup.build_z_packed(&compressions);
                    pcs::commit(&witness, &setup.pcs_params)
                }
                RetainedWitness::Spilled(witness) => {
                    let mapped = witness.map()?;
                    pcs::commit(mapped.as_slice(), &setup.pcs_params)
                }
            };
            ensure!(
                recomputed.root == commitment.root
                    && crate::wire::encode(&recomputed.params)?
                        == crate::wire::encode(&commitment.params)?,
                "recomputed PCS commitment mismatch"
            );
            let retained = RetainedPcs::Spilled(SpilledProverData::write(&directory, prover_data)?);
            if timing {
                eprintln!(
                    "flockroot PCS recompute/spill: {:.3}s",
                    phase.elapsed().as_secs_f64()
                );
            }
            retained
        }
        retained => retained,
    };
    let phase = Instant::now();
    let opening_witness = match &retained_witness {
        RetainedWitness::Memory(_) => setup.build_z_packed(&compressions),
        RetainedWitness::Spilled(witness) => witness.load()?,
    };
    if timing {
        eprintln!(
            "flockroot opening witness: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
    }
    let lig_config = setup
        .pcs_params
        .ligerito_prover_config()
        .map_err(|error| anyhow::anyhow!("missing Ligerito prover configuration: {error}"))?;
    let ab_outer = quirky_outer(&checks.ab.point);
    let c_outer = quirky_outer(&checks.c.point);
    let pre_ab = checks.s_hat_v_ab.as_deref();
    let pre_c = Some(checks.s_hat_v_c.as_slice());
    let phase = Instant::now();
    let pcs_open = match retained_pcs {
        RetainedPcs::Memory(prover_data) => {
            flock_core::pcs::open_batch_mixed_ligerito_with_precomputed_s_hat_v(
                opening_witness,
                &prover_data,
                &commitment,
                &[ab_outer.as_slice(), c_outer.as_slice()],
                &[pre_ab, pre_c],
                std::slice::from_ref(&wiring_claim),
                &setup.r1cs.padding_spec(),
                &lig_config,
                &mut challenger,
            )
        }
        RetainedPcs::Spilled(prover_data) => {
            let mapped = prover_data.map()?;
            flock_core::pcs::open_batch_mixed_ligerito_with_precomputed_s_hat_v_from_parts(
                opening_witness,
                mapped.codeword(),
                mapped.merkle_tree(),
                &commitment,
                &[ab_outer.as_slice(), c_outer.as_slice()],
                &[pre_ab, pre_c],
                std::slice::from_ref(&wiring_claim),
                &setup.r1cs.padding_spec(),
                &lig_config,
                &mut challenger,
            )
        }
        RetainedPcs::Recompute(_) => unreachable!("PCS data was not recomputed"),
    };
    if timing {
        eprintln!(
            "flockroot PCS opening: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
        eprintln!(
            "flockroot total proof: {:.3}s",
            prove_started.elapsed().as_secs_f64()
        );
    }

    Ok(BatchProof {
        version: mode.version(),
        metadata,
        compression_count,
        commitment,
        zerocheck: checks.zc_proof,
        lincheck: checks.lc_proof,
        wiring,
        pcs_open,
    })
}

fn load_or_build_trace(
    input: &BatchProverInput<'_>,
    cache_dir: Option<&Path>,
    stats: &TraceCacheStats,
) -> Result<TraceResult> {
    let cache_path = cache_dir
        .map(|directory| directory.join(format!("{}.trace", hex::encode(trace_cache_key(input)))));
    if let Some(path) = cache_path.as_deref()
        && let Ok(bytes) = std::fs::read(path)
        && let Ok(trace) = bincode::deserialize(&bytes)
    {
        stats.hits.fetch_add(1, Ordering::Relaxed);
        return Ok(trace);
    }

    let trace = build_trace(input).context("build SHRINCS trace")?;
    stats.misses.fetch_add(1, Ordering::Relaxed);
    if let Some(path) = cache_path {
        let encoded = bincode::serialize(&trace).context("encode cached SHRINCS trace")?;
        static TEMP_ID: AtomicUsize = AtomicUsize::new(0);
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_extension(format!("tmp-{}-{id}", std::process::id()));
        std::fs::write(&temporary, encoded)
            .with_context(|| format!("write trace cache entry {}", temporary.display()))?;
        std::fs::rename(&temporary, &path)
            .with_context(|| format!("install trace cache entry {}", path.display()))?;
    }
    Ok(trace)
}

fn build_trace(input: &BatchProverInput<'_>) -> Result<TraceResult, crate::shrincs::ShrincsError> {
    let stateless = input.signature.bytes.len() == STATELESS_SIGNATURE_SIZE;
    match (
        input.public.taproot_opening,
        input.private_opening,
        stateless,
    ) {
        (Some(public), Some(private), true) => build_stateless_committed_trace(
            input.public_key,
            CommittedTaprootOpening {
                internal_key: public.internal_key,
                tap_tweak: public.tap_tweak,
                tap_path: private.tap_path,
                tap_path_order: public.tap_path_order,
                bind_tap_tweak: true,
            },
            input.public.message,
            Some(input.signature),
            None,
        ),
        (Some(public), Some(private), false) => build_stateful_committed_trace(
            input.public_key,
            CommittedTaprootOpening {
                internal_key: public.internal_key,
                tap_tweak: public.tap_tweak,
                tap_path: private.tap_path,
                tap_path_order: public.tap_path_order,
                bind_tap_tweak: true,
            },
            input.public.message,
            Some(input.signature),
            None,
        ),
        (None, None, true) => build_stateless_trace(
            input.public_key,
            input.public.message,
            Some(input.signature),
            None,
        ),
        (None, None, false) => build_stateful_trace(
            input.public_key,
            input.public.message,
            Some(input.signature),
            None,
        ),
        _ => unreachable!("committed-key public and private inputs must be paired"),
    }
}

fn trace_cache_key(input: &BatchProverInput<'_>) -> [u8; 32] {
    fn add(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"flockroot-trace-cache-v2");
    add(&mut hasher, &input.public_key.to_bytes());
    add(&mut hasher, input.public.message);
    add(&mut hasher, &input.signature.bytes);
    match (input.public.taproot_opening, input.private_opening) {
        (Some(public), Some(private)) => {
            hasher.update([1]);
            add(&mut hasher, public.internal_key);
            add(&mut hasher, public.tap_tweak);
            add(&mut hasher, public.tap_path_order);
            hasher.update((private.tap_path.len() as u64).to_le_bytes());
            for sibling in private.tap_path {
                hasher.update(sibling);
            }
        }
        (None, None) => hasher.update([0]),
        _ => unreachable!("committed-key public and private inputs must be paired"),
    }
    hasher.finalize().into()
}

pub fn verify_batch(statements: &[BatchStatement], proof: &BatchProof) -> Result<()> {
    verify_batch_with_profile(statements, proof, LigeritoProfile::Fast)
}

pub fn verify_batch_with_profile(
    statements: &[BatchStatement],
    proof: &BatchProof,
    profile: LigeritoProfile,
) -> Result<()> {
    let inputs = statements
        .iter()
        .map(|statement| BatchPublicInput {
            public_key: Some(&statement.public_key),
            taproot_opening: None,
            message: &statement.message,
        })
        .collect::<Vec<_>>();
    verify_batch_inner(&inputs, BatchMode::PublicKey, proof, profile)
}

pub(crate) fn verify_committed_key_batch_with_profile(
    statements: &[CommittedKeyPublicStatement],
    proof: &BatchProof,
    profile: LigeritoProfile,
) -> Result<()> {
    for statement in statements {
        ensure!(
            statement.tap_path_order.iter().all(|order| *order <= 1),
            "invalid Taproot path order bit"
        );
    }
    let inputs = statements
        .iter()
        .map(|statement| BatchPublicInput {
            public_key: None,
            taproot_opening: Some(CommittedPublicInput {
                internal_key: &statement.internal_key,
                tap_tweak: &statement.tap_tweak,
                tap_path_order: &statement.tap_path_order,
            }),
            message: &statement.message,
        })
        .collect::<Vec<_>>();
    verify_batch_inner(&inputs, BatchMode::CommittedKey, proof, profile)
}

fn verify_batch_inner(
    inputs: &[BatchPublicInput<'_>],
    mode: BatchMode,
    proof: &BatchProof,
    profile: LigeritoProfile,
) -> Result<()> {
    let verify_started = Instant::now();
    let timing = std::env::var_os("FLOCKROOT_TIMING").is_some();
    ensure!(
        proof.version == mode.version(),
        "wrong proof relation version"
    );
    ensure!(!inputs.is_empty(), "empty SHRINCS batch");
    ensure!(
        inputs.len() == proof.metadata.len(),
        "statement/metadata count mismatch"
    );
    let hidden_key = ShrincsPublicKey {
        pk_seed: [0; 16],
        sl_root: [0; 16],
        sf_root: [0; 16],
    };
    let phase = Instant::now();
    let build_trace = |input: &BatchPublicInput<'_>, metadata: &SignatureMetadata| {
        match (input.taproot_opening, metadata) {
            (Some(opening), SignatureMetadata::Stateful(metadata)) => {
                let tap_path = vec![[0; 32]; opening.tap_path_order.len()];
                build_stateful_committed_trace(
                    &hidden_key,
                    CommittedTaprootOpening {
                        internal_key: opening.internal_key,
                        tap_tweak: opening.tap_tweak,
                        tap_path: &tap_path,
                        tap_path_order: opening.tap_path_order,
                        bind_tap_tweak: true,
                    },
                    input.message,
                    None,
                    Some(metadata),
                )
            }
            (Some(opening), SignatureMetadata::Stateless(metadata)) => {
                let tap_path = vec![[0; 32]; opening.tap_path_order.len()];
                build_stateless_committed_trace(
                    &hidden_key,
                    CommittedTaprootOpening {
                        internal_key: opening.internal_key,
                        tap_tweak: opening.tap_tweak,
                        tap_path: &tap_path,
                        tap_path_order: opening.tap_path_order,
                        bind_tap_tweak: true,
                    },
                    input.message,
                    None,
                    Some(metadata),
                )
            }
            (None, SignatureMetadata::Stateful(metadata)) => build_stateful_trace(
                input.public_key.expect("public-key mode requires a key"),
                input.message,
                None,
                Some(metadata),
            ),
            (None, SignatureMetadata::Stateless(metadata)) => build_stateless_trace(
                input.public_key.expect("public-key mode requires a key"),
                input.message,
                None,
                Some(metadata),
            ),
        }
        .context("rebuild public SHRINCS relation")
    };
    let trace_chunk = std::env::var("FLOCKROOT_VERIFY_TRACE_CHUNK")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&value| value != 0)
        .unwrap_or(256);
    let traces = inputs
        .chunks(trace_chunk)
        .zip(proof.metadata.chunks(trace_chunk))
        .flat_map(|(input_chunk, metadata_chunk)| {
            input_chunk
                .par_iter()
                .zip(metadata_chunk)
                .map(|(input, metadata)| build_trace(input, metadata))
                .collect::<Vec<Result<TraceResult>>>()
        });
    let graph = CircuitGraph::compile_streaming(traces, proof.compression_count as usize)?;
    if timing {
        eprintln!(
            "flockroot verify streaming trace and graph compilation: {:.3}s, {} compressions, {} route gates, {} route types",
            phase.elapsed().as_secs_f64(),
            graph.compressions.len(),
            graph.route_gate_count,
            graph.r1cs.len() - 1,
        );
        log_process_memory("after graph compilation");
    }
    ensure!(
        graph.compressions.len() == proof.compression_count as usize,
        "compression count mismatch"
    );
    let phase = Instant::now();
    let graph = graph.into_verifier()?;
    let union = UnionInstance::new(&graph.registry, graph.counts.clone());
    let pcs_params = circuit_pcs_params(&union, profile);
    ensure!(
        crate::wire::encode(&proof.commitment.params)? == crate::wire::encode(&pcs_params)?,
        "unexpected Flock PCS parameters"
    );
    if timing {
        eprintln!(
            "flockroot verify circuit setup: {:.3}s, dense m={}",
            phase.elapsed().as_secs_f64(),
            union.dense_m(),
        );
        eprintln!(
            "flockroot verify circuit digest: {}",
            hex::encode(graph.circuit.digest())
        );
        eprintln!(
            "flockroot verify public digest: {}",
            hex::encode(hash_f128(&graph.public))
        );
        log_process_memory("after circuit setup");
    }
    let phase = Instant::now();
    let circuits = graph
        .r1cs
        .iter()
        .map(|r1cs| r1cs.csc_lincheck_circuit() as &dyn flock_core::lincheck::LincheckCircuit)
        .collect::<Vec<_>>();
    let mut challenger = FsChallenger::new(TRANSCRIPT_DOMAIN);
    bind_public_batch(&mut challenger, inputs, &proof.metadata, mode);
    if timing {
        eprintln!(
            "flockroot verify transcript setup: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
    }
    let phase = Instant::now();
    flock_core::verifier::verify_ligerito_jagged_union_circuit(
        &union,
        &graph.circuit,
        &graph.public,
        &circuits,
        &proof.commitment,
        &proof.proof,
        &pcs_params,
        &mut challenger,
    )
    .map_err(|error| anyhow::anyhow!("Flock circuit verification failed: {error:?}"))?;
    if timing {
        eprintln!(
            "flockroot cryptographic verification: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
        log_process_memory("after cryptographic verification");
        eprintln!(
            "flockroot total verification: {:.3}s",
            verify_started.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

fn log_process_memory(label: &str) {
    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let value = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(str::trim)
                .unwrap_or("unknown")
        };
        eprintln!(
            "flockroot verify memory {label}: rss={}, peak={}",
            value("VmRSS:"),
            value("VmHWM:"),
        );
    }
}

#[cfg(any())]
fn verify_batch_inner_old(
    inputs: &[BatchPublicInput<'_>],
    mode: BatchMode,
    proof: &BatchProof,
    profile: LigeritoProfile,
) -> Result<()> {
    ensure!(
        proof.version == mode.version(),
        "wrong proof relation version"
    );
    ensure!(!inputs.is_empty(), "empty SHRINCS batch");
    ensure!(
        inputs.len() == proof.metadata.len(),
        "statement/metadata count mismatch"
    );

    let hidden_key = ShrincsPublicKey {
        pk_seed: [0; 16],
        sl_root: [0; 16],
        sf_root: [0; 16],
    };
    let traces = inputs
        .iter()
        .zip(&proof.metadata)
        .map(|(input, metadata)| {
            match (input.taproot_opening, metadata) {
                (Some(opening), SignatureMetadata::Stateful(metadata)) => {
                    let tap_path = vec![[0; 32]; opening.tap_path_order.len()];
                    build_stateful_committed_trace(
                        &hidden_key,
                        CommittedTaprootOpening {
                            internal_key: opening.internal_key,
                            tap_tweak: opening.tap_tweak,
                            tap_path: &tap_path,
                            tap_path_order: opening.tap_path_order,
                            bind_tap_tweak: true,
                        },
                        input.message,
                        None,
                        Some(metadata),
                    )
                }
                (Some(opening), SignatureMetadata::Stateless(metadata)) => {
                    let tap_path = vec![[0; 32]; opening.tap_path_order.len()];
                    build_stateless_committed_trace(
                        &hidden_key,
                        CommittedTaprootOpening {
                            internal_key: opening.internal_key,
                            tap_tweak: opening.tap_tweak,
                            tap_path: &tap_path,
                            tap_path_order: opening.tap_path_order,
                            bind_tap_tweak: true,
                        },
                        input.message,
                        None,
                        Some(metadata),
                    )
                }
                (None, SignatureMetadata::Stateful(metadata)) => build_stateful_trace(
                    input.public_key.expect("public-key mode requires a key"),
                    input.message,
                    None,
                    Some(metadata),
                ),
                (None, SignatureMetadata::Stateless(metadata)) => build_stateless_trace(
                    input.public_key.expect("public-key mode requires a key"),
                    input.message,
                    None,
                    Some(metadata),
                ),
            }
            .context("rebuild public SHRINCS relation")
        })
        .collect::<Result<Vec<_>>>()?;
    let (compressions, constraints, metadata) = combine_traces(&traces)?;
    ensure!(metadata == proof.metadata, "proof metadata mismatch");
    ensure!(
        compressions.len() == proof.compression_count as usize,
        "compression count mismatch"
    );
    let setup = BridgeSetup::with_profile(compressions.len(), profile);
    ensure!(
        crate::wire::encode(&proof.commitment.params)? == crate::wire::encode(&setup.pcs_params)?,
        "unexpected Flock PCS parameters"
    );

    let mut challenger = FsChallenger::new(TRANSCRIPT_DOMAIN);
    bind_public_batch(&mut challenger, inputs, &proof.metadata, mode);
    let (ab, c) = flock_core::verifier::verify_core(
        &setup.r1cs,
        &proof.zerocheck,
        &proof.lincheck,
        &proof.commitment,
        setup.r1cs.csc_lincheck_circuit(),
        &mut challenger,
    )
    .map_err(|error| anyhow::anyhow!("Flock R1CS verification failed: {error:?}"))?;

    challenger.observe_label(b"flockroot-wiring-v0");
    let rho = challenger.sample_f128();
    let (weights, target) = build_wiring_weights(
        1usize << (setup.r1cs.m - flock_core::pcs::LOG_PACKING),
        &constraints,
        rho,
    )?;
    let wiring_point = verify_wiring(&proof.wiring, weights, target, &mut challenger)?;

    let ab_outer = quirky_outer(&ab.point);
    let c_outer = quirky_outer(&c.point);
    let wiring_ref = PackedDirectClaimRef {
        point: &wiring_point,
        value: proof.wiring.z_at_point,
    };
    let lig_config = setup
        .pcs_params
        .ligerito_verifier_config()
        .map_err(|error| anyhow::anyhow!("missing Ligerito verifier configuration: {error}"))?;
    flock_core::pcs::verify_opening_batch_ligerito_mixed(
        &proof.commitment,
        &[ab.value, c.value],
        &[ab.point.z_skip, c.point.z_skip],
        &[ab_outer.as_slice(), c_outer.as_slice()],
        std::slice::from_ref(&wiring_ref),
        &proof.pcs_open,
        &lig_config,
        &mut challenger,
    )
    .map_err(|error| anyhow::anyhow!("Flock PCS verification failed: {error:?}"))?;
    Ok(())
}

fn combine_traces(
    traces: &[TraceResult],
) -> Result<(
    Vec<crate::trace::Compression>,
    Vec<WiringConstraint>,
    Vec<SignatureMetadata>,
)> {
    let mut compressions = Vec::new();
    let mut constraints = Vec::new();
    let mut metadata = Vec::with_capacity(traces.len());
    for trace in traces {
        let offset: u32 = compressions
            .len()
            .try_into()
            .context("compression offset overflow")?;
        compressions.extend_from_slice(&trace.compressions);
        constraints.extend(
            trace
                .constraints
                .iter()
                .cloned()
                .map(|constraint| offset_constraint(constraint, offset)),
        );
        metadata.push(trace.metadata.clone());
    }
    Ok((compressions, constraints, metadata))
}

fn normalize_private_metadata(metadata: &mut [SignatureMetadata]) {
    for item in metadata {
        if let SignatureMetadata::Stateful(item) = item {
            item.counter = 0;
        }
    }
}

fn offset_constraint(constraint: WiringConstraint, offset: u32) -> WiringConstraint {
    let shift = |mut position: crate::trace::BridgePosition| {
        position.compression += offset;
        position
    };
    match constraint.kind() {
        WiringConstraintKind::Equal(a, b) => WiringConstraint::equal(shift(a), shift(b)),
        WiringConstraintKind::Constant(position, value) => {
            WiringConstraint::constant(shift(position), value)
        }
    }
}

fn bind_public_batch(
    challenger: &mut impl Challenger,
    statements: &[BatchPublicInput<'_>],
    metadata: &[SignatureMetadata],
    mode: BatchMode,
) {
    challenger.observe_label(b"flockroot-public-batch-v0");
    challenger.observe_label(mode.transcript_label());
    challenger.observe_bytes(&(statements.len() as u64).to_le_bytes());
    for (statement, metadata) in statements.iter().zip(metadata) {
        match (statement.public_key, statement.taproot_opening) {
            (Some(public_key), None) => challenger.observe_bytes(&public_key.to_bytes()),
            (None, Some(opening)) => {
                challenger.observe_bytes(opening.internal_key);
                challenger.observe_bytes(opening.tap_tweak);
                challenger.observe_bytes(&(opening.tap_path_order.len() as u64).to_le_bytes());
                challenger.observe_bytes(opening.tap_path_order);
            }
            _ => unreachable!("invalid batch public input"),
        }
        challenger.observe_bytes(&(statement.message.len() as u64).to_le_bytes());
        challenger.observe_bytes(statement.message);
        match metadata {
            SignatureMetadata::Stateful(metadata) => {
                challenger.observe_bytes(&[0]);
                challenger.observe_bytes(&metadata.leaf_index.to_be_bytes());
                challenger.observe_bytes(&[metadata.leaf_depth]);
                challenger.observe_bytes(&metadata.grind_digest);
            }
            SignatureMetadata::Stateless(metadata) => {
                challenger.observe_bytes(&[1]);
                challenger.observe_bytes(&metadata.message_digest);
                for layer_message in &metadata.layer_messages {
                    challenger.observe_bytes(layer_message);
                }
            }
        }
    }
}

#[cfg(test)]
fn build_wiring_weights(
    word_count: usize,
    constraints: &[WiringConstraint],
    rho: F128,
) -> Result<(SparseWeights, F128)> {
    ensure!(
        word_count.is_power_of_two(),
        "witness word count is not a power of two"
    );
    let mut raw = Vec::with_capacity(constraints.len() * 2);
    let mut target = F128::ZERO;
    let mut coefficient = F128::ONE;
    for constraint in constraints {
        match constraint.kind() {
            WiringConstraintKind::Equal(a, b) => {
                let a = a.word_index();
                let b = b.word_index();
                ensure!(
                    a < word_count && b < word_count,
                    "wiring position out of range"
                );
                raw.push((a, coefficient));
                raw.push((b, coefficient));
            }
            WiringConstraintKind::Constant(position, value) => {
                let position = position.word_index();
                ensure!(position < word_count, "constant position out of range");
                raw.push((position, coefficient));
                target += coefficient
                    * F128 {
                        lo: u64::from(value),
                        hi: 0,
                    };
            }
        }
        coefficient *= rho;
    }
    raw.par_sort_unstable_by_key(|entry| entry.0);
    let mut entries: Vec<(usize, F128)> = Vec::with_capacity(raw.len());
    for (index, value) in raw {
        if let Some((last_index, last_value)) = entries.last_mut()
            && *last_index == index
        {
            *last_value += value;
        } else {
            entries.push((index, value));
        }
    }
    entries.retain(|entry| entry.1 != F128::ZERO);
    Ok((
        SparseWeights {
            len: word_count,
            entries,
        },
        target,
    ))
}

#[cfg(test)]
fn prove_wiring(
    mut weights: SparseWeights,
    mut witness: Vec<F128>,
    target: F128,
    challenger: &mut impl Challenger,
) -> (WiringProof, Vec<F128>) {
    assert_eq!(weights.len, witness.len());
    assert!(weights.len.is_power_of_two());
    let honest = weights
        .entries
        .par_iter()
        .map(|&(index, weight)| weight * witness[index])
        .reduce(|| F128::ZERO, |sum, value| sum + value);
    assert_eq!(honest, target, "SHRINCS trace violates a wiring constraint");

    let rounds_count = weights.len.trailing_zeros() as usize;
    let mut rounds = Vec::with_capacity(rounds_count);
    let mut sampled = Vec::with_capacity(rounds_count);
    for _ in 0..rounds_count {
        let half = weights.len / 2;
        let pairs = pair_sparse_weights(&weights);
        let (q1, qinf) = pairs
            .par_iter()
            .map(|&(index, w0, w1)| {
                let (z0, z1) = (witness[index], witness[index + half]);
                (w1 * z1, (w1 + w0) * (z1 + z0))
            })
            .reduce(
                || (F128::ZERO, F128::ZERO),
                |left, right| (left.0 + right.0, left.1 + right.1),
            );
        challenger.observe_f128(q1);
        challenger.observe_f128(qinf);
        let r = challenger.sample_f128();
        weights.entries = pairs
            .into_iter()
            .filter_map(|(index, w0, w1)| {
                let value = w0 + r * (w1 + w0);
                (value != F128::ZERO).then_some((index, value))
            })
            .collect();
        weights.len = half;
        let (low, high) = witness.split_at_mut(half);
        low.par_iter_mut()
            .zip(high.par_iter())
            .for_each(|(z0, z1)| {
                *z0 += r * (*z1 + *z0);
            });
        witness.truncate(half);
        rounds.push((q1, qinf));
        sampled.push(r);
    }
    let mut point = vec![F128::ZERO; rounds_count];
    for (round, r) in sampled.into_iter().enumerate() {
        point[rounds_count - 1 - round] = r;
    }
    (
        WiringProof {
            rounds,
            z_at_point: witness[0],
        },
        point,
    )
}

#[cfg(test)]
fn verify_wiring(
    proof: &WiringProof,
    weights: SparseWeights,
    target: F128,
    challenger: &mut impl Challenger,
) -> Result<Vec<F128>> {
    let rounds_count = weights.len.trailing_zeros() as usize;
    ensure!(
        proof.rounds.len() == rounds_count,
        "wrong wiring sumcheck round count"
    );
    let mut claim = target;
    let mut sampled = Vec::with_capacity(rounds_count);
    for &(q1, qinf) in &proof.rounds {
        challenger.observe_f128(q1);
        challenger.observe_f128(qinf);
        let r = challenger.sample_f128();
        let q0 = claim + q1;
        let linear = q0 + q1 + qinf;
        claim = qinf * r * r + linear * r + q0;
        sampled.push(r);
    }
    let mut point = vec![F128::ZERO; rounds_count];
    for (round, r) in sampled.into_iter().enumerate() {
        point[rounds_count - 1 - round] = r;
    }
    let weight_at_point = evaluate_sparse_mle(weights, &point);
    ensure!(
        claim == weight_at_point * proof.z_at_point,
        "wiring sumcheck final check failed"
    );
    Ok(point)
}

#[cfg(test)]
fn pair_sparse_weights(weights: &SparseWeights) -> Vec<(usize, F128, F128)> {
    let half = weights.len / 2;
    let split = weights.entries.partition_point(|entry| entry.0 < half);
    let low = &weights.entries[..split];
    let high = &weights.entries[split..];
    let mut pairs = Vec::with_capacity(low.len() + high.len());
    let (mut low_index, mut high_index) = (0, 0);
    while low_index < low.len() || high_index < high.len() {
        let low_key = low.get(low_index).map(|entry| entry.0);
        let high_key = high.get(high_index).map(|entry| entry.0 - half);
        let index = match (low_key, high_key) {
            (Some(low), Some(high)) => low.min(high),
            (Some(low), None) => low,
            (None, Some(high)) => high,
            (None, None) => unreachable!(),
        };
        let w0 = if low_key == Some(index) {
            let value = low[low_index].1;
            low_index += 1;
            value
        } else {
            F128::ZERO
        };
        let w1 = if high_key == Some(index) {
            let value = high[high_index].1;
            high_index += 1;
            value
        } else {
            F128::ZERO
        };
        pairs.push((index, w0, w1));
    }
    pairs
}

#[cfg(test)]
fn evaluate_sparse_mle(mut weights: SparseWeights, point: &[F128]) -> F128 {
    assert_eq!(weights.len, 1usize << point.len());
    for &r in point.iter().rev() {
        let pairs = pair_sparse_weights(&weights);
        weights.entries = pairs
            .into_iter()
            .filter_map(|(index, low, high)| {
                let value = low + r * (high + low);
                (value != F128::ZERO).then_some((index, value))
            })
            .collect();
        weights.len /= 2;
    }
    weights
        .entries
        .first()
        .map(|entry| entry.1)
        .unwrap_or(F128::ZERO)
}

#[cfg(any())]
fn quirky_outer(point: &flock_core::lincheck::QuirkyPoint) -> Vec<F128> {
    let mut outer = Vec::with_capacity(point.x_inner_rest.len() + point.x_outer.len());
    outer.extend_from_slice(&point.x_inner_rest);
    outer.extend_from_slice(&point.x_outer);
    outer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wiring_sumcheck_roundtrip() {
        let mut challenger = FsChallenger::new(b"wiring-test");
        let witness = (0..16).map(|i| F128 { lo: i, hi: 0 }).collect::<Vec<_>>();
        let entries = (0..16)
            .map(|i| F128 {
                lo: i * 3 + 1,
                hi: 0,
            })
            .enumerate()
            .collect::<Vec<_>>();
        let weights = SparseWeights { len: 16, entries };
        let target = weights
            .entries
            .iter()
            .fold(F128::ZERO, |sum, &(index, weight)| {
                sum + weight * witness[index]
            });
        let (proof, point) = prove_wiring(weights.clone(), witness, target, &mut challenger);
        let mut verifier = FsChallenger::new(b"wiring-test");
        let verified = verify_wiring(&proof, weights, target, &mut verifier).unwrap();
        assert_eq!(point, verified);
    }
}
