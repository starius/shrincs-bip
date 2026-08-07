use crate::ec_proof::{EcOpeningWitness, native_opening, opening_tree};
use crate::shrincs::{
    STATELESS_SIGNATURE_SIZE, ShrincsPublicKey, SignatureMetadata, StatefulSignature,
};
use crate::trace::{
    BridgePosition, BridgeRegion, CommittedTaprootOpening, TraceResult, WiringConstraint,
    build_stateful_committed_trace, build_stateless_committed_trace,
};
use anyhow::{Context, Result, ensure};
use flock_core::challenger::{Challenger, FsChallenger};
use flock_core::pcs::Commitment;
use flock_core::pcs::ligerito::LigeritoProfile;
use flock_core::proof::R1csProofCircuitSecpGkrLigerito;
use flock_prover::native_secp::{
    fixed_base_opening_tree_with_sha_bridge_circuit,
    fixed_base_opening_tree_with_sha_bridge_verifier,
};
use flock_prover::sha2_bridge;
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PQ_LEAF_VERSION: u8 = 0;
const BLOCK_PROOF_DOMAIN: &[u8] = b"flockroot-combined-block-v0";
pub const BLOCK_PROOF_PROFILE: LigeritoProfile = LigeritoProfile::Slim;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockAuthorization {
    #[serde(with = "hex32")]
    pub output_key: [u8; 32],
    #[serde(with = "hex32")]
    pub internal_key: [u8; 32],
    pub public_key: ShrincsPublicKey,
    #[serde(default, with = "hex32_vec")]
    pub pq_path: Vec<[u8; 32]>,
    #[serde(default, with = "optional_hex32")]
    pub script_root: Option<[u8; 32]>,
    #[serde(with = "hex32")]
    pub message: [u8; 32],
    pub signature: StatefulSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlockrootBlockProof {
    pub version: u8,
    pub metadata: Vec<SignatureMetadata>,
    pub compression_count: u32,
    pub opening_root: [u8; 32],
    pub commitment: Commitment,
    pub proof: R1csProofCircuitSecpGkrLigerito,
}

pub fn prove_block(authorizations: &[BlockAuthorization]) -> Result<FlockrootBlockProof> {
    prove_block_with_profile(authorizations, BLOCK_PROOF_PROFILE)
}

pub fn prove_block_with_profile(
    authorizations: &[BlockAuthorization],
    profile: LigeritoProfile,
) -> Result<FlockrootBlockProof> {
    ensure!(
        !authorizations.is_empty(),
        "empty Flockroot authorization batch"
    );
    let mut ec_openings = Vec::with_capacity(authorizations.len());
    for authorization in authorizations {
        ensure!(
            authorization.pq_path.is_empty(),
            "hidden multi-leaf PQ paths are not implemented"
        );
        ensure!(
            authorization.script_root.is_none(),
            "hidden script-tree branches are not implemented"
        );
        let pq_root = pq_root(&authorization.public_key, &authorization.pq_path);
        let tap_tweak = tap_tweak(
            &authorization.internal_key,
            &pq_root,
            authorization.script_root.as_ref(),
        );
        validate_output_opening(
            &authorization.output_key,
            &authorization.internal_key,
            &tap_tweak,
        )?;
        ec_openings.push(EcOpeningWitness {
            output_key: authorization.output_key,
            internal_key: authorization.internal_key,
            tap_tweak,
        });
    }

    let tree = opening_tree(&ec_openings);
    let traces = authorizations
        .iter()
        .zip(&ec_openings)
        .enumerate()
        .map(|(index, (authorization, opening))| {
            build_committed_trace(
                &authorization.public_key,
                CommittedTaprootOpening {
                    internal_key: &opening.internal_key,
                    tap_tweak: &opening.tap_tweak,
                    opening_root: &tree.root,
                    opening_path: &tree.paths[index],
                    opening_index: index,
                },
                &authorization.message,
                Some(&authorization.signature),
                None,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let (compressions, constraints, metadata) = combine_traces(&traces)?;
    let compression_count = compressions
        .len()
        .try_into()
        .context("too many SHA-256 compressions")?;
    let bridge = bridge_batch(compressions, constraints);
    let native = ec_openings
        .iter()
        .map(native_opening)
        .collect::<Result<Vec<_>>>()?;
    let combined = fixed_base_opening_tree_with_sha_bridge_circuit(&native, &bridge);
    ensure!(
        combined.opening_root == tree.root,
        "combined circuit opening root mismatch"
    );
    let mut challenger = FsChallenger::new(BLOCK_PROOF_DOMAIN);
    let public = authorizations
        .iter()
        .map(|authorization| (authorization.output_key, authorization.message))
        .collect::<Vec<_>>();
    bind_block_statement(
        &mut challenger,
        &public,
        &tree.root,
        &metadata,
        compression_count,
    );
    let (proof, commitment) = combined
        .circuit
        .prove_with_profile(profile, &mut challenger);
    Ok(FlockrootBlockProof {
        version: 3,
        metadata,
        compression_count,
        opening_root: tree.root,
        commitment,
        proof,
    })
}

pub fn verify_block(expected: &[([u8; 32], [u8; 32])], proof: &FlockrootBlockProof) -> Result<()> {
    verify_block_with_profile(expected, proof, BLOCK_PROOF_PROFILE)
}

pub fn verify_block_with_profile(
    expected: &[([u8; 32], [u8; 32])],
    proof: &FlockrootBlockProof,
    profile: LigeritoProfile,
) -> Result<()> {
    ensure!(proof.version == 3, "unsupported Flockroot proof version");
    ensure!(
        expected.len() == proof.metadata.len(),
        "Flockroot statement count mismatch"
    );
    ensure!(!expected.is_empty(), "empty Flockroot statement batch");
    let output_keys = expected.iter().map(|item| item.0).collect::<Vec<_>>();
    let opening_depth = expected.len().next_power_of_two().trailing_zeros() as usize;
    let hidden_key = ShrincsPublicKey {
        pk_seed: [0; 16],
        sl_root: [0; 16],
        sf_root: [0; 16],
    };
    let opening_path = vec![[0; 32]; opening_depth];
    let traces = expected
        .iter()
        .zip(&proof.metadata)
        .enumerate()
        .map(|(index, ((_, message), metadata))| {
            build_committed_trace(
                &hidden_key,
                CommittedTaprootOpening {
                    internal_key: &[0; 32],
                    tap_tweak: &[0; 32],
                    opening_root: &proof.opening_root,
                    opening_path: &opening_path,
                    opening_index: index,
                },
                message,
                None,
                Some(metadata),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let (compressions, constraints, metadata) = combine_traces(&traces)?;
    ensure!(metadata == proof.metadata, "proof metadata mismatch");
    ensure!(
        compressions.len() == proof.compression_count as usize,
        "compression count mismatch"
    );
    let bridge = bridge_batch(compressions, constraints);
    let verifier = fixed_base_opening_tree_with_sha_bridge_verifier(
        &output_keys,
        &proof.opening_root,
        &bridge,
    );
    let mut challenger = FsChallenger::new(BLOCK_PROOF_DOMAIN);
    bind_block_statement(
        &mut challenger,
        expected,
        &proof.opening_root,
        &proof.metadata,
        proof.compression_count,
    );
    verifier
        .verify_opening_statement_with_profile(
            &output_keys,
            &proof.opening_root,
            profile,
            &proof.commitment,
            &proof.proof,
            &mut challenger,
        )
        .map_err(|error| anyhow::anyhow!("verify combined Flock circuit: {error:?}"))
}

fn build_committed_trace(
    public_key: &ShrincsPublicKey,
    opening: CommittedTaprootOpening<'_>,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&SignatureMetadata>,
) -> Result<TraceResult> {
    let stateless = signature
        .map(|signature| signature.bytes.len() == STATELESS_SIGNATURE_SIZE)
        .unwrap_or_else(|| matches!(expected_metadata, Some(SignatureMetadata::Stateless(_))));
    match (stateless, expected_metadata) {
        (true, Some(SignatureMetadata::Stateless(metadata))) => {
            build_stateless_committed_trace(public_key, opening, message, signature, Some(metadata))
        }
        (true, None) => {
            build_stateless_committed_trace(public_key, opening, message, signature, None)
        }
        (false, Some(SignatureMetadata::Stateful(metadata))) => {
            build_stateful_committed_trace(public_key, opening, message, signature, Some(metadata))
        }
        (false, None) => {
            build_stateful_committed_trace(public_key, opening, message, signature, None)
        }
        _ => unreachable!("signature size and metadata variant must agree"),
    }
    .context("build committed SHRINCS trace")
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

fn offset_constraint(constraint: WiringConstraint, offset: u32) -> WiringConstraint {
    let shift = |mut position: BridgePosition| {
        position.compression += offset;
        position
    };
    match constraint {
        WiringConstraint::Equal(lhs, rhs) => WiringConstraint::Equal(shift(lhs), shift(rhs)),
        WiringConstraint::Constant(position, value) => {
            WiringConstraint::Constant(shift(position), value)
        }
    }
}

fn bridge_batch(
    compressions: Vec<crate::trace::Compression>,
    constraints: Vec<WiringConstraint>,
) -> sha2_bridge::Batch {
    let position = |position: BridgePosition| sha2_bridge::Position {
        compression: position.compression as usize,
        region: match position.region {
            BridgeRegion::Message => sha2_bridge::Region::Message,
            BridgeRegion::HashInput => sha2_bridge::Region::HashInput,
            BridgeRegion::HashOutput => sha2_bridge::Region::HashOutput,
        },
        byte: usize::from(position.byte),
    };
    sha2_bridge::Batch {
        compressions,
        constraints: constraints
            .into_iter()
            .map(|constraint| match constraint {
                WiringConstraint::Equal(lhs, rhs) => {
                    sha2_bridge::Constraint::Equal(position(lhs), position(rhs))
                }
                WiringConstraint::Constant(at, value) => {
                    sha2_bridge::Constraint::Constant(position(at), value)
                }
            })
            .collect(),
    }
}

fn bind_block_statement(
    challenger: &mut impl Challenger,
    expected: &[([u8; 32], [u8; 32])],
    opening_root: &[u8; 32],
    metadata: &[SignatureMetadata],
    compression_count: u32,
) {
    challenger.observe_label(b"flockroot-combined-statement-v0");
    challenger.observe_bytes(&(expected.len() as u64).to_le_bytes());
    challenger.observe_bytes(opening_root);
    challenger.observe_bytes(&compression_count.to_le_bytes());
    for ((output_key, message), metadata) in expected.iter().zip(metadata) {
        challenger.observe_bytes(output_key);
        challenger.observe_bytes(message);
        challenger.observe_bytes(
            &crate::wire::encode(metadata).expect("signature metadata has a canonical encoding"),
        );
    }
}

pub fn derive_output_key(
    internal_key: &[u8; 32],
    pq_root: &[u8; 32],
    script_root: Option<&[u8; 32]>,
) -> Result<[u8; 32]> {
    let secp = Secp256k1::verification_only();
    let xonly =
        XOnlyPublicKey::from_byte_array(*internal_key).context("invalid Flockroot internal key")?;
    let internal = PublicKey::from_x_only_public_key(xonly, Parity::Even);
    let tweak = scalar_from_hash(tap_tweak(internal_key, pq_root, script_root))?;
    let output = internal
        .add_exp_tweak(&secp, &tweak)
        .context("invalid TapTweak")?;
    let (output_xonly, parity) = output.x_only_public_key();
    ensure!(
        parity == Parity::Even,
        "Flockroot output key must have even Y"
    );
    Ok(output_xonly.serialize())
}

pub fn derive_output_key_from_opening(
    internal_key: &[u8; 32],
    public_key: &ShrincsPublicKey,
    pq_path: &[[u8; 32]],
    script_root: Option<&[u8; 32]>,
) -> Result<[u8; 32]> {
    derive_output_key(internal_key, &pq_root(public_key, pq_path), script_root)
}

pub fn pq_root(public_key: &ShrincsPublicKey, path: &[[u8; 32]]) -> [u8; 32] {
    let mut leaf = Vec::with_capacity(1 + 48);
    leaf.push(PQ_LEAF_VERSION);
    leaf.extend_from_slice(&public_key.to_bytes());
    let mut root = tagged_hash("Flockroot/PQLeaf", &leaf);
    for sibling in path {
        let (left, right) = if root <= *sibling {
            (root, *sibling)
        } else {
            (*sibling, root)
        };
        root = tagged_hash(
            "Flockroot/PQBranch",
            &[left.as_slice(), right.as_slice()].concat(),
        );
    }
    root
}

pub fn taproot_tree_root(pq_root: &[u8; 32], script_root: Option<&[u8; 32]>) -> [u8; 32] {
    let Some(script_root) = script_root else {
        return *pq_root;
    };
    let (left, right) = if pq_root <= script_root {
        (*pq_root, *script_root)
    } else {
        (*script_root, *pq_root)
    };
    tagged_hash("TapBranch", &[left.as_slice(), right.as_slice()].concat())
}

pub fn tap_tweak(
    internal_key: &[u8; 32],
    pq_root: &[u8; 32],
    script_root: Option<&[u8; 32]>,
) -> [u8; 32] {
    let tree_root = taproot_tree_root(pq_root, script_root);
    tagged_hash(
        "TapTweak",
        &[internal_key.as_slice(), tree_root.as_slice()].concat(),
    )
}

fn validate_output_opening(
    output_key: &[u8; 32],
    internal_key: &[u8; 32],
    tap_tweak: &[u8; 32],
) -> Result<()> {
    let secp = Secp256k1::verification_only();
    let internal_xonly =
        XOnlyPublicKey::from_byte_array(*internal_key).context("invalid Flockroot internal key")?;
    let internal = PublicKey::from_x_only_public_key(internal_xonly, Parity::Even);
    let tweak = scalar_from_hash(*tap_tweak)?;
    let output = internal
        .add_exp_tweak(&secp, &tweak)
        .context("invalid TapTweak")?;
    let (output_xonly, parity) = output.x_only_public_key();
    ensure!(
        parity == Parity::Even,
        "Flockroot output key must have even Y"
    );
    ensure!(
        output_xonly.serialize() == *output_key,
        "Flockroot output opening does not match the witness program"
    );
    Ok(())
}

fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

fn scalar_from_hash(hash: [u8; 32]) -> Result<Scalar> {
    Scalar::from_be_bytes(hash).map_err(|_| anyhow::anyhow!("tweak exceeds curve order"))
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            bytes.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        if deserializer.is_human_readable() {
            let value = String::deserialize(deserializer)?;
            let bytes = hex::decode(value).map_err(serde::de::Error::custom)?;
            bytes.try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::custom(format!("expected 32 bytes, got {}", v.len()))
            })
        } else {
            <[u8; 32]>::deserialize(deserializer)
        }
    }
}

mod optional_hex32 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            match value {
                Some(bytes) => serializer.serialize_some(&hex::encode(bytes)),
                None => serializer.serialize_none(),
            }
        } else {
            value.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        if deserializer.is_human_readable() {
            let value = Option::<String>::deserialize(deserializer)?;
            value
                .map(|value| {
                    let bytes = hex::decode(value).map_err(serde::de::Error::custom)?;
                    bytes.try_into().map_err(|v: Vec<u8>| {
                        serde::de::Error::custom(format!("expected 32 bytes, got {}", v.len()))
                    })
                })
                .transpose()
        } else {
            Option::<[u8; 32]>::deserialize(deserializer)
        }
    }
}

mod hex32_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(values: &[[u8; 32]], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            values
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .serialize(serializer)
        } else {
            values.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<[u8; 32]>, D::Error> {
        if deserializer.is_human_readable() {
            Vec::<String>::deserialize(deserializer)?
                .into_iter()
                .map(|value| {
                    let bytes = hex::decode(value).map_err(serde::de::Error::custom)?;
                    bytes.try_into().map_err(|v: Vec<u8>| {
                        serde::de::Error::custom(format!("expected 32 bytes, got {}", v.len()))
                    })
                })
                .collect()
        } else {
            Vec::<[u8; 32]>::deserialize(deserializer)
        }
    }
}
