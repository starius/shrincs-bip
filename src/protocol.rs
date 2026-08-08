use crate::recoverable::{RecoverablePublicOpening, derive_public_opening, recover_public_key};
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
    scalar_batch_with_sha_bridge_circuit, scalar_batch_with_sha_bridge_verifier,
};
use flock_prover::sha2_bridge;
use num_bigint::BigUint;
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PQ_LEAF_VERSION: u8 = 0;
const BLOCK_PROOF_DOMAIN: &[u8] = b"flockroot-scalar-batch-v0";
const CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
pub const BLOCK_PROOF_PROFILE: LigeritoProfile = LigeritoProfile::Slim;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockAuthorization {
    #[serde(with = "hex32")]
    pub output_key: [u8; 32],
    #[serde(with = "hex32")]
    pub internal_key: [u8; 32],
    pub public_key: ShrincsPublicKey,
    #[serde(default, with = "hex32_vec")]
    pub tap_path: Vec<[u8; 32]>,
    #[serde(with = "hex32")]
    pub message: [u8; 32],
    #[serde(with = "hex64")]
    pub output_signature: [u8; 64],
    pub signature: StatefulSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicAuthorization {
    pub tap_path_order: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockStatement {
    pub output_key: [u8; 32],
    pub message: [u8; 32],
    pub output_signature: [u8; 64],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlockrootBlockProof {
    pub version: u8,
    pub authorizations: Vec<PublicAuthorization>,
    pub metadata: Vec<SignatureMetadata>,
    pub compression_count: u32,
    pub scalar_sum: [u64; 7],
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
    ensure!(
        authorizations.len() <= u16::MAX as usize,
        "too many Flockroot authorizations"
    );
    let mut public = Vec::with_capacity(authorizations.len());
    let mut traces = Vec::with_capacity(authorizations.len());
    let mut negated = Vec::with_capacity(authorizations.len());
    for authorization in authorizations {
        let (tree_root, tap_path_order) =
            taproot_tree_root(&pq_leaf(&authorization.public_key), &authorization.tap_path);
        let tap_tweak = tap_tweak(&authorization.internal_key, &tree_root);
        let opening = output_opening(&authorization.internal_key, &tap_tweak)?;
        ensure!(
            opening.output_key == authorization.output_key,
            "Flockroot output opening does not match the witness program"
        );
        let recovered = recover_public_key(
            &authorization.output_key,
            &authorization.message,
            &authorization.output_signature,
        )?;
        ensure!(
            recovered == opening.effective_internal_key,
            "recoverable signature opens a different internal key"
        );
        let (recovered_x, recovered_parity) = recovered.x_only_public_key();
        ensure!(
            recovered_x.serialize() == authorization.internal_key,
            "recoverable signature opens a different internal x-coordinate"
        );
        public.push(PublicAuthorization {
            tap_path_order: tap_path_order.clone(),
        });
        negated.push(recovered_parity == Parity::Odd);
        traces.push(build_committed_trace(
            &authorization.public_key,
            CommittedTaprootOpening {
                internal_key: &authorization.internal_key,
                tap_tweak: &tap_tweak,
                tap_path: &authorization.tap_path,
                tap_path_order: &tap_path_order,
                bind_tap_tweak: false,
            },
            &authorization.message,
            Some(&authorization.signature),
            None,
        )?);
    }
    let expected = authorizations
        .iter()
        .map(|authorization| BlockStatement {
            output_key: authorization.output_key,
            message: authorization.message,
            output_signature: authorization.output_signature,
        })
        .collect::<Vec<_>>();
    let coefficients = batch_coefficients(&expected);
    let (compressions, constraints, metadata, tweak_positions) = combine_traces(&traces)?;
    let compression_count = compressions
        .len()
        .try_into()
        .context("too many SHA-256 compressions")?;
    let bridge = bridge_batch(compressions, constraints);
    let binding =
        scalar_batch_with_sha_bridge_circuit(&bridge, &tweak_positions, &coefficients, &negated);
    let mut challenger = FsChallenger::new(BLOCK_PROOF_DOMAIN);
    bind_block_statement(
        &mut challenger,
        &expected,
        &public,
        &metadata,
        compression_count,
        &binding.aggregate,
    );
    let (proof, commitment) = binding.circuit.prove_with_profile(profile, &mut challenger);
    Ok(FlockrootBlockProof {
        version: 5,
        authorizations: public,
        metadata,
        compression_count,
        scalar_sum: binding.aggregate,
        commitment,
        proof,
    })
}

pub fn verify_block(expected: &[BlockStatement], proof: &FlockrootBlockProof) -> Result<()> {
    verify_block_with_profile(expected, proof, BLOCK_PROOF_PROFILE)
}

pub fn verify_block_with_profile(
    expected: &[BlockStatement],
    proof: &FlockrootBlockProof,
    profile: LigeritoProfile,
) -> Result<()> {
    ensure!(proof.version == 5, "unsupported Flockroot proof version");
    ensure!(
        expected.len() == proof.authorizations.len(),
        "Flockroot statement count mismatch"
    );
    ensure!(!expected.is_empty(), "empty Flockroot statement batch");
    ensure!(
        expected.len() <= u16::MAX as usize,
        "too many Flockroot statements"
    );
    let coefficients = batch_coefficients(expected);
    let mut recovered_keys = Vec::with_capacity(expected.len());
    let mut traces = Vec::with_capacity(expected.len());
    let hidden_key = ShrincsPublicKey {
        pk_seed: [0; 16],
        sl_root: [0; 16],
        sf_root: [0; 16],
    };
    for (statement, authorization) in expected.iter().zip(&proof.authorizations) {
        ensure!(
            authorization.tap_path_order.iter().all(|order| *order <= 1),
            "invalid Taproot path order bit"
        );
        let recovered = recover_public_key(
            &statement.output_key,
            &statement.message,
            &statement.output_signature,
        )?;
        let internal_key = recovered.x_only_public_key().0.serialize();
        let tap_path = vec![[0; 32]; authorization.tap_path_order.len()];
        let metadata = proof
            .metadata
            .get(traces.len())
            .context("missing Flockroot signature metadata")?;
        traces.push(build_committed_trace(
            &hidden_key,
            CommittedTaprootOpening {
                internal_key: &internal_key,
                tap_tweak: &[0; 32],
                tap_path: &tap_path,
                tap_path_order: &authorization.tap_path_order,
                bind_tap_tweak: false,
            },
            &statement.message,
            None,
            Some(metadata),
        )?);
        recovered_keys.push(recovered);
    }
    ensure!(
        proof.metadata.len() == expected.len(),
        "Flockroot metadata count mismatch"
    );
    verify_batched_output_relation(expected, &recovered_keys, &coefficients, &proof.scalar_sum)?;
    let negated = recovered_keys
        .iter()
        .map(|key| key.x_only_public_key().1 == Parity::Odd)
        .collect::<Vec<_>>();
    let (compressions, constraints, metadata, tweak_positions) = combine_traces(&traces)?;
    ensure!(metadata == proof.metadata, "Flockroot metadata mismatch");
    ensure!(
        compressions.len() == proof.compression_count as usize,
        "Flockroot compression count mismatch"
    );
    let bridge = bridge_batch(compressions, constraints);
    let verifier = scalar_batch_with_sha_bridge_verifier(
        &bridge,
        &tweak_positions,
        &coefficients,
        &negated,
        &proof.scalar_sum,
    );
    let mut challenger = FsChallenger::new(BLOCK_PROOF_DOMAIN);
    bind_block_statement(
        &mut challenger,
        expected,
        &proof.authorizations,
        &proof.metadata,
        proof.compression_count,
        &proof.scalar_sum,
    );
    verifier
        .verify_with_profile(profile, &proof.commitment, &proof.proof, &mut challenger)
        .map_err(|error| anyhow::anyhow!("verify Flockroot scalar batch proof: {error:?}"))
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
    Vec<[sha2_bridge::Position; 32]>,
)> {
    let mut compressions = Vec::new();
    let mut constraints = Vec::new();
    let mut metadata = Vec::with_capacity(traces.len());
    let mut tweak_positions = Vec::with_capacity(traces.len());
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
        let positions = trace
            .tap_tweak_positions
            .context("committed trace has no TapTweak output")?;
        tweak_positions.push(positions.map(|position| bridge_position(position, offset)));
    }
    Ok((compressions, constraints, metadata, tweak_positions))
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

fn bridge_position(position: BridgePosition, offset: u32) -> sha2_bridge::Position {
    sha2_bridge::Position {
        compression: (position.compression + offset) as usize,
        region: match position.region {
            BridgeRegion::Message => sha2_bridge::Region::Message,
            BridgeRegion::HashInput => sha2_bridge::Region::HashInput,
            BridgeRegion::HashOutput => sha2_bridge::Region::HashOutput,
        },
        byte: usize::from(position.byte),
    }
}

fn bridge_batch(
    compressions: Vec<crate::trace::Compression>,
    constraints: Vec<WiringConstraint>,
) -> sha2_bridge::Batch {
    sha2_bridge::Batch {
        compressions,
        constraints: constraints
            .into_iter()
            .map(|constraint| match constraint {
                WiringConstraint::Equal(lhs, rhs) => {
                    sha2_bridge::Constraint::Equal(bridge_position(lhs, 0), bridge_position(rhs, 0))
                }
                WiringConstraint::Constant(position, value) => {
                    sha2_bridge::Constraint::Constant(bridge_position(position, 0), value)
                }
            })
            .collect(),
    }
}

fn batch_coefficients(expected: &[BlockStatement]) -> Vec<[u64; 2]> {
    let mut seed_input = Vec::with_capacity(8 + expected.len() * 128);
    seed_input.extend_from_slice(&(expected.len() as u64).to_le_bytes());
    for statement in expected {
        seed_input.extend_from_slice(&statement.output_key);
        seed_input.extend_from_slice(&statement.message);
        seed_input.extend_from_slice(&statement.output_signature);
    }
    let seed = tagged_hash("Flockroot/batch-seed", &seed_input);
    expected
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let mut input = [0u8; 40];
            input[..32].copy_from_slice(&seed);
            input[32..].copy_from_slice(&(index as u64).to_le_bytes());
            let digest = tagged_hash("Flockroot/batch-coefficient", &input);
            let mut coefficient = [
                u64::from_le_bytes(digest[..8].try_into().unwrap()),
                u64::from_le_bytes(digest[8..16].try_into().unwrap()),
            ];
            if coefficient == [0, 0] {
                coefficient[0] = 1;
            }
            coefficient
        })
        .collect()
}

fn verify_batched_output_relation(
    expected: &[BlockStatement],
    recovered: &[PublicKey],
    coefficients: &[[u64; 2]],
    scalar_sum: &[u64; 7],
) -> Result<()> {
    let secp = Secp256k1::verification_only();
    let mut terms = Vec::with_capacity(expected.len() * 2 + 1);
    for ((statement, recovered), coefficient) in expected.iter().zip(recovered).zip(coefficients) {
        let mut alpha_bytes = [0u8; 32];
        alpha_bytes[16..24].copy_from_slice(&coefficient[1].to_be_bytes());
        alpha_bytes[24..].copy_from_slice(&coefficient[0].to_be_bytes());
        let alpha = Scalar::from_be_bytes(alpha_bytes).expect("128-bit coefficient is a scalar");
        let output = PublicKey::from_x_only_public_key(
            XOnlyPublicKey::from_byte_array(statement.output_key).context("invalid output key")?,
            Parity::Even,
        );
        terms.push(
            output
                .mul_tweak(&secp, &alpha)
                .context("invalid output coefficient")?,
        );
        terms.push(
            recovered
                .mul_tweak(&secp, &alpha)
                .context("invalid recovered-key coefficient")?
                .negate(&secp),
        );
    }
    let sum = scalar_sum
        .iter()
        .rev()
        .fold(BigUint::from(0u8), |sum, limb| {
            (sum << 64) + BigUint::from(*limb)
        });
    let reduced = sum % BigUint::from_bytes_be(&CURVE_ORDER);
    if reduced != BigUint::from(0u8) {
        let mut bytes = [0u8; 32];
        let encoded = reduced.to_bytes_be();
        bytes[32 - encoded.len()..].copy_from_slice(&encoded);
        let scalar = Scalar::from_be_bytes(bytes).expect("reduced aggregate is a scalar");
        let mut one = [0u8; 32];
        one[31] = 1;
        let generator = PublicKey::from_secret_key(
            &Secp256k1::signing_only(),
            &SecretKey::from_byte_array(one).unwrap(),
        );
        terms.push(generator.mul_tweak(&secp, &scalar).unwrap().negate(&secp));
    }
    let references = terms.iter().collect::<Vec<_>>();
    ensure!(
        PublicKey::combine_keys(&references).is_err(),
        "batched Taproot opening relation failed"
    );
    Ok(())
}

fn bind_block_statement(
    challenger: &mut impl Challenger,
    expected: &[BlockStatement],
    authorizations: &[PublicAuthorization],
    metadata: &[SignatureMetadata],
    compression_count: u32,
    scalar_sum: &[u64; 7],
) {
    challenger.observe_label(b"flockroot-scalar-batch-statement-v0");
    challenger.observe_bytes(&(expected.len() as u64).to_le_bytes());
    challenger.observe_bytes(&compression_count.to_le_bytes());
    for limb in scalar_sum {
        challenger.observe_bytes(&limb.to_le_bytes());
    }
    for ((statement, authorization), metadata) in expected.iter().zip(authorizations).zip(metadata)
    {
        challenger.observe_bytes(&statement.output_key);
        challenger.observe_bytes(&statement.message);
        challenger.observe_bytes(&statement.output_signature);
        challenger.observe_bytes(&(authorization.tap_path_order.len() as u64).to_le_bytes());
        challenger.observe_bytes(&authorization.tap_path_order);
        challenger.observe_bytes(
            &crate::wire::encode(metadata).expect("metadata has a canonical encoding"),
        );
    }
}

pub fn derive_output_key(internal_key: &[u8; 32], tree_root: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(output_opening(internal_key, &tap_tweak(internal_key, tree_root))?.output_key)
}

pub fn derive_output_key_from_opening(
    internal_key: &[u8; 32],
    public_key: &ShrincsPublicKey,
    tap_path: &[[u8; 32]],
) -> Result<[u8; 32]> {
    let (tree_root, _) = taproot_tree_root(&pq_leaf(public_key), tap_path);
    derive_output_key(internal_key, &tree_root)
}

pub fn pq_leaf(public_key: &ShrincsPublicKey) -> [u8; 32] {
    let mut leaf = Vec::with_capacity(1 + 48);
    leaf.push(PQ_LEAF_VERSION);
    leaf.extend_from_slice(&public_key.to_bytes());
    tagged_hash("Flockroot/PQLeaf", &leaf)
}

pub fn taproot_tree_root(leaf: &[u8; 32], path: &[[u8; 32]]) -> ([u8; 32], Vec<u8>) {
    let mut root = *leaf;
    let mut order = Vec::with_capacity(path.len());
    for sibling in path {
        let (left, right, sibling_first) = if root <= *sibling {
            (root, *sibling, 0)
        } else {
            (*sibling, root, 1)
        };
        order.push(sibling_first);
        root = tagged_hash("TapBranch", &[left.as_slice(), right.as_slice()].concat());
    }
    (root, order)
}

pub fn pq_root(public_key: &ShrincsPublicKey, tap_path: &[[u8; 32]]) -> [u8; 32] {
    taproot_tree_root(&pq_leaf(public_key), tap_path).0
}

pub fn tap_tweak(internal_key: &[u8; 32], tree_root: &[u8; 32]) -> [u8; 32] {
    tagged_hash(
        "TapTweak",
        &[internal_key.as_slice(), tree_root.as_slice()].concat(),
    )
}

pub fn output_opening(
    internal_key: &[u8; 32],
    tap_tweak: &[u8; 32],
) -> Result<RecoverablePublicOpening> {
    derive_public_opening(*internal_key, *tap_tweak)
        .context("derive recoverable Flockroot output opening")
}

fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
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

mod hex64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            bytes.as_slice().serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        if deserializer.is_human_readable() {
            let value = String::deserialize(deserializer)?;
            let bytes = hex::decode(value).map_err(serde::de::Error::custom)?;
            bytes.try_into().map_err(|value: Vec<u8>| {
                serde::de::Error::custom(format!("expected 64 bytes, got {}", value.len()))
            })
        } else {
            Vec::<u8>::deserialize(deserializer)?
                .try_into()
                .map_err(|value: Vec<u8>| {
                    serde::de::Error::custom(format!("expected 64 bytes, got {}", value.len()))
                })
        }
    }
}
