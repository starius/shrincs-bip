use crate::proof::{
    BatchProof, CommittedKeyPublicStatement, CommittedKeyStatement,
    prove_committed_key_batch_with_profile, verify_committed_key_batch_with_profile,
};
use crate::recoverable::{
    RecoverablePublicOpening, derive_public_opening, raw_opening_from_signed, recover_public_key,
    verify_output_relation,
};
use crate::shrincs::{ShrincsPublicKey, StatefulSignature};
use anyhow::{Context, Result, ensure};
use flock_core::pcs::ligerito::LigeritoProfile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PQ_LEAF_VERSION: u8 = 0;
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
    #[serde(with = "hex32")]
    pub signed_tweak: [u8; 32],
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
    pub shrincs_proof: BatchProof,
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
    let mut public = Vec::with_capacity(authorizations.len());
    let mut statements = Vec::with_capacity(authorizations.len());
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
        verify_output_relation(&authorization.output_key, &recovered, &opening.signed_tweak)?;
        public.push(PublicAuthorization {
            signed_tweak: opening.signed_tweak,
            tap_path_order: tap_path_order.clone(),
        });
        statements.push(CommittedKeyStatement {
            public_key: authorization.public_key.clone(),
            internal_key: authorization.internal_key,
            tap_tweak,
            tap_path: authorization.tap_path.clone(),
            tap_path_order,
            message: authorization.message.to_vec(),
            signature: authorization.signature.clone(),
        });
    }
    let shrincs_proof = prove_committed_key_batch_with_profile(&statements, profile)?;
    Ok(FlockrootBlockProof {
        version: 4,
        authorizations: public,
        shrincs_proof,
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
    ensure!(proof.version == 4, "unsupported Flockroot proof version");
    ensure!(
        expected.len() == proof.authorizations.len(),
        "Flockroot statement count mismatch"
    );
    ensure!(!expected.is_empty(), "empty Flockroot statement batch");
    let mut statements = Vec::with_capacity(expected.len());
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
        verify_output_relation(
            &statement.output_key,
            &recovered,
            &authorization.signed_tweak,
        )?;
        let (internal_key, tap_tweak) =
            raw_opening_from_signed(&recovered, authorization.signed_tweak);
        statements.push(CommittedKeyPublicStatement {
            internal_key,
            tap_tweak,
            tap_path_order: authorization.tap_path_order.clone(),
            message: statement.message.to_vec(),
        });
    }
    verify_committed_key_batch_with_profile(&statements, &proof.shrincs_proof, profile)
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
