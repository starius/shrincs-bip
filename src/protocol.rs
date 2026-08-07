use crate::ec_proof::{
    EcOpeningProof, EcOpeningWitness, opening_tree, prove_ec_openings, verify_ec_openings,
};
use crate::proof::{
    BatchProof, CommittedKeyPublicStatement, CommittedKeyStatement,
    prove_committed_key_batch_with_profile, verify_committed_key_batch_with_profile,
};
use crate::shrincs::{ShrincsPublicKey, StatefulSignature};
use anyhow::{Context, Result, ensure};
use flock_core::pcs::ligerito::LigeritoProfile;
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, XOnlyPublicKey};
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
    pub ec_opening_proof: EcOpeningProof,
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
    let mut prepared = Vec::with_capacity(authorizations.len());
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
        prepared.push((authorization, tap_tweak));
    }

    let tree = opening_tree(&ec_openings);
    let ec_opening_proof = prove_ec_openings(&ec_openings)?;
    ensure!(
        ec_opening_proof.opening_root == tree.root,
        "EC opening proof root mismatch"
    );
    let mut statements = Vec::with_capacity(authorizations.len());
    for (index, (authorization, tap_tweak)) in prepared.into_iter().enumerate() {
        statements.push(CommittedKeyStatement {
            public_key: authorization.public_key.clone(),
            output_key: authorization.output_key,
            internal_key: authorization.internal_key,
            tap_tweak,
            opening_root: tree.root,
            opening_path: tree.paths[index].clone(),
            opening_index: index,
            message: authorization.message.to_vec(),
            signature: authorization.signature.clone(),
        });
    }
    let shrincs_proof = prove_committed_key_batch_with_profile(&statements, profile)?;
    Ok(FlockrootBlockProof {
        version: 2,
        ec_opening_proof,
        shrincs_proof,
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
    ensure!(proof.version == 2, "unsupported Flockroot proof version");
    ensure!(
        expected.len() == proof.shrincs_proof.metadata.len(),
        "Flockroot statement count mismatch"
    );
    ensure!(!expected.is_empty(), "empty Flockroot statement batch");
    let output_keys = expected.iter().map(|item| item.0).collect::<Vec<_>>();
    verify_ec_openings(&output_keys, &proof.ec_opening_proof)?;

    let opening_depth = expected.len().next_power_of_two().trailing_zeros() as usize;
    let mut statements = Vec::with_capacity(expected.len());
    for (index, (expected_key, expected_message)) in expected.iter().enumerate() {
        statements.push(CommittedKeyPublicStatement {
            output_key: *expected_key,
            opening_root: proof.ec_opening_proof.opening_root,
            opening_index: index,
            opening_depth,
            message: expected_message.to_vec(),
        });
    }
    verify_committed_key_batch_with_profile(&statements, &proof.shrincs_proof, profile)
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
