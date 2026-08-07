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
pub struct PublicAuthorization {
    #[serde(with = "hex32")]
    pub tap_tweak: [u8; 32],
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
        public.push(PublicAuthorization { tap_tweak });
        statements.push(CommittedKeyStatement {
            public_key: authorization.public_key.clone(),
            internal_key: authorization.internal_key,
            tap_tweak,
            message: authorization.message.to_vec(),
            signature: authorization.signature.clone(),
        });
    }
    let shrincs_proof = prove_committed_key_batch_with_profile(&statements, profile)?;
    Ok(FlockrootBlockProof {
        version: 1,
        authorizations: public,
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
    ensure!(proof.version == 1, "unsupported Flockroot proof version");
    ensure!(
        expected.len() == proof.authorizations.len(),
        "Flockroot statement count mismatch"
    );
    let mut statements = Vec::with_capacity(expected.len());
    for ((expected_key, expected_message), authorization) in
        expected.iter().zip(&proof.authorizations)
    {
        let internal_key = recover_internal_key(expected_key, &authorization.tap_tweak)?;
        statements.push(CommittedKeyPublicStatement {
            internal_key,
            tap_tweak: authorization.tap_tweak,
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

fn recover_internal_key(output_key: &[u8; 32], tap_tweak: &[u8; 32]) -> Result<[u8; 32]> {
    let secp = Secp256k1::verification_only();
    let output_xonly =
        XOnlyPublicKey::from_byte_array(*output_key).context("invalid Flockroot output key")?;
    let output = PublicKey::from_x_only_public_key(output_xonly, Parity::Even);
    let tweak = scalar_from_hash(*tap_tweak)?;
    let internal = output
        .add_exp_tweak(&secp, &negate_scalar(tweak))
        .context("invalid inverse TapTweak")?;
    let (internal_xonly, parity) = internal.x_only_public_key();
    ensure!(
        parity == Parity::Even,
        "recovered Flockroot internal key has odd Y"
    );
    Ok(internal_xonly.serialize())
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

fn negate_scalar(scalar: Scalar) -> Scalar {
    const CURVE_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let bytes = scalar.to_be_bytes();
    if bytes == [0; 32] {
        return scalar;
    }
    let mut negated = [0u8; 32];
    let mut borrow = 0u16;
    for index in (0..32).rev() {
        let minuend = u16::from(CURVE_ORDER[index]);
        let subtrahend = u16::from(bytes[index]) + borrow;
        if minuend >= subtrahend {
            negated[index] = (minuend - subtrahend) as u8;
            borrow = 0;
        } else {
            negated[index] = (minuend + 256 - subtrahend) as u8;
            borrow = 1;
        }
    }
    debug_assert_eq!(borrow, 0);
    Scalar::from_be_bytes(negated).expect("n - scalar is a valid scalar")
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
