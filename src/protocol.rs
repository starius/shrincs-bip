use crate::proof::{
    BatchProof, CommittedKeyPublicStatement, CommittedKeyStatement,
    partition_committed_key_batches, prove_committed_key_batch_with_profile,
    verify_committed_key_batch_with_profile,
};
use crate::recoverable::{
    RecoverablePublicOpening, derive_public_opening, raw_opening_from_signed,
    recover_public_opening,
};
use crate::shrincs::{ShrincsPublicKey, StatefulSignature};
use anyhow::{Context, Result, ensure};
use flock_core::pcs::ligerito::LigeritoProfile;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const PQ_LEAF_VERSION: u8 = 0;
const DEFAULT_MAX_COMPRESSIONS_PER_BATCH: usize = 1 << 21;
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
    pub signed_tweak: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlockrootBlockProof {
    pub version: u8,
    #[serde(with = "profile_wire")]
    pub profile: LigeritoProfile,
    #[serde(with = "compact_authorizations")]
    pub authorizations: Vec<PublicAuthorization>,
    pub shrincs_proofs: Vec<BatchProof>,
}

impl FlockrootBlockProof {
    pub fn authorizations_wire_size(&self) -> usize {
        let bit_count = self
            .authorizations
            .iter()
            .map(|authorization| authorization.tap_path_order.len())
            .sum::<usize>();
        8 + 3 + self.authorizations.len() + bit_count.div_ceil(8)
    }
}

mod profile_wire {
    use flock_core::pcs::ligerito::LigeritoProfile;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        profile: &LigeritoProfile,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(match profile {
            LigeritoProfile::Fast => 0,
            LigeritoProfile::Slim => 1,
            LigeritoProfile::Secure => 2,
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<LigeritoProfile, D::Error> {
        match u8::deserialize(deserializer)? {
            0 => Ok(LigeritoProfile::Fast),
            1 => Ok(LigeritoProfile::Slim),
            2 => Ok(LigeritoProfile::Secure),
            value => Err(serde::de::Error::custom(format_args!(
                "unsupported Flock profile {value}"
            ))),
        }
    }
}

#[cfg(test)]
mod profile_wire_tests {
    use super::profile_wire;
    use flock_core::pcs::ligerito::LigeritoProfile;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct EncodedProfile(#[serde(with = "profile_wire")] LigeritoProfile);

    #[test]
    fn profile_has_a_canonical_one_byte_encoding() {
        for (profile, encoded) in [
            (LigeritoProfile::Fast, 0),
            (LigeritoProfile::Slim, 1),
            (LigeritoProfile::Secure, 2),
        ] {
            let bytes = crate::wire::encode(&EncodedProfile(profile)).unwrap();
            assert_eq!(bytes, [encoded]);
            assert_eq!(
                crate::wire::decode::<EncodedProfile>(&bytes).unwrap().0,
                profile
            );
        }
        assert!(crate::wire::decode::<EncodedProfile>(&[3]).is_err());
    }
}

mod compact_authorizations {
    use super::PublicAuthorization;
    use serde::{Deserialize, Deserializer, Serializer};

    const VERSION: u8 = 0;
    const MAX_TAPROOT_DEPTH: usize = 128;

    pub fn serialize<S: Serializer>(
        authorizations: &[PublicAuthorization],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let count: u16 = authorizations
            .len()
            .try_into()
            .map_err(serde::ser::Error::custom)?;
        let bit_count: usize = authorizations
            .iter()
            .map(|authorization| authorization.tap_path_order.len())
            .sum();
        let mut encoded = Vec::with_capacity(3 + authorizations.len() + bit_count.div_ceil(8));
        encoded.push(VERSION);
        encoded.extend_from_slice(&count.to_le_bytes());
        for authorization in authorizations {
            if authorization.tap_path_order.len() > MAX_TAPROOT_DEPTH {
                return Err(serde::ser::Error::custom(
                    "Taproot path exceeds depth limit",
                ));
            }
            if authorization.tap_path_order.iter().any(|bit| *bit > 1) {
                return Err(serde::ser::Error::custom("invalid Taproot path order bit"));
            }
            encoded.push(authorization.tap_path_order.len() as u8);
        }
        encoded.resize(encoded.len() + bit_count.div_ceil(8), 0);
        let bits_start = 3 + authorizations.len();
        let mut bit_index = 0;
        for authorization in authorizations {
            for &bit in &authorization.tap_path_order {
                encoded[bits_start + bit_index / 8] |= bit << (bit_index % 8);
                bit_index += 1;
            }
        }
        serializer.serialize_bytes(&encoded)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<PublicAuthorization>, D::Error> {
        let encoded = Vec::<u8>::deserialize(deserializer)?;
        if encoded.len() < 3 || encoded[0] != VERSION {
            return Err(serde::de::Error::custom(
                "invalid compact authorization header",
            ));
        }
        let count = usize::from(u16::from_le_bytes([encoded[1], encoded[2]]));
        if encoded.len() < 3 + count {
            return Err(serde::de::Error::custom("truncated authorization depths"));
        }
        let depths = &encoded[3..3 + count];
        if depths
            .iter()
            .any(|depth| usize::from(*depth) > MAX_TAPROOT_DEPTH)
        {
            return Err(serde::de::Error::custom("Taproot path exceeds depth limit"));
        }
        let bit_count = depths
            .iter()
            .map(|depth| usize::from(*depth))
            .sum::<usize>();
        let expected = 3 + count + bit_count.div_ceil(8);
        if encoded.len() != expected {
            return Err(serde::de::Error::custom(
                "invalid compact authorization length",
            ));
        }
        if bit_count % 8 != 0 && bit_count != 0 && encoded[expected - 1] >> (bit_count % 8) != 0 {
            return Err(serde::de::Error::custom(
                "nonzero authorization bit padding",
            ));
        }
        let bits = &encoded[3 + count..];
        let mut bit_index = 0;
        let mut authorizations = Vec::with_capacity(count);
        for &depth in depths {
            let mut tap_path_order = Vec::with_capacity(usize::from(depth));
            for _ in 0..depth {
                tap_path_order.push((bits[bit_index / 8] >> (bit_index % 8)) & 1);
                bit_index += 1;
            }
            authorizations.push(PublicAuthorization { tap_path_order });
        }
        Ok(authorizations)
    }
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
        public.push(PublicAuthorization {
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
    let max_compressions_per_batch = match std::env::var("FLOCKROOT_MAX_BATCH_COMPRESSIONS") {
        Ok(value) => {
            let limit = value
                .parse::<usize>()
                .context("parse FLOCKROOT_MAX_BATCH_COMPRESSIONS")?;
            ensure!(
                limit > 0,
                "FLOCKROOT_MAX_BATCH_COMPRESSIONS must be positive"
            );
            limit
        }
        Err(std::env::VarError::NotPresent) => DEFAULT_MAX_COMPRESSIONS_PER_BATCH,
        Err(error) => return Err(error).context("read FLOCKROOT_MAX_BATCH_COMPRESSIONS"),
    };
    let ranges = partition_committed_key_batches(&statements, max_compressions_per_batch)?;
    let mut shrincs_proofs = Vec::with_capacity(ranges.len());
    for range in ranges {
        shrincs_proofs.push(prove_committed_key_batch_with_profile(
            &statements[range],
            profile,
        )?);
        // Large Flock buffers are pooled. Do not retain one batch's capacity
        // while constructing the next independent batch.
        flock_core::scratch::clear();
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        unsafe {
            libc::malloc_trim(0);
        }
    }
    Ok(FlockrootBlockProof {
        version: 9,
        profile,
        authorizations: public,
        shrincs_proofs,
    })
}

pub fn verify_block(expected: &[BlockStatement], proof: &FlockrootBlockProof) -> Result<()> {
    verify_block_with_profile(expected, proof, proof.profile)
}

pub fn verify_block_with_profile(
    expected: &[BlockStatement],
    proof: &FlockrootBlockProof,
    profile: LigeritoProfile,
) -> Result<()> {
    let verify_started = std::time::Instant::now();
    let timing = std::env::var_os("FLOCKROOT_TIMING").is_some();
    ensure!(proof.version == 9, "unsupported Flockroot proof version");
    ensure!(proof.profile == profile, "Flockroot proof profile mismatch");
    ensure!(
        expected.len() == proof.authorizations.len(),
        "Flockroot statement count mismatch"
    );
    ensure!(!expected.is_empty(), "empty Flockroot statement batch");
    ensure!(
        expected.len() <= u16::MAX as usize,
        "too many Flockroot statements"
    );

    let phase = std::time::Instant::now();
    let mut statements = Vec::with_capacity(expected.len());
    for (statement, authorization) in expected.iter().zip(&proof.authorizations) {
        ensure!(
            authorization.tap_path_order.iter().all(|order| *order <= 1),
            "invalid Taproot path order bit"
        );
        let opening = recover_public_opening(statement.output_key, statement.signed_tweak)?;
        let (internal_key, tap_tweak) =
            raw_opening_from_signed(&opening.effective_internal_key, statement.signed_tweak);
        statements.push(CommittedKeyPublicStatement {
            internal_key,
            tap_tweak,
            tap_path_order: authorization.tap_path_order.clone(),
            message: statement.message.to_vec(),
        });
    }
    if timing {
        eprintln!(
            "flockroot verify native opening recovery: {:.3}s",
            phase.elapsed().as_secs_f64()
        );
    }
    ensure!(
        !proof.shrincs_proofs.is_empty(),
        "empty Flockroot proof list"
    );
    let mut offset = 0usize;
    let mut batches = Vec::with_capacity(proof.shrincs_proofs.len());
    for shrincs_proof in &proof.shrincs_proofs {
        let end = offset
            .checked_add(shrincs_proof.metadata.len())
            .context("Flockroot proof statement count overflow")?;
        ensure!(
            end <= statements.len(),
            "too many Flockroot proof statements"
        );
        batches.push((offset, end, shrincs_proof));
        offset = end;
    }
    ensure!(
        offset == statements.len(),
        "missing Flockroot proof statements"
    );
    let verify_one = |batch: usize,
                      start: usize,
                      end: usize,
                      shrincs_proof: &BatchProof|
     -> Result<()> {
        let phase = std::time::Instant::now();
        verify_committed_key_batch_with_profile(&statements[start..end], shrincs_proof, profile)?;
        if timing {
            eprintln!(
                "flockroot verify batch {batch}: {:.3}s ({} statements)",
                phase.elapsed().as_secs_f64(),
                end - start,
            );
        }
        Ok(())
    };
    if std::env::var_os("FLOCKROOT_VERIFY_PARALLEL_BATCHES").is_some() {
        batches
            .par_iter()
            .enumerate()
            .try_for_each(|(batch, &(start, end, proof))| verify_one(batch, start, end, proof))?;
    } else {
        for (batch, &(start, end, proof)) in batches.iter().enumerate() {
            verify_one(batch, start, end, proof)?;
            flock_core::scratch::clear();
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            unsafe {
                libc::malloc_trim(0);
            }
        }
    }
    if timing {
        eprintln!(
            "flockroot verify block total: {:.3}s",
            verify_started.elapsed().as_secs_f64()
        );
    }
    Ok(())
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
        .context("derive explicit-tweak Flockroot output opening")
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
