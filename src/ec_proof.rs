use anyhow::{Context, Result, ensure};
use flock_core::challenger::FsChallenger;
use flock_core::pcs::Commitment;
use flock_core::proof::R1csProofCircuitSecpGkrLigerito;
use flock_prover::native_secp::{
    FixedBaseOpening, NativeVerifier, fixed_base_opening_tree_circuit,
    fixed_base_opening_tree_verifier_template,
};
use secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

const OPENING_LEAF_DOMAIN: &[u8; 8] = b"FLKRLEAF";
const OPENING_BRANCH_DOMAIN: &[u8; 8] = b"FLKRBRCH";
const PROOF_DOMAIN: &[u8] = b"flockroot-native-ec-v2";

static VERIFIER_CACHE: OnceLock<Mutex<HashMap<usize, Arc<NativeVerifier>>>> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct EcOpeningWitness {
    pub output_key: [u8; 32],
    pub internal_key: [u8; 32],
    pub tap_tweak: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EcOpeningProof {
    pub version: u8,
    pub opening_root: [u8; 32],
    pub commitment: Commitment,
    pub proof: R1csProofCircuitSecpGkrLigerito,
}

#[derive(Clone, Debug)]
pub struct OpeningTree {
    pub root: [u8; 32],
    pub paths: Vec<Vec<[u8; 32]>>,
}

pub fn prove_ec_openings(openings: &[EcOpeningWitness]) -> Result<EcOpeningProof> {
    ensure!(!openings.is_empty(), "empty EC opening batch");
    let native = openings
        .iter()
        .map(native_opening)
        .collect::<Result<Vec<_>>>()?;
    let batch = fixed_base_opening_tree_circuit(&native);
    let tree = opening_tree(openings);
    ensure!(
        batch.opening_root == tree.root,
        "native EC circuit opening root mismatch"
    );
    let mut challenger = FsChallenger::new(PROOF_DOMAIN);
    let (proof, commitment) = batch.circuit.prove(&mut challenger);
    Ok(EcOpeningProof {
        version: 5,
        opening_root: batch.opening_root,
        commitment,
        proof,
    })
}

pub fn verify_ec_openings(output_keys: &[[u8; 32]], proof: &EcOpeningProof) -> Result<()> {
    ensure!(proof.version == 5, "unsupported EC opening proof version");
    ensure!(!output_keys.is_empty(), "empty EC opening batch");
    for output_key in output_keys {
        even_point_coordinates(output_key)?;
    }
    let cache = VERIFIER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let verifier = {
        let cached = cache.lock().expect("EC verifier cache poisoned");
        cached.get(&output_keys.len()).cloned()
    }
    .unwrap_or_else(|| {
        let built = Arc::new(fixed_base_opening_tree_verifier_template(output_keys.len()));
        let mut cached = cache.lock().expect("EC verifier cache poisoned");
        cached
            .entry(output_keys.len())
            .or_insert_with(|| Arc::clone(&built))
            .clone()
    });
    let mut challenger = FsChallenger::new(PROOF_DOMAIN);
    verifier
        .verify_opening_statement(
            output_keys,
            &proof.opening_root,
            &proof.commitment,
            &proof.proof,
            &mut challenger,
        )
        .map_err(|error| anyhow::anyhow!("verify native Flock EC opening proof: {error:?}"))
}

pub fn opening_tree(openings: &[EcOpeningWitness]) -> OpeningTree {
    assert!(!openings.is_empty());
    let count = openings.len();
    let width = count.next_power_of_two();
    let mut levels = Vec::new();
    let mut leaves = openings
        .iter()
        .map(|opening| {
            hash_opening(
                OPENING_LEAF_DOMAIN,
                &opening.internal_key,
                &opening.tap_tweak,
            )
        })
        .collect::<Vec<_>>();
    let zero = [0u8; 32];
    leaves.resize(width, hash_opening(OPENING_LEAF_DOMAIN, &zero, &zero));
    levels.push(leaves);
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .chunks_exact(2)
            .map(|children| hash_opening(OPENING_BRANCH_DOMAIN, &children[0], &children[1]))
            .collect::<Vec<_>>();
        levels.push(next);
    }
    let paths = (0..count)
        .map(|mut index| {
            levels[..levels.len() - 1]
                .iter()
                .map(|level| {
                    let sibling = level[index ^ 1];
                    index >>= 1;
                    sibling
                })
                .collect()
        })
        .collect();
    OpeningTree {
        root: levels.last().unwrap()[0],
        paths,
    }
}

pub(crate) fn native_opening(opening: &EcOpeningWitness) -> Result<FixedBaseOpening> {
    let (internal_x, internal_y) = even_point_coordinates(&opening.internal_key)?;
    let (output_x, output_y) = even_point_coordinates(&opening.output_key)?;
    Ok(FixedBaseOpening {
        internal_x,
        internal_y,
        tweak: opening.tap_tweak,
        output_x,
        output_y,
    })
}

fn hash_opening(domain: &[u8; 8], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn even_point_coordinates(xonly: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let xonly = XOnlyPublicKey::from_byte_array(*xonly).context("invalid x-only EC key")?;
    let point = PublicKey::from_x_only_public_key(xonly, Parity::Even);
    let uncompressed = point.serialize_uncompressed();
    Ok((
        uncompressed[1..33].try_into().unwrap(),
        uncompressed[33..65].try_into().unwrap(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{derive_output_key, tap_tweak};
    use secp256k1::{Secp256k1, SecretKey};

    #[test]
    #[ignore = "native secp proof is an expensive prototype"]
    fn proves_private_taproot_opening() {
        let secp = Secp256k1::new();
        let pq_root = [7; 32];
        let (internal_key, output_key, tweak) = (1u32..)
            .find_map(|candidate| {
                let mut bytes = [0u8; 32];
                bytes[28..].copy_from_slice(&candidate.to_be_bytes());
                let secret = SecretKey::from_byte_array(bytes).ok()?;
                let internal_key = PublicKey::from_secret_key(&secp, &secret)
                    .x_only_public_key()
                    .0
                    .serialize();
                let tweak = tap_tweak(&internal_key, &pq_root, None);
                derive_output_key(&internal_key, &pq_root, None)
                    .ok()
                    .map(|output_key| (internal_key, output_key, tweak))
            })
            .unwrap();
        let opening = EcOpeningWitness {
            output_key,
            internal_key,
            tap_tweak: tweak,
        };
        let proof = prove_ec_openings(std::slice::from_ref(&opening)).unwrap();
        verify_ec_openings(&[output_key], &proof).unwrap();

        let mut wrong = output_key;
        wrong[0] ^= 1;
        assert!(verify_ec_openings(&[wrong], &proof).is_err());
    }
}
