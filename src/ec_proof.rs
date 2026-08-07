use anyhow::{Context, Result, ensure};
use binius_circuits::{
    bignum::{BigUint, assert_eq as assert_biguint_eq, biguint_lt},
    bytes::swap_bytes,
    concat::concat,
    ecdsa::scalar_mul::scalar_mul,
    fixed_byte_vec::ByteVec,
    secp256k1::{Secp256k1 as CircuitSecp256k1, Secp256k1Affine},
    sha256::sha256_varlen,
};
use binius_core::{constraint_system::ValueVec, word::Word};
use binius_examples::{check_proof_zk, create_proof_zk, setup_zk, setup_zk_verifier};
use binius_frontend::{Circuit, CircuitBuilder, Wire, WitnessFiller};
use binius_hash::sha256::Sha256HashSuite;
use secp256k1::{Parity, PublicKey, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LOG_INV_RATE: usize = 1;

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
    pub proof_bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct OpeningTree {
    pub root: [u8; 32],
    pub paths: Vec<Vec<[u8; 32]>>,
}

struct PointHandles {
    x: BigUint,
    y: BigUint,
}

struct OpeningHandles {
    output: PointHandles,
    internal: PointHandles,
    tweak: BigUint,
}

struct OpeningCircuit {
    circuit: Circuit,
    handles: Vec<OpeningHandles>,
    opening_root: [Wire; 4],
}

pub fn prove_ec_openings(openings: &[EcOpeningWitness]) -> Result<EcOpeningProof> {
    ensure!(!openings.is_empty(), "empty EC opening batch");
    let tree = opening_tree(openings);
    let built = build_circuit(openings.len());
    let mut filler = built.circuit.new_witness_filler();
    populate_prover_witness(&built, &mut filler, openings, &tree.root)?;
    built
        .circuit
        .populate_wire_witness(&mut filler)
        .context("populate EC opening circuit")?;
    let witness = filler.into_value_vec();
    let (_, prover) =
        setup_zk::<Sha256HashSuite>(built.circuit.constraint_system().clone(), LOG_INV_RATE)
            .context("set up EC opening proof")?;
    let proof_bytes =
        create_proof_zk::<Sha256HashSuite>(&prover, &witness, None).context("prove EC openings")?;
    Ok(EcOpeningProof {
        version: 1,
        opening_root: tree.root,
        proof_bytes,
    })
}

pub fn verify_ec_openings(output_keys: &[[u8; 32]], proof: &EcOpeningProof) -> Result<()> {
    ensure!(proof.version == 1, "unsupported EC opening proof version");
    ensure!(!output_keys.is_empty(), "empty EC opening batch");
    let built = build_circuit(output_keys.len());
    let public = public_witness(&built, output_keys, &proof.opening_root)?;
    let verifier = setup_zk_verifier::<Sha256HashSuite>(
        built.circuit.constraint_system().clone(),
        LOG_INV_RATE,
    )
    .context("set up EC opening verifier")?;
    check_proof_zk::<Sha256HashSuite>(&verifier, &public, proof.proof_bytes.clone(), None)
        .context("verify EC opening proof")
}

fn build_circuit(count: usize) -> OpeningCircuit {
    let builder = CircuitBuilder::new();
    let curve = CircuitSecp256k1::new(&builder);
    let generator = Secp256k1Affine::generator(&builder);
    let opening_root: [Wire; 4] = std::array::from_fn(|_| builder.add_inout());
    let zero = builder.add_constant_64(0);
    let one = builder.add_constant_64(1);
    let mut handles = Vec::with_capacity(count);
    let mut leaves = Vec::with_capacity(count.next_power_of_two());

    for index in 0..count {
        let output = PointHandles {
            x: BigUint::new_inout(&builder, 4),
            y: BigUint::new_inout(&builder, 4),
        };
        let internal = PointHandles {
            x: BigUint::new_witness(&builder, 4),
            y: BigUint::new_witness(&builder, 4),
        };
        let tweak = BigUint::new_witness(&builder, 4);

        builder.assert_true(
            format!("opening[{index}] internal x reduced"),
            biguint_lt(&builder, &internal.x, curve.f_p().modulus()),
        );
        builder.assert_true(
            format!("opening[{index}] internal y reduced"),
            biguint_lt(&builder, &internal.y, curve.f_p().modulus()),
        );
        builder.assert_true(
            format!("opening[{index}] tweak reduced"),
            biguint_lt(&builder, &tweak, curve.f_scalar().modulus()),
        );
        let internal_point = Secp256k1Affine {
            x: internal.x.clone(),
            y: internal.y.clone(),
            is_point_at_infinity: zero,
        };
        curve.assert_on_curve(&builder, &internal_point);
        builder.assert_eq(
            format!("opening[{index}] internal even Y"),
            builder.band(internal.y.limbs[0], one),
            zero,
        );

        let tweak_generator = scalar_mul(&builder, &curve, &tweak, generator.clone());
        let derived = curve.add(&builder, &internal_point, &tweak_generator);
        assert_biguint_eq(
            &builder,
            format!("opening[{index}] output x"),
            &derived.x,
            &output.x,
        );
        assert_biguint_eq(
            &builder,
            format!("opening[{index}] output y"),
            &derived.y,
            &output.y,
        );
        builder.assert_false(
            format!("opening[{index}] output is finite"),
            derived.is_point_at_infinity,
        );

        let leaf_message = concat(
            &builder,
            &[
                const_byte_vec(&builder, &[0]),
                biguint_bytes_be(&builder, &internal.x),
                biguint_bytes_be(&builder, &tweak),
            ],
        );
        leaves.push(sha256_varlen(&builder, &leaf_message));

        handles.push(OpeningHandles {
            output,
            internal,
            tweak,
        });
    }

    let empty_leaf = native_hash(&[2]);
    while !leaves.len().is_power_of_two() {
        leaves.push(std::array::from_fn(|word| {
            builder.add_constant_64(u64::from_be_bytes(
                empty_leaf[8 * word..8 * (word + 1)].try_into().unwrap(),
            ))
        }));
    }
    while leaves.len() > 1 {
        leaves = leaves
            .chunks_exact(2)
            .map(|children| {
                let message = concat(
                    &builder,
                    &[
                        const_byte_vec(&builder, &[1]),
                        digest_bytes(&builder, children[0]),
                        digest_bytes(&builder, children[1]),
                    ],
                );
                sha256_varlen(&builder, &message)
            })
            .collect();
    }
    for word in 0..4 {
        builder.assert_eq(
            format!("opening root[{word}]"),
            leaves[0][word],
            opening_root[word],
        );
    }

    OpeningCircuit {
        circuit: builder.build(),
        handles,
        opening_root,
    }
}

fn populate_prover_witness(
    built: &OpeningCircuit,
    filler: &mut WitnessFiller<'_>,
    openings: &[EcOpeningWitness],
    opening_root: &[u8; 32],
) -> Result<()> {
    ensure!(
        built.handles.len() == openings.len(),
        "EC opening count mismatch"
    );
    fill_digest(filler, &built.opening_root, opening_root);
    for (handle, opening) in built.handles.iter().zip(openings) {
        let (output_x, output_y) = even_point_coordinates(&opening.output_key)?;
        let (internal_x, internal_y) = even_point_coordinates(&opening.internal_key)?;
        populate_biguint(&handle.output.x, filler, &output_x);
        populate_biguint(&handle.output.y, filler, &output_y);
        populate_biguint(&handle.internal.x, filler, &internal_x);
        populate_biguint(&handle.internal.y, filler, &internal_y);
        populate_biguint(&handle.tweak, filler, &opening.tap_tweak);
    }
    Ok(())
}

fn public_witness(
    built: &OpeningCircuit,
    output_keys: &[[u8; 32]],
    opening_root: &[u8; 32],
) -> Result<ValueVec> {
    ensure!(
        built.handles.len() == output_keys.len(),
        "EC output count mismatch"
    );
    let cs = built.circuit.constraint_system();
    let mut public = vec![Word::ZERO; cs.n_public_words()];
    public[..cs.constants.len()].copy_from_slice(&cs.constants);
    set_public_digest(
        &built.circuit,
        &mut public,
        &built.opening_root,
        opening_root,
    );
    for (handle, output_key) in built.handles.iter().zip(output_keys) {
        let (x, y) = even_point_coordinates(output_key)?;
        set_public_biguint(&built.circuit, &mut public, &handle.output.x, &x);
        set_public_biguint(&built.circuit, &mut public, &handle.output.y, &y);
    }
    Ok(ValueVec::new_from_data(&public, &[]))
}

pub fn opening_tree(openings: &[EcOpeningWitness]) -> OpeningTree {
    assert!(!openings.is_empty());
    let count = openings.len();
    let width = count.next_power_of_two();
    let mut levels = Vec::new();
    let mut leaves = openings
        .iter()
        .map(|opening| {
            let mut message = Vec::with_capacity(65);
            message.push(0);
            message.extend_from_slice(&opening.internal_key);
            message.extend_from_slice(&opening.tap_tweak);
            native_hash(&message)
        })
        .collect::<Vec<_>>();
    leaves.resize(width, native_hash(&[2]));
    levels.push(leaves);
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .chunks_exact(2)
            .map(|children| {
                let mut message = Vec::with_capacity(65);
                message.push(1);
                message.extend_from_slice(&children[0]);
                message.extend_from_slice(&children[1]);
                native_hash(&message)
            })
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

fn const_byte_vec(builder: &CircuitBuilder, bytes: &[u8]) -> ByteVec {
    let words = bytes
        .chunks(8)
        .map(|chunk| {
            let mut buffer = [0u8; 8];
            buffer[..chunk.len()].copy_from_slice(chunk);
            builder.add_constant_64(u64::from_le_bytes(buffer))
        })
        .collect();
    ByteVec::new_const_len(builder, words, bytes.len())
}

fn biguint_bytes_be(builder: &CircuitBuilder, value: &BigUint) -> ByteVec {
    let words = value
        .limbs
        .iter()
        .rev()
        .map(|&wire| swap_bytes(builder, wire))
        .collect();
    ByteVec::new_const_len(builder, words, value.limbs.len() * 8)
}

fn digest_bytes(builder: &CircuitBuilder, digest: [Wire; 4]) -> ByteVec {
    let words = digest
        .iter()
        .map(|&wire| swap_bytes(builder, wire))
        .collect();
    ByteVec::new_const_len(builder, words, 32)
}

fn fill_digest(filler: &mut WitnessFiller<'_>, wires: &[Wire; 4], digest: &[u8; 32]) {
    for (&wire, chunk) in wires.iter().zip(digest.chunks_exact(8)) {
        filler[wire] = Word(u64::from_be_bytes(chunk.try_into().unwrap()));
    }
}

fn set_public_digest(circuit: &Circuit, public: &mut [Word], wires: &[Wire; 4], digest: &[u8; 32]) {
    for (&wire, chunk) in wires.iter().zip(digest.chunks_exact(8)) {
        let index = circuit.witness_index(wire).0 as usize;
        assert!(index < public.len());
        public[index] = Word(u64::from_be_bytes(chunk.try_into().unwrap()));
    }
}

fn native_hash(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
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

fn populate_biguint(value: &BigUint, filler: &mut WitnessFiller<'_>, bytes: &[u8; 32]) {
    value.populate_limbs(filler, &little_endian_limbs(bytes));
}

fn set_public_biguint(circuit: &Circuit, public: &mut [Word], value: &BigUint, bytes: &[u8; 32]) {
    for (&wire, limb) in value.limbs.iter().zip(little_endian_limbs(bytes)) {
        let index = circuit.witness_index(wire).0 as usize;
        assert!(index < public.len());
        public[index] = Word::from_u64(limb);
    }
}

fn little_endian_limbs(bytes: &[u8; 32]) -> [u64; 4] {
    std::array::from_fn(|limb| {
        let end = 32 - 8 * limb;
        u64::from_be_bytes(bytes[end - 8..end].try_into().unwrap())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{derive_output_key, tap_tweak};
    use secp256k1::{Secp256k1, SecretKey};

    #[test]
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
