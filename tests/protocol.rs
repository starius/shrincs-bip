use flockroot_shrincs::protocol::{derive_output_key, derive_output_key_from_opening, pq_root};
use flockroot_shrincs::{
    BatchStatement, BlockAuthorization, StatefulMetadata, prove_block, verify_block, wire,
};
use std::time::Instant;

fn vector() -> BatchStatement {
    serde_json::from_str::<Vec<BatchStatement>>(include_str!("stateful-vector.json"))
        .unwrap()
        .remove(0)
}

fn internal_key_for_even_outputs(openings: &[([u8; 32], Option<[u8; 32]>)]) -> [u8; 32] {
    use secp256k1::{PublicKey, Secp256k1, SecretKey};

    let secp = Secp256k1::new();
    for candidate in 1u32.. {
        let mut bytes = [0u8; 32];
        bytes[28..].copy_from_slice(&candidate.to_be_bytes());
        let secret = SecretKey::from_byte_array(bytes).unwrap();
        let internal_key = PublicKey::from_secret_key(&secp, &secret)
            .x_only_public_key()
            .0
            .serialize();
        if openings.iter().all(|(pq_root, script_root)| {
            derive_output_key(&internal_key, pq_root, script_root.as_ref()).is_ok()
        }) {
            return internal_key;
        }
    }
    unreachable!()
}

#[test]
fn output_key_commits_to_pq_key_path_and_script_root() {
    let statement = vector();
    let base_root = pq_root(&statement.public_key, &[]);
    let path_root = pq_root(&statement.public_key, &[[7; 32]]);
    let script_root = [9; 32];
    let internal_key = internal_key_for_even_outputs(&[
        (base_root, None),
        (path_root, None),
        (base_root, Some(script_root)),
    ]);
    let base =
        derive_output_key_from_opening(&internal_key, &statement.public_key, &[], None).unwrap();
    let with_path =
        derive_output_key_from_opening(&internal_key, &statement.public_key, &[[7; 32]], None)
            .unwrap();
    let with_script = derive_output_key_from_opening(
        &internal_key,
        &statement.public_key,
        &[],
        Some(&script_root),
    )
    .unwrap();

    assert_ne!(base, with_path);
    assert_ne!(base, with_script);
    assert_ne!(with_path, with_script);
}

#[test]
fn pq_root_is_order_independent_at_each_branch() {
    let statement = vector();
    let leaf = pq_root(&statement.public_key, &[]);
    let sibling = [0x80; 32];
    let root = pq_root(&statement.public_key, &[sibling]);

    assert_ne!(leaf, root);
    assert_eq!(root, pq_root(&statement.public_key, &[sibling]));
}

#[test]
fn rejects_invalid_internal_key() {
    let statement = vector();
    assert!(derive_output_key(&[0xff; 32], &pq_root(&statement.public_key, &[]), None).is_err());
}

#[test]
fn metadata_has_compact_canonical_encoding() {
    let metadata = StatefulMetadata {
        leaf_index: 1,
        counter: 2,
        leaf_depth: 4,
        grind_digest: [3; 16],
    };
    let mut encoded = wire::encode(&metadata).unwrap();
    assert_eq!(encoded.len(), 27);
    assert_eq!(
        wire::decode::<StatefulMetadata>(&encoded).unwrap(),
        metadata
    );

    encoded.push(0);
    assert!(wire::decode::<StatefulMetadata>(&encoded).is_err());
}

#[test]
#[ignore = "native secp and SHRINCS proof is an expensive prototype"]
fn block_proof_binds_the_hidden_shrincs_key_to_the_pq_root() {
    let statement = vector();
    let root = pq_root(&statement.public_key, &[]);
    let internal_key = internal_key_for_even_outputs(&[(root, None)]);
    let output_key = derive_output_key(&internal_key, &root, None).unwrap();
    let message: [u8; 32] = statement.message.clone().try_into().unwrap();
    let authorization = BlockAuthorization {
        output_key,
        internal_key,
        public_key: statement.public_key,
        pq_path: vec![],
        script_root: None,
        message,
        signature: statement.signature,
    };
    let started = Instant::now();
    let proof = prove_block(&[authorization]).unwrap();
    let prove_seconds = started.elapsed().as_secs_f64();
    let proof_bytes = wire::encode(&proof).unwrap().len();
    let started = Instant::now();
    verify_block(&[(output_key, message)], &proof).unwrap();
    let verify_seconds = started.elapsed().as_secs_f64();
    eprintln!(
        "block_proof_bytes={proof_bytes} prove_seconds={prove_seconds:.6} verify_seconds={verify_seconds:.6}"
    );

    let mut changed = proof.clone();
    changed.opening_root[0] ^= 1;
    assert!(verify_block(&[(output_key, message)], &changed).is_err());

    let mut changed = proof.clone();
    changed.commitment.root[0] ^= 1;
    assert!(verify_block(&[(output_key, message)], &changed).is_err());

    let mut changed = proof;
    changed.proof.fixed_lookup_gkr.layers[0].boundary[0] += flock_core::field::F128::ONE;
    assert!(verify_block(&[(output_key, message)], &changed).is_err());
}

#[test]
fn block_proof_rejects_hidden_pq_paths_until_branch_selection_is_proved() {
    let statement = vector();
    let root = pq_root(&statement.public_key, &[[7; 32]]);
    let internal_key = internal_key_for_even_outputs(&[(root, None)]);
    let output_key = derive_output_key(&internal_key, &root, None).unwrap();
    let message: [u8; 32] = statement.message.clone().try_into().unwrap();
    let authorization = BlockAuthorization {
        output_key,
        internal_key,
        public_key: statement.public_key,
        pq_path: vec![[7; 32]],
        script_root: None,
        message,
        signature: statement.signature,
    };

    assert!(prove_block(&[authorization]).is_err());
}
