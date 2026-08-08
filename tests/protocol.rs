use flockroot_shrincs::protocol::{
    derive_output_key, derive_output_key_from_opening, output_opening, pq_leaf, pq_root, tap_tweak,
    taproot_tree_root,
};
use flockroot_shrincs::recoverable::{derive_key_pair, sign};
use flockroot_shrincs::{
    BatchStatement, BlockAuthorization, BlockStatement, StatefulMetadata, prove_block,
    verify_block, wire,
};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use std::time::Instant;

fn vector() -> BatchStatement {
    serde_json::from_str::<Vec<BatchStatement>>(include_str!("stateful-vector.json"))
        .unwrap()
        .remove(0)
}

fn internal_secret(value: u32) -> ([u8; 32], [u8; 32]) {
    let secp = Secp256k1::new();
    let mut bytes = [0u8; 32];
    bytes[28..].copy_from_slice(&value.to_be_bytes());
    let mut secret = SecretKey::from_byte_array(bytes).unwrap();
    let mut public = PublicKey::from_secret_key(&secp, &secret);
    if public.x_only_public_key().1 == secp256k1::Parity::Odd {
        secret = secret.negate();
        public = public.negate(&secp);
    }
    (
        secret.secret_bytes(),
        public.x_only_public_key().0.serialize(),
    )
}

#[test]
fn output_key_commits_to_an_arbitrary_depth_taproot_path() {
    let statement = vector();
    let (_, internal_key) = internal_secret(3);
    let leaf = pq_leaf(&statement.public_key);
    let path_one = [[7; 32]];
    let path_three = [[7; 32], [8; 32], [9; 32]];
    let base_root = taproot_tree_root(&leaf, &[]).0;
    let root_three = taproot_tree_root(&leaf, &path_three).0;

    let base = derive_output_key(&internal_key, &base_root).unwrap();
    let with_one =
        derive_output_key_from_opening(&internal_key, &statement.public_key, &path_one).unwrap();
    let with_three =
        derive_output_key_from_opening(&internal_key, &statement.public_key, &path_three).unwrap();

    assert_ne!(base, with_one);
    assert_ne!(base, with_three);
    assert_ne!(with_one, with_three);
    assert_eq!(pq_root(&statement.public_key, &path_three), root_three);
}

#[test]
fn tapbranch_path_records_canonical_order() {
    let statement = vector();
    let leaf = pq_leaf(&statement.public_key);
    let path = [[0; 32], [0xff; 32]];
    let (root, order) = taproot_tree_root(&leaf, &path);

    assert_eq!(order.len(), path.len());
    assert!(order.iter().all(|item| *item <= 1));
    assert_eq!(root, pq_root(&statement.public_key, &path));
}

#[test]
fn rejects_invalid_internal_key() {
    let statement = vector();
    let root = pq_root(&statement.public_key, &[]);
    assert!(derive_output_key(&[0xff; 32], &root).is_err());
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
#[ignore = "Flock SHRINCS proof is an expensive prototype"]
fn block_proof_binds_recovered_key_shrincs_and_hidden_taproot_path() {
    let statement = vector();
    let tap_path = vec![[7; 32], [8; 32], [9; 32]];
    let root = pq_root(&statement.public_key, &tap_path);
    let (secret, internal_key) = internal_secret(5);
    let tweak = tap_tweak(&internal_key, &root);
    let keys = derive_key_pair(secret, tweak).unwrap();
    let message: [u8; 32] = statement.message.clone().try_into().unwrap();
    let output_signature = sign(&keys, &message, &[0; 32]).unwrap();
    let opening = output_opening(&internal_key, &tweak).unwrap();
    assert_eq!(opening.output_key, keys.output_key);
    let authorization = BlockAuthorization {
        output_key: keys.output_key,
        internal_key,
        public_key: statement.public_key,
        tap_path,
        message,
        output_signature,
        signature: statement.signature,
    };
    let expected = BlockStatement {
        output_key: keys.output_key,
        message,
        output_signature,
    };
    let started = Instant::now();
    let proof = prove_block(&[authorization]).unwrap();
    let prove_seconds = started.elapsed().as_secs_f64();
    let proof_bytes = wire::encode(&proof).unwrap().len();
    let started = Instant::now();
    verify_block(&[expected], &proof).unwrap();
    let verify_seconds = started.elapsed().as_secs_f64();
    eprintln!(
        "block_proof_bytes={proof_bytes} prove_seconds={prove_seconds:.6} verify_seconds={verify_seconds:.6}"
    );

    let mut changed = proof.clone();
    changed.authorizations[0].signed_tweak[0] ^= 1;
    assert!(verify_block(&[expected], &changed).is_err());

    let mut changed = proof.clone();
    changed.authorizations[0].tap_path_order[0] ^= 1;
    assert!(verify_block(&[expected], &changed).is_err());

    let mut changed = proof;
    changed.shrincs_proof.commitment.root[0] ^= 1;
    assert!(verify_block(&[expected], &changed).is_err());
}
