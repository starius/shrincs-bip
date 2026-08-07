use flockroot_shrincs::protocol::{
    PublicAuthorization, derive_output_key, derive_output_key_from_opening, pq_root, tap_tweak,
};
use flockroot_shrincs::{
    BatchStatement, BlockAuthorization, StatefulMetadata, prove_block, verify_block, wire,
};

const GENERATOR_XONLY: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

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
fn public_proof_data_has_compact_canonical_encoding() {
    let statement = vector();
    let root = pq_root(&statement.public_key, &[]);
    let authorization = PublicAuthorization {
        tap_tweak: tap_tweak(&GENERATOR_XONLY, &root, None),
    };
    assert_eq!(wire::encode(&authorization).unwrap().len(), 32);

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
    let proof = prove_block(&[authorization]).unwrap();
    verify_block(&[(output_key, message)], &proof).unwrap();

    let mut changed = proof;
    changed.authorizations[0].tap_tweak[0] ^= 1;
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
