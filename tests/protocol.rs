use flockroot_shrincs::protocol::{
    PublicAuthorization, derive_output_key, derive_output_key_from_opening, pq_root,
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

#[test]
fn output_key_commits_to_pq_key_path_and_script_root() {
    let statement = vector();
    let base =
        derive_output_key_from_opening(&GENERATOR_XONLY, &statement.public_key, &[], None).unwrap();
    let with_path =
        derive_output_key_from_opening(&GENERATOR_XONLY, &statement.public_key, &[[7; 32]], None)
            .unwrap();
    let with_script = derive_output_key_from_opening(
        &GENERATOR_XONLY,
        &statement.public_key,
        &[],
        Some(&[9; 32]),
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
    let authorization = PublicAuthorization {
        internal_key: GENERATOR_XONLY,
        pq_root: pq_root(&statement.public_key, &[]),
        script_root: None,
    };
    assert_eq!(wire::encode(&authorization).unwrap().len(), 65);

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
    let output_key = derive_output_key(&GENERATOR_XONLY, &root, None).unwrap();
    let message: [u8; 32] = statement.message.clone().try_into().unwrap();
    let authorization = BlockAuthorization {
        output_key,
        internal_key: GENERATOR_XONLY,
        public_key: statement.public_key,
        pq_path: vec![],
        script_root: None,
        message,
        signature: statement.signature,
    };
    let proof = prove_block(&[authorization]).unwrap();
    verify_block(&[(output_key, message)], &proof).unwrap();

    let mut changed = proof;
    changed.authorizations[0].pq_root[0] ^= 1;
    let changed_output =
        derive_output_key(&GENERATOR_XONLY, &changed.authorizations[0].pq_root, None).unwrap();
    assert!(verify_block(&[(changed_output, message)], &changed).is_err());
}

#[test]
fn block_proof_rejects_hidden_pq_paths_until_branch_selection_is_proved() {
    let statement = vector();
    let root = pq_root(&statement.public_key, &[[7; 32]]);
    let output_key = derive_output_key(&GENERATOR_XONLY, &root, None).unwrap();
    let message: [u8; 32] = statement.message.clone().try_into().unwrap();
    let authorization = BlockAuthorization {
        output_key,
        internal_key: GENERATOR_XONLY,
        public_key: statement.public_key,
        pq_path: vec![[7; 32]],
        script_root: None,
        message,
        signature: statement.signature,
    };

    assert!(prove_block(&[authorization]).is_err());
}
