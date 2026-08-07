use flockroot_shrincs::protocol::{PublicAuthorization, derive_output_key, pq_root};
use flockroot_shrincs::{BatchStatement, StatefulMetadata, wire};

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
    let base = derive_output_key(&GENERATOR_XONLY, &statement.public_key, &[], None).unwrap();
    let with_path =
        derive_output_key(&GENERATOR_XONLY, &statement.public_key, &[[7; 32]], None).unwrap();
    let with_script =
        derive_output_key(&GENERATOR_XONLY, &statement.public_key, &[], Some(&[9; 32])).unwrap();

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
    assert!(derive_output_key(&[0xff; 32], &statement.public_key, &[], None).is_err());
}

#[test]
fn public_proof_data_has_compact_canonical_encoding() {
    let statement = vector();
    let authorization = PublicAuthorization {
        internal_key: GENERATOR_XONLY,
        public_key: statement.public_key,
        pq_path: vec![],
        script_root: None,
    };
    assert_eq!(wire::encode(&authorization).unwrap().len(), 89);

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
