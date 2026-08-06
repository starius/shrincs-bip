use flockroot_shrincs::BatchStatement;
use flockroot_shrincs::shrincs::verify_stateful;
use flockroot_shrincs::trace::build_stateful_trace;

fn vector() -> BatchStatement {
    serde_json::from_str::<Vec<BatchStatement>>(include_str!("stateful-vector.json"))
        .unwrap()
        .remove(0)
}

#[test]
fn matches_python_reference_vector() {
    let statement = vector();
    let metadata = verify_stateful(
        &statement.public_key,
        &statement.message,
        &statement.signature,
    )
    .unwrap();
    assert_eq!(metadata.leaf_index, 0);
    assert_eq!(metadata.leaf_depth, 4);

    let trace = build_stateful_trace(
        &statement.public_key,
        &statement.message,
        Some(&statement.signature),
        None,
    )
    .unwrap();
    assert_eq!(trace.metadata, metadata);
    assert_eq!(trace.compressions.len(), 258);
    assert!(!trace.constraints.is_empty());
}

#[test]
fn rejects_tampered_signature() {
    let mut statement = vector();
    statement.signature.bytes[100] ^= 1;
    assert!(
        verify_stateful(
            &statement.public_key,
            &statement.message,
            &statement.signature,
        )
        .is_err()
    );
}
