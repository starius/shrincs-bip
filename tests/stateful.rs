use flockroot_shrincs::BatchStatement;
use flockroot_shrincs::ec_proof::{EcOpeningWitness, opening_tree};
use flockroot_shrincs::protocol::{pq_root, tap_tweak};
use flockroot_shrincs::shrincs::{SignatureMetadata, verify_stateful};
use flockroot_shrincs::trace::{
    CommittedTaprootOpening, build_stateful_committed_trace, build_stateful_trace,
};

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
    assert_eq!(trace.metadata, SignatureMetadata::Stateful(metadata));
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

#[test]
fn committed_key_trace_hides_the_key_but_binds_its_pq_root() {
    let statement = vector();
    let root = pq_root(&statement.public_key, &[]);
    let internal_key = [7; 32];
    let tweak = tap_tweak(&internal_key, &root, None);
    let tree = opening_tree(&[EcOpeningWitness {
        output_key: [0; 32],
        internal_key,
        tap_tweak: tweak,
    }]);
    let opening = CommittedTaprootOpening {
        internal_key: &internal_key,
        tap_tweak: &tweak,
        opening_root: &tree.root,
        opening_path: &tree.paths[0],
        opening_index: 0,
    };
    let prover_trace = build_stateful_committed_trace(
        &statement.public_key,
        opening,
        &statement.message,
        Some(&statement.signature),
        None,
    )
    .unwrap();
    let hidden_key = flockroot_shrincs::ShrincsPublicKey {
        pk_seed: [0; 16],
        sl_root: [0; 16],
        sf_root: [0; 16],
    };
    let SignatureMetadata::Stateful(prover_metadata) = &prover_trace.metadata else {
        panic!("expected stateful metadata");
    };
    let verifier_trace = build_stateful_committed_trace(
        &hidden_key,
        opening,
        &statement.message,
        None,
        Some(prover_metadata),
    )
    .unwrap();

    assert_eq!(prover_trace.compressions.len(), 264);
    assert_eq!(
        prover_trace.constraints, verifier_trace.constraints,
        "the committed relation must not depend on the hidden key bytes"
    );
}
