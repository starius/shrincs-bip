use flockroot_shrincs::ec_proof::{EcOpeningWitness, opening_tree};
use flockroot_shrincs::protocol::{pq_root, tap_tweak};
use flockroot_shrincs::shrincs::{
    SPHX_LAYER_COUNT, STATELESS_SIGNATURE_SIZE, SignatureMetadata, verify_stateless,
};
use flockroot_shrincs::trace::{
    CommittedTaprootOpening, build_stateless_committed_trace, build_stateless_trace,
};
use flockroot_shrincs::{BatchStatement, prove_batch, verify_batch};

fn vector() -> BatchStatement {
    serde_json::from_str(include_str!("stateless-vector.json")).unwrap()
}

#[test]
fn matches_python_stateless_reference_vector() {
    let statement = vector();
    assert_eq!(statement.signature.bytes.len(), STATELESS_SIGNATURE_SIZE);
    let metadata = verify_stateless(
        &statement.public_key,
        &statement.message,
        &statement.signature,
    )
    .unwrap();
    assert_eq!(metadata.layer_messages.len(), SPHX_LAYER_COUNT);

    let trace = build_stateless_trace(
        &statement.public_key,
        &statement.message,
        Some(&statement.signature),
        None,
    )
    .unwrap();
    assert_eq!(trace.metadata, SignatureMetadata::Stateless(metadata));
    assert!(!trace.compressions.is_empty());
}

#[test]
fn rejects_tampered_stateless_signature() {
    let mut statement = vector();
    statement.signature.bytes[100] ^= 1;
    assert!(
        verify_stateless(
            &statement.public_key,
            &statement.message,
            &statement.signature,
        )
        .is_err()
    );
}

#[test]
fn committed_stateless_trace_hides_the_shrincs_key() {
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
    let prover_trace = build_stateless_committed_trace(
        &statement.public_key,
        opening,
        &statement.message,
        Some(&statement.signature),
        None,
    )
    .unwrap();
    let SignatureMetadata::Stateless(metadata) = &prover_trace.metadata else {
        panic!("expected stateless metadata");
    };
    let hidden_key = flockroot_shrincs::ShrincsPublicKey {
        pk_seed: [0; 16],
        sl_root: [0; 16],
        sf_root: [0; 16],
    };
    let verifier_trace = build_stateless_committed_trace(
        &hidden_key,
        opening,
        &statement.message,
        None,
        Some(metadata),
    )
    .unwrap();
    assert_eq!(prover_trace.constraints, verifier_trace.constraints);
}

#[test]
fn flock_proof_accepts_stateless_signature() {
    let statement = vector();
    let proof = prove_batch(std::slice::from_ref(&statement)).unwrap();
    verify_batch(&[statement], &proof).unwrap();
}
