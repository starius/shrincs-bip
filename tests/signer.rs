use flockroot_shrincs::{
    ShrincsPublicKey,
    shrincs::{StatefulSignature, verify_stateful},
    signer::{CachedStatefulSigner, keygen_balanced},
};

#[derive(serde::Deserialize)]
struct SignerVector {
    secret_key: String,
    public_key: String,
    message: String,
    signature: String,
}

fn vector() -> SignerVector {
    serde_json::from_str(include_str!("stateful-depth1-vector.json")).unwrap()
}

#[test]
fn stateful_keygen_and_signer_match_python_reference_vector() {
    let vector = vector();
    let seed: [u8; 48] = (0u8..48).collect::<Vec<_>>().try_into().unwrap();
    let generated = keygen_balanced(&seed, 1).unwrap();
    assert_eq!(
        generated.secret_key,
        hex::decode(&vector.secret_key).unwrap()
    );
    assert_eq!(
        generated.public_key.to_bytes().as_slice(),
        hex::decode(&vector.public_key).unwrap()
    );

    let message = hex::decode(&vector.message).unwrap();
    let signer = CachedStatefulSigner::new(&generated.secret_key).unwrap();
    assert_eq!(signer.depth(), 1);
    let signature = signer.sign(&message, 0).unwrap();
    assert_eq!(signature.bytes, hex::decode(&vector.signature).unwrap());
    verify_stateful(&generated.public_key, &message, &signature).unwrap();
}

#[test]
fn cached_signer_rejects_wrong_root_and_out_of_range_index() {
    let seed: [u8; 48] = (0u8..48).collect::<Vec<_>>().try_into().unwrap();
    let generated = keygen_balanced(&seed, 1).unwrap();
    let signer = CachedStatefulSigner::new(&generated.secret_key).unwrap();
    assert!(signer.sign(&[0u8; 32], 2).is_err());

    let mut secret = generated.secret_key;
    *secret.last_mut().unwrap() ^= 1;
    assert!(CachedStatefulSigner::new(&secret).is_err());
}

#[test]
fn independently_generated_stateful_key_verifies() {
    let seed = [0xabu8; 48];
    let generated = keygen_balanced(&seed, 1).unwrap();
    let signer = CachedStatefulSigner::new(&generated.secret_key).unwrap();
    let message = b"independent stateful SHRINCS key";
    let signature: StatefulSignature = signer.sign(message, 0).unwrap();
    let public_key = ShrincsPublicKey::from_bytes(&generated.public_key.to_bytes()).unwrap();
    verify_stateful(&public_key, message, &signature).unwrap();
}
