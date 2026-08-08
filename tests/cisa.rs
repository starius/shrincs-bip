use flockroot_shrincs::cisa::{
    CisaMessage, full_recover_key, full_sign_centralized, full_verify, half_aggregate,
    half_recover_key, half_sign, half_verify,
};
use sha2::{Digest, Sha256};

fn vectors(count: usize) -> (Vec<[u8; 32]>, Vec<CisaMessage>) {
    let secrets = (1..=count)
        .map(|value| {
            let mut secret = [0u8; 32];
            secret[24..].copy_from_slice(&(value as u64).to_be_bytes());
            secret
        })
        .collect();
    let messages = (0..count)
        .map(|index| CisaMessage {
            label: Sha256::digest(format!("output-{index}")).into(),
            message: Sha256::digest(format!("message-{index}")).into(),
        })
        .collect();
    (secrets, messages)
}

#[test]
fn full_cisa_recovers_each_omitted_key() {
    let (secrets, messages) = vectors(5);
    let (signature, public_keys) = full_sign_centralized(&secrets, &messages).unwrap();
    assert!(full_verify(&messages, &public_keys, &signature).unwrap());

    for omitted in 0..messages.len() {
        let mut known = public_keys.iter().copied().map(Some).collect::<Vec<_>>();
        known[omitted] = None;
        assert_eq!(
            full_recover_key(&messages, &known, &signature, omitted).unwrap(),
            public_keys[omitted]
        );
    }

    let mut changed = messages.clone();
    changed[2].label[0] ^= 1;
    assert!(!full_verify(&changed, &public_keys, &signature).unwrap());
}

#[test]
fn half_cisa_recovers_each_omitted_key() {
    let (secrets, messages) = vectors(5);
    let signed = secrets
        .iter()
        .copied()
        .zip(messages.iter().copied())
        .map(|(secret, message)| half_sign(secret, message).unwrap())
        .collect::<Vec<_>>();
    let signatures = signed.iter().map(|item| item.0).collect::<Vec<_>>();
    let public_keys = signed.iter().map(|item| item.1).collect::<Vec<_>>();
    let aggregate = half_aggregate(&messages, &signatures).unwrap();
    assert_eq!(
        aggregate.public_nonces.len() * 32 + 32,
        32 * messages.len() + 32
    );
    assert!(half_verify(&messages, &public_keys, &aggregate).unwrap());

    for omitted in 0..messages.len() {
        let mut known = public_keys.iter().copied().map(Some).collect::<Vec<_>>();
        known[omitted] = None;
        assert_eq!(
            half_recover_key(&messages, &known, &aggregate, omitted).unwrap(),
            public_keys[omitted]
        );
    }

    let mut changed = aggregate;
    changed.response[31] ^= 1;
    assert!(!half_verify(&messages, &public_keys, &changed).unwrap());
}

#[test]
fn one_member_payloads_are_65_bytes_with_a_marker() {
    let (secrets, messages) = vectors(1);
    let (full, _) = full_sign_centralized(&secrets, &messages).unwrap();
    assert_eq!(1 + full.len(), 65);

    let (half, _) = half_sign(secrets[0], messages[0]).unwrap();
    let aggregate = half_aggregate(&messages, &[half]).unwrap();
    assert_eq!(
        1 + aggregate.public_nonces.len() * 32 + aggregate.response.len(),
        65
    );
}
