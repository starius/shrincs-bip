use flockroot_shrincs::recoverable::{
    derive_key_pair, raw_opening_from_signed, recover_public_key, recover_public_opening, sign,
    verify_output_relation,
};
use secp256k1::{Parity, Secp256k1, XOnlyPublicKey};

fn secret(value: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[31] = value;
    bytes
}

#[test]
fn recovers_openings_from_explicit_signed_tweaks() {
    let mut seen_even = false;
    let mut seen_odd = false;

    for tweak_value in 1..=64 {
        let raw_tweak = secret(tweak_value);
        let keys = derive_key_pair(secret(3), raw_tweak).unwrap();
        let recovered = recover_public_opening(keys.output_key, keys.signed_tweak).unwrap();
        assert_eq!(
            recovered.effective_internal_key,
            keys.effective_internal_key
        );
        assert_eq!(recovered.output_parity, keys.output_parity);
        let (internal_xonly, recovered_raw_tweak) =
            raw_opening_from_signed(&recovered.effective_internal_key, recovered.signed_tweak);
        assert_eq!(
            internal_xonly,
            keys.effective_internal_key
                .x_only_public_key()
                .0
                .serialize()
        );
        assert_eq!(recovered_raw_tweak, raw_tweak);

        match keys.output_parity {
            Parity::Even => seen_even = true,
            Parity::Odd => seen_odd = true,
        }
        if seen_even && seen_odd {
            break;
        }
    }
    assert!(seen_even && seen_odd);
}

#[test]
fn recovers_internal_points_for_both_output_parities() {
    let message = [0x42; 32];
    let aux = [0x24; 32];
    let mut seen_even = false;
    let mut seen_odd = false;

    for tweak_value in 1..=64 {
        let keys = derive_key_pair(secret(3), secret(tweak_value)).unwrap();
        let signature = sign(&keys, &message, &aux).unwrap();
        let recovered = recover_public_key(&keys.output_key, &message, &signature).unwrap();
        assert_eq!(recovered, keys.effective_internal_key);
        verify_output_relation(&keys.output_key, &recovered, &keys.signed_tweak).unwrap();

        let (internal_xonly, raw_tweak) = raw_opening_from_signed(&recovered, keys.signed_tweak);
        assert_eq!(
            internal_xonly,
            keys.effective_internal_key
                .x_only_public_key()
                .0
                .serialize()
        );
        assert_eq!(raw_tweak, secret(tweak_value));

        match keys.output_parity {
            Parity::Even => seen_even = true,
            Parity::Odd => seen_odd = true,
        }
        if seen_even && seen_odd {
            break;
        }
    }
    assert!(seen_even && seen_odd);
}

#[test]
fn rejects_signature_and_opening_mutations() {
    let message = [7; 32];
    let keys = derive_key_pair(secret(9), secret(11)).unwrap();
    let signature = sign(&keys, &message, &[0; 32]).unwrap();

    let mut changed_message = message;
    changed_message[0] ^= 1;
    let changed = recover_public_key(&keys.output_key, &changed_message, &signature).unwrap();
    assert_ne!(changed, keys.effective_internal_key);
    assert!(verify_output_relation(&keys.output_key, &changed, &keys.signed_tweak).is_err());

    let mut changed_signature = signature;
    changed_signature[40] ^= 1;
    let changed = recover_public_key(&keys.output_key, &message, &changed_signature).unwrap();
    assert!(verify_output_relation(&keys.output_key, &changed, &keys.signed_tweak).is_err());

    let mut changed_tweak = keys.signed_tweak;
    changed_tweak[31] ^= 1;
    let recovered = recover_public_key(&keys.output_key, &message, &signature).unwrap();
    assert!(verify_output_relation(&keys.output_key, &recovered, &changed_tweak).is_err());
}

#[test]
fn signatures_are_domain_separated_from_bip340() {
    let message = [3; 32];
    let keys = derive_key_pair(secret(4), secret(5)).unwrap();
    let signature = sign(&keys, &message, &[0; 32]).unwrap();
    let output_xonly = XOnlyPublicKey::from_byte_array(keys.output_key).unwrap();
    let secp = Secp256k1::verification_only();

    assert!(
        output_xonly
            .verify(
                &secp,
                &message,
                &secp256k1::schnorr::Signature::from_byte_array(signature),
            )
            .is_err()
    );
}
