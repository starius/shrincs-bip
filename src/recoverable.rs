use anyhow::{Context, Result, ensure};
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

const CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const AUX_TAG: &str = "Flockroot/aux";
const NONCE_TAG: &str = "Flockroot/nonce";
const CHALLENGE_TAG: &str = "Flockroot/challenge";

#[derive(Clone, Debug)]
pub struct RecoverableKeyPair {
    pub output_secret: SecretKey,
    pub output_key: [u8; 32],
    pub effective_internal_secret: SecretKey,
    pub effective_internal_key: PublicKey,
    pub signed_tweak: [u8; 32],
    pub output_parity: Parity,
}

#[derive(Clone, Debug)]
pub struct RecoverablePublicOpening {
    pub output_key: [u8; 32],
    pub effective_internal_key: PublicKey,
    pub signed_tweak: [u8; 32],
    pub output_parity: Parity,
}

pub fn derive_public_opening(
    internal_key: [u8; 32],
    tap_tweak: [u8; 32],
) -> Result<RecoverablePublicOpening> {
    let secp = Secp256k1::verification_only();
    let internal_xonly =
        XOnlyPublicKey::from_byte_array(internal_key).context("invalid internal key")?;
    let internal = PublicKey::from_x_only_public_key(internal_xonly, Parity::Even);
    let tweak = scalar_from_bytes(tap_tweak).context("invalid TapTweak scalar")?;
    let raw_output = if scalar_is_zero(&tap_tweak) {
        internal
    } else {
        internal
            .add_exp_tweak(&secp, &tweak)
            .context("TapTweak produces the point at infinity")?
    };
    let (output_xonly, output_parity) = raw_output.x_only_public_key();
    let (effective_internal_key, signed_tweak) = if output_parity == Parity::Even {
        (internal, tap_tweak)
    } else {
        (internal.negate(&secp), negate_scalar_bytes(tap_tweak))
    };
    Ok(RecoverablePublicOpening {
        output_key: output_xonly.serialize(),
        effective_internal_key,
        signed_tweak,
        output_parity,
    })
}

pub fn recover_public_opening(
    output_key: [u8; 32],
    signed_tweak: [u8; 32],
) -> Result<RecoverablePublicOpening> {
    let secp = Secp256k1::verification_only();
    let output_xonly = XOnlyPublicKey::from_byte_array(output_key).context("invalid output key")?;
    let output = PublicKey::from_x_only_public_key(output_xonly, Parity::Even);
    let negative_tweak = negate_scalar_bytes(signed_tweak);
    let effective_internal_key = if scalar_is_zero(&negative_tweak) {
        output
    } else {
        output
            .add_exp_tweak(
                &secp,
                &scalar_from_bytes(negative_tweak).context("invalid signed TapTweak scalar")?,
            )
            .context("signed TapTweak produces the point at infinity")?
    };
    let output_parity = effective_internal_key.x_only_public_key().1;
    Ok(RecoverablePublicOpening {
        output_key,
        effective_internal_key,
        signed_tweak,
        output_parity,
    })
}

pub fn derive_key_pair(
    internal_secret: [u8; 32],
    tap_tweak: [u8; 32],
) -> Result<RecoverableKeyPair> {
    let secp = Secp256k1::new();
    let mut internal_secret =
        SecretKey::from_byte_array(internal_secret).context("invalid internal secret key")?;
    let mut internal_key = PublicKey::from_secret_key(&secp, &internal_secret);
    if internal_key.x_only_public_key().1 == Parity::Odd {
        internal_secret = internal_secret.negate();
        internal_key = internal_key.negate(&secp);
    }

    let tweak = scalar_from_bytes(tap_tweak).context("invalid TapTweak scalar")?;
    let tweaked_secret = internal_secret
        .add_tweak(&tweak)
        .context("TapTweak produces the point at infinity")?;
    let tweaked_key = PublicKey::from_secret_key(&secp, &tweaked_secret);
    let (output_xonly, output_parity) = tweaked_key.x_only_public_key();

    let (output_secret, effective_internal_secret, effective_internal_key, signed_tweak) =
        if output_parity == Parity::Even {
            (tweaked_secret, internal_secret, internal_key, tap_tweak)
        } else {
            (
                tweaked_secret.negate(),
                internal_secret.negate(),
                internal_key.negate(&secp),
                negate_scalar_bytes(tap_tweak),
            )
        };

    Ok(RecoverableKeyPair {
        output_secret,
        output_key: output_xonly.serialize(),
        effective_internal_secret,
        effective_internal_key,
        signed_tweak,
        output_parity,
    })
}

pub fn sign(
    keys: &RecoverableKeyPair,
    message: &[u8; 32],
    auxiliary_randomness: &[u8; 32],
) -> Result<[u8; 64]> {
    let secp = Secp256k1::new();
    let q = keys.output_secret.secret_bytes();
    let aux_hash = tagged_hash(AUX_TAG, auxiliary_randomness);
    let mut masked_q = [0u8; 32];
    for index in 0..32 {
        masked_q[index] = q[index] ^ aux_hash[index];
    }

    for counter in 0u32..=u32::MAX {
        let mut nonce_input = Vec::with_capacity(32 + 33 + 32 + 32 + 4);
        nonce_input.extend_from_slice(&masked_q);
        nonce_input.extend_from_slice(&keys.effective_internal_key.serialize());
        nonce_input.extend_from_slice(&keys.output_key);
        nonce_input.extend_from_slice(message);
        nonce_input.extend_from_slice(&counter.to_be_bytes());
        let nonce_bytes = reduce_scalar_bytes(tagged_hash(NONCE_TAG, &nonce_input));
        let Ok(mut nonce) = SecretKey::from_byte_array(nonce_bytes) else {
            continue;
        };
        let mut public_nonce = PublicKey::from_secret_key(&secp, &nonce);
        if public_nonce.x_only_public_key().1 == Parity::Odd {
            nonce = nonce.negate();
            public_nonce = public_nonce.negate(&secp);
        }
        let public_nonce_x = public_nonce.x_only_public_key().0.serialize();
        let challenge = challenge_scalar(&public_nonce_x, &keys.output_key, message)?;

        let internal_negated = keys.effective_internal_secret.negate();
        let Ok(k) = nonce.add_tweak(&scalar_from_secret(internal_negated)) else {
            continue;
        };
        let eq = keys
            .output_secret
            .mul_tweak(&challenge)
            .expect("nonzero scalar times a valid key cannot be zero");
        let Ok(response) = k.add_tweak(&scalar_from_secret(eq)) else {
            continue;
        };

        let mut signature = [0u8; 64];
        signature[..32].copy_from_slice(&public_nonce_x);
        signature[32..].copy_from_slice(&response.secret_bytes());
        let recovered = recover_public_key(&keys.output_key, message, &signature)?;
        ensure!(
            recovered == keys.effective_internal_key,
            "recoverable Schnorr signing self-check failed"
        );
        return Ok(signature);
    }
    unreachable!("32-bit nonce retry counter exhausted")
}

pub fn recover_public_key(
    output_key: &[u8; 32],
    message: &[u8; 32],
    signature: &[u8; 64],
) -> Result<PublicKey> {
    let secp = Secp256k1::new();
    let output_xonly =
        XOnlyPublicKey::from_byte_array(*output_key).context("invalid output key")?;
    let output = PublicKey::from_x_only_public_key(output_xonly, Parity::Even);
    let public_nonce_x: [u8; 32] = signature[..32].try_into().expect("fixed slice length");
    let public_nonce_xonly =
        XOnlyPublicKey::from_byte_array(public_nonce_x).context("invalid public nonce")?;
    let public_nonce = PublicKey::from_x_only_public_key(public_nonce_xonly, Parity::Even);

    let response_bytes: [u8; 32] = signature[32..].try_into().expect("fixed slice length");
    let response = SecretKey::from_byte_array(response_bytes)
        .context("invalid zero or overflowing response")?;
    let challenge = challenge_scalar(&public_nonce_x, output_key, message)?;
    let challenge_output = output
        .mul_tweak(&secp, &challenge)
        .context("invalid challenge multiplication")?;
    let negative_response = PublicKey::from_secret_key(&secp, &response.negate());

    PublicKey::combine_keys(&[&public_nonce, &challenge_output, &negative_response])
        .context("recovered public key is the point at infinity")
}

pub fn verify_output_relation(
    output_key: &[u8; 32],
    recovered_internal_key: &PublicKey,
    signed_tweak: &[u8; 32],
) -> Result<()> {
    let secp = Secp256k1::verification_only();
    let output_xonly =
        XOnlyPublicKey::from_byte_array(*output_key).context("invalid output key")?;
    let output = PublicKey::from_x_only_public_key(output_xonly, Parity::Even);
    let tweak = scalar_from_bytes(*signed_tweak).context("invalid signed tweak scalar")?;
    let recomputed = if scalar_is_zero(signed_tweak) {
        *recovered_internal_key
    } else {
        recovered_internal_key
            .add_exp_tweak(&secp, &tweak)
            .context("signed tweak produces the point at infinity")?
    };
    ensure!(
        recomputed == output,
        "signed TapTweak does not open output key"
    );
    Ok(())
}

pub fn raw_opening_from_signed(
    recovered_internal_key: &PublicKey,
    signed_tweak: [u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let (internal_xonly, parity) = recovered_internal_key.x_only_public_key();
    let raw_tweak = if parity == Parity::Even {
        signed_tweak
    } else {
        negate_scalar_bytes(signed_tweak)
    };
    (internal_xonly.serialize(), raw_tweak)
}

fn challenge_scalar(
    public_nonce: &[u8; 32],
    output_key: &[u8; 32],
    message: &[u8; 32],
) -> Result<Scalar> {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(public_nonce);
    input[32..64].copy_from_slice(output_key);
    input[64..].copy_from_slice(message);
    let reduced = reduce_scalar_bytes(tagged_hash(CHALLENGE_TAG, &input));
    ensure!(
        !scalar_is_zero(&reduced) && reduced != scalar_one(),
        "reserved recoverable Schnorr challenge"
    );
    Scalar::from_be_bytes(reduced).map_err(|_| anyhow::anyhow!("invalid reduced challenge"))
}

fn scalar_from_secret(secret: SecretKey) -> Scalar {
    Scalar::from_be_bytes(secret.secret_bytes()).expect("secret key is a scalar")
}

fn scalar_from_bytes(bytes: [u8; 32]) -> Result<Scalar> {
    Scalar::from_be_bytes(bytes).map_err(|_| anyhow::anyhow!("scalar exceeds curve order"))
}

fn scalar_one() -> [u8; 32] {
    let mut one = [0u8; 32];
    one[31] = 1;
    one
}

fn scalar_is_zero(bytes: &[u8; 32]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn reduce_scalar_bytes(mut bytes: [u8; 32]) -> [u8; 32] {
    if bytes >= CURVE_ORDER {
        bytes = subtract_be(bytes, CURVE_ORDER);
    }
    bytes
}

fn negate_scalar_bytes(bytes: [u8; 32]) -> [u8; 32] {
    if scalar_is_zero(&bytes) {
        bytes
    } else {
        subtract_be(CURVE_ORDER, bytes)
    }
}

fn subtract_be(mut left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut borrow = 0u16;
    for index in (0..32).rev() {
        let minuend = u16::from(left[index]);
        let subtrahend = u16::from(right[index]) + borrow;
        if minuend >= subtrahend {
            left[index] = (minuend - subtrahend) as u8;
            borrow = 0;
        } else {
            left[index] = (minuend + 256 - subtrahend) as u8;
            borrow = 1;
        }
    }
    debug_assert_eq!(borrow, 0);
    left
}

fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}
