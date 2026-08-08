use anyhow::{Context, Result, ensure};
use num_bigint::BigUint;
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

const CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const FULL_NONCE_TAG: &str = "Flockroot/FullAgg/nonce";
const FULL_NONCE_COEFFICIENT_TAG: &str = "Flockroot/FullAgg/noncecoef";
const FULL_SIG_TAG: &str = "Flockroot/FullAgg/sig";
const HALF_NONCE_TAG: &str = "Flockroot/HalfAgg/nonce";
const HALF_CHALLENGE_TAG: &str = "Flockroot/HalfAgg/challenge";
const HALF_RANDOMIZER_TAG: &str = "Flockroot/HalfAgg/randomizer";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CisaMessage {
    pub label: [u8; 32],
    pub message: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HalfAggregateSignature {
    pub public_nonces: Vec<[u8; 32]>,
    pub response: [u8; 32],
}

pub fn full_sign(
    secret_keys: &[[u8; 32]],
    messages: &[CisaMessage],
) -> Result<([u8; 64], Vec<PublicKey>)> {
    ensure!(!messages.is_empty(), "empty full-CISA group");
    ensure!(
        secret_keys.len() == messages.len(),
        "full-CISA input count mismatch"
    );
    let secp = Secp256k1::new();
    let mut normalized = Vec::with_capacity(secret_keys.len());
    let mut public_keys = Vec::with_capacity(secret_keys.len());
    for secret in secret_keys {
        let secret = SecretKey::from_byte_array(*secret).context("invalid full-CISA secret key")?;
        let mut point = PublicKey::from_secret_key(&secp, &secret);
        let secret = if point.x_only_public_key().1 == Parity::Odd {
            point = point.negate(&secp);
            secret.negate()
        } else {
            secret
        };
        normalized.push(scalar_big(&secret.secret_bytes()));
        public_keys.push(point);
    }

    let mut secret_nonces = Vec::with_capacity(messages.len());
    let mut public_nonces = Vec::with_capacity(messages.len());
    for (index, ((secret, public_key), message)) in normalized
        .iter()
        .zip(&public_keys)
        .zip(messages)
        .enumerate()
    {
        let mut input = Vec::with_capacity(32 + 33 + 64 + 5);
        input.extend_from_slice(&scalar_bytes(secret));
        input.extend_from_slice(&public_key.serialize());
        input.extend_from_slice(&message.label);
        input.extend_from_slice(&message.message);
        input.extend_from_slice(&(index as u32).to_be_bytes());
        let mut first_input = input.clone();
        first_input.push(0);
        let mut second_input = input;
        second_input.push(1);
        let first = reduce_hash(tagged_hash(FULL_NONCE_TAG, &first_input));
        let second = reduce_hash(tagged_hash(FULL_NONCE_TAG, &second_input));
        ensure!(first != BigUint::from(0u8), "zero first full-CISA nonce");
        ensure!(second != BigUint::from(0u8), "zero second full-CISA nonce");
        let first_public = PublicKey::from_secret_key(&secp, &secret_from_big(&first)?);
        let second_public = PublicKey::from_secret_key(&secp, &secret_from_big(&second)?);
        secret_nonces.push((first, second));
        public_nonces.push((first_public, second_public));
    }
    for left in 0..public_nonces.len() {
        ensure!(
            (left + 1..public_nonces.len())
                .all(|right| public_nonces[left].1 != public_nonces[right].1),
            "duplicate second full-CISA public nonce"
        );
    }

    let aggregate_first = combine_nonzero(
        &public_nonces
            .iter()
            .map(|nonces| nonces.0)
            .collect::<Vec<_>>(),
    )
    .context("first full-CISA aggregate nonce is infinity")?;
    let aggregate_second = combine_nonzero(
        &public_nonces
            .iter()
            .map(|nonces| nonces.1)
            .collect::<Vec<_>>(),
    )
    .context("second full-CISA aggregate nonce is infinity")?;
    let mut nonce_coefficient_input = Vec::with_capacity(66 + 97 * messages.len());
    nonce_coefficient_input.extend_from_slice(&aggregate_first.serialize());
    nonce_coefficient_input.extend_from_slice(&aggregate_second.serialize());
    for (message, public_nonce) in messages.iter().zip(&public_nonces) {
        nonce_coefficient_input.extend_from_slice(&message.label);
        nonce_coefficient_input.extend_from_slice(&message.message);
        nonce_coefficient_input.extend_from_slice(&public_nonce.1.serialize());
    }
    let nonce_coefficient = reduce_hash(tagged_hash(
        FULL_NONCE_COEFFICIENT_TAG,
        &nonce_coefficient_input,
    ));
    let aggregate_second_scaled = point_mul(&aggregate_second, &nonce_coefficient)
        .context("scaled second full-CISA aggregate nonce is infinity")?;
    let raw_public_nonce = combine_nonzero(&[aggregate_first, aggregate_second_scaled])
        .context("effective full-CISA aggregate nonce is infinity")?;
    let nonce_negated = raw_public_nonce.x_only_public_key().1 == Parity::Odd;
    let public_nonce = if nonce_negated {
        raw_public_nonce.negate(&secp)
    } else {
        raw_public_nonce
    };
    let public_nonce_x = public_nonce.x_only_public_key().0.serialize();
    let coefficients = full_coefficients(messages, &public_nonce_x);
    let n = curve_order();
    let response = normalized
        .iter()
        .zip(&secret_nonces)
        .zip(&coefficients)
        .fold(
            BigUint::from(0u8),
            |sum, ((secret, nonces), coefficient)| {
                let effective_nonce = (&nonces.0 + &nonce_coefficient * &nonces.1) % &n;
                let effective_nonce = if nonce_negated && effective_nonce != BigUint::from(0u8) {
                    &n - effective_nonce
                } else {
                    effective_nonce
                };
                (sum + effective_nonce + secret * coefficient) % &n
            },
        );

    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&public_nonce_x);
    signature[32..].copy_from_slice(&scalar_bytes(&response));
    ensure!(
        full_verify(messages, &public_keys, &signature)?,
        "full-CISA signing self-check failed"
    );
    Ok((signature, public_keys))
}

pub fn full_verify(
    messages: &[CisaMessage],
    public_keys: &[PublicKey],
    signature: &[u8; 64],
) -> Result<bool> {
    ensure!(!messages.is_empty(), "empty full-CISA group");
    ensure!(
        messages.len() == public_keys.len(),
        "full-CISA input count mismatch"
    );
    let (public_nonce, response) = parse_signature(signature)?;
    let coefficients = full_coefficients(messages, &signature[..32].try_into().unwrap());
    let mut terms = Vec::with_capacity(public_keys.len() + 2);
    push_generator_multiple(&mut terms, &response, false)?;
    terms.push(public_nonce.negate(&Secp256k1::verification_only()));
    for (public_key, coefficient) in public_keys.iter().zip(coefficients) {
        push_point_multiple(&mut terms, public_key, &coefficient, true)?;
    }
    Ok(sums_to_infinity(&terms))
}

pub fn full_recover_key(
    messages: &[CisaMessage],
    known_public_keys: &[Option<PublicKey>],
    signature: &[u8; 64],
    omitted: usize,
) -> Result<PublicKey> {
    ensure!(!messages.is_empty(), "empty full-CISA group");
    ensure!(
        messages.len() == known_public_keys.len(),
        "full-CISA input count mismatch"
    );
    ensure!(
        omitted < messages.len(),
        "full-CISA omitted index out of range"
    );
    ensure!(
        known_public_keys[omitted].is_none(),
        "omitted full-CISA key was supplied"
    );
    let (public_nonce, response) = parse_signature(signature)?;
    let coefficients = full_coefficients(messages, &signature[..32].try_into().unwrap());
    let coefficient = &coefficients[omitted];
    ensure!(
        *coefficient != BigUint::from(0u8),
        "zero omitted full-CISA coefficient"
    );
    let mut numerator = Vec::with_capacity(messages.len() + 1);
    push_generator_multiple(&mut numerator, &response, false)?;
    numerator.push(public_nonce.negate(&Secp256k1::verification_only()));
    for (index, (public_key, coefficient)) in
        known_public_keys.iter().zip(&coefficients).enumerate()
    {
        if index == omitted {
            continue;
        }
        let public_key = public_key.context("missing non-omitted full-CISA public key")?;
        push_point_multiple(&mut numerator, &public_key, coefficient, true)?;
    }
    let numerator =
        combine_nonzero(&numerator).context("full-CISA recovery numerator is infinity")?;
    let inverse = coefficient.modpow(&(curve_order() - BigUint::from(2u8)), &curve_order());
    point_mul(&numerator, &inverse).context("full-CISA recovered key is infinity")
}

pub fn half_sign(secret_key: [u8; 32], message: CisaMessage) -> Result<([u8; 64], PublicKey)> {
    let secp = Secp256k1::new();
    let mut secret =
        SecretKey::from_byte_array(secret_key).context("invalid half-CISA secret key")?;
    let mut public_key = PublicKey::from_secret_key(&secp, &secret);
    if public_key.x_only_public_key().1 == Parity::Odd {
        secret = secret.negate();
        public_key = public_key.negate(&secp);
    }
    let mut nonce_input = Vec::with_capacity(96);
    nonce_input.extend_from_slice(&secret.secret_bytes());
    nonce_input.extend_from_slice(&message.label);
    nonce_input.extend_from_slice(&message.message);
    let mut nonce = reduce_hash(tagged_hash(HALF_NONCE_TAG, &nonce_input));
    ensure!(nonce != BigUint::from(0u8), "zero half-CISA nonce");
    let mut nonce_secret = secret_from_big(&nonce)?;
    let mut public_nonce = PublicKey::from_secret_key(&secp, &nonce_secret);
    if public_nonce.x_only_public_key().1 == Parity::Odd {
        nonce = curve_order() - nonce;
        nonce_secret = nonce_secret.negate();
        public_nonce = public_nonce.negate(&secp);
    }
    let public_nonce_x = public_nonce.x_only_public_key().0.serialize();
    let challenge = half_challenge(&public_nonce_x, &message);
    let response = (nonce + challenge * scalar_big(&secret.secret_bytes())) % curve_order();
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&public_nonce_x);
    signature[32..].copy_from_slice(&scalar_bytes(&response));
    let _ = nonce_secret;
    Ok((signature, public_key))
}

pub fn half_aggregate(
    messages: &[CisaMessage],
    signatures: &[[u8; 64]],
) -> Result<HalfAggregateSignature> {
    ensure!(!messages.is_empty(), "empty half-CISA group");
    ensure!(
        messages.len() == signatures.len(),
        "half-CISA input count mismatch"
    );
    let nonces = signatures
        .iter()
        .map(|signature| signature[..32].try_into().unwrap())
        .collect::<Vec<_>>();
    let randomizers = half_randomizers(messages, &nonces);
    let n = curve_order();
    let response = signatures
        .iter()
        .zip(randomizers)
        .fold(BigUint::from(0u8), |sum, (signature, randomizer)| {
            (sum + randomizer * scalar_big(&signature[32..])) % &n
        });
    Ok(HalfAggregateSignature {
        public_nonces: nonces,
        response: scalar_bytes(&response),
    })
}

pub fn half_verify(
    messages: &[CisaMessage],
    public_keys: &[PublicKey],
    signature: &HalfAggregateSignature,
) -> Result<bool> {
    ensure!(!messages.is_empty(), "empty half-CISA group");
    ensure!(
        messages.len() == public_keys.len(),
        "half-CISA input count mismatch"
    );
    ensure!(
        messages.len() == signature.public_nonces.len(),
        "half-CISA nonce count mismatch"
    );
    let randomizers = half_randomizers(messages, &signature.public_nonces);
    let response = checked_scalar_big(&signature.response)?;
    let mut terms = Vec::with_capacity(1 + 2 * messages.len());
    push_generator_multiple(&mut terms, &response, false)?;
    for (((message, public_key), nonce), randomizer) in messages
        .iter()
        .zip(public_keys)
        .zip(&signature.public_nonces)
        .zip(randomizers)
    {
        let nonce_point = lift_x(nonce)?;
        push_point_multiple(&mut terms, &nonce_point, &randomizer, true)?;
        let coefficient = randomizer * half_challenge(nonce, message) % curve_order();
        push_point_multiple(&mut terms, public_key, &coefficient, true)?;
    }
    Ok(sums_to_infinity(&terms))
}

pub fn half_recover_key(
    messages: &[CisaMessage],
    known_public_keys: &[Option<PublicKey>],
    signature: &HalfAggregateSignature,
    omitted: usize,
) -> Result<PublicKey> {
    ensure!(!messages.is_empty(), "empty half-CISA group");
    ensure!(
        messages.len() == known_public_keys.len(),
        "half-CISA input count mismatch"
    );
    ensure!(
        messages.len() == signature.public_nonces.len(),
        "half-CISA nonce count mismatch"
    );
    ensure!(
        omitted < messages.len(),
        "half-CISA omitted index out of range"
    );
    ensure!(
        known_public_keys[omitted].is_none(),
        "omitted half-CISA key was supplied"
    );
    let randomizers = half_randomizers(messages, &signature.public_nonces);
    let response = checked_scalar_big(&signature.response)?;
    let coefficient = &randomizers[omitted]
        * half_challenge(&signature.public_nonces[omitted], &messages[omitted])
        % curve_order();
    ensure!(
        coefficient != BigUint::from(0u8),
        "zero omitted half-CISA coefficient"
    );
    let mut numerator = Vec::with_capacity(2 * messages.len());
    push_generator_multiple(&mut numerator, &response, false)?;
    for (index, ((message, nonce), randomizer)) in messages
        .iter()
        .zip(&signature.public_nonces)
        .zip(&randomizers)
        .enumerate()
    {
        let nonce_point = lift_x(nonce)?;
        push_point_multiple(&mut numerator, &nonce_point, randomizer, true)?;
        if index == omitted {
            continue;
        }
        let public_key = known_public_keys[index].context("missing non-omitted half-CISA key")?;
        let key_coefficient = randomizer * half_challenge(nonce, message) % curve_order();
        push_point_multiple(&mut numerator, &public_key, &key_coefficient, true)?;
    }
    let numerator =
        combine_nonzero(&numerator).context("half-CISA recovery numerator is infinity")?;
    let inverse = coefficient.modpow(&(curve_order() - BigUint::from(2u8)), &curve_order());
    point_mul(&numerator, &inverse).context("half-CISA recovered key is infinity")
}

fn full_coefficients(messages: &[CisaMessage], public_nonce: &[u8; 32]) -> Vec<BigUint> {
    let mut list = Vec::with_capacity(messages.len() * 64);
    append_messages(&mut list, messages);
    messages
        .iter()
        .map(|message| {
            let mut input = Vec::with_capacity(list.len() + 96);
            input.extend_from_slice(&list);
            input.extend_from_slice(public_nonce);
            input.extend_from_slice(&message.label);
            input.extend_from_slice(&message.message);
            reduce_hash(tagged_hash(FULL_SIG_TAG, &input))
        })
        .collect()
}

fn half_challenge(public_nonce: &[u8; 32], message: &CisaMessage) -> BigUint {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(public_nonce);
    input[32..64].copy_from_slice(&message.label);
    input[64..].copy_from_slice(&message.message);
    reduce_hash(tagged_hash(HALF_CHALLENGE_TAG, &input))
}

fn half_randomizers(messages: &[CisaMessage], nonces: &[[u8; 32]]) -> Vec<BigUint> {
    let mut prefix = Vec::with_capacity(messages.len() * 96);
    messages
        .iter()
        .zip(nonces)
        .enumerate()
        .map(|(index, (message, nonce))| {
            prefix.extend_from_slice(nonce);
            prefix.extend_from_slice(&message.label);
            prefix.extend_from_slice(&message.message);
            if index == 0 {
                BigUint::from(1u8)
            } else {
                reduce_hash(tagged_hash(HALF_RANDOMIZER_TAG, &prefix))
            }
        })
        .collect()
}

fn append_messages(output: &mut Vec<u8>, messages: &[CisaMessage]) {
    for message in messages {
        output.extend_from_slice(&message.label);
        output.extend_from_slice(&message.message);
    }
}

fn parse_signature(signature: &[u8; 64]) -> Result<(PublicKey, BigUint)> {
    let nonce: [u8; 32] = signature[..32].try_into().unwrap();
    let response: [u8; 32] = signature[32..].try_into().unwrap();
    Ok((lift_x(&nonce)?, checked_scalar_big(&response)?))
}

fn lift_x(bytes: &[u8; 32]) -> Result<PublicKey> {
    let x = XOnlyPublicKey::from_byte_array(*bytes).context("invalid x-only point")?;
    Ok(PublicKey::from_x_only_public_key(x, Parity::Even))
}

fn push_generator_multiple(
    terms: &mut Vec<PublicKey>,
    scalar: &BigUint,
    negate: bool,
) -> Result<()> {
    if *scalar == BigUint::from(0u8) {
        return Ok(());
    }
    let mut one = [0u8; 32];
    one[31] = 1;
    let generator = PublicKey::from_secret_key(
        &Secp256k1::signing_only(),
        &SecretKey::from_byte_array(one).unwrap(),
    );
    push_point_multiple(terms, &generator, scalar, negate)
}

fn push_point_multiple(
    terms: &mut Vec<PublicKey>,
    point: &PublicKey,
    scalar: &BigUint,
    negate: bool,
) -> Result<()> {
    if *scalar == BigUint::from(0u8) {
        return Ok(());
    }
    let mut point = point_mul(point, scalar).context("point multiple is infinity")?;
    if negate {
        point = point.negate(&Secp256k1::verification_only());
    }
    terms.push(point);
    Ok(())
}

fn point_mul(point: &PublicKey, scalar: &BigUint) -> Option<PublicKey> {
    if *scalar == BigUint::from(0u8) {
        return None;
    }
    let scalar = Scalar::from_be_bytes(scalar_bytes(scalar)).ok()?;
    point
        .mul_tweak(&Secp256k1::verification_only(), &scalar)
        .ok()
}

fn combine_nonzero(points: &[PublicKey]) -> Option<PublicKey> {
    let references = points.iter().collect::<Vec<_>>();
    PublicKey::combine_keys(&references).ok()
}

fn sums_to_infinity(points: &[PublicKey]) -> bool {
    !points.is_empty() && combine_nonzero(points).is_none()
}

fn secret_from_big(value: &BigUint) -> Result<SecretKey> {
    SecretKey::from_byte_array(scalar_bytes(value)).context("invalid zero scalar")
}

fn checked_scalar_big(bytes: &[u8; 32]) -> Result<BigUint> {
    let value = scalar_big(bytes);
    ensure!(value < curve_order(), "scalar exceeds curve order");
    Ok(value)
}

fn scalar_big(bytes: &[u8]) -> BigUint {
    BigUint::from_bytes_be(bytes)
}

fn scalar_bytes(value: &BigUint) -> [u8; 32] {
    let encoded = value.to_bytes_be();
    assert!(encoded.len() <= 32);
    let mut bytes = [0u8; 32];
    bytes[32 - encoded.len()..].copy_from_slice(&encoded);
    bytes
}

fn curve_order() -> BigUint {
    BigUint::from_bytes_be(&CURVE_ORDER)
}

fn reduce_hash(hash: [u8; 32]) -> BigUint {
    scalar_big(&hash) % curve_order()
}

fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}
