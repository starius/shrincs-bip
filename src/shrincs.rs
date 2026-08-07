use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const HASH_SIZE: usize = 16;
pub const PUBLIC_KEY_SIZE: usize = 48;
pub const WOTS_C_CHAIN_COUNT: usize = 32;
pub const WOTS_C_CHAIN_BITS: usize = 4;
pub const WOTS_C_CONSTANT_SUM: usize =
    (WOTS_C_CHAIN_COUNT * ((1 << WOTS_C_CHAIN_BITS) - 1)).div_ceil(2);
pub const FXMSS_HEIGHT: usize = 255;

pub const SF_WOTS_C_HASH: u8 = 16;
pub const SF_WOTS_C_PK: u8 = 17;
pub const SF_FXMSS_TREE: u8 = 18;
pub const SF_WOTS_C_GRIND: u8 = 22;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShrincsPublicKey {
    #[serde(with = "hex16")]
    pub pk_seed: [u8; 16],
    #[serde(with = "hex16")]
    pub sl_root: [u8; 16],
    #[serde(with = "hex16")]
    pub sf_root: [u8; 16],
}

impl ShrincsPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ShrincsError> {
        if bytes.len() != PUBLIC_KEY_SIZE {
            return Err(ShrincsError::PublicKeyLength(bytes.len()));
        }
        Ok(Self {
            pk_seed: bytes[0..16].try_into().unwrap(),
            sl_root: bytes[16..32].try_into().unwrap(),
            sf_root: bytes[32..48].try_into().unwrap(),
        })
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        out[0..16].copy_from_slice(&self.pk_seed);
        out[16..32].copy_from_slice(&self.sl_root);
        out[32..48].copy_from_slice(&self.sf_root);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatefulSignature {
    #[serde(with = "hex_vec")]
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatefulMetadata {
    pub leaf_index: u64,
    pub counter: u16,
    pub leaf_depth: u8,
    #[serde(with = "hex16")]
    pub grind_digest: [u8; 16],
}

#[derive(Clone, Debug)]
pub struct ParsedStatefulSignature<'a> {
    pub r: &'a [u8; 16],
    pub leaf_index: u64,
    pub counter: u16,
    pub wots_signature: &'a [u8],
    pub authentication_path: &'a [u8],
    pub leaf_depth: usize,
}

#[derive(Debug, Error)]
pub enum ShrincsError {
    #[error("SHRINCS public key has length {0}, expected 48")]
    PublicKeyLength(usize),
    #[error("stateful signature length {0} is invalid")]
    SignatureLength(usize),
    #[error("leaf index does not fit the authentication path depth")]
    LeafIndex,
    #[error("WOTS+C grinding counter does not produce the constant sum")]
    InvalidGrinding,
    #[error("stateful SHRINCS root mismatch")]
    RootMismatch,
}

impl StatefulSignature {
    pub fn parse(&self) -> Result<ParsedStatefulSignature<'_>, ShrincsError> {
        // R || leaf_index || counter || 32 WOTS+C nodes || authentication path.
        const FIXED: usize = 16 + 8 + 2 + WOTS_C_CHAIN_COUNT * HASH_SIZE;
        if self.bytes.len() < FIXED || (self.bytes.len() - FIXED) % HASH_SIZE != 0 {
            return Err(ShrincsError::SignatureLength(self.bytes.len()));
        }
        let leaf_depth = (self.bytes.len() - FIXED) / HASH_SIZE;
        if leaf_depth > FXMSS_HEIGHT {
            return Err(ShrincsError::SignatureLength(self.bytes.len()));
        }
        let leaf_index = u64::from_be_bytes(self.bytes[16..24].try_into().unwrap());
        if leaf_depth < 64 && leaf_index >= (1u64 << leaf_depth) {
            return Err(ShrincsError::LeafIndex);
        }
        Ok(ParsedStatefulSignature {
            r: self.bytes[0..16].try_into().unwrap(),
            leaf_index,
            counter: u16::from_be_bytes(self.bytes[24..26].try_into().unwrap()),
            wots_signature: &self.bytes[26..26 + WOTS_C_CHAIN_COUNT * HASH_SIZE],
            authentication_path: &self.bytes[26 + WOTS_C_CHAIN_COUNT * HASH_SIZE..],
            leaf_depth,
        })
    }
}

pub fn verify_stateful(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: &StatefulSignature,
) -> Result<StatefulMetadata, ShrincsError> {
    let parsed = signature.parse()?;
    let leaf_height = FXMSS_HEIGHT - parsed.leaf_depth;
    let mut adrs = [0u8; 22];
    adrs[0] = leaf_height as u8;
    adrs[1..9].copy_from_slice(&parsed.leaf_index.to_be_bytes());

    let mut bound_message = Vec::with_capacity(HASH_SIZE + message.len());
    bound_message.extend_from_slice(&public_key.sl_root);
    bound_message.extend_from_slice(message);
    let message_digest = h_msg_sf(
        parsed.r,
        &public_key.pk_seed,
        &public_key.sf_root,
        &adrs,
        &bound_message,
    );

    adrs[9] = SF_WOTS_C_GRIND;
    let grind_digest = h_grind(&public_key.pk_seed, &adrs, &message_digest, parsed.counter);
    let indexes = indexes_from_grind(&grind_digest)?;

    let mut tips = Vec::with_capacity(WOTS_C_CHAIN_COUNT * HASH_SIZE);
    for (i, &start) in indexes.iter().enumerate() {
        let mut node: [u8; HASH_SIZE] = parsed.wots_signature[i * HASH_SIZE..(i + 1) * HASH_SIZE]
            .try_into()
            .unwrap();
        for j in start..((1 << WOTS_C_CHAIN_BITS) - 1) {
            adrs[9] = SF_WOTS_C_HASH;
            adrs[10..14].fill(0);
            adrs[14..18].copy_from_slice(&(i as u32).to_be_bytes());
            adrs[18..22].copy_from_slice(&(j as u32).to_be_bytes());
            node = f(&public_key.pk_seed, &adrs, &node);
        }
        tips.extend_from_slice(&node);
    }

    adrs[9] = SF_WOTS_C_PK;
    adrs[14..22].fill(0);
    let mut node = t_sf(&public_key.pk_seed, &adrs, &tips);

    adrs[9] = SF_FXMSS_TREE;
    adrs[10..22].fill(0);
    for k in 0..parsed.leaf_depth {
        adrs[0] = adrs[0].wrapping_add(1);
        adrs[1..9].copy_from_slice(&(parsed.leaf_index >> (k + 1)).to_be_bytes());
        let sibling = &parsed.authentication_path[k * HASH_SIZE..(k + 1) * HASH_SIZE];
        let mut children = [0u8; HASH_SIZE * 2];
        if ((parsed.leaf_index >> k) & 1) == 1 {
            children[0..HASH_SIZE].copy_from_slice(sibling);
            children[HASH_SIZE..].copy_from_slice(&node);
        } else {
            children[0..HASH_SIZE].copy_from_slice(&node);
            children[HASH_SIZE..].copy_from_slice(sibling);
        }
        node = h(&public_key.pk_seed, &adrs, &children);
    }

    if node != public_key.sf_root {
        return Err(ShrincsError::RootMismatch);
    }
    Ok(StatefulMetadata {
        leaf_index: parsed.leaf_index,
        counter: parsed.counter,
        leaf_depth: parsed.leaf_depth as u8,
        grind_digest,
    })
}

pub fn indexes_from_grind(grind_digest: &[u8; 16]) -> Result<[u8; 32], ShrincsError> {
    let mut indexes = [0u8; 32];
    for (i, byte) in grind_digest.iter().copied().enumerate() {
        indexes[2 * i] = byte >> 4;
        indexes[2 * i + 1] = byte & 0x0f;
    }
    if indexes.iter().map(|&v| usize::from(v)).sum::<usize>() != WOTS_C_CONSTANT_SUM {
        return Err(ShrincsError::InvalidGrinding);
    }
    Ok(indexes)
}

pub fn sha256(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

pub fn shared_midstate(pk_seed: &[u8; 16]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[0..16].copy_from_slice(pk_seed);
    compress_bytes(&SHA256_IV_BYTES, &block)
}

fn prefixed_hash(pk_seed: &[u8; 16], rest: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(64 + rest.len());
    msg.extend_from_slice(pk_seed);
    msg.resize(64, 0);
    msg.extend_from_slice(rest);
    sha256(&msg)
}

pub fn f(pk_seed: &[u8; 16], adrs: &[u8; 22], node: &[u8; 16]) -> [u8; 16] {
    let mut rest = Vec::with_capacity(38);
    rest.extend_from_slice(adrs);
    rest.extend_from_slice(node);
    prefixed_hash(pk_seed, &rest)[0..16].try_into().unwrap()
}

pub fn h(pk_seed: &[u8; 16], adrs: &[u8; 22], children: &[u8; 32]) -> [u8; 16] {
    let mut rest = Vec::with_capacity(54);
    rest.extend_from_slice(adrs);
    rest.extend_from_slice(children);
    prefixed_hash(pk_seed, &rest)[0..16].try_into().unwrap()
}

pub fn t_sf(pk_seed: &[u8; 16], adrs: &[u8; 22], tips: &[u8]) -> [u8; 16] {
    debug_assert_eq!(tips.len(), WOTS_C_CHAIN_COUNT * HASH_SIZE);
    let mut rest = Vec::with_capacity(22 + tips.len());
    rest.extend_from_slice(adrs);
    rest.extend_from_slice(tips);
    prefixed_hash(pk_seed, &rest)[0..16].try_into().unwrap()
}

pub fn h_grind(pk_seed: &[u8; 16], adrs: &[u8; 22], digest: &[u8; 32], counter: u16) -> [u8; 16] {
    let mut rest = Vec::with_capacity(48);
    rest.extend_from_slice(&adrs[0..10]);
    rest.extend_from_slice(digest);
    rest.extend_from_slice(&[0u8; 4]);
    rest.extend_from_slice(&counter.to_be_bytes());
    prefixed_hash(pk_seed, &rest)[0..16].try_into().unwrap()
}

pub fn h_msg_sf(
    r: &[u8; 16],
    pk_seed: &[u8; 16],
    sf_root: &[u8; 16],
    adrs: &[u8; 22],
    message: &[u8],
) -> [u8; 32] {
    let mut inner = Vec::with_capacity(57 + message.len());
    inner.extend_from_slice(r);
    inner.extend_from_slice(pk_seed);
    inner.extend_from_slice(sf_root);
    inner.extend_from_slice(&adrs[0..9]);
    inner.extend_from_slice(message);
    let inner = sha256(&inner);

    let mut outer = Vec::with_capacity(73);
    outer.extend_from_slice(r);
    outer.extend_from_slice(pk_seed);
    outer.extend_from_slice(&adrs[0..9]);
    outer.extend_from_slice(&inner);
    sha256(&outer)
}

pub const SHA256_IV_BYTES: [u8; 32] = [
    0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a,
    0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c, 0x1f, 0x83, 0xd9, 0xab, 0x5b, 0xe0, 0xcd, 0x19,
];

pub fn compress_bytes(h_in: &[u8; 32], block: &[u8; 64]) -> [u8; 32] {
    let h_words =
        std::array::from_fn(|i| u32::from_be_bytes(h_in[4 * i..4 * (i + 1)].try_into().unwrap()));
    let m_words =
        std::array::from_fn(|i| u32::from_be_bytes(block[4 * i..4 * (i + 1)].try_into().unwrap()));
    let out = flock_prover::r1cs_hashes::sha2::sha256_compress(&h_words, &m_words);
    let mut bytes = [0u8; 32];
    for (i, word) in out.iter().enumerate() {
        bytes[4 * i..4 * (i + 1)].copy_from_slice(&word.to_be_bytes());
    }
    bytes
}

mod hex16 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 16], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            bytes.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 16], D::Error> {
        if deserializer.is_human_readable() {
            let value = String::deserialize(deserializer)?;
            let bytes = hex::decode(value).map_err(serde::de::Error::custom)?;
            bytes.try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::custom(format!("expected 16 bytes, got {}", v.len()))
            })
        } else {
            <[u8; 16]>::deserialize(deserializer)
        }
    }
}

pub mod hex_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            bytes.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        if deserializer.is_human_readable() {
            let value = String::deserialize(deserializer)?;
            hex::decode(value).map_err(serde::de::Error::custom)
        } else {
            Vec::<u8>::deserialize(deserializer)
        }
    }
}
