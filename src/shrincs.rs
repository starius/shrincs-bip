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
pub const WOTS_TW_CHAIN_COUNT: usize = 35;
pub const WOTS_TW_CHAIN_COUNT1: usize = 32;
pub const WOTS_TW_CHAIN_COUNT2: usize = 3;
pub const WOTS_TW_CHAIN_BITS: usize = 4;
pub const SPHX_LAYER_COUNT: usize = 5;
pub const SPHX_XMSS_HEIGHT: usize = 9;
pub const SPHX_FORS_HEIGHT: usize = 13;
pub const SPHX_FORS_COUNT: usize = 10;
pub const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * HASH_SIZE;
pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + HASH_SIZE * SPHX_XMSS_HEIGHT;
pub const FORS_DIGEST_SIZE: usize = (SPHX_FORS_COUNT * SPHX_FORS_HEIGHT).div_ceil(8);
pub const FORS_SIGNATURE_SIZE: usize = HASH_SIZE * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1);
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
pub const STATELESS_SIGNATURE_SIZE: usize =
    HASH_SIZE + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;

pub const SL_WOTS_TW_HASH: u8 = 0;
pub const SL_WOTS_TW_PK: u8 = 1;
pub const SL_XMSS_TREE: u8 = 2;
pub const SL_FORS_TREE: u8 = 3;
pub const SL_FORS_ROOTS: u8 = 4;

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatelessMetadata {
    #[serde(with = "hex32")]
    pub message_digest: [u8; 32],
    pub layer_messages: [[u8; HASH_SIZE]; SPHX_LAYER_COUNT],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureMetadata {
    Stateful(StatefulMetadata),
    Stateless(StatelessMetadata),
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
    #[error("stateless SHRINCS signature length {0} is invalid")]
    StatelessSignatureLength(usize),
    #[error("stateless SHRINCS root mismatch")]
    StatelessRootMismatch,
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

pub fn verify_stateless(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: &StatefulSignature,
) -> Result<StatelessMetadata, ShrincsError> {
    if signature.bytes.len() != STATELESS_SIGNATURE_SIZE {
        return Err(ShrincsError::StatelessSignatureLength(
            signature.bytes.len(),
        ));
    }
    let r: &[u8; HASH_SIZE] = signature.bytes[0..HASH_SIZE].try_into().unwrap();
    let fors_signature = &signature.bytes[HASH_SIZE..HASH_SIZE + FORS_SIGNATURE_SIZE];
    let hypertree_signature = &signature.bytes[HASH_SIZE + FORS_SIGNATURE_SIZE..];

    let mut bound_message = Vec::with_capacity(HASH_SIZE + message.len());
    bound_message.extend_from_slice(&public_key.sf_root);
    bound_message.extend_from_slice(message);
    let contextualized = [&[0u8, 0u8], bound_message.as_slice()].concat();
    let message_digest = h_msg_sl(r, &public_key.pk_seed, &public_key.sl_root, &contextualized);
    let (fors_digest, mut tree_index, mut leaf_index) = stateless_digest_indexes(&message_digest);

    let mut adrs = [0u8; 22];
    adrs[1..9].copy_from_slice(&tree_index.to_be_bytes());
    adrs[10..14].copy_from_slice(&leaf_index.to_be_bytes());
    let mut node =
        fors_pubkey_from_sig(fors_signature, &fors_digest, &public_key.pk_seed, &mut adrs);

    let mut layer_messages = [[0u8; HASH_SIZE]; SPHX_LAYER_COUNT];
    for (layer, layer_signature) in hypertree_signature
        .chunks_exact(SPHX_XMSS_SIGNATURE_SIZE)
        .enumerate()
    {
        layer_messages[layer] = node;
        adrs.fill(0);
        adrs[0] = layer as u8;
        adrs[1..9].copy_from_slice(&tree_index.to_be_bytes());
        node = xmss_pubkey_from_sig(
            leaf_index,
            layer_signature,
            &node,
            &public_key.pk_seed,
            &mut adrs,
        );
        if layer + 1 < SPHX_LAYER_COUNT {
            leaf_index = (tree_index & ((1 << SPHX_XMSS_HEIGHT) - 1)) as u32;
            tree_index >>= SPHX_XMSS_HEIGHT;
        }
    }
    if node != public_key.sl_root {
        return Err(ShrincsError::StatelessRootMismatch);
    }
    Ok(StatelessMetadata {
        message_digest,
        layer_messages,
    })
}

fn h_msg_sl(
    r: &[u8; HASH_SIZE],
    pk_seed: &[u8; HASH_SIZE],
    sl_root: &[u8; HASH_SIZE],
    message: &[u8],
) -> [u8; 32] {
    let inner = sha256(
        &[
            r.as_slice(),
            pk_seed.as_slice(),
            sl_root.as_slice(),
            message,
        ]
        .concat(),
    );
    sha256(
        &[
            r.as_slice(),
            pk_seed.as_slice(),
            inner.as_slice(),
            &[0u8; 4],
        ]
        .concat(),
    )
}

fn stateless_digest_indexes(digest: &[u8; 32]) -> ([u8; FORS_DIGEST_SIZE], u64, u32) {
    let fors_digest = digest[0..FORS_DIGEST_SIZE].try_into().unwrap();
    let tree_bytes: [u8; 8] = [
        0,
        0,
        0,
        digest[FORS_DIGEST_SIZE],
        digest[FORS_DIGEST_SIZE + 1],
        digest[FORS_DIGEST_SIZE + 2],
        digest[FORS_DIGEST_SIZE + 3],
        digest[FORS_DIGEST_SIZE + 4],
    ];
    let tree_index = u64::from_be_bytes(tree_bytes) & ((1u64 << 36) - 1);
    let leaf_offset = FORS_DIGEST_SIZE + 5;
    let leaf_index = u16::from_be_bytes(digest[leaf_offset..leaf_offset + 2].try_into().unwrap())
        as u32
        & ((1 << SPHX_XMSS_HEIGHT) - 1);
    (fors_digest, tree_index, leaf_index)
}

pub fn base_2b<const N: usize>(input: &[u8], bits: usize) -> [u32; N] {
    assert!(input.len() * 8 >= N * bits);
    let mut output = [0u32; N];
    let mut bit_offset = 0usize;
    for value in &mut output {
        let mut parsed = 0u32;
        for _ in 0..bits {
            let byte = input[bit_offset / 8];
            let bit = (byte >> (7 - bit_offset % 8)) & 1;
            parsed = (parsed << 1) | u32::from(bit);
            bit_offset += 1;
        }
        *value = parsed;
    }
    output
}

pub fn wots_tw_message_to_indexes(message: &[u8; HASH_SIZE]) -> [u32; WOTS_TW_CHAIN_COUNT] {
    let message_indexes = base_2b::<WOTS_TW_CHAIN_COUNT1>(message, WOTS_TW_CHAIN_BITS);
    let checksum = (WOTS_TW_CHAIN_COUNT1 * ((1 << WOTS_TW_CHAIN_BITS) - 1)) as u32
        - message_indexes.iter().sum::<u32>();
    let mut indexes = [0u32; WOTS_TW_CHAIN_COUNT];
    indexes[..WOTS_TW_CHAIN_COUNT1].copy_from_slice(&message_indexes);
    for i in 0..WOTS_TW_CHAIN_COUNT2 {
        indexes[WOTS_TW_CHAIN_COUNT - 1 - i] =
            (checksum >> (i * WOTS_TW_CHAIN_BITS)) & ((1 << WOTS_TW_CHAIN_BITS) - 1);
    }
    indexes
}

fn fors_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8; FORS_DIGEST_SIZE],
    pk_seed: &[u8; HASH_SIZE],
    adrs: &mut [u8; 22],
) -> [u8; HASH_SIZE] {
    let indexes = base_2b::<SPHX_FORS_COUNT>(message_digest, SPHX_FORS_HEIGHT);
    let mut offset = 0usize;
    let mut roots = Vec::with_capacity(SPHX_FORS_COUNT * HASH_SIZE);
    for (tree, &index) in indexes.iter().enumerate() {
        let mut tree_index = (tree as u32) * (1 << SPHX_FORS_HEIGHT) + index;
        adrs[9] = SL_FORS_TREE;
        adrs[14..18].fill(0);
        adrs[18..22].copy_from_slice(&tree_index.to_be_bytes());
        let mut node = f(
            pk_seed,
            adrs,
            signature[offset..offset + HASH_SIZE].try_into().unwrap(),
        );
        offset += HASH_SIZE;
        for height in 0..SPHX_FORS_HEIGHT {
            adrs[14..18].copy_from_slice(&((height + 1) as u32).to_be_bytes());
            adrs[18..22].copy_from_slice(&(tree_index >> 1).to_be_bytes());
            let sibling = &signature[offset..offset + HASH_SIZE];
            offset += HASH_SIZE;
            let mut children = [0u8; HASH_SIZE * 2];
            if ((index >> height) & 1) == 1 {
                children[..HASH_SIZE].copy_from_slice(sibling);
                children[HASH_SIZE..].copy_from_slice(&node);
            } else {
                children[..HASH_SIZE].copy_from_slice(&node);
                children[HASH_SIZE..].copy_from_slice(sibling);
            }
            node = h(pk_seed, adrs, &children);
            tree_index >>= 1;
        }
        roots.extend_from_slice(&node);
    }
    adrs[9] = SL_FORS_ROOTS;
    adrs[14..22].fill(0);
    t_multi(pk_seed, adrs, &roots)
}

fn xmss_pubkey_from_sig(
    keypair_index: u32,
    signature: &[u8],
    message: &[u8; HASH_SIZE],
    pk_seed: &[u8; HASH_SIZE],
    adrs: &mut [u8; 22],
) -> [u8; HASH_SIZE] {
    let wots_signature = &signature[..WOTS_TW_CHAINS_SIZE];
    let authentication_path = &signature[WOTS_TW_CHAINS_SIZE..];
    adrs[10..14].copy_from_slice(&keypair_index.to_be_bytes());
    let indexes = wots_tw_message_to_indexes(message);
    let mut tips = Vec::with_capacity(WOTS_TW_CHAINS_SIZE);
    for (chain, &start) in indexes.iter().enumerate() {
        adrs[14..18].copy_from_slice(&(chain as u32).to_be_bytes());
        let mut node: [u8; HASH_SIZE] = wots_signature[chain * HASH_SIZE..(chain + 1) * HASH_SIZE]
            .try_into()
            .unwrap();
        for hash_index in start..((1 << WOTS_TW_CHAIN_BITS) - 1) as u32 {
            adrs[9] = SL_WOTS_TW_HASH;
            adrs[18..22].copy_from_slice(&hash_index.to_be_bytes());
            node = f(pk_seed, adrs, &node);
        }
        tips.extend_from_slice(&node);
    }
    adrs[9] = SL_WOTS_TW_PK;
    adrs[14..22].fill(0);
    let mut node = t_multi(pk_seed, adrs, &tips);

    adrs[9] = SL_XMSS_TREE;
    adrs[10..14].fill(0);
    for height in 0..SPHX_XMSS_HEIGHT {
        adrs[14..18].copy_from_slice(&((height + 1) as u32).to_be_bytes());
        adrs[18..22].copy_from_slice(&(keypair_index >> (height + 1)).to_be_bytes());
        let sibling = &authentication_path[height * HASH_SIZE..(height + 1) * HASH_SIZE];
        let mut children = [0u8; HASH_SIZE * 2];
        if ((keypair_index >> height) & 1) == 1 {
            children[..HASH_SIZE].copy_from_slice(sibling);
            children[HASH_SIZE..].copy_from_slice(&node);
        } else {
            children[..HASH_SIZE].copy_from_slice(&node);
            children[HASH_SIZE..].copy_from_slice(sibling);
        }
        node = h(pk_seed, adrs, &children);
    }
    node
}

fn t_multi(pk_seed: &[u8; HASH_SIZE], adrs: &[u8; 22], nodes: &[u8]) -> [u8; HASH_SIZE] {
    let mut rest = Vec::with_capacity(22 + nodes.len());
    rest.extend_from_slice(adrs);
    rest.extend_from_slice(nodes);
    prefixed_hash(pk_seed, &rest)[0..HASH_SIZE]
        .try_into()
        .unwrap()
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

mod hex32 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            bytes.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        if deserializer.is_human_readable() {
            let value = String::deserialize(deserializer)?;
            let bytes = hex::decode(value).map_err(serde::de::Error::custom)?;
            bytes.try_into().map_err(|value: Vec<u8>| {
                serde::de::Error::custom(format!("expected 32 bytes, got {}", value.len()))
            })
        } else {
            <[u8; 32]>::deserialize(deserializer)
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
