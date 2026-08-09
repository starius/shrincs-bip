use anyhow::{Context, Result, ensure};
use hmac::{Hmac, Mac};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::shrincs::{
    FXMSS_HEIGHT, HASH_SIZE, SF_FXMSS_TREE, SF_WOTS_C_GRIND, SF_WOTS_C_HASH, SF_WOTS_C_PK,
    ShrincsPublicKey, StatefulSignature, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, f, h, h_grind,
    h_msg_sf, indexes_from_grind, t_sf,
};

const SECRET_KEY_SIZE: usize = 82;
const FXMSS_SHAPE_BALANCED: u8 = 1;
const SF_WOTS_C_PRF: u8 = 21;
const MAX_CACHED_TREE_DEPTH: usize = 24;

#[derive(Clone, Debug)]
pub struct GeneratedStatefulKey {
    pub secret_key: Vec<u8>,
    pub public_key: ShrincsPublicKey,
}

#[derive(Clone, Debug)]
struct StatefulSecretKey {
    sk_seed: [u8; HASH_SIZE],
    sk_prf: [u8; HASH_SIZE],
    pk_seed: [u8; HASH_SIZE],
    sl_root: [u8; HASH_SIZE],
    sf_root: [u8; HASH_SIZE],
    depth: usize,
}

impl StatefulSecretKey {
    fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == SECRET_KEY_SIZE,
            "SHRINCS secret key has length {}, expected {SECRET_KEY_SIZE}",
            bytes.len()
        );
        ensure!(
            bytes[64] == FXMSS_SHAPE_BALANCED,
            "cached signer only supports balanced FXMSS keys"
        );
        let depth = usize::from(bytes[65]);
        ensure!(depth > 0, "balanced FXMSS tree must have positive depth");
        ensure!(
            depth <= MAX_CACHED_TREE_DEPTH,
            "balanced FXMSS depth {depth} exceeds cached signer limit {MAX_CACHED_TREE_DEPTH}"
        );
        Ok(Self {
            sk_seed: bytes[0..16].try_into().unwrap(),
            sk_prf: bytes[16..32].try_into().unwrap(),
            pk_seed: bytes[32..48].try_into().unwrap(),
            sl_root: bytes[48..64].try_into().unwrap(),
            sf_root: bytes[66..82].try_into().unwrap(),
            depth,
        })
    }
}

/// Stateful SHRINCS signer which materializes a balanced FXMSS tree once and
/// reuses its nodes for every authentication path.
pub struct CachedStatefulSigner {
    secret: StatefulSecretKey,
    levels: Vec<Vec<[u8; HASH_SIZE]>>,
}

impl CachedStatefulSigner {
    pub fn new(secret_key: &[u8]) -> Result<Self> {
        let secret = StatefulSecretKey::parse(secret_key)?;
        let levels = build_fxmss_levels(&secret);
        ensure!(
            levels.last().unwrap()[0] == secret.sf_root,
            "cached FXMSS tree does not match secret-key root"
        );
        Ok(Self { secret, levels })
    }

    pub fn depth(&self) -> usize {
        self.secret.depth
    }

    pub fn sign(&self, message: &[u8], leaf_index: u64) -> Result<StatefulSignature> {
        ensure!(
            leaf_index < (1u64 << self.secret.depth),
            "stateful leaf index {leaf_index} is outside depth-{} tree",
            self.secret.depth
        );
        let leaf_height = FXMSS_HEIGHT - self.secret.depth;
        let mut adrs = [0u8; 22];
        adrs[0] = leaf_height as u8;
        adrs[1..9].copy_from_slice(&leaf_index.to_be_bytes());

        let mut bound_message = Vec::with_capacity(HASH_SIZE + message.len());
        bound_message.extend_from_slice(&self.secret.sl_root);
        bound_message.extend_from_slice(message);
        let randomizer = prf_msg_sf(
            &self.secret.sk_prf,
            &self.secret.pk_seed,
            &adrs,
            &bound_message,
        );
        let message_digest = h_msg_sf(
            &randomizer,
            &self.secret.pk_seed,
            &self.secret.sf_root,
            &adrs,
            &bound_message,
        );
        let (counter, indexes) = grind(&self.secret.pk_seed, &mut adrs, &message_digest)
            .context("WOTS+C grinding exhausted the 16-bit counter")?;

        let mut bytes = Vec::with_capacity(
            HASH_SIZE + 8 + 2 + WOTS_C_CHAIN_COUNT * HASH_SIZE + self.secret.depth * HASH_SIZE,
        );
        bytes.extend_from_slice(&randomizer);
        bytes.extend_from_slice(&leaf_index.to_be_bytes());
        bytes.extend_from_slice(&counter.to_be_bytes());
        for (chain, &steps) in indexes.iter().enumerate() {
            adrs[9] = SF_WOTS_C_PRF;
            adrs[10..14].fill(0);
            adrs[14..18].copy_from_slice(&(chain as u32).to_be_bytes());
            adrs[18..22].fill(0);
            let mut node = prf(&self.secret.pk_seed, &self.secret.sk_seed, &adrs);
            node = chain_iter(node, 0, u32::from(steps), &self.secret.pk_seed, &mut adrs);
            bytes.extend_from_slice(&node);
        }
        for level in 0..self.secret.depth {
            let sibling = ((leaf_index >> level) ^ 1) as usize;
            bytes.extend_from_slice(&self.levels[level][sibling]);
        }
        Ok(StatefulSignature { bytes })
    }

    pub fn sign_batch(&self, items: &[(u64, Vec<u8>)]) -> Result<Vec<StatefulSignature>> {
        items
            .par_iter()
            .map(|(leaf_index, message)| self.sign(message, *leaf_index))
            .collect()
    }
}

pub fn keygen_balanced(seed: &[u8; 48], depth: u8) -> Result<GeneratedStatefulKey> {
    let depth = usize::from(depth);
    ensure!(depth > 0, "balanced FXMSS tree must have positive depth");
    ensure!(
        depth <= MAX_CACHED_TREE_DEPTH,
        "balanced FXMSS depth {depth} exceeds cached signer limit {MAX_CACHED_TREE_DEPTH}"
    );
    let sk_seed: [u8; HASH_SIZE] = seed[..16].try_into().unwrap();
    let sk_prf: [u8; HASH_SIZE] = seed[16..32].try_into().unwrap();
    let pk_seed: [u8; HASH_SIZE] = seed[32..48].try_into().unwrap();
    // This generator is intentionally stateful-only. A zero stateless root
    // keeps key generation proportional to the shallow FXMSS tree.
    let sl_root = [0u8; HASH_SIZE];
    let mut secret = StatefulSecretKey {
        sk_seed,
        sk_prf,
        pk_seed,
        sl_root,
        sf_root: [0u8; HASH_SIZE],
        depth,
    };
    let levels = build_fxmss_levels(&secret);
    secret.sf_root = levels.last().unwrap()[0];

    let public_key = ShrincsPublicKey {
        pk_seed,
        sl_root,
        sf_root: secret.sf_root,
    };
    let mut secret_key = Vec::with_capacity(SECRET_KEY_SIZE);
    secret_key.extend_from_slice(&sk_seed);
    secret_key.extend_from_slice(&sk_prf);
    secret_key.extend_from_slice(&pk_seed);
    secret_key.extend_from_slice(&sl_root);
    secret_key.extend_from_slice(&[FXMSS_SHAPE_BALANCED, depth as u8]);
    secret_key.extend_from_slice(&secret.sf_root);
    Ok(GeneratedStatefulKey {
        secret_key,
        public_key,
    })
}

pub fn keygen_balanced_batch(seeds: &[[u8; 48]], depth: u8) -> Result<Vec<GeneratedStatefulKey>> {
    seeds
        .par_iter()
        .map(|seed| keygen_balanced(seed, depth))
        .collect()
}

pub fn sign_independent_batch(items: &[(Vec<u8>, u64, Vec<u8>)]) -> Result<Vec<StatefulSignature>> {
    items
        .par_iter()
        .map(|(secret_key, leaf_index, message)| {
            CachedStatefulSigner::new(secret_key)?.sign(message, *leaf_index)
        })
        .collect()
}

fn build_fxmss_levels(secret: &StatefulSecretKey) -> Vec<Vec<[u8; HASH_SIZE]>> {
    let leaf_count = 1usize << secret.depth;
    let leaf_height = FXMSS_HEIGHT - secret.depth;
    let leaves = (0..leaf_count)
        .into_par_iter()
        .map(|index| wots_public_key(secret, index as u64, leaf_height))
        .collect::<Vec<_>>();

    let mut levels = Vec::with_capacity(secret.depth + 1);
    levels.push(leaves);
    for level in 0..secret.depth {
        let height = leaf_height + level + 1;
        let parents = levels[level]
            .par_chunks_exact(2)
            .enumerate()
            .map(|(index, children)| {
                let mut adrs = [0u8; 22];
                adrs[0] = height as u8;
                adrs[1..9].copy_from_slice(&(index as u64).to_be_bytes());
                adrs[9] = SF_FXMSS_TREE;
                let mut pair = [0u8; HASH_SIZE * 2];
                pair[..HASH_SIZE].copy_from_slice(&children[0]);
                pair[HASH_SIZE..].copy_from_slice(&children[1]);
                h(&secret.pk_seed, &adrs, &pair)
            })
            .collect::<Vec<_>>();
        levels.push(parents);
    }
    levels
}

fn wots_public_key(
    secret: &StatefulSecretKey,
    leaf_index: u64,
    leaf_height: usize,
) -> [u8; HASH_SIZE] {
    let mut adrs = [0u8; 22];
    adrs[0] = leaf_height as u8;
    adrs[1..9].copy_from_slice(&leaf_index.to_be_bytes());
    let mut tips = Vec::with_capacity(WOTS_C_CHAIN_COUNT * HASH_SIZE);
    for chain in 0..WOTS_C_CHAIN_COUNT {
        adrs[9] = SF_WOTS_C_PRF;
        adrs[10..14].fill(0);
        adrs[14..18].copy_from_slice(&(chain as u32).to_be_bytes());
        adrs[18..22].fill(0);
        let node = prf(&secret.pk_seed, &secret.sk_seed, &adrs);
        let tip = chain_iter(
            node,
            0,
            (1 << WOTS_C_CHAIN_BITS) - 1,
            &secret.pk_seed,
            &mut adrs,
        );
        tips.extend_from_slice(&tip);
    }
    adrs[9] = SF_WOTS_C_PK;
    adrs[14..22].fill(0);
    t_sf(&secret.pk_seed, &adrs, &tips)
}

fn chain_iter(
    node: [u8; HASH_SIZE],
    start: u32,
    steps: u32,
    pk_seed: &[u8; HASH_SIZE],
    adrs: &mut [u8; 22],
) -> [u8; HASH_SIZE] {
    chain_iter_with_type(node, start, steps, pk_seed, adrs, SF_WOTS_C_HASH)
}

fn chain_iter_with_type(
    mut node: [u8; HASH_SIZE],
    start: u32,
    steps: u32,
    pk_seed: &[u8; HASH_SIZE],
    adrs: &mut [u8; 22],
    hash_type: u8,
) -> [u8; HASH_SIZE] {
    for hash_index in start..start + steps {
        adrs[9] = hash_type;
        adrs[18..22].copy_from_slice(&hash_index.to_be_bytes());
        node = f(pk_seed, adrs, &node);
    }
    node
}

fn prf(pk_seed: &[u8; HASH_SIZE], sk_seed: &[u8; HASH_SIZE], adrs: &[u8; 22]) -> [u8; HASH_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(pk_seed);
    hasher.update([0u8; 48]);
    hasher.update(adrs);
    hasher.update(sk_seed);
    hasher.finalize()[..HASH_SIZE].try_into().unwrap()
}

fn prf_msg_sf(
    sk_prf: &[u8; HASH_SIZE],
    pk_seed: &[u8; HASH_SIZE],
    adrs: &[u8; 22],
    message: &[u8],
) -> [u8; HASH_SIZE] {
    let mut key = [0xffu8; 64];
    key[..HASH_SIZE].copy_from_slice(sk_prf);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(pk_seed);
    mac.update(&adrs[..9]);
    mac.update(message);
    mac.finalize().into_bytes()[..HASH_SIZE].try_into().unwrap()
}

fn grind(
    pk_seed: &[u8; HASH_SIZE],
    adrs: &mut [u8; 22],
    message_digest: &[u8; 32],
) -> Option<(u16, [u8; WOTS_C_CHAIN_COUNT])> {
    adrs[9] = SF_WOTS_C_GRIND;
    for counter in 0..=u16::MAX {
        let digest = h_grind(pk_seed, adrs, message_digest, counter);
        if let Ok(indexes) = indexes_from_grind(&digest) {
            return Some((counter, indexes));
        }
    }
    None
}
