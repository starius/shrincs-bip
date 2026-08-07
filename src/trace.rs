use crate::shrincs::{
    FXMSS_HEIGHT, HASH_SIZE, SF_FXMSS_TREE, SF_WOTS_C_GRIND, SF_WOTS_C_HASH, SF_WOTS_C_PK,
    SHA256_IV_BYTES, ShrincsError, ShrincsPublicKey, StatefulMetadata, StatefulSignature,
    WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, compress_bytes, indexes_from_grind, sha256,
    shared_midstate, verify_stateful,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub type Compression = ([u32; 8], [u32; 16]);

pub const BRIDGE_BLOCK_LOG: usize = 16;
pub const BRIDGE_BLOCK_BITS: usize = 1 << BRIDGE_BLOCK_LOG;
pub const BRIDGE_BLOCK_WORDS: usize = BRIDGE_BLOCK_BITS / 128;
pub const MESSAGE_BRIDGE_WORD_BASE: usize = 256;
pub const HIN_BRIDGE_WORD_BASE: usize = MESSAGE_BRIDGE_WORD_BASE + 64;
pub const HOUT_BRIDGE_WORD_BASE: usize = HIN_BRIDGE_WORD_BASE + 32;
pub const BRIDGE_USEFUL_BITS: usize = (HOUT_BRIDGE_WORD_BASE + 32) * 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeRegion {
    Message,
    HashInput,
    HashOutput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePosition {
    pub compression: u32,
    pub region: BridgeRegion,
    pub byte: u8,
}

impl BridgePosition {
    pub fn word_index(self) -> usize {
        let inner = match self.region {
            BridgeRegion::Message => MESSAGE_BRIDGE_WORD_BASE + usize::from(self.byte),
            BridgeRegion::HashInput => HIN_BRIDGE_WORD_BASE + usize::from(self.byte),
            BridgeRegion::HashOutput => HOUT_BRIDGE_WORD_BASE + usize::from(self.byte),
        };
        self.compression as usize * BRIDGE_BLOCK_WORDS + inner
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WiringConstraint {
    Equal(BridgePosition, BridgePosition),
    Constant(BridgePosition, u8),
}

#[derive(Clone, Debug)]
pub struct TraceResult {
    pub compressions: Vec<Compression>,
    pub constraints: Vec<WiringConstraint>,
    pub metadata: StatefulMetadata,
}

#[derive(Clone, Debug)]
struct SymbolicByte {
    value: u8,
    origin: Origin,
}

#[derive(Clone, Debug)]
enum Origin {
    Constant(u8),
    Private(u32),
    Digest(BridgePosition),
}

struct TraceBuilder {
    compressions: Vec<Compression>,
    constraints: Vec<WiringConstraint>,
    private_origins: HashMap<u32, BridgePosition>,
    next_private: u32,
}

impl TraceBuilder {
    fn new() -> Self {
        Self {
            compressions: Vec::new(),
            constraints: Vec::new(),
            private_origins: HashMap::new(),
            next_private: 0,
        }
    }

    fn constants(&self, bytes: &[u8]) -> Vec<SymbolicByte> {
        bytes
            .iter()
            .copied()
            .map(|value| SymbolicByte {
                value,
                origin: Origin::Constant(value),
            })
            .collect()
    }

    fn private(&mut self, bytes: &[u8]) -> Vec<SymbolicByte> {
        bytes
            .iter()
            .copied()
            .map(|value| {
                let id = self.next_private;
                self.next_private += 1;
                SymbolicByte {
                    value,
                    origin: Origin::Private(id),
                }
            })
            .collect()
    }

    fn add_origin_constraint(&mut self, at: BridgePosition, origin: &Origin) {
        match *origin {
            Origin::Constant(value) => self.constraints.push(WiringConstraint::Constant(at, value)),
            Origin::Private(id) => {
                if let Some(first) = self.private_origins.get(&id).copied() {
                    self.constraints.push(WiringConstraint::Equal(first, at));
                } else {
                    self.private_origins.insert(id, at);
                }
            }
            Origin::Digest(source) => self.constraints.push(WiringConstraint::Equal(source, at)),
        }
    }

    fn record_compression(
        &mut self,
        h_in: &[SymbolicByte],
        message: &[SymbolicByte],
    ) -> Vec<SymbolicByte> {
        assert_eq!(h_in.len(), 32);
        assert_eq!(message.len(), 64);
        let compression = self.compressions.len() as u32;
        for (byte, symbolic) in h_in.iter().enumerate() {
            self.add_origin_constraint(
                BridgePosition {
                    compression,
                    region: BridgeRegion::HashInput,
                    byte: byte as u8,
                },
                &symbolic.origin,
            );
        }
        for (byte, symbolic) in message.iter().enumerate() {
            self.add_origin_constraint(
                BridgePosition {
                    compression,
                    region: BridgeRegion::Message,
                    byte: byte as u8,
                },
                &symbolic.origin,
            );
        }

        let h_bytes: [u8; 32] = h_in
            .iter()
            .map(|b| b.value)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let block: [u8; 64] = message
            .iter()
            .map(|b| b.value)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let output = compress_bytes(&h_bytes, &block);
        self.compressions
            .push((bytes_to_words8(&h_bytes), bytes_to_words16(&block)));
        output
            .iter()
            .copied()
            .enumerate()
            .map(|(byte, value)| SymbolicByte {
                value,
                origin: Origin::Digest(BridgePosition {
                    compression,
                    region: BridgeRegion::HashOutput,
                    byte: byte as u8,
                }),
            })
            .collect()
    }

    fn hash(&mut self, message: Vec<SymbolicByte>) -> Vec<SymbolicByte> {
        self.hash_from_state(self.constants(&SHA256_IV_BYTES), message, 0)
    }

    fn hash_from_state(
        &mut self,
        mut state: Vec<SymbolicByte>,
        mut tail: Vec<SymbolicByte>,
        prefix_len: usize,
    ) -> Vec<SymbolicByte> {
        let total_len = prefix_len + tail.len();
        tail.push(SymbolicByte {
            value: 0x80,
            origin: Origin::Constant(0x80),
        });
        while (prefix_len + tail.len()) % 64 != 56 {
            tail.push(SymbolicByte {
                value: 0,
                origin: Origin::Constant(0),
            });
        }
        for byte in ((total_len as u64) * 8).to_be_bytes() {
            tail.push(SymbolicByte {
                value: byte,
                origin: Origin::Constant(byte),
            });
        }
        assert_eq!((prefix_len + tail.len()) % 64, 0);
        for block in tail.chunks_exact(64) {
            state = self.record_compression(&state, block);
        }
        state
    }

    fn bind_output(&mut self, output: &[SymbolicByte], expected: &[u8]) {
        assert_eq!(output.len(), expected.len());
        for (symbolic, &value) in output.iter().zip(expected) {
            let Origin::Digest(position) = symbolic.origin else {
                panic!("hash output must have a digest origin");
            };
            self.constraints
                .push(WiringConstraint::Constant(position, value));
        }
    }

    fn bind_symbols(&mut self, output: &[SymbolicByte], expected: &[SymbolicByte]) {
        assert_eq!(output.len(), expected.len());
        for (symbolic, expected) in output.iter().zip(expected) {
            let Origin::Digest(position) = symbolic.origin else {
                panic!("hash output must have a digest origin");
            };
            self.add_origin_constraint(position, &expected.origin);
        }
    }
}

pub fn build_stateful_trace(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatefulMetadata>,
) -> Result<TraceResult, ShrincsError> {
    build_stateful_trace_inner(public_key, message, signature, expected_metadata, None)
}

pub fn build_stateful_committed_trace(
    public_key: &ShrincsPublicKey,
    internal_key: &[u8; 32],
    tap_tweak: &[u8; 32],
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatefulMetadata>,
) -> Result<TraceResult, ShrincsError> {
    build_stateful_trace_inner(
        public_key,
        message,
        signature,
        expected_metadata,
        Some((internal_key, tap_tweak)),
    )
}

fn build_stateful_trace_inner(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatefulMetadata>,
    committed_taproot: Option<(&[u8; 32], &[u8; 32])>,
) -> Result<TraceResult, ShrincsError> {
    let (metadata, signature_bytes) = if let Some(signature) = signature {
        let metadata = verify_stateful(public_key, message, signature)?;
        if let Some(expected) = expected_metadata {
            if &metadata != expected {
                return Err(ShrincsError::InvalidGrinding);
            }
        }
        (metadata, signature.bytes.clone())
    } else {
        let metadata = expected_metadata
            .cloned()
            .ok_or(ShrincsError::SignatureLength(0))?;
        let size = 16
            + 8
            + 2
            + WOTS_C_CHAIN_COUNT * HASH_SIZE
            + usize::from(metadata.leaf_depth) * HASH_SIZE;
        let mut synthetic = vec![0u8; size];
        synthetic[16..24].copy_from_slice(&metadata.leaf_index.to_be_bytes());
        synthetic[24..26].copy_from_slice(&metadata.counter.to_be_bytes());
        (metadata, synthetic)
    };

    let signature = StatefulSignature {
        bytes: signature_bytes,
    };
    let parsed = signature.parse()?;
    if parsed.leaf_index != metadata.leaf_index
        || parsed.counter != metadata.counter
        || parsed.leaf_depth != usize::from(metadata.leaf_depth)
    {
        return Err(ShrincsError::SignatureLength(signature.bytes.len()));
    }
    let indexes = indexes_from_grind(&metadata.grind_digest)?;
    let leaf_height = FXMSS_HEIGHT - parsed.leaf_depth;

    let mut builder = TraceBuilder::new();
    let committed_key = committed_taproot.is_some();
    let pk_seed = if committed_key {
        builder.private(&public_key.pk_seed)
    } else {
        builder.constants(&public_key.pk_seed)
    };
    let sl_root = if committed_key {
        builder.private(&public_key.sl_root)
    } else {
        builder.constants(&public_key.sl_root)
    };
    let sf_root = if committed_key {
        builder.private(&public_key.sf_root)
    } else {
        builder.constants(&public_key.sf_root)
    };
    let prefix_state = if committed_key {
        let mut block = pk_seed.clone();
        block.extend(builder.constants(&[0u8; 48]));
        let iv = builder.constants(&SHA256_IV_BYTES);
        builder.record_compression(&iv, &block)
    } else {
        builder.constants(&shared_midstate(&public_key.pk_seed))
    };

    if let Some((internal_key, tap_tweak)) = committed_taproot {
        let mut leaf = builder.constants(&[0]);
        leaf.extend(pk_seed.clone());
        leaf.extend(sl_root.clone());
        leaf.extend(sf_root.clone());
        let leaf_state = builder.constants(&tagged_hash_midstate("Flockroot/PQLeaf"));
        let leaf_hash = builder.hash_from_state(leaf_state, leaf, 64);

        let mut tweak_message = builder.constants(internal_key);
        tweak_message.extend(leaf_hash);
        let tweak_state = builder.constants(&tagged_hash_midstate("TapTweak"));
        let tweak_hash = builder.hash_from_state(tweak_state, tweak_message, 64);
        builder.bind_output(&tweak_hash, tap_tweak);
    }

    let r = builder.private(parsed.r);
    let mut adrs = [0u8; 22];
    adrs[0] = leaf_height as u8;
    adrs[1..9].copy_from_slice(&parsed.leaf_index.to_be_bytes());

    let mut inner_message = Vec::new();
    inner_message.extend(r.clone());
    inner_message.extend(pk_seed.clone());
    inner_message.extend(sf_root.clone());
    inner_message.extend(builder.constants(&adrs[0..9]));
    inner_message.extend(sl_root);
    inner_message.extend(builder.constants(message));
    let inner_digest = builder.hash(inner_message);

    let mut outer_message = Vec::new();
    outer_message.extend(r);
    outer_message.extend(pk_seed.clone());
    outer_message.extend(builder.constants(&adrs[0..9]));
    outer_message.extend(inner_digest);
    let message_digest = builder.hash(outer_message);

    adrs[9] = SF_WOTS_C_GRIND;
    let mut grind_rest = Vec::new();
    grind_rest.extend(builder.constants(&adrs[0..10]));
    grind_rest.extend(message_digest.clone());
    grind_rest.extend(builder.constants(&[0u8; 4]));
    grind_rest.extend(builder.constants(&parsed.counter.to_be_bytes()));
    let grind_digest = builder.hash_from_state(prefix_state.clone(), grind_rest, 64);
    builder.bind_output(&grind_digest[0..16], &metadata.grind_digest);

    let mut tips = Vec::with_capacity(WOTS_C_CHAIN_COUNT * HASH_SIZE);
    for (i, &start) in indexes.iter().enumerate() {
        let mut node = builder.private(&parsed.wots_signature[i * HASH_SIZE..(i + 1) * HASH_SIZE]);
        for j in start..((1 << WOTS_C_CHAIN_BITS) - 1) {
            adrs[9] = SF_WOTS_C_HASH;
            adrs[10..14].fill(0);
            adrs[14..18].copy_from_slice(&(i as u32).to_be_bytes());
            adrs[18..22].copy_from_slice(&(j as u32).to_be_bytes());
            let mut rest = builder.constants(&adrs);
            rest.extend(node);
            node = builder.hash_from_state(prefix_state.clone(), rest, 64)[0..16].to_vec();
        }
        tips.extend(node);
    }

    adrs[9] = SF_WOTS_C_PK;
    adrs[14..22].fill(0);
    let mut rest = builder.constants(&adrs);
    rest.extend(tips);
    let mut node = builder.hash_from_state(prefix_state.clone(), rest, 64)[0..16].to_vec();

    adrs[9] = SF_FXMSS_TREE;
    adrs[10..22].fill(0);
    for k in 0..parsed.leaf_depth {
        adrs[0] = adrs[0].wrapping_add(1);
        adrs[1..9].copy_from_slice(&(parsed.leaf_index >> (k + 1)).to_be_bytes());
        let sibling =
            builder.private(&parsed.authentication_path[k * HASH_SIZE..(k + 1) * HASH_SIZE]);
        let mut children = Vec::with_capacity(32);
        if ((parsed.leaf_index >> k) & 1) == 1 {
            children.extend(sibling);
            children.extend(node);
        } else {
            children.extend(node);
            children.extend(sibling);
        }
        let mut rest = builder.constants(&adrs);
        rest.extend(children);
        node = builder.hash_from_state(prefix_state.clone(), rest, 64)[0..16].to_vec();
    }
    if committed_key {
        builder.bind_symbols(&node, &sf_root);
    } else {
        builder.bind_output(&node, &public_key.sf_root);
    }

    Ok(TraceResult {
        compressions: builder.compressions,
        constraints: builder.constraints,
        metadata,
    })
}

fn tagged_hash_midstate(tag: &str) -> [u8; 32] {
    let tag_hash = sha256(tag.as_bytes());
    let mut block = [0u8; 64];
    block[0..32].copy_from_slice(&tag_hash);
    block[32..64].copy_from_slice(&tag_hash);
    compress_bytes(&SHA256_IV_BYTES, &block)
}

fn bytes_to_words8(bytes: &[u8; 32]) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * (i + 1)].try_into().unwrap()))
}

fn bytes_to_words16(bytes: &[u8; 64]) -> [u32; 16] {
    std::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * (i + 1)].try_into().unwrap()))
}
