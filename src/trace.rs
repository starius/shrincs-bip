use crate::shrincs::{
    FORS_DIGEST_SIZE, FORS_SIGNATURE_SIZE, FXMSS_HEIGHT, HASH_SIZE, HYPERTREE_SIGNATURE_SIZE,
    SF_FXMSS_TREE, SF_WOTS_C_GRIND, SF_WOTS_C_HASH, SF_WOTS_C_PK, SHA256_IV_BYTES, SL_FORS_ROOTS,
    SL_FORS_TREE, SL_WOTS_TW_HASH, SL_WOTS_TW_PK, SL_XMSS_TREE, SPHX_FORS_COUNT, SPHX_FORS_HEIGHT,
    SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT, SPHX_XMSS_SIGNATURE_SIZE, STATELESS_SIGNATURE_SIZE,
    ShrincsError, ShrincsPublicKey, SignatureMetadata, StatefulMetadata, StatefulSignature,
    StatelessMetadata, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, WOTS_TW_CHAIN_BITS,
    WOTS_TW_CHAINS_SIZE, base_2b, compress_bytes, indexes_from_grind, sha256, shared_midstate,
    verify_stateful, verify_stateless, wots_tw_message_to_indexes,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WiringConstraint {
    position: u32,
    source: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WiringConstraintKind {
    Equal(BridgePosition, BridgePosition),
    Constant(BridgePosition, u8),
}

impl WiringConstraint {
    const CONSTANT_REGION: u32 = 3;

    pub fn equal(source: BridgePosition, destination: BridgePosition) -> Self {
        Self {
            position: pack_position(destination),
            source: pack_position(source),
        }
    }

    pub fn constant(position: BridgePosition, value: u8) -> Self {
        Self {
            position: pack_position(position),
            source: (Self::CONSTANT_REGION << 6) | (u32::from(value) << 8),
        }
    }

    pub fn kind(self) -> WiringConstraintKind {
        if (self.source >> 6) & 3 == Self::CONSTANT_REGION {
            WiringConstraintKind::Constant(
                unpack_position(self.position),
                ((self.source >> 8) & 0xff) as u8,
            )
        } else {
            WiringConstraintKind::Equal(
                unpack_position(self.source),
                unpack_position(self.position),
            )
        }
    }
}

fn pack_position(position: BridgePosition) -> u32 {
    assert!(
        position.compression < 1 << 24,
        "compression index does not fit"
    );
    assert!(position.byte < 64, "bridge byte does not fit");
    let region = match position.region {
        BridgeRegion::Message => 0,
        BridgeRegion::HashInput => 1,
        BridgeRegion::HashOutput => 2,
    };
    (position.compression << 8) | (region << 6) | u32::from(position.byte)
}

fn unpack_position(position: u32) -> BridgePosition {
    let region = match (position >> 6) & 3 {
        0 => BridgeRegion::Message,
        1 => BridgeRegion::HashInput,
        2 => BridgeRegion::HashOutput,
        _ => unreachable!("invalid packed bridge region"),
    };
    BridgePosition {
        compression: position >> 8,
        region,
        byte: (position & 63) as u8,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceResult {
    pub compressions: Vec<Compression>,
    pub constraints: Vec<WiringConstraint>,
    pub metadata: SignatureMetadata,
    pub tap_tweak_positions: Option<[BridgePosition; 32]>,
}

#[derive(Clone, Copy)]
pub struct CommittedTaprootOpening<'a> {
    pub internal_key: &'a [u8; 32],
    pub tap_tweak: &'a [u8; 32],
    pub tap_path: &'a [[u8; 32]],
    pub tap_path_order: &'a [u8],
    pub bind_tap_tweak: bool,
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
            Origin::Constant(value) => self.constraints.push(WiringConstraint::constant(at, value)),
            Origin::Private(id) => {
                if let Some(first) = self.private_origins.get(&id).copied() {
                    self.constraints.push(WiringConstraint::equal(first, at));
                } else {
                    self.private_origins.insert(id, at);
                }
            }
            Origin::Digest(source) => self.constraints.push(WiringConstraint::equal(source, at)),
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
                .push(WiringConstraint::constant(position, value));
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
    opening: CommittedTaprootOpening<'_>,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatefulMetadata>,
) -> Result<TraceResult, ShrincsError> {
    build_stateful_trace_inner(
        public_key,
        message,
        signature,
        expected_metadata,
        Some(opening),
    )
}

fn build_stateful_trace_inner(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatefulMetadata>,
    committed_taproot: Option<CommittedTaprootOpening<'_>>,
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

    let tap_tweak_positions = committed_taproot
        .map(|opening| bind_committed_taproot(&mut builder, &pk_seed, &sl_root, &sf_root, opening));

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
    grind_rest.extend(builder.private(&parsed.counter.to_be_bytes()));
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
        metadata: SignatureMetadata::Stateful(metadata),
        tap_tweak_positions,
    })
}

pub fn build_stateless_trace(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatelessMetadata>,
) -> Result<TraceResult, ShrincsError> {
    build_stateless_trace_inner(public_key, message, signature, expected_metadata, None)
}

pub fn build_stateless_committed_trace(
    public_key: &ShrincsPublicKey,
    opening: CommittedTaprootOpening<'_>,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatelessMetadata>,
) -> Result<TraceResult, ShrincsError> {
    build_stateless_trace_inner(
        public_key,
        message,
        signature,
        expected_metadata,
        Some(opening),
    )
}

fn build_stateless_trace_inner(
    public_key: &ShrincsPublicKey,
    message: &[u8],
    signature: Option<&StatefulSignature>,
    expected_metadata: Option<&StatelessMetadata>,
    committed_taproot: Option<CommittedTaprootOpening<'_>>,
) -> Result<TraceResult, ShrincsError> {
    let (metadata, signature_bytes) = if let Some(signature) = signature {
        let metadata = verify_stateless(public_key, message, signature)?;
        if let Some(expected) = expected_metadata {
            if &metadata != expected {
                return Err(ShrincsError::InvalidGrinding);
            }
        }
        (metadata, signature.bytes.clone())
    } else {
        (
            expected_metadata
                .cloned()
                .ok_or(ShrincsError::StatelessSignatureLength(0))?,
            vec![0u8; STATELESS_SIGNATURE_SIZE],
        )
    };

    debug_assert_eq!(signature_bytes.len(), STATELESS_SIGNATURE_SIZE);
    let fors_signature = &signature_bytes[HASH_SIZE..HASH_SIZE + FORS_SIGNATURE_SIZE];
    let hypertree_signature = &signature_bytes[HASH_SIZE + FORS_SIGNATURE_SIZE
        ..HASH_SIZE + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE];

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

    let tap_tweak_positions = committed_taproot
        .map(|opening| bind_committed_taproot(&mut builder, &pk_seed, &sl_root, &sf_root, opening));

    let r = builder.private(&signature_bytes[..HASH_SIZE]);
    let mut inner_message = r.clone();
    inner_message.extend(pk_seed.clone());
    inner_message.extend(sl_root.clone());
    inner_message.extend(builder.constants(&[0u8, 0u8]));
    inner_message.extend(sf_root);
    inner_message.extend(builder.constants(message));
    let inner_digest = builder.hash(inner_message);

    let mut outer_message = r;
    outer_message.extend(pk_seed.clone());
    outer_message.extend(inner_digest);
    outer_message.extend(builder.constants(&[0u8; 4]));
    let message_digest = builder.hash(outer_message);
    builder.bind_output(&message_digest, &metadata.message_digest);

    let fors_indexes = base_2b::<SPHX_FORS_COUNT>(
        &metadata.message_digest[..FORS_DIGEST_SIZE],
        SPHX_FORS_HEIGHT,
    );
    let mut tree_index_bytes = [0u8; 8];
    tree_index_bytes[3..]
        .copy_from_slice(&metadata.message_digest[FORS_DIGEST_SIZE..FORS_DIGEST_SIZE + 5]);
    let mut tree_index = u64::from_be_bytes(tree_index_bytes) & ((1u64 << 36) - 1);
    let leaf_offset = FORS_DIGEST_SIZE + 5;
    let mut leaf_index = u16::from_be_bytes(
        metadata.message_digest[leaf_offset..leaf_offset + 2]
            .try_into()
            .unwrap(),
    ) as u32
        & ((1 << SPHX_XMSS_HEIGHT) - 1);

    let mut adrs = [0u8; 22];
    adrs[1..9].copy_from_slice(&tree_index.to_be_bytes());
    adrs[10..14].copy_from_slice(&leaf_index.to_be_bytes());
    let mut offset = 0usize;
    let mut roots = Vec::with_capacity(SPHX_FORS_COUNT * HASH_SIZE);
    for (tree, &index) in fors_indexes.iter().enumerate() {
        let mut node_index = (tree as u32) * (1 << SPHX_FORS_HEIGHT) + index;
        adrs[9] = SL_FORS_TREE;
        adrs[14..18].fill(0);
        adrs[18..22].copy_from_slice(&node_index.to_be_bytes());
        let mut rest = builder.constants(&adrs);
        rest.extend(builder.private(&fors_signature[offset..offset + HASH_SIZE]));
        offset += HASH_SIZE;
        let mut node =
            builder.hash_from_state(prefix_state.clone(), rest, 64)[..HASH_SIZE].to_vec();
        for height in 0..SPHX_FORS_HEIGHT {
            adrs[14..18].copy_from_slice(&((height + 1) as u32).to_be_bytes());
            adrs[18..22].copy_from_slice(&(node_index >> 1).to_be_bytes());
            let sibling = builder.private(&fors_signature[offset..offset + HASH_SIZE]);
            offset += HASH_SIZE;
            let mut children = Vec::with_capacity(HASH_SIZE * 2);
            if ((index >> height) & 1) == 1 {
                children.extend(sibling);
                children.extend(node);
            } else {
                children.extend(node);
                children.extend(sibling);
            }
            let mut rest = builder.constants(&adrs);
            rest.extend(children);
            node = builder.hash_from_state(prefix_state.clone(), rest, 64)[..HASH_SIZE].to_vec();
            node_index >>= 1;
        }
        roots.extend(node);
    }
    debug_assert_eq!(offset, FORS_SIGNATURE_SIZE);
    adrs[9] = SL_FORS_ROOTS;
    adrs[14..22].fill(0);
    let mut rest = builder.constants(&adrs);
    rest.extend(roots);
    let mut signed_message =
        builder.hash_from_state(prefix_state.clone(), rest, 64)[..HASH_SIZE].to_vec();
    builder.bind_output(&signed_message, &metadata.layer_messages[0]);

    for layer in 0..SPHX_LAYER_COUNT {
        let layer_signature = &hypertree_signature
            [layer * SPHX_XMSS_SIGNATURE_SIZE..(layer + 1) * SPHX_XMSS_SIGNATURE_SIZE];
        let wots_signature = &layer_signature[..WOTS_TW_CHAINS_SIZE];
        let authentication_path = &layer_signature[WOTS_TW_CHAINS_SIZE..];
        let indexes = wots_tw_message_to_indexes(&metadata.layer_messages[layer]);

        adrs.fill(0);
        adrs[0] = layer as u8;
        adrs[1..9].copy_from_slice(&tree_index.to_be_bytes());
        adrs[10..14].copy_from_slice(&leaf_index.to_be_bytes());
        let mut tips = Vec::with_capacity(WOTS_TW_CHAINS_SIZE);
        for (chain, &start) in indexes.iter().enumerate() {
            adrs[14..18].copy_from_slice(&(chain as u32).to_be_bytes());
            let mut node =
                builder.private(&wots_signature[chain * HASH_SIZE..(chain + 1) * HASH_SIZE]);
            for hash_index in start..((1 << WOTS_TW_CHAIN_BITS) - 1) as u32 {
                adrs[9] = SL_WOTS_TW_HASH;
                adrs[18..22].copy_from_slice(&hash_index.to_be_bytes());
                let mut rest = builder.constants(&adrs);
                rest.extend(node);
                node =
                    builder.hash_from_state(prefix_state.clone(), rest, 64)[..HASH_SIZE].to_vec();
            }
            tips.extend(node);
        }
        adrs[9] = SL_WOTS_TW_PK;
        adrs[14..22].fill(0);
        let mut rest = builder.constants(&adrs);
        rest.extend(tips);
        let mut node =
            builder.hash_from_state(prefix_state.clone(), rest, 64)[..HASH_SIZE].to_vec();

        adrs[9] = SL_XMSS_TREE;
        adrs[10..14].fill(0);
        for height in 0..SPHX_XMSS_HEIGHT {
            adrs[14..18].copy_from_slice(&((height + 1) as u32).to_be_bytes());
            adrs[18..22].copy_from_slice(&(leaf_index >> (height + 1)).to_be_bytes());
            let sibling =
                builder.private(&authentication_path[height * HASH_SIZE..(height + 1) * HASH_SIZE]);
            let mut children = Vec::with_capacity(HASH_SIZE * 2);
            if ((leaf_index >> height) & 1) == 1 {
                children.extend(sibling);
                children.extend(node);
            } else {
                children.extend(node);
                children.extend(sibling);
            }
            let mut rest = builder.constants(&adrs);
            rest.extend(children);
            node = builder.hash_from_state(prefix_state.clone(), rest, 64)[..HASH_SIZE].to_vec();
        }
        signed_message = node;
        if layer + 1 < SPHX_LAYER_COUNT {
            builder.bind_output(&signed_message, &metadata.layer_messages[layer + 1]);
            leaf_index = (tree_index & ((1 << SPHX_XMSS_HEIGHT) - 1)) as u32;
            tree_index >>= SPHX_XMSS_HEIGHT;
        }
    }
    if committed_key {
        builder.bind_symbols(&signed_message, &sl_root);
    } else {
        builder.bind_output(&signed_message, &public_key.sl_root);
    }

    Ok(TraceResult {
        compressions: builder.compressions,
        constraints: builder.constraints,
        metadata: SignatureMetadata::Stateless(metadata),
        tap_tweak_positions,
    })
}

fn tagged_hash_midstate(tag: &str) -> [u8; 32] {
    let tag_hash = sha256(tag.as_bytes());
    let mut block = [0u8; 64];
    block[0..32].copy_from_slice(&tag_hash);
    block[32..64].copy_from_slice(&tag_hash);
    compress_bytes(&SHA256_IV_BYTES, &block)
}

fn bind_committed_taproot(
    builder: &mut TraceBuilder,
    pk_seed: &[SymbolicByte],
    sl_root: &[SymbolicByte],
    sf_root: &[SymbolicByte],
    opening: CommittedTaprootOpening<'_>,
) -> [BridgePosition; 32] {
    assert_eq!(opening.tap_path.len(), opening.tap_path_order.len());
    assert!(opening.tap_path_order.iter().all(|order| *order <= 1));
    let internal_key = builder.constants(opening.internal_key);

    let mut pq_leaf = builder.constants(&[0]);
    pq_leaf.extend_from_slice(pk_seed);
    pq_leaf.extend_from_slice(sl_root);
    pq_leaf.extend_from_slice(sf_root);
    let leaf_state = builder.constants(&tagged_hash_midstate("Flockroot/PQLeaf"));
    let mut tree_root = builder.hash_from_state(leaf_state, pq_leaf, 64);

    let branch_state = builder.constants(&tagged_hash_midstate("TapBranch"));
    for (sibling, order) in opening.tap_path.iter().zip(opening.tap_path_order) {
        let sibling = builder.private(sibling);
        let mut children = Vec::with_capacity(64);
        if *order == 0 {
            children.extend(tree_root);
            children.extend(sibling);
        } else {
            children.extend(sibling);
            children.extend(tree_root);
        }
        tree_root = builder.hash_from_state(branch_state.clone(), children, 64);
    }

    let mut tweak_message = internal_key.clone();
    tweak_message.extend(tree_root);
    let tweak_state = builder.constants(&tagged_hash_midstate("TapTweak"));
    let tweak_hash = builder.hash_from_state(tweak_state, tweak_message, 64);
    let positions = std::array::from_fn(|index| {
        let Origin::Digest(position) = tweak_hash[index].origin else {
            unreachable!("TapTweak output has a digest origin")
        };
        position
    });
    if opening.bind_tap_tweak {
        builder.bind_output(&tweak_hash, opening.tap_tweak);
    }
    positions
}

fn bytes_to_words8(bytes: &[u8; 32]) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * (i + 1)].try_into().unwrap()))
}

fn bytes_to_words16(bytes: &[u8; 64]) -> [u32; 16] {
    std::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * (i + 1)].try_into().unwrap()))
}

#[cfg(test)]
mod wiring_constraint_tests {
    use super::*;

    #[test]
    fn packed_constraints_roundtrip() {
        assert_eq!(std::mem::size_of::<WiringConstraint>(), 8);
        let source = BridgePosition {
            compression: (1 << 24) - 1,
            region: BridgeRegion::Message,
            byte: 63,
        };
        let destination = BridgePosition {
            compression: 123,
            region: BridgeRegion::HashOutput,
            byte: 31,
        };
        assert_eq!(
            WiringConstraint::equal(source, destination).kind(),
            WiringConstraintKind::Equal(source, destination)
        );
        assert_eq!(
            WiringConstraint::constant(destination, 0xff).kind(),
            WiringConstraintKind::Constant(destination, 0xff)
        );
    }
}
