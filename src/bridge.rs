#[cfg(test)]
use crate::shrincs::SHA256_IV_BYTES;
use crate::trace::{
    BRIDGE_BLOCK_BITS, BRIDGE_BLOCK_LOG, BRIDGE_BLOCK_WORDS, BRIDGE_USEFUL_BITS, Compression,
    HIN_BRIDGE_WORD_BASE, HOUT_BRIDGE_WORD_BASE, MESSAGE_BRIDGE_WORD_BASE,
};
use flock_core::field::F128;
use flock_core::lincheck::pack_z_lincheck_from_packed;
use flock_core::pcs::PcsParams;
use flock_core::pcs::ligerito::LigeritoProfile;
use flock_core::r1cs::{BlockR1cs, SparseBinaryMatrix, WitnessLayout};
use flock_prover::r1cs_hashes::sha2;

#[derive(Debug)]
pub struct BridgeSetup {
    pub slots: usize,
    pub r1cs: BlockR1cs,
    pub pcs_params: PcsParams,
}

impl BridgeSetup {
    pub fn new(compression_count: usize) -> Self {
        Self::with_profile(compression_count, LigeritoProfile::Fast)
    }

    pub fn with_profile(compression_count: usize, profile: LigeritoProfile) -> Self {
        assert!(compression_count > 0);
        let slots = compression_count.max(8).next_power_of_two();
        let n_log = slots.trailing_zeros() as usize;
        let r1cs = build_bridge_r1cs(n_log);
        let pcs_params = PcsParams {
            m: r1cs.m,
            log_inv_rate: profile.log_inv_rate(),
            log_batch_size: 6,
            profile,
            num_lanes: None,
            merkle_hash: Default::default(),
        };
        Self {
            slots,
            r1cs,
            pcs_params,
        }
    }

    pub fn build_witness_ab(
        &self,
        compressions: &[Compression],
    ) -> (Vec<F128>, Vec<F128>, Vec<F128>, Vec<u8>) {
        assert!(compressions.len() <= self.slots);
        let n_blocks_log = self.slots.trailing_zeros() as usize;
        let (base_z, base_a, base_b, _) =
            sha2::generate_witness_with_ab_packed_and_lincheck(compressions, n_blocks_log);
        let words_per_base_block = sha2::K / 128;
        let mut z = vec![F128::ZERO; self.slots * BRIDGE_BLOCK_WORDS];
        let mut a = vec![F128::ZERO; z.len()];
        let mut b = vec![F128::ZERO; z.len()];
        let padding = ([0u32; 8], [0u32; 16]);
        for slot in 0..self.slots {
            let base_start = slot * words_per_base_block;
            let bridge_start = slot * BRIDGE_BLOCK_WORDS;
            z[bridge_start..bridge_start + words_per_base_block]
                .copy_from_slice(&base_z[base_start..base_start + words_per_base_block]);
            a[bridge_start..bridge_start + words_per_base_block]
                .copy_from_slice(&base_a[base_start..base_start + words_per_base_block]);
            b[bridge_start..bridge_start + words_per_base_block]
                .copy_from_slice(&base_b[base_start..base_start + words_per_base_block]);
            fill_byte_bridges_packed(
                &mut z[bridge_start..bridge_start + BRIDGE_BLOCK_WORDS],
                &mut a[bridge_start..bridge_start + BRIDGE_BLOCK_WORDS],
                &mut b[bridge_start..bridge_start + BRIDGE_BLOCK_WORDS],
                compressions.get(slot).unwrap_or(&padding),
            );
        }
        let z_lincheck = pack_z_lincheck_from_packed(&z, self.r1cs.m, self.r1cs.k_log);
        (z, a, b, z_lincheck)
    }
}

pub fn build_bridge_r1cs(n_blocks_log: usize) -> BlockR1cs {
    let base = sha2::build_block_r1cs(n_blocks_log);
    let mut a_rows = vec![Vec::new(); BRIDGE_BLOCK_BITS];
    let mut b_rows = vec![Vec::new(); BRIDGE_BLOCK_BITS];
    a_rows[..sha2::K].clone_from_slice(&base.a_0.rows);
    b_rows[..sha2::K].clone_from_slice(&base.b_0.rows);

    for byte in 0..64 {
        add_byte_bridge(
            &mut a_rows,
            &mut b_rows,
            MESSAGE_BRIDGE_WORD_BASE,
            byte,
            sha_message_bit,
        );
    }
    for byte in 0..32 {
        add_byte_bridge(
            &mut a_rows,
            &mut b_rows,
            HIN_BRIDGE_WORD_BASE,
            byte,
            sha_hin_bit,
        );
        add_byte_bridge(
            &mut a_rows,
            &mut b_rows,
            HOUT_BRIDGE_WORD_BASE,
            byte,
            sha_hout_bit,
        );
    }

    let identity = SparseBinaryMatrix {
        num_rows: BRIDGE_BLOCK_BITS,
        num_cols: BRIDGE_BLOCK_BITS,
        rows: (0..BRIDGE_BLOCK_BITS).map(|i| vec![i]).collect(),
    };
    BlockR1cs {
        m: BRIDGE_BLOCK_LOG + n_blocks_log,
        k_log: BRIDGE_BLOCK_LOG,
        k_skip: sha2::K_SKIP,
        useful_bits: BRIDGE_USEFUL_BITS,
        a_0: SparseBinaryMatrix {
            num_rows: BRIDGE_BLOCK_BITS,
            num_cols: BRIDGE_BLOCK_BITS,
            rows: a_rows,
        },
        b_0: SparseBinaryMatrix {
            num_rows: BRIDGE_BLOCK_BITS,
            num_cols: BRIDGE_BLOCK_BITS,
            rows: b_rows,
        },
        c_0: identity,
        layout: WitnessLayout::RowMajor,
        const_pin: Some(sha2::Z_CONST_POS),
        digest_cache: std::sync::OnceLock::new(),
        csc_cache: std::sync::OnceLock::new(),
    }
}

fn add_byte_bridge(
    a_rows: &mut [Vec<usize>],
    b_rows: &mut [Vec<usize>],
    bridge_word_base: usize,
    byte: usize,
    source: fn(usize, usize) -> usize,
) {
    let row_base = (bridge_word_base + byte) * 128;
    for bit in 0..8 {
        a_rows[row_base + bit] = vec![source(byte, bit)];
        b_rows[row_base + bit] = vec![sha2::Z_CONST_POS];
    }
    // The remaining 120 bits have empty A/B rows, so C = I forces them to zero.
}

fn fill_byte_bridges_packed(
    z: &mut [F128],
    a: &mut [F128],
    b: &mut [F128],
    compression: &Compression,
) {
    for byte in 0..64 {
        let value = word_byte(&compression.1, byte);
        set_bridge_byte_packed(z, a, b, MESSAGE_BRIDGE_WORD_BASE + byte, value);
    }
    let output = sha2::sha256_compress(&compression.0, &compression.1);
    for byte in 0..32 {
        set_bridge_byte_packed(
            z,
            a,
            b,
            HIN_BRIDGE_WORD_BASE + byte,
            word_byte(&compression.0, byte),
        );
        set_bridge_byte_packed(
            z,
            a,
            b,
            HOUT_BRIDGE_WORD_BASE + byte,
            word_byte(&output, byte),
        );
    }
}

fn set_bridge_byte_packed(z: &mut [F128], a: &mut [F128], b: &mut [F128], word: usize, value: u8) {
    let value = F128 {
        lo: u64::from(value),
        hi: 0,
    };
    z[word] = value;
    a[word] = value;
    b[word] = F128 { lo: 0xff, hi: 0 };
}

fn sha_message_bit(byte: usize, bit: usize) -> usize {
    sha2::m_bit(byte / 4, (3 - byte % 4) * 8 + bit)
}

fn sha_hin_bit(byte: usize, bit: usize) -> usize {
    sha2::h_bit(byte / 4, (3 - byte % 4) * 8 + bit)
}

fn sha_hout_bit(byte: usize, bit: usize) -> usize {
    sha2::h_out_bit(byte / 4, (3 - byte % 4) * 8 + bit)
}

fn word_byte<const N: usize>(words: &[u32; N], byte: usize) -> u8 {
    words[byte / 4].to_be_bytes()[byte % 4]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_r1cs_accepts_a_compression() {
        let setup = BridgeSetup::new(8);
        let compression = (
            std::array::from_fn(|i| {
                u32::from_be_bytes(SHA256_IV_BYTES[4 * i..4 * (i + 1)].try_into().unwrap())
            }),
            [0u32; 16],
        );
        let (witness, a, b, _) = setup.build_witness_ab(&[compression; 8]);
        assert!(setup.r1cs.satisfies_packed(&witness));
        assert_eq!(setup.r1cs.apply_a_packed(&witness), a);
        assert_eq!(setup.r1cs.apply_b_packed(&witness), b);
    }
}
