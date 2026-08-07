use crate::shrincs::SHA256_IV_BYTES;
use crate::trace::{
    BRIDGE_BLOCK_BITS, BRIDGE_BLOCK_LOG, BRIDGE_USEFUL_BITS, Compression, HIN_BRIDGE_WORD_BASE,
    HOUT_BRIDGE_WORD_BASE, MESSAGE_BRIDGE_WORD_BASE,
};
use flock_core::field::F128;
use flock_core::pcs::ligerito::LigeritoProfile;
use flock_core::pcs::{PcsParams, pack_witness};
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
            merkle_hash: Default::default(),
        };
        Self {
            slots,
            r1cs,
            pcs_params,
        }
    }

    pub fn build_witness(&self, compressions: &[Compression]) -> Vec<F128> {
        assert!(compressions.len() <= self.slots);
        let dummy_h = words8(&SHA256_IV_BYTES);
        let dummy_m = [0u32; 16];
        let dummy = (dummy_h, dummy_m);
        let mut witness = vec![false; self.slots * BRIDGE_BLOCK_BITS];
        for slot in 0..self.slots {
            let compression = compressions.get(slot).unwrap_or(&dummy);
            let base = slot * BRIDGE_BLOCK_BITS;
            let sha_witness = sha2::build_block_witness(&compression.0, &compression.1);
            witness[base..base + sha2::K].copy_from_slice(&sha_witness);
            fill_byte_bridges(&mut witness[base..base + BRIDGE_BLOCK_BITS], compression);
        }
        pack_witness(&witness, self.r1cs.m)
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

fn fill_byte_bridges(witness: &mut [bool], compression: &Compression) {
    for byte in 0..64 {
        let value = word_byte(&compression.1, byte);
        set_bridge_byte(witness, MESSAGE_BRIDGE_WORD_BASE + byte, value);
    }
    let output = sha2::sha256_compress(&compression.0, &compression.1);
    for byte in 0..32 {
        set_bridge_byte(
            witness,
            HIN_BRIDGE_WORD_BASE + byte,
            word_byte(&compression.0, byte),
        );
        set_bridge_byte(
            witness,
            HOUT_BRIDGE_WORD_BASE + byte,
            word_byte(&output, byte),
        );
    }
}

fn set_bridge_byte(witness: &mut [bool], word: usize, value: u8) {
    let base = word * 128;
    for bit in 0..8 {
        witness[base + bit] = ((value >> bit) & 1) != 0;
    }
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

fn words8(bytes: &[u8; 32]) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * (i + 1)].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_r1cs_accepts_a_compression() {
        let setup = BridgeSetup::new(8);
        let compression = (words8(&SHA256_IV_BYTES), [0u32; 16]);
        let witness = setup.build_witness(&[compression; 8]);
        assert!(setup.r1cs.satisfies_packed(&witness));
    }
}
