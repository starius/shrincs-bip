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
use rayon::prelude::*;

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
        let total_words = self.slots * BRIDGE_BLOCK_WORDS;
        let mut z = flock_core::scratch::take_f128(total_words);
        let mut a = flock_core::scratch::take_f128(total_words);
        let mut b = flock_core::scratch::take_f128(total_words);
        let padding = ([0u32; 8], [0u32; 16]);
        z.par_chunks_mut(8 * BRIDGE_BLOCK_WORDS)
            .zip(a.par_chunks_mut(8 * BRIDGE_BLOCK_WORDS))
            .zip(b.par_chunks_mut(8 * BRIDGE_BLOCK_WORDS))
            .enumerate()
            .for_each(|(group, ((z_group, a_group), b_group))| {
                zero_f128(z_group);
                zero_f128(a_group);
                zero_f128(b_group);
                for offset in 0..8 {
                    let slot = 8 * group + offset;
                    let compression = compressions.get(slot).unwrap_or(&padding);
                    let start = offset * BRIDGE_BLOCK_WORDS;
                    fill_bridge_block(
                        &mut z_group[start..start + BRIDGE_BLOCK_WORDS],
                        &mut a_group[start..start + BRIDGE_BLOCK_WORDS],
                        &mut b_group[start..start + BRIDGE_BLOCK_WORDS],
                        compression,
                    );
                }
            });
        let z_lincheck = pack_z_lincheck_from_packed(&z, self.r1cs.m, self.r1cs.k_log);
        (z, a, b, z_lincheck)
    }

    pub fn build_z_packed(&self, compressions: &[Compression]) -> Vec<F128> {
        assert!(compressions.len() <= self.slots);
        let mut z = flock_core::scratch::take_f128(self.slots * BRIDGE_BLOCK_WORDS);
        let padding = ([0u32; 8], [0u32; 16]);
        z.par_chunks_mut(8 * BRIDGE_BLOCK_WORDS)
            .enumerate()
            .for_each(|(group, z_group)| {
                zero_f128(z_group);
                let mut a_scratch = [0u64; sha2::K / 64];
                let mut b_scratch = [0u64; sha2::K / 64];
                for offset in 0..8 {
                    let slot = 8 * group + offset;
                    let compression = compressions.get(slot).unwrap_or(&padding);
                    let start = offset * BRIDGE_BLOCK_WORDS;
                    let z_block = f128_as_u64_mut(&mut z_group[start..start + BRIDGE_BLOCK_WORDS]);
                    a_scratch.fill(0);
                    b_scratch.fill(0);
                    sha2::build_block_ab_packed_into(
                        &compression.0,
                        &compression.1,
                        &mut z_block[..sha2::K / 64],
                        &mut a_scratch,
                        &mut b_scratch,
                    );
                    fill_bridge_z_u64(z_block, compression);
                }
            });
        z
    }

    pub fn build_ab_and_lincheck(
        &self,
        compressions: &[Compression],
        z: &[F128],
    ) -> (Vec<F128>, Vec<F128>, Vec<u8>) {
        let a = self.build_a_packed(compressions);
        let b = self.build_b_packed(compressions);
        let z_lincheck = self.build_lincheck(z);
        (a, b, z_lincheck)
    }

    pub fn build_a_packed(&self, compressions: &[Compression]) -> Vec<F128> {
        self.build_constraint_packed(compressions, ConstraintSide::A)
    }

    pub fn build_b_packed(&self, compressions: &[Compression]) -> Vec<F128> {
        self.build_constraint_packed(compressions, ConstraintSide::B)
    }

    pub fn build_lincheck(&self, z: &[F128]) -> Vec<u8> {
        assert_eq!(z.len(), self.slots * BRIDGE_BLOCK_WORDS);
        pack_z_lincheck_from_packed(z, self.r1cs.m, self.r1cs.k_log)
    }

    fn build_constraint_packed(
        &self,
        compressions: &[Compression],
        side: ConstraintSide,
    ) -> Vec<F128> {
        assert!(compressions.len() <= self.slots);
        let mut output = flock_core::scratch::take_f128(self.slots * BRIDGE_BLOCK_WORDS);
        let padding = ([0u32; 8], [0u32; 16]);
        output
            .par_chunks_mut(8 * BRIDGE_BLOCK_WORDS)
            .enumerate()
            .for_each(|(group, output_group)| {
                zero_f128(output_group);
                let mut z_scratch = [0u64; sha2::K / 64];
                let mut other_scratch = [0u64; 2 * BRIDGE_BLOCK_WORDS];
                for offset in 0..8 {
                    let slot = 8 * group + offset;
                    let compression = compressions.get(slot).unwrap_or(&padding);
                    let start = offset * BRIDGE_BLOCK_WORDS;
                    let output_block =
                        f128_as_u64_mut(&mut output_group[start..start + BRIDGE_BLOCK_WORDS]);
                    z_scratch.fill(0);
                    other_scratch.fill(0);
                    match side {
                        ConstraintSide::A => {
                            sha2::build_block_ab_packed_into(
                                &compression.0,
                                &compression.1,
                                &mut z_scratch,
                                &mut output_block[..sha2::K / 64],
                                &mut other_scratch[..sha2::K / 64],
                            );
                            fill_bridge_ab_u64(output_block, &mut other_scratch, compression);
                        }
                        ConstraintSide::B => {
                            sha2::build_block_ab_packed_into(
                                &compression.0,
                                &compression.1,
                                &mut z_scratch,
                                &mut other_scratch[..sha2::K / 64],
                                &mut output_block[..sha2::K / 64],
                            );
                            fill_bridge_ab_u64(&mut other_scratch, output_block, compression);
                        }
                    }
                }
            });
        output
    }
}

#[derive(Clone, Copy)]
enum ConstraintSide {
    A,
    B,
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

fn fill_bridge_block(z: &mut [F128], a: &mut [F128], b: &mut [F128], compression: &Compression) {
    let z = f128_as_u64_mut(z);
    let a = f128_as_u64_mut(a);
    let b = f128_as_u64_mut(b);
    sha2::build_block_ab_packed_into(
        &compression.0,
        &compression.1,
        &mut z[..sha2::K / 64],
        &mut a[..sha2::K / 64],
        &mut b[..sha2::K / 64],
    );
    fill_bridge_z_u64(z, compression);
    fill_bridge_ab_u64(a, b, compression);
}

fn fill_bridge_z_u64(z: &mut [u64], compression: &Compression) {
    for byte in 0..64 {
        let value = word_byte(&compression.1, byte);
        set_bridge_word_u64(z, MESSAGE_BRIDGE_WORD_BASE + byte, value);
    }
    let output = sha2::sha256_compress(&compression.0, &compression.1);
    for byte in 0..32 {
        set_bridge_word_u64(
            z,
            HIN_BRIDGE_WORD_BASE + byte,
            word_byte(&compression.0, byte),
        );
        set_bridge_word_u64(z, HOUT_BRIDGE_WORD_BASE + byte, word_byte(&output, byte));
    }
}

fn fill_bridge_ab_u64(a: &mut [u64], b: &mut [u64], compression: &Compression) {
    for byte in 0..64 {
        set_bridge_word_u64(
            a,
            MESSAGE_BRIDGE_WORD_BASE + byte,
            word_byte(&compression.1, byte),
        );
        set_bridge_word_u64(b, MESSAGE_BRIDGE_WORD_BASE + byte, 0xff);
    }
    let output = sha2::sha256_compress(&compression.0, &compression.1);
    for byte in 0..32 {
        set_bridge_word_u64(
            a,
            HIN_BRIDGE_WORD_BASE + byte,
            word_byte(&compression.0, byte),
        );
        set_bridge_word_u64(b, HIN_BRIDGE_WORD_BASE + byte, 0xff);
        set_bridge_word_u64(a, HOUT_BRIDGE_WORD_BASE + byte, word_byte(&output, byte));
        set_bridge_word_u64(b, HOUT_BRIDGE_WORD_BASE + byte, 0xff);
    }
}

fn set_bridge_word_u64(words: &mut [u64], word: usize, value: u8) {
    words[2 * word] = u64::from(value);
}

fn f128_as_u64_mut(words: &mut [F128]) -> &mut [u64] {
    unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast(), words.len() * 2) }
}

fn zero_f128(words: &mut [F128]) {
    unsafe {
        std::ptr::write_bytes(words.as_mut_ptr(), 0, words.len());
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

    #[test]
    fn separate_constraint_builders_match_combined_builder() {
        let setup = BridgeSetup::new(8);
        let compressions: [Compression; 8] = std::array::from_fn(|slot| {
            let mut state = [0u32; 8];
            let mut block = [0u32; 16];
            for (index, word) in state.iter_mut().enumerate() {
                *word = (slot * 8 + index) as u32;
            }
            for (index, word) in block.iter_mut().enumerate() {
                *word = (slot * 16 + index + 64) as u32;
            }
            (state, block)
        });
        let (_, expected_a, expected_b, _) = setup.build_witness_ab(&compressions);

        assert_eq!(setup.build_a_packed(&compressions), expected_a);
        assert_eq!(setup.build_b_packed(&compressions), expected_b);
    }
}
