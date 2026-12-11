//! Extended-block Rijndael-192 and Rijndael-256 encryption and round-trace helpers.

use crate::cipher::{
    AES_ROUNDS_192, AES_ROUNDS_256, add_round_key, encrypt_block_portable, expand_key_words,
    load_words, mix_columns, shift_rows, store_words, sub_bytes,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Rijndael-192 block cipher encryption (24-byte key, 24-byte block, 12 rounds).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Rijndael192 {
    round_keys: [[u32; 6]; AES_ROUNDS_192 + 1],
}

impl Rijndael192 {
    /// Block and key size in bytes.
    pub const BLOCK_SIZE: usize = 24;

    /// Number of rounds.
    pub const ROUNDS: usize = AES_ROUNDS_192;

    /// Expands a 24-byte key into 13 round keys (6 words each).
    pub fn new(key: &[u8; 24]) -> Self {
        Self {
            round_keys: expand_key_words::<6, { AES_ROUNDS_192 + 1 }>(key, 6),
        }
    }

    /// Returns the expanded round keys as little-endian 32-bit words.
    #[inline]
    pub const fn round_keys(&self) -> &[[u32; 6]; AES_ROUNDS_192 + 1] {
        &self.round_keys
    }

    /// Encrypts a single 24-byte block.
    pub fn encrypt_block(&self, plaintext: &[u8; 24]) -> [u8; 24] {
        let mut out = [0u8; 24];
        encrypt_block_portable(&self.round_keys, plaintext, &mut out);
        out
    }

    /// Runs Rijndael-192 encryption and records the 24-byte state after `ShiftRows` on every
    /// even round (`round = 2, 4, 6, 8, 10`) into `even_states`.
    pub fn trace_even_shift_rows(&self, plaintext: &[u8; 24], even_states: &mut [u8; 120]) {
        trace_even_shift_rows_impl(&self.round_keys, plaintext, even_states);
    }
}

/// Rijndael-256 block cipher encryption (32-byte key, 32-byte block, 14 rounds).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Rijndael256 {
    round_keys: [[u32; 8]; AES_ROUNDS_256 + 1],
}

impl Rijndael256 {
    /// Block and key size in bytes.
    pub const BLOCK_SIZE: usize = 32;

    /// Number of rounds.
    pub const ROUNDS: usize = AES_ROUNDS_256;

    /// Expands a 32-byte key into 15 round keys (8 words each).
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            round_keys: expand_key_words::<8, { AES_ROUNDS_256 + 1 }>(key, 8),
        }
    }

    /// Returns the expanded round keys as little-endian 32-bit words.
    #[inline]
    pub const fn round_keys(&self) -> &[[u32; 8]; AES_ROUNDS_256 + 1] {
        &self.round_keys
    }

    /// Encrypts a single 32-byte block.
    pub fn encrypt_block(&self, plaintext: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        encrypt_block_portable(&self.round_keys, plaintext, &mut out);
        out
    }

    /// Runs Rijndael-256 encryption and records the 32-byte state after `ShiftRows` on every
    /// even round (`round = 2, 4, 6, 8, 10, 12`) into `even_states`.
    pub fn trace_even_shift_rows(&self, plaintext: &[u8; 32], even_states: &mut [u8; 192]) {
        trace_even_shift_rows_impl(&self.round_keys, plaintext, even_states);
    }
}

pub(crate) fn trace_even_shift_rows_impl<const BW: usize, const RK: usize>(
    round_keys: &[[u32; BW]; RK],
    plaintext: &[u8],
    even_states: &mut [u8],
) {
    let block_bytes = BW * 4;
    let last_even = RK - 3;
    let mut state = load_words::<BW>(plaintext);
    add_round_key(&mut state, &round_keys[0]);
    let mut pos = 0usize;
    for (round, rk) in round_keys.iter().enumerate().take(last_even + 1).skip(1) {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        if round % 2 == 0 {
            store_words(&mut even_states[pos..pos + block_bytes], &state);
            pos += block_bytes;
            if round == last_even {
                break;
            }
        }
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
    }
    debug_assert_eq!(pos, even_states.len());
    state.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Aes128, Aes192, Aes256};

    #[test]
    fn rijndael_192_and_256_known_answers_and_traces() {
        // Rijndael-256/256 all-zero test vector (Daemen & Rijmen).
        let r256 = Rijndael256::new(&[0u8; 32]);
        let ct256 = r256.encrypt_block(&[0u8; 32]);
        assert_eq!(
            ct256,
            [
                0xc6, 0x22, 0x7e, 0x77, 0x40, 0xb7, 0xe5, 0x3b, 0x5c, 0xb7, 0x78, 0x65, 0x27, 0x8e,
                0xab, 0x07, 0x26, 0xf6, 0x23, 0x66, 0xd9, 0xaa, 0xba, 0xd9, 0x08, 0x93, 0x61, 0x23,
                0xa1, 0xfc, 0x8a, 0xf3,
            ]
        );

        // Rijndael-192/192 and Rijndael-256/256 vectors from FAEST v3.0 EM KATs
        // (OWF_EM(key, pt) = Rijndael(key, pt) ^ pt).
        let r192 = Rijndael192::new(&[
            0xf1, 0x79, 0x59, 0xde, 0x6a, 0x99, 0xbb, 0xdc, 0x75, 0xb2, 0x04, 0x63, 0x6f, 0x1d,
            0xd2, 0x5f, 0x27, 0x0d, 0x32, 0x94, 0xa2, 0xa4, 0x5d, 0x1d,
        ]);
        let pt192 = [
            0xcc, 0x86, 0xc5, 0xfe, 0x76, 0xb4, 0x1e, 0x56, 0xb3, 0xaa, 0x64, 0x55, 0x42, 0x6c,
            0x8f, 0x62, 0xc4, 0x7b, 0xd8, 0x5c, 0x3a, 0x96, 0xaf, 0xa1,
        ];
        let ct192 = r192.encrypt_block(&pt192);
        assert_eq!(
            ct192,
            [
                0x05, 0xea, 0xd7, 0x22, 0x2d, 0xe3, 0x70, 0x57, 0x18, 0xe0, 0x27, 0x46, 0x11, 0x36,
                0xc7, 0x58, 0x44, 0xfe, 0xf7, 0x4c, 0x6c, 0xde, 0xf3, 0x47
            ]
        );

        let r256_kat = Rijndael256::new(&[
            0xf7, 0x33, 0xd0, 0xca, 0x3c, 0xc2, 0xb5, 0xd0, 0x7f, 0x64, 0xa4, 0x6b, 0xbd, 0x02,
            0x67, 0x2c, 0xed, 0x19, 0xfb, 0x73, 0x5b, 0xf0, 0x46, 0xaf, 0x23, 0x6e, 0x38, 0x79,
            0x85, 0x13, 0x79, 0xd3,
        ]);
        let pt256_kat = [
            0xba, 0x1b, 0x19, 0x49, 0xcb, 0x0f, 0x46, 0xe3, 0x55, 0xf7, 0xc6, 0xa4, 0x2f, 0x54,
            0xf7, 0x00, 0x60, 0xc0, 0xca, 0xd1, 0xbc, 0x89, 0x20, 0x89, 0xb4, 0x85, 0xde, 0xbc,
            0xa7, 0xfe, 0x73, 0xa4,
        ];
        assert_eq!(
            r256_kat.encrypt_block(&pt256_kat),
            [
                0x70, 0x98, 0x3e, 0x3f, 0x1b, 0x22, 0x2d, 0xa0, 0xcd, 0xab, 0xf1, 0x5a, 0x68, 0xcb,
                0x9e, 0xb8, 0x10, 0x0c, 0xe9, 0x44, 0x2f, 0x14, 0xf3, 0x78, 0x7d, 0x2f, 0x60, 0x37,
                0x25, 0xd2, 0xe4, 0x09
            ]
        );

        // Verify trace_even_shift_rows matches continuing encryption from the last recorded state.
        let check_trace = |rks: &[[u32; 4]], pt: &[u8; 16], trace: &[u8], expected_ct: [u8; 16]| {
            let last_even_offset = trace.len() - 16;
            let mut st = load_words::<4>(&trace[last_even_offset..]);
            mix_columns(&mut st);
            add_round_key(&mut st, &rks[rks.len() - 3]);
            sub_bytes(&mut st);
            shift_rows(&mut st);
            mix_columns(&mut st);
            add_round_key(&mut st, &rks[rks.len() - 2]);
            sub_bytes(&mut st);
            shift_rows(&mut st);
            add_round_key(&mut st, &rks[rks.len() - 1]);
            let mut got = [0u8; 16];
            store_words(&mut got, &st);
            assert_eq!(got, expected_ct, "trace tail mismatch for pt={pt:?}");
        };

        let pt16 = [0x32u8; 16];
        let a128 = Aes128::new(&[0x11u8; 16]);
        let mut t128 = [0u8; 64];
        a128.trace_even_shift_rows(&pt16, &mut t128);
        check_trace(a128.round_keys(), &pt16, &t128, a128.encrypt_block(&pt16));

        let a192 = Aes192::new(&[0x22u8; 24]);
        let mut t192 = [0u8; 80];
        a192.trace_even_shift_rows(&pt16, &mut t192);
        check_trace(a192.round_keys(), &pt16, &t192, a192.encrypt_block(&pt16));

        let a256 = Aes256::new(&[0x33u8; 32]);
        let mut t256 = [0u8; 96];
        a256.trace_even_shift_rows(&pt16, &mut t256);
        check_trace(a256.round_keys(), &pt16, &t256, a256.encrypt_block(&pt16));

        // Same continuation check for Rijndael-192 and Rijndael-256.
        let mut tr192 = [0u8; 120];
        r192.trace_even_shift_rows(&pt192, &mut tr192);
        let mut st6 = load_words::<6>(&tr192[96..120]);
        mix_columns(&mut st6);
        add_round_key(&mut st6, &r192.round_keys()[10]);
        sub_bytes(&mut st6);
        shift_rows(&mut st6);
        mix_columns(&mut st6);
        add_round_key(&mut st6, &r192.round_keys()[11]);
        sub_bytes(&mut st6);
        shift_rows(&mut st6);
        add_round_key(&mut st6, &r192.round_keys()[12]);
        let mut got192 = [0u8; 24];
        store_words(&mut got192, &st6);
        assert_eq!(got192, ct192);

        let mut tr256 = [0u8; 192];
        r256.trace_even_shift_rows(&[0u8; 32], &mut tr256);
        let mut st8 = load_words::<8>(&tr256[160..192]);
        mix_columns(&mut st8);
        add_round_key(&mut st8, &r256.round_keys()[12]);
        sub_bytes(&mut st8);
        shift_rows(&mut st8);
        mix_columns(&mut st8);
        add_round_key(&mut st8, &r256.round_keys()[13]);
        sub_bytes(&mut st8);
        shift_rows(&mut st8);
        add_round_key(&mut st8, &r256.round_keys()[14]);
        let mut got256 = [0u8; 32];
        store_words(&mut got256, &st8);
        assert_eq!(got256, ct256);
    }
}
