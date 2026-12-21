//! Constant-time bitsliced AES-128/192/256 (FIPS 197) and Rijndael round primitives.

use crate::simd::{self, ExpandKeyOp, TraceOp};
use commonware_simd::dispatch;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// AES block size in bytes (128 bits).
pub const BLOCK_SIZE: usize = 16;

/// Number of rounds for AES-128.
pub const AES_ROUNDS_128: usize = 10;

/// Number of rounds for AES-192.
pub const AES_ROUNDS_192: usize = 12;

/// Number of rounds for AES-256.
pub const AES_ROUNDS_256: usize = 14;

/// AES/Rijndael round constants in GF(2^8).
pub const RCON: [u8; 30] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f,
    0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91,
];

/// The Boyar-Peralta (2010) S-box evaluates 32 bytes in parallel with XOR, AND and NOT. It uses no
/// data-dependent branches or table lookups.
///
/// Each word holds one bit from every byte. Input and output both run from the high bit in `b[0]`
/// to the low bit in `b[7]`.
#[inline(always)]
const fn sbox_bitsliced_u32(b: [u32; 8]) -> [u32; 8] {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = b;

    // Apply the linear map that feeds the inversion circuit.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Invert in GF(2^8).
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Apply the final linear map and the affine constant 0x63.
    let tc1 = z15 ^ z16;
    let tc2 = z10 ^ tc1;
    let tc3 = z9 ^ tc2;
    let tc4 = z0 ^ z2;
    let tc5 = z1 ^ z0;
    let tc6 = z3 ^ z4;
    let tc7 = z12 ^ tc4;
    let tc8 = z7 ^ tc6;
    let tc9 = z8 ^ tc7;
    let tc10 = tc8 ^ tc9;
    let tc11 = tc6 ^ tc5;
    let tc12 = z3 ^ z5;
    let tc13 = z13 ^ tc1;
    let tc14 = tc4 ^ tc12;
    let s3 = tc3 ^ tc11;
    let tc16 = z6 ^ tc8;
    let tc17 = z14 ^ tc10;
    let tc18 = tc13 ^ tc14;
    let s7 = !(z12 ^ tc18);
    let tc20 = z15 ^ tc16;
    let tc21 = tc2 ^ z11;
    let s0 = tc3 ^ tc16;
    let s6 = !(tc10 ^ tc18);
    let s4 = tc14 ^ s3;
    let s1 = !(s3 ^ tc16);
    let tc26 = tc17 ^ tc20;
    let s2 = !(tc26 ^ z17);
    let s5 = tc21 ^ tc17;

    [s0, s1, s2, s3, s4, s5, s6, s7]
}

/// Applies the AES S-box to all 4 bytes of a little-endian word in parallel in constant time.
#[inline(always)]
pub(crate) const fn sub_word(word: u32) -> u32 {
    let mut words = [word];
    sub_bytes(&mut words);
    words[0]
}

/// Applies the AES S-box to all `4 * BW` bytes of a state (`BW <= 8`) in parallel in constant time.
#[inline(always)]
pub(crate) const fn sub_bytes<const BW: usize>(state: &mut [u32; BW]) {
    let mut planes = [0u32; 8];
    let mut w = 0usize;
    while w < BW {
        let word = state[w];
        let base = w * 4;
        let mut bit = 0usize;
        while bit < 8 {
            let shift = 7 - bit;
            let nib = ((word >> shift) & 1)
                | (((word >> (8 + shift)) & 1) << 1)
                | (((word >> (16 + shift)) & 1) << 2)
                | (((word >> (24 + shift)) & 1) << 3);
            planes[bit] |= nib << base;
            bit += 1;
        }
        w += 1;
    }
    let out = sbox_bitsliced_u32(planes);
    let mut w = 0usize;
    while w < BW {
        let base = w * 4;
        let mut word = 0u32;
        let mut bit = 0usize;
        while bit < 8 {
            let shift = 7 - bit;
            let nib = (out[bit] >> base) & 0x0f;
            word |= ((nib & 1) << shift)
                | (((nib >> 1) & 1) << (8 + shift))
                | (((nib >> 2) & 1) << (16 + shift))
                | (((nib >> 3) & 1) << (24 + shift));
            bit += 1;
        }
        state[w] = word;
        w += 1;
    }
}

#[inline(always)]
pub(crate) const fn gf256_mul_x(v: u8) -> u8 {
    let mask = 0u8.wrapping_sub(v >> 7);
    (v << 1) ^ (mask & 0x1b)
}

pub(crate) fn expand_key_words<const BW: usize, const RK: usize>(
    key: &[u8],
    key_words: usize,
) -> [[u32; BW]; RK] {
    let mut round_keys = [[0u32; BW]; RK];
    for k in 0..key_words {
        round_keys[k / BW][k % BW] = u32::from_le_bytes(key[4 * k..4 * k + 4].try_into().unwrap());
    }
    for k in key_words..(BW * RK) {
        let mut tmp = round_keys[(k - 1) / BW][(k - 1) % BW];
        if k % key_words == 0 {
            tmp = sub_word(tmp.rotate_right(8));
            tmp ^= u32::from(RCON[(k / key_words) - 1]);
        } else if key_words > 6 && (k % key_words) == 4 {
            tmp = sub_word(tmp);
        }
        let m = k - key_words;
        round_keys[k / BW][k % BW] = round_keys[m / BW][m % BW] ^ tmp;
    }
    round_keys
}

#[inline(always)]
pub(crate) fn shift_rows<const BW: usize>(state: &mut [u32; BW]) {
    for row in 1..4 {
        let shift = if BW == 8 && row > 1 { row + 1 } else { row };
        let mask = 0xffu32 << (8 * row);
        let mut saved = [0u32; 4];
        for col in 0..shift {
            saved[col] = state[col] & mask;
        }
        for col in 0..(BW - shift) {
            state[col] = (state[col] & !mask) | (state[col + shift] & mask);
        }
        for col in 0..shift {
            state[BW - shift + col] = (state[BW - shift + col] & !mask) | saved[col];
        }
    }
}

#[inline(always)]
pub(crate) fn mix_columns<const BW: usize>(state: &mut [u32; BW]) {
    for word in state.iter_mut() {
        let [a, b, c, d] = word.to_le_bytes();
        let sum = a ^ b ^ c ^ d;
        *word = u32::from_le_bytes([
            a ^ sum ^ gf256_mul_x(a ^ b),
            b ^ sum ^ gf256_mul_x(b ^ c),
            c ^ sum ^ gf256_mul_x(c ^ d),
            d ^ sum ^ gf256_mul_x(d ^ a),
        ]);
    }
}

#[inline(always)]
pub(crate) fn add_round_key<const BW: usize>(state: &mut [u32; BW], rk: &[u32; BW]) {
    for c in 0..BW {
        state[c] ^= rk[c];
    }
}

#[inline(always)]
pub(crate) fn load_words<const BW: usize>(src: &[u8]) -> [u32; BW] {
    core::array::from_fn(|i| u32::from_le_bytes(src[4 * i..4 * i + 4].try_into().unwrap()))
}

#[inline(always)]
pub(crate) fn store_words<const BW: usize>(dst: &mut [u8], state: &[u32; BW]) {
    for (i, word) in state.iter().enumerate() {
        dst[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
}

#[inline(always)]
pub(crate) fn encrypt_block_portable<const BW: usize, const RK: usize>(
    round_keys: &[[u32; BW]; RK],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) {
    encrypt_with_trace(round_keys, plaintext, ciphertext, &mut []);
}

/// An empty trace skips recording intermediate states.
#[inline(always)]
pub(crate) fn encrypt_with_trace<const BW: usize, const RK: usize>(
    round_keys: &[[u32; BW]; RK],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    even_states: &mut [u8],
) {
    // For each even round before the last, FAEST needs the state just before MixColumns.
    let mut state = load_words::<BW>(plaintext);
    add_round_key(&mut state, &round_keys[0]);
    for (i, rk) in round_keys[1..RK - 1].iter().enumerate() {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        if !even_states.is_empty() && i % 2 == 1 {
            store_words(&mut even_states[i / 2 * BW * 4..], &state);
        }
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
    }

    // The final round omits MixColumns.
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[RK - 1]);
    store_words(ciphertext, &state);
    state.zeroize();
}

macro_rules! define_aes {
    ($name:ident, $doc:expr, $key_bytes:literal, $rounds:expr, $trace_bytes:literal) => {
        #[doc = $doc]
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name {
            round_keys: [[u32; 4]; $rounds + 1],
        }

        impl $name {
            /// Key size in bytes.
            pub const KEY_SIZE: usize = $key_bytes;

            /// Number of AES rounds.
            pub const ROUNDS: usize = $rounds;

            /// Expands a key into its round-key schedule.
            pub fn new(key: &[u8; $key_bytes]) -> Self {
                Self {
                    round_keys: dispatch(ExpandKeyOp(key)),
                }
            }

            /// Returns the expanded round keys as little-endian 32-bit words.
            #[inline]
            pub const fn round_keys(&self) -> &[[u32; 4]; $rounds + 1] {
                &self.round_keys
            }

            /// Encrypts a single 16-byte block.
            pub fn encrypt_block(&self, block: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
                let mut out = [*block];
                self.encrypt_blocks(&mut out);
                out[0]
            }

            /// Encrypts a slice of 16-byte blocks in place (ECB mode).
            pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                simd::encrypt_blocks_ecb(&self.round_keys, blocks);
            }

            /// Returns the ciphertext and records the state after `ShiftRows` in
            /// rounds 2, 4, ..., `ROUNDS - 2` in `even_states`.
            pub fn trace_even_shift_rows(
                &self,
                plaintext: &[u8; BLOCK_SIZE],
                even_states: &mut [u8; $trace_bytes],
            ) -> [u8; BLOCK_SIZE] {
                dispatch(TraceOp {
                    round_keys: &self.round_keys,
                    plaintext,
                    even_states,
                })
            }
        }
    };
}

define_aes!(
    Aes128,
    "AES-128 block cipher encryption (FIPS 197, 16-byte key, 10 rounds).",
    16,
    AES_ROUNDS_128,
    64
);

define_aes!(
    Aes192,
    "AES-192 block cipher encryption (FIPS 197, 24-byte key, 12 rounds).",
    24,
    AES_ROUNDS_192,
    80
);

define_aes!(
    Aes256,
    "AES-256 block cipher encryption (FIPS 197, 32-byte key, 14 rounds).",
    32,
    AES_ROUNDS_256,
    96
);

#[cfg(test)]
mod tests {
    use super::*;

    fn ref_gf256_mul(mut lhs: u8, mut rhs: u8) -> u8 {
        let mut acc = 0u8;
        for _ in 0..8 {
            if rhs & 1 != 0 {
                acc ^= lhs;
            }
            lhs = gf256_mul_x(lhs);
            rhs >>= 1;
        }
        acc
    }

    fn ref_sbox(x: u8) -> u8 {
        // Raise x to the power 254 in GF(256) to invert nonzero inputs and leave zero fixed.
        let a2 = ref_gf256_mul(x, x);
        let a3 = ref_gf256_mul(a2, x);
        let a6 = ref_gf256_mul(a3, a3);
        let a12 = ref_gf256_mul(a6, a6);
        let a15 = ref_gf256_mul(a12, a3);
        let a30 = ref_gf256_mul(a15, a15);
        let a60 = ref_gf256_mul(a30, a30);
        let a120 = ref_gf256_mul(a60, a60);
        let a240 = ref_gf256_mul(a120, a120);
        let a252 = ref_gf256_mul(a240, a12);
        let t = ref_gf256_mul(a252, a2);

        // Apply the AES affine map to the inverse.
        t ^ t.rotate_left(1) ^ t.rotate_left(2) ^ t.rotate_left(3) ^ t.rotate_left(4) ^ 0x63
    }

    /// The bitsliced S-box must match field inversion and the AES affine map on every byte.
    #[test]
    fn bitsliced_sbox_matches_algebraic_for_all_256_bytes() {
        // Pack consecutive bytes so each word tests four distinct S-box inputs.
        for base in (0..256usize).step_by(4) {
            let word = u32::from_le_bytes([
                base as u8,
                (base + 1) as u8,
                (base + 2) as u8,
                (base + 3) as u8,
            ]);
            let expected = u32::from_le_bytes([
                ref_sbox(base as u8),
                ref_sbox((base + 1) as u8),
                ref_sbox((base + 2) as u8),
                ref_sbox((base + 3) as u8),
            ]);
            assert_eq!(sub_word(word), expected);
        }

        // Check the state layout for blocks of 16, 24 and 32 bytes.
        let mut s4 = [0x0302_0100, 0x0706_0504, 0x0b0a_0908, 0x0f0e_0d0c];
        let mut s6 = [
            0x1312_1110,
            0x1716_1514,
            0x1b1a_1918,
            0x1f1e_1d1c,
            0x2322_2120,
            0x2726_2524,
        ];
        let mut s8 = [
            0x8382_8180,
            0x8786_8584,
            0x8b8a_8988,
            0x8f8e_8d8c,
            0xf3f2_f1f0,
            0xf7f6_f5f4,
            0xfbfa_f9f8,
            0xfffe_fdfc,
        ];
        let ref_word = |w: u32| u32::from_le_bytes(w.to_le_bytes().map(ref_sbox));
        let e4 = s4.map(ref_word);
        let e6 = s6.map(ref_word);
        let e8 = s8.map(ref_word);
        sub_bytes(&mut s4);
        sub_bytes(&mut s6);
        sub_bytes(&mut s8);
        assert_eq!(s4, e4);
        assert_eq!(s6, e6);
        assert_eq!(s8, e8);
    }
}
