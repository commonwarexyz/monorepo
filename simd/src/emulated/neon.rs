//! Emulation of the AArch64 NEON instruction profile.

use crate::Neon;

/// Emulated NEON execution token with 16 byte, eight u16, four u32, and two u64 lanes.
///
/// Executes the NEON operation path without requiring native hardware features.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmulatedNeon;

super::common::impl_common!(EmulatedNeon, 16, 8, 4, 2, neon);
super::common::impl_clmul!(EmulatedNeon);

impl Neon for EmulatedNeon {
    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn xor_rotated_u64<const N: u32>(self, a: u64, b: u64) -> u64 {
        assert!(N < 64);
        a ^ b.rotate_right(N)
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn andnot_rotated_u64<const N: u32>(self, a: u64, b: u64) -> u64 {
        assert!(N < 64);
        a & !b.rotate_right(N)
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_ext(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        [a[1], b[0]]
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_h(self, abcd: Self::U32x4, efgh: Self::U32x4, wk: Self::U32x4) -> Self::U32x4 {
        let state = rounds(abcd, efgh, wk);
        [state[0], state[1], state[2], state[3]]
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_h2(self, efgh: Self::U32x4, abcd: Self::U32x4, wk: Self::U32x4) -> Self::U32x4 {
        let state = rounds(abcd, efgh, wk);
        [state[4], state[5], state[6], state[7]]
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_su0(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        let next = [a[1], a[2], a[3], b[0]];
        core::array::from_fn(|i| a[i].wrapping_add(sigma0(next[i])))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_su1(self, a: Self::U32x4, b: Self::U32x4, c: Self::U32x4) -> Self::U32x4 {
        let mut result = [0u32; 4];
        let next = [b[1], b[2], b[3], c[0]];
        for i in 0..4 {
            let previous = if i < 2 { c[i + 2] } else { result[i - 2] };
            result[i] = a[i].wrapping_add(next[i]).wrapping_add(sigma1(previous));
        }
        result
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_table(self, table: Self::U8) -> Self::U8Table {
        table
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_clmul_lo(self, a: Self::U8, b: Self::U8) -> Self::U16 {
        core::array::from_fn(|i| {
            let mut product = 0;
            for bit in 0..8 {
                if b[i] & (1 << bit) != 0 {
                    product ^= u16::from(a[i]) << bit;
                }
            }
            product
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_clmul_hi(self, a: Self::U8, b: Self::U8) -> Self::U16 {
        core::array::from_fn(|i| {
            let mut product = 0;
            for bit in 0..8 {
                if b[i + 8] & (1 << bit) != 0 {
                    product ^= u16::from(a[i + 8]) << bit;
                }
            }
            product
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_narrow_pair(self, low: Self::U16, high: Self::U16) -> Self::U8 {
        core::array::from_fn(|i| {
            if i < 8 {
                low[i] as u8
            } else {
                high[i - 8] as u8
            }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_widen_madd_lo(self, acc: Self::U32, a: Self::U16, b: Self::U16) -> Self::U32 {
        core::array::from_fn(|i| acc[i].wrapping_add(u32::from(a[i]) * u32::from(b[i])))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_widen_madd_hi(self, acc: Self::U32, a: Self::U16, b: Self::U16) -> Self::U32 {
        core::array::from_fn(|i| acc[i].wrapping_add(u32::from(a[i + 4]) * u32::from(b[i + 4])))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_doubling_mul_high(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        core::array::from_fn(|i| {
            if a[i] == 0x8000 && b[i] == 0x8000 {
                0x7fff
            } else {
                ((2 * i64::from(a[i] as i16) * i64::from(b[i] as i16)) >> 16) as u16
            }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_eq(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| u32::from(a[i] == b[i]).wrapping_neg())
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_eq(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        core::array::from_fn(|i| u64::from(a[i] == b[i]).wrapping_neg())
    }

    type U32Half = [u32; 2];
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_narrow(self, value: Self::U64) -> Self::U32Half {
        value.map(|v| v as u32)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_half_splat(self, value: u32) -> Self::U32Half {
        [value; 2]
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_half_add(self, a: Self::U32Half, b: Self::U32Half) -> Self::U32Half {
        core::array::from_fn(|i| a[i].wrapping_add(b[i]))
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_half_shl<const N: u32>(self, value: Self::U32Half) -> Self::U32Half {
        assert!(N < 32);
        value.map(|v| v << N)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_mul(self, a: Self::U32Half, b: Self::U32Half) -> Self::U64 {
        core::array::from_fn(|i| u64::from(a[i]) * u64::from(b[i]))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_madd(self, acc: Self::U64, a: Self::U32Half, b: Self::U32Half) -> Self::U64 {
        core::array::from_fn(|i| acc[i].wrapping_add(u64::from(a[i]) * u64::from(b[i])))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_madd_lo(self, acc: Self::U64, a: Self::U32, b: Self::U32) -> Self::U64 {
        core::array::from_fn(|i| acc[i].wrapping_add(u64::from(a[i]) * u64::from(b[i])))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_madd_hi(self, acc: Self::U64, a: Self::U32, b: Self::U32) -> Self::U64 {
        core::array::from_fn(|i| acc[i].wrapping_add(u64::from(a[i + 2]) * u64::from(b[i + 2])))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_doubling_mul_high(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            // Doubling overflows only for the product of two most negative lanes, and saturating
            // that doubling gives the number that the instruction saturates to.
            let product = i64::from(a[i] as i32) * i64::from(b[i] as i32);
            (product.saturating_mul(2) >> 32) as u32
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn aes_enc(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        let xored = core::array::from_fn(|i| state[i] ^ round_key[i]);
        super::common::aes_sub_shift(&xored)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn aes_mix_columns(self, state: Self::U8) -> Self::U8 {
        super::common::aes_mix_columns(state)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{common::AES_SBOX, test_utils},
        EmulatedNeon,
    };
    use crate::{Neon, Simd, emulated::EmulatedArmV9};
    use core::array;
    #[commonware_macros::stability(ALPHA)]
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[commonware_macros::stability(ALPHA)]
    #[commonware_macros::test_group("miri")]
    #[test]
    fn rotated_integer_operands() {
        fn check<S: Neon>(simd: S) {
            // Cover the entire immediate field with asymmetric operands.
            let a = 0xf13a_75c9_0e8d_2b46u64;
            let b = 0x7fff_ffff_ffff_fffeu64;
            macro_rules! rotations { ($($n:literal),*) => { $(
                assert_eq!(simd.xor_rotated_u64::<$n>(a, b), a ^ b.rotate_right($n));
                assert_eq!(simd.andnot_rotated_u64::<$n>(a, b), a & !b.rotate_right($n));
            )* }; }
            rotations!(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43,
                44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
            );
            assert!(catch_unwind(AssertUnwindSafe(|| simd.xor_rotated_u64::<64>(a, b))).is_err());
            assert!(
                catch_unwind(AssertUnwindSafe(|| simd.andnot_rotated_u64::<64>(a, b))).is_err()
            );
        }

        // Both Arm profiles expose the same integer instructions.
        check(EmulatedNeon);
        check(EmulatedArmV9);
        #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
        {
            if let Some(simd) = crate::native::NativeNeon::new() {
                check(simd);
            }
            if let Some(simd) = crate::native::NativeArmV9::new() {
                check(simd);
            }
        }
    }

    fn equality_cases<S: Neon>(simd: S) {
        // A one-bit difference must clear the entire lane.
        let words = [0, 1 << 31, u32::MAX, u32::MAX - 1];
        for key in words {
            let mask = simd.u32_eq(simd.u32_load(&words), simd.u32_splat(key));
            let mut actual = [0; 4];
            simd.u32_store(mask, &mut actual);
            assert_eq!(actual, words.map(|x| if x == key { u32::MAX } else { 0 }));
        }

        // Exercise both halves of a 64-bit comparison independently.
        for longs in [[0, 1 << 63], [u64::MAX, u64::MAX - 1]] {
            for key in longs {
                let mask = simd.u64_eq(simd.u64_load(&longs), simd.u64_splat(key));
                let mut actual = [0; 2];
                simd.u64_store(mask, &mut actual);
                assert_eq!(actual, longs.map(|x| if x == key { u64::MAX } else { 0 }));
            }
        }
    }

    #[commonware_macros::test_group("miri")]
    #[test]
    fn equality_lanes() {
        equality_cases(EmulatedNeon);
        equality_cases(EmulatedArmV9);
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
    #[test]
    fn native_equality_lanes() {
        if let Some(simd) = crate::native::NativeNeon::new() {
            equality_cases(simd);
        }
        if let Some(simd) = crate::native::NativeArmV9::new() {
            equality_cases(simd);
        }
    }

    #[test]
    fn common_contracts() {
        test_utils::common(EmulatedNeon);
        test_utils::basic_common(EmulatedNeon);
    }

    #[test]
    fn profile_contracts() {
        test_utils::neon(EmulatedNeon);
        test_utils::widening(EmulatedNeon);
        test_utils::doubling(EmulatedNeon);
    }

    #[test]
    fn aes_contracts() {
        // FIPS 197 Appendix C.1 AES-128 test vector.
        let pt: [u8; 16] = array::from_fn(|i| (i as u8) * 0x11);
        let key: [u8; 16] = array::from_fn(|i| i as u8);
        let expected = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];

        // Expand the round keys independently of the instructions under test.
        let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut rks = [[0u8; 16]; 11];
        rks[0] = key;
        for r in 0..10 {
            let p = rks[r];
            let mut next = [0u8; 16];
            next[0] = p[0] ^ AES_SBOX[p[13] as usize] ^ rcon[r];
            next[1] = p[1] ^ AES_SBOX[p[14] as usize];
            next[2] = p[2] ^ AES_SBOX[p[15] as usize];
            next[3] = p[3] ^ AES_SBOX[p[12] as usize];
            for i in 4..16 {
                next[i] = p[i] ^ next[i - 4];
            }
            rks[r + 1] = next;
        }

        // The last round omits MixColumns and ends with a separate key addition.
        let check = |simd: EmulatedNeon| {
            let mut st = simd.u8_load(&pt);
            for rk in &rks[..9] {
                st = simd.aes_mix_columns(simd.aes_enc(st, simd.u8_load(rk)));
            }
            st = simd.u8_xor(
                simd.aes_enc(st, simd.u8_load(&rks[9])),
                simd.u8_load(&rks[10]),
            );
            let mut out = [0u8; 16];
            simd.u8_store(st, &mut out);
            assert_eq!(out, expected);
        };
        check(EmulatedNeon);
    }
}

#[inline]
const fn sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
const fn sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

#[inline]
fn rounds(abcd: [u32; 4], efgh: [u32; 4], wk: [u32; 4]) -> [u32; 8] {
    let [mut a, mut b, mut c, mut d] = abcd;
    let [mut e, mut f, mut g, mut h] = efgh;
    for word in wk {
        let t1 = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(word);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (a, b, c, d, e, f, g, h) = (t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g);
    }
    [a, b, c, d, e, f, g, h]
}

#[cfg(test)]
mod sha_tests {
    use super::*;

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    // Independently expands all 64 schedule words and updates one round at a time.
    fn oracle(mut state: [u32; 8], block: [u32; 16]) -> [u32; 8] {
        let initial = state;
        let mut w = [0u32; 64];
        w[..16].copy_from_slice(&block);
        for t in 16..64 {
            let x = w[t - 15];
            let y = w[t - 2];
            w[t] = w[t - 16]
                .wrapping_add(x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3))
                .wrapping_add(w[t - 7])
                .wrapping_add(y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10));
        }
        for t in 0..64 {
            let [a, b, c, d, e, f, g, h] = state;
            let choice = (e & f) | (!e & g);
            let majority = (a & b) | ((a | b) & c);
            let first = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add(choice)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let second = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add(majority);
            state = [
                first.wrapping_add(second),
                a,
                b,
                c,
                d.wrapping_add(first),
                e,
                f,
                g,
            ];
        }
        core::array::from_fn(|i| initial[i].wrapping_add(state[i]))
    }

    fn compression<S: Neon>(simd: S, state: [u32; 8], block: [u32; 16]) -> [u32; 8] {
        let mut schedule = [simd.u32x4_load(&[0; 4]); 16];
        for i in 0..4 {
            schedule[i] = simd.u32x4_load(&block[4 * i..]);
        }
        for i in 4..16 {
            schedule[i] = simd.sha256_su1(
                simd.sha256_su0(schedule[i - 4], schedule[i - 3]),
                schedule[i - 2],
                schedule[i - 1],
            );
        }
        let mut abcd = simd.u32x4_load(&state);
        let mut efgh = simd.u32x4_load(&state[4..]);
        for i in 0..16 {
            let wk = simd.u32x4_add(schedule[i], simd.u32x4_load(&K[4 * i..]));
            let next = simd.sha256_h(abcd, efgh, wk);
            efgh = simd.sha256_h2(efgh, abcd, wk);
            abcd = next;
        }
        let mut result = [0; 8];
        simd.u32x4_store(simd.u32x4_add(abcd, simd.u32x4_load(&state)), &mut result);
        simd.u32x4_store(
            simd.u32x4_add(efgh, simd.u32x4_load(&state[4..])),
            &mut result[4..],
        );
        result
    }

    #[test]
    fn test_sha256_compression_oracle() {
        let simd = EmulatedNeon;
        for seed in [0u32, 1, 0x8000_0000, u32::MAX, 0x1234_5678] {
            let state =
                core::array::from_fn(|i| seed.wrapping_add((i as u32).wrapping_mul(0x9e37_79b9)));
            for word in [0, 1, u32::MAX, 0x8000_0000, 0xdead_beef] {
                let block =
                    core::array::from_fn(|i| word.wrapping_add((i as u32).wrapping_mul(seed)));
                assert_eq!(compression(simd, state, block), oracle(state, block));
                assert_eq!(
                    compression(crate::emulated::EmulatedArmV9, state, block),
                    oracle(state, block)
                );
            }
        }
        let initial = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut empty = [0; 16];
        empty[0] = 0x8000_0000;
        assert_eq!(
            compression(simd, initial, empty),
            [
                0xe3b0c442, 0x98fc1c14, 0x9afbf4c8, 0x996fb924, 0x27ae41e4, 0x649b934c, 0xa495991b,
                0x7852b855
            ]
        );
    }
}
