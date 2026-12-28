//! Emulation of the x86v4c instruction profile.

use crate::X86V4C;

/// Emulated x86v4c execution token with 64 byte, 32 u16, 16 u32, and eight u64 lanes.
///
/// Executes the x86v4c operation path without requiring native hardware features.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmulatedX86V4C;

super::common::impl_common!(EmulatedX86V4C, 64, 32, 16, 8, x86_v4c);
super::common::impl_clmul!(EmulatedX86V4C);

fn ternary_u32<const MASK: i32, const LANES: usize>(
    a: [u32; LANES],
    b: [u32; LANES],
    c: [u32; LANES],
) -> [u32; LANES] {
    assert!((0..256).contains(&MASK));
    core::array::from_fn(|i| {
        let mut result = 0;
        for bit in 0..32 {
            let index =
                (((a[i] >> bit) & 1) << 2) | (((b[i] >> bit) & 1) << 1) | ((c[i] >> bit) & 1);
            result |= ((MASK as u32 >> index) & 1) << bit;
        }
        result
    })
}

impl X86V4C for EmulatedX86V4C {
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_load_be(self, input: &[u8]) -> Self::U32 {
        assert!(input.len() >= 64);
        core::array::from_fn(|i| {
            let offset = 4 * i;
            u32::from_be_bytes([
                input[offset],
                input[offset + 1],
                input[offset + 2],
                input[offset + 3],
            ])
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_rounds2(self, a: Self::U32x4, b: Self::U32x4, k: Self::U32x4) -> Self::U32x4 {
        let [mut h, mut g, mut d, mut c] = a;
        let [mut f, mut e, mut b, mut a] = b;
        for wk in &k[..2] {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let choice = (e & f) ^ (!e & g);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t1 = h.wrapping_add(sum1).wrapping_add(choice).wrapping_add(*wk);
            let t2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        [f, e, b, a]
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_msg1(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        let next = [a[1], a[2], a[3], b[0]];
        core::array::from_fn(|i| {
            let x = next[i];
            a[i].wrapping_add(x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3))
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_msg2(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        let mut r = [0u32; 4];
        for i in 0..4 {
            let x = if i < 2 { b[i + 2] } else { r[i - 2] };
            r[i] = a[i].wrapping_add(x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10));
        }
        r
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_eq_mask(self, a: Self::U32, b: Self::U32) -> u16 {
        let mut mask = 0;
        for i in 0..16 {
            mask |= u16::from(a[i] == b[i]) << i;
        }
        mask
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_eq_mask(self, a: Self::U64, b: Self::U64) -> u8 {
        let mut mask = 0;
        for i in 0..8 {
            mask |= u8::from(a[i] == b[i]) << i;
        }
        mask
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32x4_ternary<const MASK: i32>(
        self,
        a: Self::U32x4,
        b: Self::U32x4,
        c: Self::U32x4,
    ) -> Self::U32x4 {
        ternary_u32::<MASK, 4>(a, b, c)
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32x4_rotate_left64<const N: u32>(self, value: Self::U32x4) -> Self::U32x4 {
        assert!(N < 64);
        let mut out = [0; 4];
        for i in [0, 2] {
            let word = u64::from(value[i]) | u64::from(value[i + 1]) << 32;
            let rotated = word.rotate_left(N);
            out[i] = rotated as u32;
            out[i + 1] = (rotated >> 32) as u32;
        }
        out
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_ternary<const MASK: i32>(self, a: Self::U32, b: Self::U32, c: Self::U32) -> Self::U32 {
        ternary_u32::<MASK, 16>(a, b, c)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_ternary<const MASK: i32>(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
        assert!((0..256).contains(&MASK));
        core::array::from_fn(|i| {
            let mut result = 0;
            for bit in 0..64 {
                let index =
                    (((a[i] >> bit) & 1) << 2) | (((b[i] >> bit) & 1) << 1) | ((c[i] >> bit) & 1);
                result |= ((MASK as u64 >> index) & 1) << bit;
            }
            result
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_shuffle128(self, value: Self::U8, indices: Self::U8) -> Self::U8 {
        core::array::from_fn(|i| {
            if indices[i] & 0x80 != 0 {
                0
            } else {
                value[i / 16 * 16 + (indices[i] & 15) as usize]
            }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_shuffle_groups<const MASK: i32>(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        assert!((0..256).contains(&MASK));
        core::array::from_fn(|i| {
            let group = ((MASK >> (2 * (i / 4))) & 3) as usize;
            if i < 8 {
                a[group * 4 + i % 4]
            } else {
                b[group * 4 + i % 4]
            }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_unpackhi64(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + 2 + i % 2;
            if i % 4 < 2 { a[source] } else { b[source] }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_shuffle128<const MASK: i32>(self, value: Self::U32) -> Self::U32 {
        assert!((0..256).contains(&MASK));
        core::array::from_fn(|i| {
            let group = i / 4 * 4;
            let selector = ((MASK >> (2 * (i % 4))) & 3) as usize;
            value[group + selector]
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_shuffle2_128<const MASK: i32>(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        assert!((0..256).contains(&MASK));
        core::array::from_fn(|i| {
            let group = i / 4 * 4;
            let lane = i % 4;
            let selector = ((MASK >> (2 * lane)) & 3) as usize;
            if lane < 2 {
                a[group + selector]
            } else {
                b[group + selector]
            }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_blend128<const MASK: i32>(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        assert!((0..16).contains(&MASK));
        core::array::from_fn(|i| {
            if MASK & (1 << (i % 4)) != 0 {
                b[i]
            } else {
                a[i]
            }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_unpacklo32(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + i % 4 / 2;
            if i % 2 == 0 { a[source] } else { b[source] }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_unpackhi32(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + 2 + i % 4 / 2;
            if i % 2 == 0 { a[source] } else { b[source] }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_unpacklo64(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + i % 2;
            if i % 4 < 2 { a[source] } else { b[source] }
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_compress(self, value: Self::U32, mask: Self::U32) -> Self::U32 {
        let mut result = [0; 16];
        let kept = value
            .into_iter()
            .zip(mask)
            .filter(|(_, mask)| mask >> 31 == 1);
        for (lane, (value, _)) in result.iter_mut().zip(kept) {
            *lane = value;
        }
        result
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_broadcast_u32x4(self, value: Self::U32x4) -> Self::U32 {
        core::array::from_fn(|i| value[i % 4])
    }

    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_gf_mul(self, a: Self::U8, b: Self::U8) -> Self::U8 {
        core::array::from_fn(|i| {
            let mut a = a[i];
            let mut b = b[i];
            let mut product = 0;
            for _ in 0..8 {
                if b & 1 != 0 {
                    product ^= a;
                }
                let carry = a >> 7;
                a <<= 1;
                if carry != 0 {
                    a ^= 0x1b;
                }
                b >>= 1;
            }
            product
        })
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_gf_affine<const XOR: i32>(self, value: Self::U8, matrix: Self::U64) -> Self::U8 {
        assert!((0..256).contains(&XOR));
        core::array::from_fn(|i| {
            let mut result = XOR as u8;
            for (bit, row) in matrix[i / 8].to_be_bytes().into_iter().enumerate() {
                result ^= (((value[i] & row).count_ones() & 1) as u8) << bit;
            }
            result
        })
    }

    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_madd52lo(self, acc: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
        const MASK: u64 = (1 << 52) - 1;
        core::array::from_fn(|i| {
            let product = u128::from(a[i] & MASK) * u128::from(b[i] & MASK);
            acc[i].wrapping_add(product as u64 & MASK)
        })
    }
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_madd52hi(self, acc: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
        const MASK: u64 = (1 << 52) - 1;
        core::array::from_fn(|i| {
            let product = u128::from(a[i] & MASK) * u128::from(b[i] & MASK);
            acc[i].wrapping_add((product >> 52) as u64)
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn aes_enc_round(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        let mut out = [0u8; 64];
        for lane in 0..4 {
            let base = lane * 16;
            let blk: [u8; 16] = state[base..base + 16].try_into().unwrap();
            let mixed = super::common::aes_mix_columns(super::common::aes_sub_shift(&blk));
            for i in 0..16 {
                out[base + i] = mixed[i] ^ round_key[base + i];
            }
        }
        out
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn aes_enc_last(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        let mut out = [0u8; 64];
        for lane in 0..4 {
            let base = lane * 16;
            let blk: [u8; 16] = state[base..base + 16].try_into().unwrap();
            let sub = super::common::aes_sub_shift(&blk);
            for i in 0..16 {
                out[base + i] = sub[i] ^ round_key[base + i];
            }
        }
        out
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_leading_zeros(self, value: Self::U64) -> Self::U64 {
        value.map(|v| u64::from(v.leading_zeros()))
    }

    #[inline]
    fn zero_upper(self) {}
}

#[cfg(test)]
mod tests {
    use super::{
        super::{common::AES_SBOX, test_utils::words},
        EmulatedX86V4C,
    };
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    use crate::native::NativeX86V4C;
    use crate::{Simd, X86V4C};
    use core::array;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        vec::Vec,
    };

    fn load_be<S: X86V4C>(simd: S) {
        let original: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(37));
        for offset in 0..64 {
            let mut input = original;
            let expected: Vec<u32> = input[offset..offset + 64]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| {
                    word.iter()
                        .fold(0u32, |acc, &byte| (acc << 8) | u32::from(byte))
                })
                .collect();
            assert_eq!(words(simd, simd.u32_load_be(&input[offset..])), expected);
            assert_eq!(input, original);
            input[offset + 64..].fill(0xff);
            assert_eq!(words(simd, simd.u32_load_be(&input[offset..])), expected);
            assert_eq!(
                words(simd, simd.u32_load_be(&input[offset..offset + 64])),
                expected
            );
        }
        for len in 0..64 {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_load_be(&original[..len]))).is_err());
        }
    }

    #[test]
    fn big_endian_load() {
        load_be(EmulatedX86V4C);
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_big_endian_load() {
        if let Some(simd) = crate::native::NativeX86V4C::new() {
            load_be(simd);
        }
    }

    fn instructions<S: X86V4C>(simd: S) {
        let a: Vec<u32> = (0..16).map(|i| 0xa000_0000 + i * 0x10101).collect();
        let b: Vec<u32> = (0..16).map(|i| 0xb000_0000 + i * 0x30303).collect();
        let av = simd.u32_load(&a);
        let bv = simd.u32_load(&b);
        macro_rules! masks { ($($m:literal),*) => { $(
            let expected: Vec<u32> = (0..16).map(|i| {
                let source = if i < 8 { &a } else { &b };
                source[(($m >> (2 * (i / 4))) & 3) * 4 + i % 4]
            }).collect();
            assert_eq!(words(simd, simd.u32_shuffle_groups::<$m>(av, bv)), expected);
            let c = simd.u32_splat(0xaaaa_aaaa);
            let expected: Vec<u32> = (0..16).map(|i| {
                (0..32).fold(0u32, |acc, bit| {
                    let index = 4 * ((a[i] >> bit) & 1) + 2 * ((b[i] >> bit) & 1) + ((0xaaaa_aaaau32 >> bit) & 1);
                    acc | ((($m as u32 >> index) & 1) << bit)
                })
            }).collect();
            assert_eq!(words(simd, simd.u32_ternary::<$m>(av, bv, c)), expected);
            let x = simd.u32x4_load(&a);
            let mut out = [0; 4];
            simd.u32x4_store(simd.u32x4_shuffle::<$m>(x), &mut out);
            assert_eq!(out, core::array::from_fn(|i| a[($m >> (2 * i)) & 3]));
            let expected:Vec<u32>=(0..16).map(|i| a[i/4*4 + (($m >> (2*(i%4))) & 3)]).collect();
            assert_eq!(words(simd,simd.u32_shuffle128::<$m>(av)),expected);
            let expected:Vec<u32>=(0..16).map(|i| { let source=if i%4 < 2 { &a } else { &b }; source[i/4*4 + (($m >> (2*(i%4))) & 3)] }).collect();
            assert_eq!(words(simd,simd.u32_shuffle2_128::<$m>(av,bv)),expected);
        )* }; }
        masks!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
            46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67,
            68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
            90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108,
            109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125,
            126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142,
            143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
            160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176,
            177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193,
            194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210,
            211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227,
            228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244,
            245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255
        );
        macro_rules! blends { ($($m:literal),*) => { $(
            let mask: u32 = $m;
            assert_eq!(words(simd,simd.u32_blend128::<$m>(av,bv)),(0..16).map(|i| if mask & (1 << (i%4)) != 0 { b[i] } else { a[i] }).collect::<Vec<_>>());
        )* }; }
        blends!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        for (actual, pattern) in [
            (
                simd.u32_unpacklo32(av, bv),
                [(false, 0), (true, 0), (false, 1), (true, 1)],
            ),
            (
                simd.u32_unpackhi32(av, bv),
                [(false, 2), (true, 2), (false, 3), (true, 3)],
            ),
            (
                simd.u32_unpacklo64(av, bv),
                [(false, 0), (false, 1), (true, 0), (true, 1)],
            ),
            (
                simd.u32_unpackhi64(av, bv),
                [(false, 2), (false, 3), (true, 2), (true, 3)],
            ),
        ] {
            assert_eq!(
                words(simd, actual),
                (0..16)
                    .map(|i| {
                        let (second, lane) = pattern[i % 4];
                        if second {
                            b[i / 4 * 4 + lane]
                        } else {
                            a[i / 4 * 4 + lane]
                        }
                    })
                    .collect::<Vec<_>>()
            );
        }
        assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_blend128::<-1>(av, bv))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_blend128::<16>(av, bv))).is_err());
        assert_eq!(words(simd, av), a);
        assert_eq!(words(simd, bv), b);
    }
    #[test]
    fn sha256_schedule_and_rounds() {
        let simd = EmulatedX86V4C;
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
        let initial = [
            0x6a09e667u32,
            0xbb67ae85,
            0x3c6ef372,
            0xa54ff53a,
            0x510e527f,
            0x9b05688c,
            0x1f83d9ab,
            0x5be0cd19,
        ];
        for case in 0..3 {
            let mut w = [0u32; 64];
            if case == 0 {
                w[0] = 0x8000_0000;
            } else {
                for (i, word) in w[..16].iter_mut().enumerate() {
                    *word = (i as u32)
                        .wrapping_mul(0x9e37_79b9)
                        .wrapping_add((case as u32).wrapping_mul(0xffff_ffffu32));
                }
            }
            for i in 16..64 {
                let x = w[i - 15];
                let y = w[i - 2];
                let sigma0 = x.rotate_left(25) ^ x.rotate_left(14) ^ (x >> 3);
                let sigma1 = y.rotate_left(15) ^ y.rotate_left(13) ^ (y >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(sigma0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(sigma1);
            }
            for i in (16..64).step_by(4) {
                let partial =
                    simd.sha256_msg1(simd.u32x4_load(&w[i - 16..]), simd.u32x4_load(&w[i - 12..]));
                let partial = simd.u32x4_add(partial, simd.u32x4_load(&w[i - 7..]));
                assert_eq!(
                    simd.sha256_msg2(partial, simd.u32x4_load(&w[i - 4..])),
                    w[i..i + 4]
                );
            }
            let mut state = initial;
            let mut cdgh = [state[7], state[6], state[3], state[2]];
            let mut abef = [state[5], state[4], state[1], state[0]];
            for i in (0..64).step_by(2) {
                let wk = [
                    w[i].wrapping_add(K[i]),
                    w[i + 1].wrapping_add(K[i + 1]),
                    0xdeadbeef,
                    u32::MAX,
                ];
                let result = simd.sha256_rounds2(cdgh, abef, wk);
                for j in i..i + 2 {
                    let [a, b, c, d, e, f, g, h] = state;
                    let choice = g ^ (e & (f ^ g));
                    let majority = (a & b) | (c & (a | b));
                    let sum1 = e.rotate_left(26) ^ e.rotate_left(21) ^ e.rotate_left(7);
                    let sum0 = a.rotate_left(30) ^ a.rotate_left(19) ^ a.rotate_left(10);
                    let t = h
                        .wrapping_add(sum1)
                        .wrapping_add(choice)
                        .wrapping_add(w[j])
                        .wrapping_add(K[j]);
                    state = [
                        t.wrapping_add(sum0).wrapping_add(majority),
                        a,
                        b,
                        c,
                        d.wrapping_add(t),
                        e,
                        f,
                        g,
                    ];
                }
                assert_eq!(result, [state[5], state[4], state[1], state[0]]);
                cdgh = abef;
                abef = result;
            }
            if case == 0 {
                let digest: [u32; 8] = core::array::from_fn(|i| state[i].wrapping_add(initial[i]));
                assert_eq!(
                    digest,
                    [
                        0xe3b0c442, 0x98fc1c14, 0x9afbf4c8, 0x996fb924, 0x27ae41e4, 0x649b934c,
                        0xa495991b, 0x7852b855
                    ]
                );
            }
        }
    }

    #[test]
    fn four_lane_and_byte_shuffle_contracts() {
        let simd = EmulatedX86V4C;
        assert_eq!(simd.u32x4_load(&[1, 2, 3, 4, 5]), [1, 2, 3, 4]);
        assert_eq!(simd.u32x4_add([u32::MAX; 4], [1, 2, 3, 4]), [0, 1, 2, 3]);
        let mut output = [9; 5];
        simd.u32x4_store([1, 2, 3, 4], &mut output);
        assert_eq!(output, [1, 2, 3, 4, 9]);
        for len in 0..4 {
            assert!(catch_unwind(|| simd.u32x4_load(&[0; 4][..len])).is_err());
            let mut output = [9; 4];
            assert!(
                catch_unwind(AssertUnwindSafe(
                    || simd.u32x4_store([1; 4], &mut output[..len])
                ))
                .is_err()
            );
            assert_eq!(output, [9; 4]);
        }
        assert!(catch_unwind(|| simd.u32x4_shuffle::<-1>([0; 4])).is_err());
        assert!(catch_unwind(|| simd.u32x4_shuffle::<256>([0; 4])).is_err());
        assert!(catch_unwind(|| simd.u32_ternary::<-1>([0; 16], [0; 16], [0; 16])).is_err());
        assert!(catch_unwind(|| simd.u32_ternary::<256>([0; 16], [0; 16], [0; 16])).is_err());
        assert!(catch_unwind(|| simd.u32_shuffle_groups::<-1>([0; 16], [0; 16])).is_err());
        assert!(catch_unwind(|| simd.u32_shuffle_groups::<256>([0; 16], [0; 16])).is_err());
        let bytes = core::array::from_fn(|i| i as u8);
        for index in 0..=255u8 {
            let actual = simd.u8_shuffle128(bytes, [index; 64]);
            assert_eq!(
                actual,
                core::array::from_fn(|i| if index & 128 != 0 {
                    0
                } else {
                    bytes[i / 16 * 16 + (index & 15) as usize]
                })
            );
        }
    }

    #[test]
    fn common_contracts() {
        super::super::test_utils::common(EmulatedX86V4C);
        super::super::test_utils::basic_common(EmulatedX86V4C);
    }

    #[test]
    fn profile_contracts() {
        instructions(EmulatedX86V4C);
        // Native providers may reject invalid shuffle immediates at compile time.
        let simd = EmulatedX86V4C;
        let a = simd.u32_load(&(0..16).collect::<Vec<_>>());
        let b = simd.u32_load(&(16..32).collect::<Vec<_>>());
        macro_rules! invalid_shuffle { ($($m:literal),*) => { $(
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_shuffle128::<$m>(a))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_shuffle2_128::<$m>(a,b))).is_err());
        )* }; }
        invalid_shuffle!(-1, 256);
        assert_eq!(words(simd, a), (0..16).collect::<Vec<_>>());
        assert_eq!(words(simd, b), (16..32).collect::<Vec<_>>());
    }

    #[commonware_macros::stability(ALPHA)]
    #[commonware_macros::test_group("miri")]
    #[test]
    fn demote_lines_preserves_bytes() {
        fn check<S: X86V4C>(simd: S) {
            // Include both ends, a repeated address and bytes that can share a line.
            let data = array::from_fn::<_, 130, _>(|i| i as u8);
            simd.demote_lines(core::iter::empty());
            simd.demote_lines([0, 1, 63, 64, 64, 129].map(|i| &data[i]).into_iter());
            assert_eq!(data, array::from_fn(|i| i as u8));
        }

        // The hint is optional on both the emulated and native profiles.
        check(EmulatedX86V4C);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
        if let Some(simd) = NativeX86V4C::new() {
            check(simd);
        }
    }

    #[commonware_macros::stability(ALPHA)]
    #[commonware_macros::test_group("miri")]
    #[test]
    fn narrow_boolean_and_rotate() {
        fn check<S: X86V4C>(simd: S) {
            // Each bit of the low byte exercises a different truth table entry.
            let a = [0x0123_45f0, 0x89ab_cdef, 0xfedc_ba98, 0x7654_3210];
            let b = [0x1357_9bcc, 0x2468_ace0, 0x5555_5555, 0xaaaa_aaaa];
            let c = [0xcccc_ccaa, 0x3333_3333, 0xf0f0_f0f0, 0x0f0f_0f0f];
            let (x, y, z) = (
                simd.u32x4_load(&a),
                simd.u32x4_load(&b),
                simd.u32x4_load(&c),
            );
            let mut out = [0; 4];
            simd.u32x4_store(simd.u32x4_ternary::<0x96>(x, y, z), &mut out);
            assert_eq!(out, array::from_fn(|i| a[i] ^ b[i] ^ c[i]));
            simd.u32x4_store(simd.u32x4_ternary::<0xd2>(x, y, z), &mut out);
            assert_eq!(out, array::from_fn(|i| a[i] ^ (!b[i] & c[i])));

            // A rotation may cross a 32-bit boundary within either word.
            macro_rules! rotations { ($($n:literal),*) => { $(
                simd.u32x4_store(simd.u32x4_rotate_left64::<$n>(x), &mut out);
                for i in [0, 2] {
                    let word = u64::from(a[i]) | u64::from(a[i + 1]) << 32;
                    let rotated = u64::from(out[i]) | u64::from(out[i + 1]) << 32;
                    assert_eq!(rotated, word.rotate_left($n));
                }
            )* }; }
            rotations!(0, 1, 31, 32, 33, 62, 63);
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32x4_rotate_left64::<64>(x))).is_err());
        }

        check(EmulatedX86V4C);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
        if let Some(simd) = NativeX86V4C::new() {
            check(simd);
        }
    }

    fn u64_ternary<S: X86V4C>(simd: S) {
        let a: Vec<u64> = (0..8)
            .map(|i| 0xf0f0_cccc_aaaa_ff00u64.rotate_left(i * 9))
            .collect();
        let b: Vec<u64> = (0..8)
            .map(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i as u64 + 1))
            .collect();
        let c: Vec<u64> = (0..8)
            .map(|i| 0xd1b5_4a32_d192_ed03u64.rotate_right(i * 5) ^ (1 << 63))
            .collect();
        let (av, bv, cv) = (simd.u64_load(&a), simd.u64_load(&b), simd.u64_load(&c));
        fn longs<S: X86V4C>(simd: S, value: S::U64) -> Vec<u64> {
            let mut output = [0; 8];
            simd.u64_store(value, &mut output);
            Vec::from(output)
        }
        macro_rules! masks { ($($m:literal),*) => { $(
            let expected: Vec<u64> = (0..8).map(|i| {
                (0..64).fold(0u64, |acc, bit| {
                    let index = 4 * ((a[i] >> bit) & 1) + 2 * ((b[i] >> bit) & 1) + ((c[i] >> bit) & 1);
                    acc | ((($m as u64 >> index) & 1) << bit)
                })
            }).collect();
            assert_eq!(longs(simd, simd.u64_ternary::<$m>(av, bv, cv)), expected);
        )* }; }

        // Constants, single inputs, XOR, select, majority, and lane-crossing bit patterns.
        masks!(
            0x00, 0xff, 0xf0, 0xcc, 0xaa, 0x0f, 0x33, 0x55, 0x96, 0x69, 0xca, 0xe8, 0x80, 0xfe,
            0x01, 0x7f, 0xd2, 0x1e, 0x2d, 0xb4
        );
        let expected: Vec<u64> = (0..8).map(|i| a[i] ^ b[i] ^ c[i]).collect();
        assert_eq!(longs(simd, simd.u64_ternary::<0x96>(av, bv, cv)), expected);
        assert_eq!(longs(simd, simd.u64_xor3(av, bv, cv)), expected);
        let expected: Vec<u64> = (0..8).map(|i| a[i] ^ (!b[i] & c[i])).collect();
        assert_eq!(longs(simd, simd.u64_ternary::<0xd2>(av, bv, cv)), expected);
        assert_eq!(longs(simd, av), a);
        assert_eq!(longs(simd, bv), b);
        assert_eq!(longs(simd, cv), c);
    }

    fn equality_mask_cases<S: X86V4C>(simd: S) {
        // Equality sets a bit, including at both unsigned extremes.
        for key in [0, 1, 1 << 31, u32::MAX] {
            let needle = simd.u32_splat(key);
            assert_eq!(simd.u32_eq_mask(needle, needle), u16::MAX);
        }
        for key in [0, 1, 1 << 63, u64::MAX] {
            let needle = simd.u64_splat(key);
            assert_eq!(simd.u64_eq_mask(needle, needle), u8::MAX);
        }

        // Only lane i matches, even when the other lanes differ by a single bit.
        for i in 0..16 {
            let mut keys = [u32::MAX >> 1; 16];
            keys[i] = u32::MAX;
            let keys = simd.u32_load(&keys);
            let high = simd.u32_splat(u32::MAX);
            let low = simd.u32_splat(u32::MAX >> 1);
            assert_eq!(simd.u32_eq_mask(keys, high), 1 << i);
            assert_eq!(simd.u32_eq_mask(keys, low), !(1 << i));
        }
        for i in 0..8 {
            let mut keys = [u64::MAX >> 1; 8];
            keys[i] = u64::MAX;
            let keys = simd.u64_load(&keys);
            let high = simd.u64_splat(u64::MAX);
            let low = simd.u64_splat(u64::MAX >> 1);
            assert_eq!(simd.u64_eq_mask(keys, high), 1 << i);
            assert_eq!(simd.u64_eq_mask(keys, low), !(1 << i));
        }
    }

    #[commonware_macros::test_group("miri")]
    #[test]
    fn equality_masks() {
        equality_mask_cases(EmulatedX86V4C);
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_equality_masks() {
        if let Some(simd) = crate::native::NativeX86V4C::new() {
            equality_mask_cases(simd);
        }
    }

    fn u32_compress<S: X86V4C>(simd: S) {
        let value: Vec<u32> = (0..16)
            .map(|i| 0x9e37_79b9u32.wrapping_mul(i + 1))
            .collect();
        let compress = |mask: &[u32]| {
            words(
                simd,
                simd.u32_compress(simd.u32_load(&value), simd.u32_load(mask)),
            )
        };

        // The top bit of a lane of the mask selects the lane of the value at the same index, and
        // the selected lanes keep their order.
        for selection in [
            0u16,
            1,
            1 << 15,
            0xaaaa,
            0x5555,
            0x8001,
            0x7ffe,
            0xf0f0,
            u16::MAX,
        ] {
            for other_bits in [0, u32::MAX >> 1, 0x1234_5678] {
                let mask: Vec<u32> = (0..16)
                    .map(|i| u32::from(selection >> i & 1) << 31 | other_bits)
                    .collect();
                let mut expected: Vec<u32> = (0..16)
                    .filter(|i| selection >> i & 1 == 1)
                    .map(|i| value[i])
                    .collect();
                expected.resize(16, 0);
                assert_eq!(compress(&mask), expected, "selection {selection:#06x}");
            }
        }
    }

    #[test]
    fn u32_compress_contracts() {
        u32_compress(EmulatedX86V4C);
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_u32_compress_contracts() {
        if let Some(simd) = crate::native::NativeX86V4C::new() {
            u32_compress(simd);
        }
    }

    #[test]
    fn u64_ternary_contracts() {
        u64_ternary(EmulatedX86V4C);
        let simd = EmulatedX86V4C;
        assert!(catch_unwind(|| simd.u64_ternary::<-1>([0; 8], [0; 8], [0; 8])).is_err());
        assert!(catch_unwind(|| simd.u64_ternary::<256>([0; 8], [0; 8], [0; 8])).is_err());
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_u64_ternary_contracts() {
        if let Some(simd) = crate::native::NativeX86V4C::new() {
            u64_ternary(simd);
        }
    }

    #[test]
    fn ifma_truncation_and_accumulator_wrap() {
        let simd = EmulatedX86V4C;
        let values = [0, 1, (1 << 52) - 1, 1 << 52, u64::MAX];
        let mask = (1u128 << 52) - 1;
        for a in values {
            for b in values {
                for accumulator in values {
                    let product = (a as u128 & mask) * (b as u128 & mask);
                    let lo = simd.u64_madd52lo(
                        simd.u64_splat(accumulator),
                        simd.u64_splat(a),
                        simd.u64_splat(b),
                    );
                    let hi = simd.u64_madd52hi(
                        simd.u64_splat(accumulator),
                        simd.u64_splat(a),
                        simd.u64_splat(b),
                    );
                    assert_eq!(lo, [accumulator.wrapping_add((product & mask) as u64); 8]);
                    assert_eq!(hi, [accumulator.wrapping_add((product >> 52) as u64); 8]);
                }
            }
        }
    }

    /// Each 64-bit matrix acts on its own group of eight bytes.
    #[commonware_macros::stability(ALPHA)]
    #[commonware_macros::test_group("miri")]
    #[test]
    fn gfni_affine() {
        // Rotate the identity matrix by one more row for each group of eight bytes.
        let simd = EmulatedX86V4C;
        let input = core::array::from_fn(|i| (i as u8).wrapping_mul(37));
        let rows = core::array::from_fn(|i| 0x0102_0408_1020_4080u64.rotate_left(8 * i as u32));

        // Rotating rows left rotates the bits of each result byte right, before the final XOR.
        let expected = core::array::from_fn(|i| input[i].rotate_right((i / 8) as u32) ^ 0x63);
        assert_eq!(simd.u8_gf_affine::<0x63>(input, rows), expected);
    }

    #[test]
    fn gfni_all_byte_products() {
        let simd = EmulatedX86V4C;
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                // Polynomial multiplication followed by long division by x^8+x^4+x^3+x+1.
                let mut product = 0u16;
                for bit in 0..8 {
                    if (b >> bit) & 1 != 0 {
                        product ^= (a as u16) << bit;
                    }
                }
                for bit in (8..16).rev() {
                    if product & (1 << bit) != 0 {
                        product ^= 0x11b << (bit - 8);
                    }
                }
                assert_eq!(
                    simd.u8_gf_mul(simd.u8_splat(a), simd.u8_splat(b)),
                    [product as u8; 64]
                );
            }
        }
    }

    fn aes_rounds<S: X86V4C>(simd: S) {
        // FIPS 197 Appendix B AES-128 test vector across all 4 lanes.
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected_ct: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];

        // Expand the round keys independently of the instructions under test.
        let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut rks = [[0u8; 16]; 11];
        rks[0] = key;
        for r in 0..10 {
            let prev = rks[r];
            let mut next = [0u8; 16];
            next[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ rcon[r];
            next[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
            next[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
            next[3] = prev[3] ^ AES_SBOX[prev[12] as usize];
            for i in 4..16 {
                next[i] = prev[i] ^ next[i - 4];
            }
            rks[r + 1] = next;
        }

        // All four lanes must reproduce the same ciphertext.
        let splat16 = |b: [u8; 16]| -> [u8; 64] { array::from_fn(|i| b[i % 16]) };
        let mut st = simd.u8_xor(simd.u8_load(&splat16(pt)), simd.u8_load(&splat16(rks[0])));
        for rk in &rks[1..10] {
            st = simd.aes_enc_round(st, simd.u8_load(&splat16(*rk)));
        }
        st = simd.aes_enc_last(st, simd.u8_load(&splat16(rks[10])));
        let mut out = [0u8; 64];
        simd.u8_store(st, &mut out);
        assert_eq!(out, splat16(expected_ct));

        // Broadcasting a round key must preserve word order in every lane.
        let quad = [0x1122_3344u32, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff00];
        let mut bcast_out = [0u32; 16];
        simd.u32_store(
            simd.u32_broadcast_u32x4(simd.u32x4_load(&quad)),
            &mut bcast_out,
        );
        assert_eq!(bcast_out, array::from_fn(|i| quad[i % 4]));
    }

    #[test]
    fn aes_contracts() {
        aes_rounds(EmulatedX86V4C);
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_aes_contracts() {
        if let Some(simd) = NativeX86V4C::new() {
            aes_rounds(simd);
        }
    }

    struct ZeroUpperLiveOp {
        w0: [u32; 16],
        w1: [u32; 16],
        l0: [u64; 8],
        l1: [u64; 8],
        q0: [u32; 4],
        q1: [u32; 4],
    }

    impl<S: crate::Simd> crate::Operation<S> for &ZeroUpperLiveOp {
        type Output = ([u32; 16], [u64; 8], [u32; 4]);

        fn portable(self, _simd: S) -> Self::Output {
            unreachable!("only executed on X86V4C profiles")
        }

        #[inline(always)]
        fn x86_v4c(self, simd: S) -> Self::Output
        where
            S: X86V4C,
        {
            let vw = simd.u32_rotate_right::<11>(
                simd.u32_add(simd.u32_load(&self.w0), simd.u32_load(&self.w1)),
            );
            let vl = simd.u64_xor(simd.u64_load(&self.l0), simd.u64_load(&self.l1));
            let vq = simd.u32x4_add(simd.u32x4_load(&self.q0), simd.u32x4_load(&self.q1));
            simd.zero_upper();
            let mut out_w = [0u32; 16];
            let mut out_l = [0u64; 8];
            let mut out_q = [0u32; 4];
            simd.u32_store(simd.u32_xor(vw, simd.u32_load(&self.w1)), &mut out_w);
            simd.u64_store(simd.u64_add(vl, simd.u64_load(&self.l0)), &mut out_l);
            simd.u32x4_store(simd.u32x4_xor(vq, simd.u32x4_load(&self.q1)), &mut out_q);
            (out_w, out_l, out_q)
        }
    }

    fn zero_upper_fixture() -> ZeroUpperLiveOp {
        ZeroUpperLiveOp {
            w0: array::from_fn(|i| 0x1357_9bdfu32.wrapping_mul((i + 1) as u32)),
            w1: array::from_fn(|i| 0x2468_ace0u32.wrapping_add((i * 17) as u32)),
            l0: array::from_fn(|i| 0x0123_4567_89ab_cdefu64.rotate_left((i * 7) as u32)),
            l1: array::from_fn(|i| 0xfedc_ba98_7654_3210u64.wrapping_add(i as u64 * 29)),
            q0: [0x1111_2222, 0x3333_4444, 0x5555_6666, 0x7777_8888],
            q1: [0x9999_aaaa, 0xbbbb_cccc, 0xdddd_eeee, 0xffff_0001],
        }
    }

    #[test]
    fn zero_upper_preserves_live_vectors() {
        let op = zero_upper_fixture();
        let (got_w, got_l, got_q) = EmulatedX86V4C.execute(&op);
        let exp_w: [u32; 16] =
            array::from_fn(|i| op.w0[i].wrapping_add(op.w1[i]).rotate_right(11) ^ op.w1[i]);
        let exp_l: [u64; 8] = array::from_fn(|i| (op.l0[i] ^ op.l1[i]).wrapping_add(op.l0[i]));
        let exp_q: [u32; 4] = array::from_fn(|i| op.q0[i].wrapping_add(op.q1[i]) ^ op.q1[i]);
        assert_eq!((got_w, got_l, got_q), (exp_w, exp_l, exp_q));
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_zero_upper_preserves_live_vectors() {
        if let Some(simd) = NativeX86V4C::new() {
            let op = zero_upper_fixture();
            assert_eq!(simd.execute(&op), EmulatedX86V4C.execute(&op));
        }
    }
}
