//! Emulation of the x86v4c instruction profile.

use crate::X86V4C;

/// Emulated x86v4c execution token with 64 byte, 16 u32, and eight u64 lanes.
///
/// Executes the x86v4c operation path without requiring native hardware features.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmulatedX86V4C;

super::common::impl_common!(EmulatedX86V4C, 64, 16, 8, x86_v4c);

impl X86V4C for EmulatedX86V4C {
    #[inline]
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

    #[inline]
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

    #[inline]
    fn sha256_msg1(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        let next = [a[1], a[2], a[3], b[0]];
        core::array::from_fn(|i| {
            let x = next[i];
            a[i].wrapping_add(x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3))
        })
    }

    #[inline]
    fn sha256_msg2(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        let mut r = [0u32; 4];
        for i in 0..4 {
            let x = if i < 2 { b[i + 2] } else { r[i - 2] };
            r[i] = a[i].wrapping_add(x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10));
        }
        r
    }

    #[inline]
    fn u32_ternary<const MASK: i32>(self, a: Self::U32, b: Self::U32, c: Self::U32) -> Self::U32 {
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

    #[inline]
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

    #[inline]
    fn u8_shuffle128(self, value: Self::U8, indices: Self::U8) -> Self::U8 {
        core::array::from_fn(|i| {
            if indices[i] & 0x80 != 0 {
                0
            } else {
                value[i / 16 * 16 + (indices[i] & 15) as usize]
            }
        })
    }

    #[inline]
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

    #[inline]
    fn u32_unpackhi64(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + 2 + i % 2;
            if i % 4 < 2 { a[source] } else { b[source] }
        })
    }

    #[inline]
    fn u32_shuffle128<const MASK: i32>(self, value: Self::U32) -> Self::U32 {
        assert!((0..256).contains(&MASK));
        core::array::from_fn(|i| {
            let group = i / 4 * 4;
            let selector = ((MASK >> (2 * (i % 4))) & 3) as usize;
            value[group + selector]
        })
    }

    #[inline]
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

    #[inline]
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

    #[inline]
    fn u32_unpacklo32(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + i % 4 / 2;
            if i % 2 == 0 { a[source] } else { b[source] }
        })
    }

    #[inline]
    fn u32_unpackhi32(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + 2 + i % 4 / 2;
            if i % 2 == 0 { a[source] } else { b[source] }
        })
    }

    #[inline]
    fn u32_unpacklo64(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        core::array::from_fn(|i| {
            let source = i / 4 * 4 + i % 2;
            if i % 4 < 2 { a[source] } else { b[source] }
        })
    }

    #[inline]
    fn u32_broadcast_u32x4(self, value: Self::U32x4) -> Self::U32 {
        core::array::from_fn(|i| value[i % 4])
    }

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
    fn u64_madd52lo(self, acc: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
        const MASK: u64 = (1 << 52) - 1;
        core::array::from_fn(|i| {
            let product = u128::from(a[i] & MASK) * u128::from(b[i] & MASK);
            acc[i].wrapping_add(product as u64 & MASK)
        })
    }
    fn u64_madd52hi(self, acc: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
        const MASK: u64 = (1 << 52) - 1;
        core::array::from_fn(|i| {
            let product = u128::from(a[i] & MASK) * u128::from(b[i] & MASK);
            acc[i].wrapping_add((product >> 52) as u64)
        })
    }

    #[inline]
    fn aes_enc_round(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        let mut out = [0u8; 64];
        for lane in 0..4 {
            let base = lane * 16;
            let mut s = [0u8; 16];
            for i in 0..16 {
                s[i] = AES_SBOX[state[base + AES_SHIFT_ROWS[i]] as usize];
            }
            for col in 0..4 {
                let c = col * 4;
                let a = s[c];
                let b = s[c + 1];
                let cc = s[c + 2];
                let d = s[c + 3];
                let sum = a ^ b ^ cc ^ d;
                out[base + c] = a ^ sum ^ xtime(a ^ b) ^ round_key[base + c];
                out[base + c + 1] = b ^ sum ^ xtime(b ^ cc) ^ round_key[base + c + 1];
                out[base + c + 2] = cc ^ sum ^ xtime(cc ^ d) ^ round_key[base + c + 2];
                out[base + c + 3] = d ^ sum ^ xtime(d ^ a) ^ round_key[base + c + 3];
            }
        }
        out
    }

    #[inline]
    fn aes_enc_last(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        core::array::from_fn(|i| {
            let base = i / 16 * 16;
            AES_SBOX[state[base + AES_SHIFT_ROWS[i % 16]] as usize] ^ round_key[i]
        })
    }

    #[inline]
    fn u64_clmul<const IMM: i32>(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        assert!((0..256).contains(&IMM));
        let a_sel = (IMM & 1) as usize;
        let b_sel = ((IMM >> 4) & 1) as usize;
        let mut out = [0u64; 8];
        for g in 0..4 {
            let lhs = u128::from(a[2 * g + a_sel]);
            let rhs = b[2 * g + b_sel];
            let mut prod = 0u128;
            for bit in 0..64 {
                if (rhs >> bit) & 1 != 0 {
                    prod ^= lhs << bit;
                }
            }
            out[2 * g] = prod as u64;
            out[2 * g + 1] = (prod >> 64) as u64;
        }
        out
    }
}

const AES_SHIFT_ROWS: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];

#[inline]
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[cfg(test)]
mod tests {
    use super::{super::test_utils::words, EmulatedX86V4C};
    use crate::{Simd, X86V4C};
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

    fn aes_and_clmul<S: X86V4C>(simd: S) {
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
        let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut rks = [[0u8; 16]; 11];
        rks[0] = key;
        for r in 0..10 {
            let prev = rks[r];
            let mut next = [0u8; 16];
            next[0] = prev[0] ^ super::AES_SBOX[prev[13] as usize] ^ rcon[r];
            next[1] = prev[1] ^ super::AES_SBOX[prev[14] as usize];
            next[2] = prev[2] ^ super::AES_SBOX[prev[15] as usize];
            next[3] = prev[3] ^ super::AES_SBOX[prev[12] as usize];
            for i in 4..16 {
                next[i] = prev[i] ^ next[i - 4];
            }
            rks[r + 1] = next;
        }
        let splat16 = |b: [u8; 16]| -> [u8; 64] { core::array::from_fn(|i| b[i % 16]) };
        let mut st = simd.u8_xor(simd.u8_load(&splat16(pt)), simd.u8_load(&splat16(rks[0])));
        for rk in &rks[1..10] {
            st = simd.aes_enc_round(st, simd.u8_load(&splat16(*rk)));
        }
        st = simd.aes_enc_last(st, simd.u8_load(&splat16(rks[10])));
        let mut out = [0u8; 64];
        simd.u8_store(st, &mut out);
        assert_eq!(out, splat16(expected_ct));

        // Carry-less multiplication for all four selector combinations (0x00, 0x01, 0x10, 0x11).
        let a: [u64; 8] = [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            1,
            u64::MAX,
            0x8000_0000_0000_0001,
            0x5555_5555_5555_5555,
            0xdead_beef_cafe_babe,
            0x0000_0000_0000_0000,
        ];
        let b: [u64; 8] = [
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
            u64::MAX,
            1,
            0xaaaa_aaaa_aaaa_aaaa,
            0x8000_0000_0000_0000,
            0x0001_0002_0003_0004,
            0xffff_0000_ffff_0000,
        ];
        let av = simd.u64_load(&a);
        let bv = simd.u64_load(&b);
        macro_rules! check_clmul {
            ($($imm:literal),*) => { $(
                let mut got = [0u64; 8];
                simd.u64_store(simd.u64_clmul::<$imm>(av, bv), &mut got);
                for g in 0..4 {
                    let lhs = u128::from(a[2 * g + (($imm & 1) as usize)]);
                    let rhs = b[2 * g + ((($imm >> 4) & 1) as usize)];
                    let mut prod = 0u128;
                    for bit in 0..64 {
                        if (rhs >> bit) & 1 != 0 {
                            prod ^= lhs << bit;
                        }
                    }
                    assert_eq!(got[2 * g], prod as u64);
                    assert_eq!(got[2 * g + 1], (prod >> 64) as u64);
                }
            )* };
        }
        check_clmul!(0x00, 0x01, 0x02, 0x10, 0x11, 0xee, 0xff);
        // Independent fixed known answer: (X^63 + 1) * (X^63 + 1) = X^126 + 1,
        // and (X^2 + X + 1) * (X + 1) = X^3 + 1 in GF(2)[X].
        let ka = simd.u64_load(&[0x8000_0000_0000_0001, 0x07, 0, 0, 0, 0, 0, 0]);
        let kb = simd.u64_load(&[0x8000_0000_0000_0001, 0x03, 0, 0, 0, 0, 0, 0]);
        let mut kat_out = [0u64; 8];
        simd.u64_store(simd.u64_clmul::<0x00>(ka, kb), &mut kat_out);
        assert_eq!((kat_out[0], kat_out[1]), (1, 1u64 << 62));
        simd.u64_store(simd.u64_clmul::<0x11>(ka, kb), &mut kat_out);
        assert_eq!((kat_out[0], kat_out[1]), (0x09, 0));

        // 128-bit quad broadcast repeats the four u32 lanes into all four 128-bit groups.
        let quad = [0x1122_3344u32, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff00];
        let mut bcast_out = [0u32; 16];
        simd.u32_store(
            simd.u32_broadcast_u32x4(simd.u32x4_load(&quad)),
            &mut bcast_out,
        );
        assert_eq!(bcast_out, core::array::from_fn(|i| quad[i % 4]));
    }

    #[test]
    fn aes_and_clmul_contracts() {
        aes_and_clmul(EmulatedX86V4C);
        let simd = EmulatedX86V4C;
        assert!(catch_unwind(|| simd.u64_clmul::<-1>([0; 8], [0; 8])).is_err());
        assert!(catch_unwind(|| simd.u64_clmul::<256>([0; 8], [0; 8])).is_err());
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn native_aes_and_clmul_contracts() {
        if let Some(simd) = crate::native::NativeX86V4C::new() {
            aes_and_clmul(simd);
        }
    }
}
