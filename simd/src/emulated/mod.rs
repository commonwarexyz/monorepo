//! Array-backed execution tokens that run every instruction profile on any host.
//!
//! These tokens select their corresponding operation paths without using native SIMD
//! instructions. Vectors preserve lane order and wrapping arithmetic at each profile's
//! width. That width is 64 bits for [`EmulatedScalar`], 128 bits for [`EmulatedNeon`],
//! [`EmulatedArmV9`], and [`EmulatedWasmSimd128`], 256 bits for [`EmulatedX86V3`], and
//! 512 bits for [`EmulatedX86V4C`].
//! [`EmulatedScalar`] and [`EmulatedX86V3`] execute the portable path.
//!
//! # Examples
//!
//! ```
//! use commonware_simd::{emulated::EmulatedX86V4C, Simd};
//!
//! let simd = EmulatedX86V4C;
//! let sum = simd.u64_add(simd.u64_splat(u64::MAX), simd.u64_splat(1));
//! let mut output = [0; 8];
//! simd.u64_store(sum, &mut output);
//! assert_eq!(output, [0; 8]);
//! ```

mod arm_v9;
mod common;
mod neon;
mod scalar;
mod wasm_simd128;
mod x86_v3;
mod x86_v4c;

pub use arm_v9::EmulatedArmV9;
pub use neon::EmulatedNeon;
pub use scalar::EmulatedScalar;
pub use wasm_simd128::EmulatedWasmSimd128;
pub use x86_v3::EmulatedX86V3;
pub use x86_v4c::EmulatedX86V4C;

#[cfg(test)]
mod test_utils {
    //! Shared scalar oracles for emulator unit tests.

    use super::{EmulatedArmV9, EmulatedNeon};
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    use crate::native::{NativeArmV9, NativeNeon};
    use crate::{Neon, Simd};
    #[cfg(panic = "unwind")]
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::{vec, vec::Vec};

    fn bytes<S: Simd>(simd: S, v: S::U8) -> Vec<u8> {
        let mut out = vec![0xa5; S::U8_LANES + 1];
        simd.u8_store(v, &mut out);
        assert_eq!(out.pop(), Some(0xa5));
        out
    }
    fn shorts<S: Simd>(simd: S, v: S::U16) -> Vec<u16> {
        let mut out = vec![0xa5; S::U16_LANES + 1];
        simd.u16_store(v, &mut out);
        assert_eq!(out.pop(), Some(0xa5));
        out
    }
    pub fn words<S: Simd>(simd: S, v: S::U32) -> Vec<u32> {
        let mut out = vec![0xa5; S::U32_LANES + 1];
        simd.u32_store(v, &mut out);
        assert_eq!(out.pop(), Some(0xa5));
        out
    }
    fn longs<S: Simd>(simd: S, v: S::U64) -> Vec<u64> {
        let mut out = vec![0xa5; S::U64_LANES + 1];
        simd.u64_store(v, &mut out);
        assert_eq!(out.pop(), Some(0xa5));
        out
    }

    pub fn common<S: Simd>(simd: S) {
        let a: Vec<u8> = (0..S::U8_LANES)
            .map(|i| (i as u8).wrapping_mul(73).wrapping_add(0x81))
            .collect();
        let b: Vec<u8> = a.iter().map(|v| v.rotate_left(3) ^ 0xa6).collect();
        let av = simd.u8_load(&a);
        let bv = simd.u8_load(&b);
        for len in 0..=S::U8_LANES {
            let mut expected = vec![0; S::U8_LANES];
            expected[..len].copy_from_slice(&a[..len]);
            assert_eq!(bytes(simd, simd.u8_load_partial(&a[..len])), expected);
            let mut out = vec![0xa5; S::U8_LANES + 2];
            simd.u8_store_partial(av, &mut out[1..len + 1]);
            assert_eq!(&out[1..len + 1], &a[..len]);
            assert_eq!(out[0], 0xa5);
            assert!(out[len + 1..].iter().all(|v| *v == 0xa5));
            assert_eq!(
                simd.u8_xor_fold(simd.u8_load_partial(&a[..len])),
                a[..len].iter().fold(0, |acc, v| acc ^ v)
            );
        }
        #[cfg(panic = "unwind")]
        for len in [S::U8_LANES + 1, S::U8_LANES + 17] {
            let mut out = vec![0xa5; len];
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u8_load_partial(&out))).is_err());
            assert!(
                catch_unwind(AssertUnwindSafe(|| simd.u8_store_partial(av, &mut out))).is_err()
            );
            assert_eq!(out, vec![0xa5; len]);
        }
        assert_eq!(
            bytes(simd, simd.u8_and(av, bv)),
            a.iter().zip(&b).map(|(x, y)| x & y).collect::<Vec<_>>()
        );
        byte_operations(simd, &a, &b);
        fn byte_shift<S: Simd, const N: u32>(simd: S, a: &[u8]) {
            assert_eq!(
                bytes(simd, simd.u8_shl::<N>(simd.u8_load(a))),
                a.iter().map(|x| x << N).collect::<Vec<_>>()
            );
            assert_eq!(
                bytes(simd, simd.u8_shr::<N>(simd.u8_load(a))),
                a.iter().map(|x| x >> N).collect::<Vec<_>>()
            );
        }
        macro_rules! byte_shifts { ($($n:literal),*) => { $(byte_shift::<S,$n>(simd,&a);)* }; }
        byte_shifts!(0, 1, 2, 3, 4, 5, 6, 7);
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u8_shl::<8>(av))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u8_shr::<8>(av))).is_err());
        }

        short_operations(simd);

        let a: Vec<u32> = (0..S::U32_LANES)
            .map(|i| {
                0xfedc_ba98u32
                    .rotate_left(i as u32)
                    .wrapping_add(i as u32 * 137)
            })
            .collect();
        let b: Vec<u32> = (0..S::U32_LANES)
            .map(|i| 0x1357_2468u32.wrapping_mul(i as u32 + 1))
            .collect();
        let mask: Vec<u32> = (0..S::U32_LANES)
            .map(|i| [0, u32::MAX, 0xa53c_7e81, 0x8000_0001][i % 4])
            .collect();
        let av = simd.u32_load(&a);
        let bv = simd.u32_load(&b);
        for (x, y) in [(0, 1), (u32::MAX, 1), (0, u32::MAX)] {
            assert_eq!(
                words(simd, simd.u32_sub(simd.u32_splat(x), simd.u32_splat(y))),
                vec![x.wrapping_sub(y); S::U32_LANES]
            );
        }
        for (actual, expected) in [
            (
                simd.u32_sub(av, bv),
                a.iter()
                    .zip(&b)
                    .map(|(x, y)| x.wrapping_sub(*y))
                    .collect::<Vec<_>>(),
            ),
            (
                simd.u32_and(av, bv),
                a.iter().zip(&b).map(|(x, y)| x & y).collect(),
            ),
            (
                simd.u32_or(av, bv),
                a.iter().zip(&b).map(|(x, y)| x | y).collect(),
            ),
            (
                simd.u32_select(simd.u32_load(&mask), av, bv),
                (0..a.len())
                    .map(|i| (mask[i] & a[i]) | (!mask[i] & b[i]))
                    .collect(),
            ),
            (
                simd.u32_mul(av, bv),
                a.iter().zip(&b).map(|(x, y)| x.wrapping_mul(*y)).collect(),
            ),
            (
                simd.u32_min(av, bv),
                a.iter().zip(&b).map(|(x, y)| *x.min(y)).collect(),
            ),
            (
                simd.u32_max(av, bv),
                a.iter().zip(&b).map(|(x, y)| *x.max(y)).collect(),
            ),
        ] {
            assert_eq!(words(simd, actual), expected);
        }

        // Every lane holds different operands, so a product of the wrong lanes differs.
        let products = |parity: usize| -> Vec<u64> {
            (0..S::U64_LANES)
                .map(|i| u64::from(a[2 * i + parity]) * u64::from(b[2 * i + parity]))
                .collect()
        };
        assert_eq!(longs(simd, simd.u32_mul_even(av, bv)), products(0));
        assert_eq!(longs(simd, simd.u32_mul_odd(av, bv)), products(1));
        for (x, y) in [
            (u32::MAX, u32::MAX),
            (u32::MAX, 1),
            (1 << 31, 2),
            (0, u32::MAX),
        ] {
            let (xv, yv) = (simd.u32_splat(x), simd.u32_splat(y));
            let product = u64::from(x) * u64::from(y);
            assert_eq!(
                words(simd, simd.u32_mul(xv, yv)),
                vec![product as u32; S::U32_LANES]
            );
            assert_eq!(
                longs(simd, simd.u32_mul_even(xv, yv)),
                vec![product; S::U64_LANES]
            );
            assert_eq!(
                longs(simd, simd.u32_mul_odd(xv, yv)),
                vec![product; S::U64_LANES]
            );
            assert_eq!(
                words(simd, simd.u32_min(xv, yv)),
                vec![x.min(y); S::U32_LANES]
            );
            assert_eq!(
                words(simd, simd.u32_max(xv, yv)),
                vec![x.max(y); S::U32_LANES]
            );
        }
        macro_rules! word_shifts { ($($n:literal),*) => { $(
            assert_eq!(words(simd,simd.u32_shl::<$n>(av)),a.iter().map(|x| x << $n).collect::<Vec<_>>());
            assert_eq!(words(simd,simd.u32_shr::<$n>(av)),a.iter().map(|x| x >> $n).collect::<Vec<_>>());
        )* }; }
        word_shifts!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31
        );
        macro_rules! word_rotations { ($($n:literal),*) => { $(
            assert_eq!(words(simd,simd.u32_rotate_right::<$n>(av)),a.iter().map(|x| x.rotate_right($n)).collect::<Vec<_>>());
        )* }; }
        word_rotations!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31
        );
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_rotate_right::<32>(av))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_shl::<32>(av))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_shr::<32>(av))).is_err());
        }

        // Rotate every possible source into lane zero, crossing every group boundary. Each
        // index is in range or offset from it by a whole multiple of the range.
        for source in 0..2 * S::U32_LANES {
            for offset in [0, 1, 2, 3, 0x1000, u32::MAX / (2 * S::U32_LANES as u32)] {
                let idx: Vec<u32> = (0..S::U32_LANES)
                    .map(|i| {
                        (((source + i) % S::U32_LANES) as u32)
                            .wrapping_add(offset.wrapping_mul(S::U32_LANES as u32))
                    })
                    .collect();
                assert_eq!(
                    words(simd, simd.u32_permute(av, simd.u32_load(&idx))),
                    idx.iter()
                        .map(|i| a[*i as usize % S::U32_LANES])
                        .collect::<Vec<_>>()
                );
                let idx: Vec<u32> = (0..S::U32_LANES)
                    .map(|i| {
                        (((source + i) % (2 * S::U32_LANES)) as u32)
                            .wrapping_add(offset.wrapping_mul(2 * S::U32_LANES as u32))
                    })
                    .collect();
                assert_eq!(
                    words(simd, simd.u32_permute2(av, bv, simd.u32_load(&idx))),
                    idx.iter()
                        .map(|i| {
                            let i = *i as usize % (2 * S::U32_LANES);
                            if i < a.len() { a[i] } else { b[i - a.len()] }
                        })
                        .collect::<Vec<_>>()
                );
            }
        }

        // Indices near the top of the u32 range reduce modulo the lane count.
        for source in 0..2 * S::U32_LANES {
            let idx: Vec<u32> = (0..S::U32_LANES)
                .map(|i| u32::MAX - ((source + i) % (2 * S::U32_LANES)) as u32)
                .collect();
            let lanes = S::U32_LANES as u32;
            assert_eq!(
                words(simd, simd.u32_permute(av, simd.u32_load(&idx))),
                idx.iter()
                    .map(|i| a[(i % lanes) as usize])
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                words(simd, simd.u32_permute2(av, bv, simd.u32_load(&idx))),
                idx.iter()
                    .map(|i| {
                        let i = (i % (2 * lanes)) as usize;
                        if i < a.len() { a[i] } else { b[i - a.len()] }
                    })
                    .collect::<Vec<_>>()
            );
        }
        assert_eq!(words(simd, av), a);
        assert_eq!(words(simd, bv), b);

        let a: Vec<u64> = (0..S::U64_LANES)
            .map(|i| 0xfedc_ba98_7654_3210u64.rotate_left(i as u32 * 7))
            .collect();
        let b: Vec<u64> = (0..S::U64_LANES)
            .map(|i| 0x1234_5678_9abc_def0u64.wrapping_mul(i as u64 + 1))
            .collect();
        let mask: Vec<u64> = (0..S::U64_LANES)
            .map(|i| 0x81a5_3c7e_0180_ff00u64.rotate_left(i as u32 * 13))
            .collect();
        let av = simd.u64_load(&a);
        let bv = simd.u64_load(&b);
        macro_rules! long_shifts { ($($n:literal),*) => { $(
            assert_eq!(longs(simd,simd.u64_shl::<$n>(av)),a.iter().map(|x| x << $n).collect::<Vec<_>>());
            assert_eq!(longs(simd,simd.u64_shr::<$n>(av)),a.iter().map(|x| x >> $n).collect::<Vec<_>>());
        )* }; }
        long_shifts!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
            46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
        );
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_shl::<64>(av))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_shr::<64>(av))).is_err());
        }
        assert_eq!(
            longs(simd, simd.u64_add(av, bv)),
            a.iter()
                .zip(&b)
                .map(|(x, y)| x.wrapping_add(*y))
                .collect::<Vec<_>>()
        );
        let boundaries = [
            0,
            1,
            u64::MAX - 1,
            u64::MAX,
            (1 << 32) - 1,
            1 << 32,
            (1 << 63) - 1,
            1 << 63,
        ];
        for x in boundaries {
            for y in boundaries {
                assert_eq!(
                    longs(simd, simd.u64_add(simd.u64_splat(x), simd.u64_splat(y))),
                    vec![x.wrapping_add(y); S::U64_LANES]
                );
            }
        }
        // Exercise carry propagation through every bit in every lane.
        for bits in 1..=64 {
            let x = u64::MAX >> (64 - bits);
            assert_eq!(
                longs(simd, simd.u64_add(simd.u64_splat(x), simd.u64_splat(1))),
                vec![x.wrapping_add(1); S::U64_LANES]
            );
        }
        // Distinct operands per lane expose accidental carries between lanes.
        for seed in 0..256u64 {
            let a: Vec<u64> = (0..S::U64_LANES)
                .map(|i| {
                    seed.wrapping_add(i as u64)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                        .rotate_left(i as u32 * 7)
                })
                .collect();
            let b: Vec<u64> = (0..S::U64_LANES)
                .map(|i| {
                    seed.wrapping_mul(0xd1b5_4a32_d192_ed03)
                        .wrapping_add(i as u64)
                        .rotate_right(i as u32 * 13)
                })
                .collect();
            assert_eq!(
                longs(simd, simd.u64_add(simd.u64_load(&a), simd.u64_load(&b))),
                a.iter()
                    .zip(&b)
                    .map(|(x, y)| x.wrapping_add(*y))
                    .collect::<Vec<_>>()
            );
        }
        #[cfg(panic = "unwind")]
        for len in 0..S::U64_LANES {
            let mut out = vec![0xa5; len];
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_load(&out))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_store(av, &mut out))).is_err());
            assert_eq!(out, vec![0xa5; len]);
        }
        for (x, y) in [(0, 1), (u64::MAX, 1), (0, u64::MAX)] {
            assert_eq!(
                longs(simd, simd.u64_sub(simd.u64_splat(x), simd.u64_splat(y))),
                vec![x.wrapping_sub(y); S::U64_LANES]
            );
        }
        assert_eq!(
            longs(simd, simd.u64_sub(av, bv)),
            a.iter()
                .zip(&b)
                .map(|(x, y)| x.wrapping_sub(*y))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            longs(simd, simd.u64_xor(av, bv)),
            a.iter().zip(&b).map(|(x, y)| x ^ y).collect::<Vec<_>>()
        );

        // The second operand is complemented, so swapping operands changes the result.
        assert_eq!(
            longs(simd, simd.u64_andnot(av, bv)),
            a.iter().zip(&b).map(|(x, y)| x & !y).collect::<Vec<_>>()
        );
        assert_eq!(
            longs(simd, simd.u64_andnot(bv, av)),
            a.iter().zip(&b).map(|(x, y)| y & !x).collect::<Vec<_>>()
        );
        assert_eq!(
            longs(
                simd,
                simd.u64_andnot(simd.u64_splat(u64::MAX), simd.u64_splat(0))
            ),
            vec![u64::MAX; S::U64_LANES]
        );
        assert_eq!(
            longs(
                simd,
                simd.u64_andnot(simd.u64_splat(0), simd.u64_splat(u64::MAX))
            ),
            vec![0; S::U64_LANES]
        );
        assert_eq!(
            longs(simd, simd.u64_xor3(av, bv, simd.u64_load(&mask))),
            (0..a.len())
                .map(|i| a[i] ^ b[i] ^ mask[i])
                .collect::<Vec<_>>()
        );
        macro_rules! long_rotations { ($($n:literal),*) => { $(
            assert_eq!(longs(simd,simd.u64_rotate_left::<$n>(av)),a.iter().map(|x| x.rotate_left($n)).collect::<Vec<_>>());
            assert_eq!(longs(simd,simd.u64_rotate_right::<$n>(av)),a.iter().map(|x| x.rotate_right($n)).collect::<Vec<_>>());
        )* }; }
        long_rotations!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
            46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
        );
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_rotate_left::<64>(av))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_rotate_right::<64>(av))).is_err());
            assert!(
                catch_unwind(AssertUnwindSafe(|| simd.u64_rotate_left::<{ u32::MAX }>(av)))
                    .is_err()
            );
        }
        assert_eq!(longs(simd, av), a);
        assert_eq!(
            longs(simd, simd.u64_select(simd.u64_load(&mask), av, bv)),
            (0..a.len())
                .map(|i| (mask[i] & a[i]) | (!mask[i] & b[i]))
                .collect::<Vec<_>>()
        );
        macro_rules! lanes { ($($n:literal),*) => { $(
            if $n < S::U64_LANES {
                assert_eq!(simd.u64_extract::<$n>(av),a[$n]);
                let mut expected=a.clone(); expected[$n]=0x0123_4567_89ab_cdef;
                assert_eq!(longs(simd,simd.u64_insert::<$n>(av,expected[$n])),expected);
            } else {
                #[cfg(panic = "unwind")]
                {
                    assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_extract::<$n>(av))).is_err());
                    assert!(catch_unwind(AssertUnwindSafe(|| simd.u64_insert::<$n>(av,0))).is_err());
                    assert_eq!(longs(simd,av),a);
                }
            }
        )* }; }
        lanes!(0, 1, 2, 3, 4, 5, 6, 7, 8, 64);

        // Casts rely on all four element types sharing one vector width.
        assert_eq!(S::U8_LANES, 2 * S::U16_LANES);
        assert_eq!(S::U8_LANES, 4 * S::U32_LANES);
        assert_eq!(S::U8_LANES, 8 * S::U64_LANES);
        let mut patterns: Vec<Vec<u8>> = vec![
            vec![0; S::U8_LANES],
            vec![0xff; S::U8_LANES],
            vec![0x80; S::U8_LANES],
            (0..S::U8_LANES).map(|i| i as u8).collect(),
            (0..S::U8_LANES).map(|i| !(i as u8)).collect(),
        ];
        for seed in 0..32u8 {
            patterns.push(
                (0..S::U8_LANES)
                    .map(|i| {
                        (i as u8)
                            .wrapping_mul(73)
                            .wrapping_add(seed.wrapping_mul(0x9d))
                    })
                    .collect(),
            );
        }
        for pattern in patterns {
            // Expected lanes shift each byte into place, so they hold on any host byte order.
            let expected16: Vec<u16> = (0..S::U16_LANES)
                .map(|i| {
                    (0..2)
                        .map(|j| u16::from(pattern[2 * i + j]) << (8 * j))
                        .sum()
                })
                .collect();
            let expected32: Vec<u32> = (0..S::U32_LANES)
                .map(|i| {
                    (0..4)
                        .map(|j| u32::from(pattern[4 * i + j]) << (8 * j))
                        .sum()
                })
                .collect();
            let expected64: Vec<u64> = (0..S::U64_LANES)
                .map(|i| {
                    (0..8)
                        .map(|j| u64::from(pattern[8 * i + j]) << (8 * j))
                        .sum()
                })
                .collect();
            let value = simd.u8_load(&pattern);
            let as16 = simd.u8_as_u16(value);
            let as32 = simd.u8_as_u32(value);
            let as64 = simd.u8_as_u64(value);
            assert_eq!(shorts(simd, as16), expected16);
            assert_eq!(bytes(simd, simd.u16_as_u8(as16)), pattern);
            assert_eq!(words(simd, simd.u16_as_u32(as16)), expected32);
            assert_eq!(shorts(simd, simd.u32_as_u16(as32)), expected16);
            assert_eq!(
                shorts(simd, simd.u32_as_u16(simd.u16_as_u32(as16))),
                expected16
            );
            assert_eq!(words(simd, as32), expected32);
            assert_eq!(longs(simd, as64), expected64);
            assert_eq!(bytes(simd, simd.u32_as_u8(as32)), pattern);
            assert_eq!(bytes(simd, simd.u64_as_u8(as64)), pattern);
            assert_eq!(longs(simd, simd.u32_as_u64(as32)), expected64);
            assert_eq!(words(simd, simd.u64_as_u32(as64)), expected32);
            assert_eq!(
                words(simd, simd.u64_as_u32(simd.u32_as_u64(as32))),
                expected32
            );
            assert_eq!(
                longs(simd, simd.u32_as_u64(simd.u64_as_u32(as64))),
                expected64
            );
            assert_eq!(bytes(simd, simd.u32_as_u8(simd.u64_as_u32(as64))), pattern);
            assert_eq!(bytes(simd, value), pattern);
        }

        // The even u32 lane of each pair is the low half of the u64 lane, and bytes within
        // a splatted lane are stored least significant first.
        let expected: Vec<u64> = (0..S::U64_LANES)
            .map(|i| {
                let low = 0x0100_0000u64 * (2 * i as u64 + 1) + 0x23 + i as u64;
                let high = 0xdead_0000u64 + 2 * i as u64 + 1;
                low + high * (1 << 32)
            })
            .collect();
        let halves: Vec<u32> = expected
            .iter()
            .flat_map(|v| [(v % (1 << 32)) as u32, (v / (1 << 32)) as u32])
            .collect();
        let value = simd.u32_load(&halves);
        assert_eq!(longs(simd, simd.u32_as_u64(value)), expected);
        assert_eq!(
            words(simd, simd.u64_as_u32(simd.u64_load(&expected))),
            halves
        );
        assert_eq!(
            bytes(simd, simd.u64_as_u8(simd.u64_splat(0x0807_0605_0403_0201))),
            (0..S::U8_LANES)
                .map(|i| (i % 8) as u8 + 1)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            bytes(simd, simd.u32_as_u8(simd.u32_splat(0x0403_0201))),
            (0..S::U8_LANES)
                .map(|i| (i % 4) as u8 + 1)
                .collect::<Vec<_>>()
        );

        // The even u16 lane of each pair is the low half of the u32 lane.
        assert_eq!(
            shorts(simd, simd.u32_as_u16(simd.u32_splat(0x0002_0001))),
            (0..S::U16_LANES)
                .map(|i| (i % 2) as u16 + 1)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            bytes(simd, simd.u16_as_u8(simd.u16_splat(0x0201))),
            (0..S::U8_LANES)
                .map(|i| (i % 2) as u8 + 1)
                .collect::<Vec<_>>()
        );
    }

    /// The two's complement value of a 16-bit lane.
    fn signed(x: u16) -> i64 {
        if x < 1 << 15 {
            i64::from(x)
        } else {
            i64::from(x) - (1 << 16)
        }
    }

    fn short_operations<S: Simd>(simd: S) {
        let lanes = S::U16_LANES;
        let a: Vec<u16> = (0..lanes)
            .map(|i| 0xfedcu16.rotate_left(i as u32).wrapping_add(i as u16 * 137))
            .collect();
        let b: Vec<u16> = (0..lanes)
            .map(|i| 0x1357u16.wrapping_mul(i as u16 + 1))
            .collect();
        let av = simd.u16_load(&a);
        assert_eq!(shorts(simd, av), a);
        assert_eq!(shorts(simd, simd.u16_splat(0x8001)), vec![0x8001; lanes]);

        // Lane-wise arithmetic matches its scalar definition in both operand orders.
        fn binary(x: &[u16], y: &[u16], f: fn(u16, u16) -> u16) -> Vec<u16> {
            x.iter().zip(y).map(|(x, y)| f(*x, *y)).collect()
        }
        let check = |x: &[u16], y: &[u16]| {
            let xv = simd.u16_load(x);
            let yv = simd.u16_load(y);
            for (actual, expected) in [
                (simd.u16_add(xv, yv), binary(x, y, u16::wrapping_add)),
                (simd.u16_sub(xv, yv), binary(x, y, u16::wrapping_sub)),
                (simd.u16_mul(xv, yv), binary(x, y, u16::wrapping_mul)),
                (
                    simd.u16_mul_high(xv, yv),
                    binary(x, y, |x, y| {
                        ((u32::from(x) * u32::from(y)) / (1 << 16)) as u16
                    }),
                ),
                (simd.u16_min(xv, yv), binary(x, y, u16::min)),
                (simd.u16_and(xv, yv), binary(x, y, |x, y| x & y)),
                (simd.u16_xor(xv, yv), binary(x, y, |x, y| x ^ y)),
            ] {
                assert_eq!(shorts(simd, actual), expected);
            }
            assert_eq!(
                words(simd, simd.u16_mul_add_pairs(xv, yv)),
                (0..lanes / 2)
                    .map(|i| {
                        let sum = signed(x[2 * i]) * signed(y[2 * i])
                            + signed(x[2 * i + 1]) * signed(y[2 * i + 1]);
                        sum.rem_euclid(1 << 32) as u32
                    })
                    .collect::<Vec<_>>()
            );
        };
        check(&a, &b);
        check(&b, &a);
        check(&a, &a);

        // Every pair of boundary values, with distinct pairs in neighboring lanes.
        let boundaries = [
            0u16, 1, 2, 0x00ff, 0x0100, 0x7ffe, 0x7fff, 0x8000, 0x8001, 0xfffe, 0xffff,
        ];
        let pairs: Vec<(u16, u16)> = boundaries
            .iter()
            .flat_map(|x| boundaries.iter().map(move |y| (*x, *y)))
            .collect();
        for start in 0..pairs.len() {
            let (x, y): (Vec<u16>, Vec<u16>) =
                (0..lanes).map(|i| pairs[(start + i) % pairs.len()]).unzip();
            check(&x, &y);
        }

        // Only 0x8000 in all four lanes of a pair gives a sum of 2^31, beyond the signed
        // 32-bit range.
        for (x, expected) in [(0x8000, 0x8000_0000), (0x7fff, 0x7ffe_0002), (0xffff, 2)] {
            assert_eq!(
                words(
                    simd,
                    simd.u16_mul_add_pairs(simd.u16_splat(x), simd.u16_splat(x))
                ),
                vec![expected; S::U32_LANES]
            );
        }

        macro_rules! short_shifts { ($($n:literal),*) => { $(
            assert_eq!(shorts(simd,simd.u16_shl::<$n>(av)),a.iter().map(|x| x << $n).collect::<Vec<_>>());
            assert_eq!(shorts(simd,simd.u16_shr::<$n>(av)),a.iter().map(|x| x >> $n).collect::<Vec<_>>());
        )* }; }
        short_shifts!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u16_shl::<16>(av))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u16_shr::<16>(av))).is_err());
        }
        assert_eq!(shorts(simd, av), a);
    }

    fn byte_operations<S: Simd>(simd: S, a: &[u8], b: &[u8]) {
        let lanes = S::U8_LANES;
        let av = simd.u8_load(a);
        let bv = simd.u8_load(b);

        // Every index value, including all out-of-range ones, at several lane positions.
        let table: [u8; 16] = core::array::from_fn(|i| 0x83u8.wrapping_add(i as u8 * 7));
        let loaded = simd.u8_table_load(&table);
        let indices: Vec<u8> = (0..=255).collect();
        for shift in [0, 1, lanes / 2] {
            let mut rotated = indices.clone();
            rotated.rotate_left(shift);
            for chunk in rotated.chunks_exact(lanes) {
                assert_eq!(
                    bytes(simd, simd.u8_table_lookup(loaded, simd.u8_load(chunk))),
                    chunk
                        .iter()
                        .map(|i| table.get(usize::from(*i)).copied().unwrap_or(0))
                        .collect::<Vec<_>>()
                );
            }
        }

        // Lane-wise arithmetic and comparisons match their scalar definitions in both
        // operand orders.
        fn binary(x: &[u8], y: &[u8], f: fn(u8, u8) -> u8) -> Vec<u8> {
            x.iter().zip(y).map(|(x, y)| f(*x, *y)).collect()
        }
        fn mask(condition: bool) -> u8 {
            if condition { u8::MAX } else { 0 }
        }
        let check = |x: &[u8], y: &[u8]| {
            let xv = simd.u8_load(x);
            let yv = simd.u8_load(y);
            for (actual, expected) in [
                (simd.u8_or(xv, yv), binary(x, y, |x, y| x | y)),
                (simd.u8_add(xv, yv), binary(x, y, u8::wrapping_add)),
                (simd.u8_sub(xv, yv), binary(x, y, u8::wrapping_sub)),
                (
                    simd.u8_add_saturating(xv, yv),
                    binary(x, y, u8::saturating_add),
                ),
                (
                    simd.u8_sub_saturating(xv, yv),
                    binary(x, y, u8::saturating_sub),
                ),
                (simd.u8_min(xv, yv), binary(x, y, u8::min)),
                (simd.u8_max(xv, yv), binary(x, y, u8::max)),
                (simd.u8_eq(xv, yv), binary(x, y, |x, y| mask(x == y))),
                (simd.u8_gt(xv, yv), binary(x, y, |x, y| mask(x > y))),
            ] {
                assert_eq!(bytes(simd, actual), expected);
            }
        };
        check(a, b);
        check(b, a);
        check(a, a);

        // Every pair of boundary values, with distinct pairs in neighboring lanes.
        let boundaries = [0u8, 1, 0x0f, 0x10, 0x7f, 0x80, 0x81, 0xfe, 0xff];
        let pairs: Vec<(u8, u8)> = boundaries
            .iter()
            .flat_map(|x| boundaries.iter().map(move |y| (*x, *y)))
            .collect();
        for start in 0..pairs.len() {
            let (x, y): (Vec<u8>, Vec<u8>) =
                (0..lanes).map(|i| pairs[(start + i) % pairs.len()]).unzip();
            check(&x, &y);
        }

        let movemask = |x: &[u8]| (0..lanes).fold(0u64, |m, i| m | (u64::from(x[i] >> 7) << i));
        assert_eq!(simd.u8_movemask(av), movemask(a));
        assert_eq!(simd.u8_movemask(bv), movemask(b));
        assert_eq!(simd.u8_movemask(simd.u8_splat(0x7f)), 0);
        assert_eq!(
            simd.u8_movemask(simd.u8_splat(0x80)),
            u64::MAX >> (64 - lanes)
        );
        let eq = simd.u8_eq(av, simd.u8_and(av, bv));
        assert_eq!(
            simd.u8_movemask(eq),
            (0..lanes).fold(0, |m, i| m | (u64::from(a[i] & b[i] == a[i]) << i))
        );
        assert!(!simd.u8_any(simd.u8_splat(0)));
        assert!(!simd.u8_all(simd.u8_splat(0)));
        assert!(simd.u8_any(simd.u8_splat(1)));
        assert!(simd.u8_all(simd.u8_splat(1)));
        for lane in 0..lanes {
            for value in [1, 0x80, 0xff] {
                // One nonzero lane, and one zero lane among nonzero lanes.
                let mut one = vec![0; lanes];
                one[lane] = value;
                let one = simd.u8_load(&one);
                assert!(simd.u8_any(one));
                assert_eq!(simd.u8_all(one), lanes == 1);
                assert_eq!(simd.u8_movemask(one), u64::from(value >> 7) << lane);
                let mut hole = vec![value; lanes];
                hole[lane] = 0;
                let hole = simd.u8_load(&hole);
                assert_eq!(simd.u8_any(hole), lanes > 1);
                assert!(!simd.u8_all(hole));
            }
        }
        assert_eq!(simd.u8_any(av), a.iter().any(|v| *v != 0));
        assert_eq!(simd.u8_all(av), a.iter().all(|v| *v != 0));

        let zipped: Vec<u8> = (0..2 * lanes)
            .map(|j| if j % 2 == 0 { a[j / 2] } else { b[j / 2] })
            .collect();
        assert_eq!(bytes(simd, simd.u8_zip_lo(av, bv)), zipped[..lanes]);
        assert_eq!(bytes(simd, simd.u8_zip_hi(av, bv)), zipped[lanes..]);
        let joined: Vec<u8> = a.iter().chain(b).copied().collect();
        let even: Vec<u8> = (0..lanes).map(|i| joined[2 * i]).collect();
        let odd: Vec<u8> = (0..lanes).map(|i| joined[2 * i + 1]).collect();
        assert_eq!(bytes(simd, simd.u8_unzip_even(av, bv)), even);
        assert_eq!(bytes(simd, simd.u8_unzip_odd(av, bv)), odd);

        // Unzipping a zipped pair recovers the inputs.
        let lo = simd.u8_zip_lo(av, bv);
        let hi = simd.u8_zip_hi(av, bv);
        assert_eq!(bytes(simd, simd.u8_unzip_even(lo, hi)), a);
        assert_eq!(bytes(simd, simd.u8_unzip_odd(lo, hi)), b);
    }

    pub fn basic_common<S: Simd>(simd: S) {
        let a: Vec<u64> = (0..S::U64_LANES).map(|i| u64::MAX >> i).collect();
        let b: Vec<u64> = (0..S::U64_LANES).map(|i| 1u64 << i).collect();
        let av = simd.u64_load(&a);
        let bv = simd.u64_load(&b);
        let cases = [
            (
                simd.u64_and(av, bv),
                a.iter().zip(&b).map(|(a, b)| a & b).collect(),
            ),
            (
                simd.u64_or(av, bv),
                a.iter().zip(&b).map(|(a, b)| a | b).collect(),
            ),
            (simd.u64_shl::<0>(av), a.clone()),
            (simd.u64_shl::<63>(av), a.iter().map(|a| a << 63).collect()),
            (simd.u64_shr::<0>(av), a.clone()),
            (simd.u64_shr::<63>(av), a.iter().map(|a| a >> 63).collect()),
        ];
        for (actual, expected) in cases {
            let mut output = vec![42; S::U64_LANES + 1];
            simd.u64_store(actual, &mut output);
            assert_eq!(&output[..S::U64_LANES], expected);
            assert_eq!(output[S::U64_LANES], 42);
        }

        let words: Vec<u32> = (0..S::U32_LANES)
            .map(|i| u32::MAX.rotate_right(i as u32) ^ (i as u32))
            .collect();
        let v = simd.u32_load(&words);
        let mut output = vec![42; S::U32_LANES + 1];
        for (actual, expected) in [
            (
                simd.u32_add(v, simd.u32_splat(1)),
                words.iter().map(|v| v.wrapping_add(1)).collect::<Vec<_>>(),
            ),
            (
                simd.u32_xor(v, simd.u32_splat(0xdeadbeef)),
                words.iter().map(|v| v ^ 0xdeadbeef).collect(),
            ),
            (simd.u32_rotate_right::<0>(v), words.clone()),
            (
                simd.u32_rotate_right::<31>(v),
                words.iter().map(|v| v.rotate_right(31)).collect(),
            ),
        ] {
            simd.u32_store(actual, &mut output);
            assert_eq!(&output[..S::U32_LANES], expected);
            assert_eq!(output[S::U32_LANES], 42);
        }
        let bytes: Vec<u8> = (0..S::U8_LANES).map(|i| i as u8).collect();
        let mut output = vec![42; S::U8_LANES + 1];
        simd.u8_store(
            simd.u8_xor(simd.u8_load(&bytes), simd.u8_splat(255)),
            &mut output,
        );
        assert_eq!(
            &output[..S::U8_LANES],
            bytes.iter().map(|v| !v).collect::<Vec<_>>()
        );
        assert_eq!(output[S::U8_LANES], 42);

        #[cfg(panic = "unwind")]
        {
            for len in 0..S::U8_LANES {
                let mut output = vec![42; len];
                assert!(catch_unwind(AssertUnwindSafe(|| simd.u8_load(&output))).is_err());
                assert!(
                    catch_unwind(AssertUnwindSafe(
                        || simd.u8_store(simd.u8_splat(0), &mut output)
                    ))
                    .is_err()
                );
                assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_load_le(&output))).is_err());
                assert!(
                    catch_unwind(AssertUnwindSafe(
                        || simd.u32_store_le(simd.u32_splat(0), &mut output)
                    ))
                    .is_err()
                );
                assert_eq!(output, vec![42; len]);
            }
            for len in 0..S::U16_LANES {
                let mut output = vec![42; len];
                assert!(catch_unwind(AssertUnwindSafe(|| simd.u16_load(&output))).is_err());
                assert!(
                    catch_unwind(AssertUnwindSafe(
                        || simd.u16_store(simd.u16_splat(0), &mut output)
                    ))
                    .is_err()
                );
                assert_eq!(output, vec![42; len]);
            }
            for len in 0..S::U32_LANES {
                let mut output = vec![42; len];
                assert!(catch_unwind(AssertUnwindSafe(|| simd.u32_load(&output))).is_err());
                assert!(
                    catch_unwind(AssertUnwindSafe(
                        || simd.u32_store(simd.u32_splat(0), &mut output)
                    ))
                    .is_err()
                );
                assert_eq!(output, vec![42; len]);
            }
        }
    }

    fn polynomial(a: u8, b: u8) -> u16 {
        let mut product = 0;
        for bit in 0..8 {
            if b & (1 << bit) != 0 {
                product ^= (a as u16) << bit;
            }
        }
        product
    }
    // Observe both bytes of U16 without depending on its backend representation.
    fn halves<S: Neon>(simd: S, low: S::U16, high: S::U16) -> Vec<u16> {
        let lo = bytes(simd, simd.u16_narrow_pair(low, high));
        let hi = bytes(
            simd,
            simd.u16_narrow_pair(simd.u16_shr::<8>(low), simd.u16_shr::<8>(high)),
        );
        lo.into_iter()
            .zip(hi)
            .map(|(l, h)| l as u16 | ((h as u16) << 8))
            .collect()
    }
    pub fn neon<S: Neon>(simd: S) {
        let table: Vec<u8> = (0..16).map(|i| 0x83u8.wrapping_add(i * 7)).collect();
        for base in (0..256).step_by(16) {
            let idx: Vec<u8> = (base..base + 16).map(|i| i as u8).collect();
            assert_eq!(
                bytes(
                    simd,
                    simd.u8_table_lookup(simd.u8_table(simd.u8_load(&table)), simd.u8_load(&idx))
                ),
                idx.iter()
                    .map(|i| table.get(*i as usize).copied().unwrap_or(0))
                    .collect::<Vec<_>>()
            );
        }
        // All byte pairs appear across the lanes, including both register halves.
        // Each lane covers all first operands and 16 second operands.
        for a in 0..=255u8 {
            for base in (0..256).step_by(16) {
                let aa: Vec<u8> = (0..16).map(|i| a.wrapping_add(i as u8 * 13)).collect();
                let bb: Vec<u8> = (0..16).map(|i| (base + i) as u8).collect();
                let av = simd.u8_load(&aa);
                let bv = simd.u8_load(&bb);
                let lo = simd.u8_clmul_lo(av, bv);
                let hi = simd.u8_clmul_hi(av, bv);
                let expected: Vec<u16> = aa
                    .iter()
                    .zip(&bb)
                    .map(|(a, b)| polynomial(*a, *b))
                    .collect();
                assert_eq!(halves(simd, lo, hi), expected);
                assert_eq!(
                    bytes(simd, simd.u16_narrow_pair(lo, hi)),
                    expected.iter().map(|x| *x as u8).collect::<Vec<_>>()
                );
            }
        }

        // Every pair of boundary values at every lane position, with distinct pairs in
        // neighboring lanes. The pair 0x8000 * 0x8000 is the only one that saturates.
        let boundaries = [0u16, 1, 0x4000, 0x7fff, 0x8000, 0x8001, 0xc000, 0xffff];
        let pairs: Vec<(u16, u16)> = boundaries
            .iter()
            .flat_map(|x| boundaries.iter().map(move |y| (*x, *y)))
            .collect();
        for start in 0..pairs.len() {
            let (x, y): (Vec<u16>, Vec<u16>) =
                (0..8).map(|i| pairs[(start + i) % pairs.len()]).unzip();
            let expected: Vec<u16> = x
                .iter()
                .zip(&y)
                .map(|(x, y)| {
                    if (*x, *y) == (0x8000, 0x8000) {
                        0x7fff
                    } else {
                        (2 * signed(*x) * signed(*y))
                            .div_euclid(1 << 16)
                            .rem_euclid(1 << 16) as u16
                    }
                })
                .collect();
            assert_eq!(
                shorts(
                    simd,
                    simd.u16_doubling_mul_high(simd.u16_load(&x), simd.u16_load(&y))
                ),
                expected
            );
        }
        for a in [0, 1, 0x8000_0000, u32::MAX] {
            for b in [0, 1, 0x89ab_cdef, u32::MAX] {
                let acc = [u64::MAX, 0x1234_5678_9abc_def0];
                let aa = [a as u64, a.wrapping_add(17) as u64];
                let bb = [b as u64, b.wrapping_add(31) as u64];
                assert_eq!(
                    longs(
                        simd,
                        simd.u32_widen_madd(
                            simd.u64_load(&acc),
                            simd.u64_narrow(simd.u64_load(&aa)),
                            simd.u64_narrow(simd.u64_load(&bb))
                        )
                    ),
                    (0..2)
                        .map(|i| acc[i].wrapping_add(aa[i] * bb[i]))
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    pub fn doubling<S: Neon>(simd: S) {
        let lanes = [
            0,
            1,
            0x7fff_ffff,
            0x8000_0000,
            0x8000_0001,
            u32::MAX,
            0x1234_5678,
        ];
        for a in lanes {
            for b in lanes {
                // Lanes are two's complement integers, and only the square of the most
                // negative one saturates.
                let doubled = 2 * i128::from(a as i32) * i128::from(b as i32);
                let expected = if a == 1 << 31 && b == 1 << 31 {
                    0x7fff_ffff
                } else {
                    (doubled >> 32) as u32
                };
                let (av, bv) = (simd.u32_splat(a), simd.u32_splat(b));
                assert_eq!(
                    words(simd, simd.u32_doubling_mul_high(av, bv)),
                    [expected; 4],
                    "{a:#x} * {b:#x}"
                );

                // Lanes below 2^31 give the quotient that Shoup's multiplication needs.
                if a < 1 << 31 && b < 1 << 31 {
                    assert_eq!(u64::from(expected), (u64::from(a) * u64::from(b)) >> 31);
                }
            }
        }
    }

    #[commonware_macros::test_group("miri")]
    #[test]
    fn widening_multiply_adds() {
        fn check<S: Neon>(simd: S) {
            // Distinct halves expose lane swaps. The first sum in each half wraps.
            let a = simd.u16_load(&[u16::MAX, 1, 2, 3, 4, 5, 6, 7]);
            let b = simd.u16_load(&[u16::MAX, 8, 7, 6, 5, 4, 3, 2]);
            let acc = simd.u32_load(&[u32::MAX, 1, 2, 3]);
            let lo = simd.u16_widen_madd_lo(acc, a, b);
            let hi = simd.u16_widen_madd_hi(acc, a, b);
            assert_eq!(words(simd, lo), [0xfffe_0000, 9, 16, 21]);
            assert_eq!(words(simd, hi), [19, 21, 20, 17]);

            // A full product needs all 64 bits before the wrapping addition.
            let a = simd.u32_load(&[u32::MAX, 2, 3, 4]);
            let b = simd.u32_load(&[u32::MAX, 5, 6, 7]);
            let acc = simd.u64_load(&[u64::MAX, 1]);
            assert_eq!(
                longs(simd, simd.u32_widen_madd_lo(acc, a, b)),
                [0xffff_fffe_0000_0000, 11]
            );
            assert_eq!(longs(simd, simd.u32_widen_madd_hi(acc, a, b)), [17, 29]);
        }

        // Check the scalar models on every host and the hardware profiles where available.
        check(EmulatedNeon);
        check(EmulatedArmV9);
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            if let Some(simd) = NativeNeon::new() {
                check(simd);
            }
            if let Some(simd) = NativeArmV9::new() {
                check(simd);
            }
        }
    }

    pub fn widening<S: Neon>(simd: S) {
        let input = [u64::MAX, 0x1234_5678_9abc_def0];
        let a = simd.u64_narrow(simd.u64_load(&input));
        let mut output = [0; 2];
        simd.u64_store(
            simd.u32_widen_mul(a, simd.u32_half_splat(u32::MAX)),
            &mut output,
        );
        assert_eq!(output, input.map(|v| (v as u32 as u64) * u32::MAX as u64));
        simd.u64_store(
            simd.u32_widen_mul(
                simd.u32_half_add(a, simd.u32_half_splat(1)),
                simd.u32_half_splat(1),
            ),
            &mut output,
        );
        assert_eq!(output, input.map(|v| (v as u32).wrapping_add(1) as u64));
        simd.u64_store(
            simd.u32_widen_mul(simd.u32_half_shl::<31>(a), simd.u32_half_splat(1)),
            &mut output,
        );
        assert_eq!(output, input.map(|v| ((v as u32) << 31) as u64));
    }
}

#[cfg(test)]
mod fixed4_tests {
    use super::{
        EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedWasmSimd128, EmulatedX86V3,
        EmulatedX86V4C,
    };
    use crate::Simd;
    #[cfg(panic = "unwind")]
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::{vec, vec::Vec};

    fn words<S: Simd>(simd: S, value: S::U32x4) -> [u32; 4] {
        let mut output = [0xa5; 5];
        simd.u32x4_store(value, &mut output);
        assert_eq!(output[4], 0xa5);
        output[..4].try_into().unwrap()
    }

    fn contracts<S: Simd>(simd: S) {
        let a = [0x01234567, 0x89abcdef, u32::MAX, 0x80000000];
        let b = [0xfedcba98, 0x76543210, 1, 0x80000000];
        let av = simd.u32x4_load(&a);
        let bv = simd.u32x4_load(&b);
        assert_eq!(words(simd, av), a);
        assert_eq!(
            words(simd, simd.u32x4_add(av, bv)),
            [u32::MAX, u32::MAX, 0, 0]
        );
        assert_eq!(
            words(simd, simd.u32x4_xor(av, bv)),
            [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
        );
        assert_eq!(
            words(simd, simd.u32x4_zip_lo(av, bv)),
            [a[0], b[0], a[1], b[1]]
        );
        assert_eq!(
            words(simd, simd.u32x4_zip_hi(av, bv)),
            [a[2], b[2], a[3], b[3]]
        );
        assert_eq!(
            words(simd, simd.u32x4_zip64_lo(av, bv)),
            [a[0], a[1], b[0], b[1]]
        );
        assert_eq!(
            words(simd, simd.u32x4_zip64_hi(av, bv)),
            [a[2], a[3], b[2], b[3]]
        );
        macro_rules! rot4_test { ($($n:literal),*) => { $(
            assert_eq!(words(simd, simd.u32x4_rotate_right::<$n>(av)), a.map(|x| x.rotate_right($n)));
        )* }; }
        rot4_test!(0, 1, 7, 8, 12, 16, 24, 31);
        #[cfg(panic = "unwind")]
        assert!(catch_unwind(AssertUnwindSafe(|| simd.u32x4_rotate_right::<32>(av))).is_err());
        let mut le_buf = [0u8; 18];
        simd.u32x4_store_le(av, &mut le_buf[1..]);
        assert_eq!(words(simd, simd.u32x4_load_le(&le_buf[1..])), a);
        let mut full_le = vec![0u8; S::U8_LANES + 2];
        let full_a: Vec<u32> = (0..S::U32_LANES)
            .map(|i| 0x1122_3344u32.wrapping_add(i as u32 * 0x0102_0304))
            .collect();
        let full_av = simd.u32_load(&full_a);
        simd.u32_store_le(full_av, &mut full_le[1..]);
        assert_eq!(
            full_le[1..1 + S::U8_LANES],
            full_a
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>()
        );
        let mut reloaded = vec![0u32; S::U32_LANES];
        simd.u32_store(simd.u32_load_le(&full_le[1..]), &mut reloaded);
        assert_eq!(reloaded, full_a);
        let joined = [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]];
        macro_rules! aligns { ($($n:literal),*) => { $(
            assert_eq!(words(simd, simd.u32x4_align::<$n>(av, bv)), joined[$n..$n+4]);
        )* }; }
        aligns!(0, 1, 2, 3, 4);
        macro_rules! blends { ($($mask:literal),*) => { $(
            let mut expected = a;
            for (i, word) in expected.iter_mut().enumerate() {
                if ($mask / (1 << i)) % 2 == 1 { *word = b[i]; }
            }
            assert_eq!(words(simd, simd.u32x4_blend::<$mask>(av, bv)), expected);
        )* }; }
        blends!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        macro_rules! shuffles { ($($mask:literal),*) => { $(
            let mut selectors = $mask;
            let mut expected = [0; 4];
            for word in &mut expected {
                *word = a[selectors % 4];
                selectors /= 4;
            }
            assert_eq!(words(simd, simd.u32x4_shuffle::<$mask>(av)), expected);
        )* }; }
        shuffles!(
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
        for offset in 0..=16 {
            let input: [u8; 49] =
                core::array::from_fn(|i| (i as u8).wrapping_mul(73).wrapping_add(11));
            // Decode by positional accumulation, independently of backend endian conversion.
            let mut expected = [0u32; 4];
            for (i, byte) in input[offset..offset + 16].iter().enumerate() {
                expected[i / 4] = expected[i / 4] * 256 + u32::from(*byte);
            }
            let loaded = simd.u32x4_load_be(&input[offset..]);
            assert_eq!(words(simd, loaded), expected);
            assert_eq!(
                words(simd, simd.u32x4_load_be(&input[offset..offset + 16])),
                expected
            );
            assert_eq!(
                words(simd, simd.u32x4_load_be2(&input[offset..offset + 8])),
                [expected[0], expected[1], 0, 0]
            );
            assert_eq!(
                words(simd, simd.u32x4_load_be2(&input[offset..])),
                [expected[0], expected[1], 0, 0]
            );
            let mut output = [0xa5; 49];
            simd.u32x4_store_be(loaded, &mut output[offset..]);
            assert_eq!(&output[offset..offset + 16], &input[offset..offset + 16]);
            assert!(
                output[..offset]
                    .iter()
                    .chain(&output[offset + 16..])
                    .all(|b| *b == 0xa5)
            );
            let mut output = [0xa5; 18];
            simd.u32x4_store_be(loaded, &mut output[1..]);
            assert_eq!(&output[1..17], &input[offset..offset + 16]);
            assert_eq!((output[0], output[17]), (0xa5, 0xa5));
        }
        let input = [0, u32::MAX, 0x8000_0000, 0x1234_5678, 1, 0];
        let value = simd.u32x4_load(&input[1..]);
        let mut output = [0xa5; 6];
        simd.u32x4_store(value, &mut output[1..]);
        assert_eq!(&output[1..5], &input[1..5]);
        assert_eq!((output[0], output[5]), (0xa5, 0xa5));
        #[cfg(panic = "unwind")]
        {
            for len in 0..16 {
                let mut output = [0xa5; 16];
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u32x4_load_be(&output[..len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(
                        || simd.u32x4_store_be(av, &mut output[..len])
                    ))
                    .is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u32x4_load_le(&output[..len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(
                        || simd.u32x4_store_le(av, &mut output[..len])
                    ))
                    .is_err()
                );
                assert_eq!(output, [0xa5; 16]);
                if len < 8 {
                    assert!(
                        catch_unwind(AssertUnwindSafe(|| simd.u32x4_load_be2(&output[..len])))
                            .is_err()
                    );
                }
            }
            for len in 0..4 {
                let mut output = [0xa5; 4];
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u32x4_load(&output[..len]))).is_err()
                );
                assert!(
                    catch_unwind(AssertUnwindSafe(|| simd.u32x4_store(av, &mut output[..len])))
                        .is_err()
                );
                assert_eq!(output, [0xa5; 4]);
            }
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32x4_align::<-1>(av, bv))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32x4_align::<5>(av, bv))).is_err());
        }
        assert_eq!(
            words(simd, simd.u32x4_unzip_lo(av, bv)),
            [a[0], a[2], b[0], b[2]]
        );
        assert_eq!(
            words(simd, simd.u32x4_unzip_hi(av, bv)),
            [a[1], a[3], b[1], b[3]]
        );
        #[cfg(panic = "unwind")]
        {
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32x4_blend::<-1>(av, bv))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| simd.u32x4_blend::<16>(av, bv))).is_err());
        }
    }

    #[test]
    fn emulated_fixed4_contracts() {
        contracts(EmulatedScalar);
        contracts(EmulatedX86V3);
        contracts(EmulatedX86V4C);
        contracts(EmulatedNeon);
        contracts(EmulatedArmV9);
        contracts(EmulatedWasmSimd128);
    }

    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon"),
        all(target_arch = "wasm32", target_feature = "simd128"),
    ))]
    fn native_consistency<S: Simd>(native: S) {
        let emulated = EmulatedScalar;
        for seed in 0..128u32 {
            let a: [u32; 4] = core::array::from_fn(|i| {
                seed.wrapping_mul(0x9e3779b9).rotate_left(7 * i as u32) ^ (u32::MAX >> i)
            });
            let b = a.map(|word| word.rotate_right(13).wrapping_add(0x13579bdf));
            let av = native.u32x4_load(&a);
            let bv = native.u32x4_load(&b);
            assert_eq!(
                words(native, native.u32x4_add(av, bv)),
                emulated.u32x4_add(a, b)
            );
            macro_rules! align { ($($n:literal),*) => { $(
                assert_eq!(words(native, native.u32x4_align::<$n>(av,bv)), emulated.u32x4_align::<$n>(a,b));
            )* }; }
            align!(0, 1, 2, 3, 4);
            macro_rules! blend { ($($mask:literal),*) => { $(
                assert_eq!(words(native,native.u32x4_blend::<$mask>(av,bv)),emulated.u32x4_blend::<$mask>(a,b));
            )* }; }
            blend!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
            macro_rules! shuffle { ($($mask:literal),*) => { $(
                assert_eq!(words(native,native.u32x4_shuffle::<$mask>(av)),emulated.u32x4_shuffle::<$mask>(a));
            )* }; }
            shuffle!(0x00, 0x1b, 0x4e, 0x88, 0xb1, 0xd6, 0xdd, 0xfa, 0xff);
            assert_eq!(
                words(native, native.u32x4_unzip_lo(av, bv)),
                emulated.u32x4_unzip_lo(a, b)
            );
            assert_eq!(
                words(native, native.u32x4_unzip_hi(av, bv)),
                emulated.u32x4_unzip_hi(a, b)
            );
            let bytes: [u8; 33] =
                core::array::from_fn(|i| (seed as u8).wrapping_add(i as u8).wrapping_mul(73));
            let input = &bytes[(seed as usize % 17)..];
            assert_eq!(
                words(native, native.u32x4_load_be(input)),
                emulated.u32x4_load_be(input)
            );
            assert_eq!(
                words(native, native.u32x4_load_be2(input)),
                emulated.u32x4_load_be2(input)
            );
            let mut actual = [0xa5; 17];
            let mut expected = actual;
            native.u32x4_store_be(av, &mut actual[1..]);
            emulated.u32x4_store_be(a, &mut expected[1..]);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn native_fixed4_contracts() {
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(simd) = crate::native::NativeNeon::new() {
                contracts(simd);
                native_consistency(simd);
            }
            if let Some(simd) = crate::native::NativeArmV9::new() {
                contracts(simd);
                native_consistency(simd);
            }
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            if let Some(simd) = crate::native::NativeX86V4C::new() {
                contracts(simd);
                native_consistency(simd);
            }
            if let Some(simd) = crate::native::NativeX86V3::new() {
                contracts(simd);
                native_consistency(simd);
            }
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        {
            let simd = crate::native::NativeWasmSimd128::new();
            contracts(simd);
            native_consistency(simd);
        }
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod polynomial_tests {
    use super::*;
    use crate::{ClMul, Simd};

    fn check<S: ClMul>(simd: S) {
        // [1, X^63] times [X, X^63] gives a distinct product for each lane choice.
        let a = simd.u64_insert::<0>(simd.u64_splat(1 << 63), 1);
        let b = simd.u64_insert::<0>(simd.u64_splat(1 << 63), 2);
        let pair = |p| [simd.u64_extract::<0>(p), simd.u64_extract::<1>(p)];
        assert_eq!(pair(simd.u64_clmul::<0, 0>(a, b)), [2, 0]);
        assert_eq!(pair(simd.u64_clmul::<1, 0>(a, b)), [0, 1]);
        assert_eq!(pair(simd.u64_clmul::<0, 1>(a, b)), [1 << 63, 0]);
        assert_eq!(pair(simd.u64_clmul::<1, 1>(a, b)), [0, 1 << 62]);
    }

    #[test]
    fn polynomial_products() {
        check(EmulatedX86V4C);
        check(EmulatedNeon);
        check(EmulatedArmV9);
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        if let Some(simd) = crate::native::NativeX86V4C::new() {
            check(simd);
        }
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        if let Some(simd) = crate::native::NativeNeon::new() {
            check(simd);
        }
    }

    #[test]
    fn crc32c_instructions() {
        fn check<S: Simd>(s: S) {
            // Check the highest possible product bit and cancellation in (X + 1)^2.
            assert_eq!(s.clmul_u64(1 << 63, 1 << 63), 1 << 126);
            assert_eq!(s.clmul_u32(3, 3), 5);

            // Check the standard CRC-32C of "123456789" and split its prefix across word sizes.
            let crc = s.crc32c_u64(u32::MAX, u64::from_le_bytes(*b"12345678"));
            assert_eq!(!s.crc32c_u8(crc, b'9'), 0xe306_9283);

            let prefix = s.crc32c_u32(u32::MAX, u32::from_le_bytes(*b"1234"));
            let prefix = s.crc32c_u16(prefix, u16::from_le_bytes(*b"56"));
            assert_eq!(s.crc32c_u16(prefix, u16::from_le_bytes(*b"78")), crc);
        }
        check(EmulatedScalar);
        struct Check;
        impl<S: Simd> crate::Operation<S> for Check {
            type Output = ();
            fn portable(self, simd: S) {
                check(simd);
            }
        }
        crate::dispatch(Check);
    }
}
