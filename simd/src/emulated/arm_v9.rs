//! Emulation of the Armv9 with SVE2 instruction profile.

use crate::{ArmV9, Neon};
use core::array;

/// Emulated Armv9 with SVE2 execution token with 16 byte, eight u16, four u32, and two u64 lanes.
///
/// Models a 128-bit SVE vector, matching Graviton4.
/// Executes the Armv9 operation path without requiring native hardware features.
///
/// # Examples
///
/// ```
/// use commonware_simd::{emulated::EmulatedArmV9, Simd};
///
/// let simd = EmulatedArmV9;
/// assert_eq!(simd.u64_splat(7), [7; 2]);
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct EmulatedArmV9;

super::common::impl_common!(EmulatedArmV9, 16, 8, 4, 2, arm_v9);
super::common::impl_clmul!(EmulatedArmV9);

impl ArmV9 for EmulatedArmV9 {
    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha512_h(self, [v1, v0]: [u64; 2], [f, g]: [u64; 2], [d, e]: [u64; 2]) -> [u64; 2] {
        const fn t1(v: u64, x: u64, y: u64, z: u64) -> u64 {
            let sum = x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41);
            v.wrapping_add(sum).wrapping_add((x & y) ^ (!x & z))
        }

        // The first round supplies E for the second.
        let first = t1(v0, e, f, g);
        [t1(v1, d.wrapping_add(first), e, f), first]
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha512_h2(self, [t1, t0]: [u64; 2], [c, _]: [u64; 2], [a, b]: [u64; 2]) -> [u64; 2] {
        const fn next(t: u64, x: u64, y: u64, z: u64) -> u64 {
            let sum = x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39);
            t.wrapping_add(sum)
                .wrapping_add((x & y) ^ (x & z) ^ (y & z))
        }

        // The first round supplies A for the second.
        let first = next(t0, a, b, c);
        [next(t1, first, a, b), first]
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha512_su0(self, a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
        let next = [a[1], b[0]];
        array::from_fn(|i| {
            let x = next[i];
            a[i].wrapping_add(x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7))
        })
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha512_su1(self, a: [u64; 2], b: [u64; 2], c: [u64; 2]) -> [u64; 2] {
        array::from_fn(|i| {
            let x = b[i];
            let sum = x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6);
            a[i].wrapping_add(sum).wrapping_add(c[i])
        })
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_xor_rotate_right<const N: u32>(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        assert!(N < 32);
        array::from_fn(|i| (a[i] ^ b[i]).rotate_right(N))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32x4_xor_rotate_right<const N: u32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        self.u32_xor_rotate_right::<N>(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_xor_rotate_right<const N: u32>(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        assert!(N < 64);
        array::from_fn(|i| (a[i] ^ b[i]).rotate_right(N))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_bcax(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
        array::from_fn(|i| a[i] ^ (b[i] & !c[i]))
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_leading_zeros(self, value: Self::U64) -> Self::U64 {
        value.map(|v| u64::from(v.leading_zeros()))
    }
}

impl Neon for EmulatedArmV9 {
    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn xor_rotated_u64<const N: u32>(self, a: u64, b: u64) -> u64 {
        super::neon::EmulatedNeon.xor_rotated_u64::<N>(a, b)
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn andnot_rotated_u64<const N: u32>(self, a: u64, b: u64) -> u64 {
        super::neon::EmulatedNeon.andnot_rotated_u64::<N>(a, b)
    }

    #[commonware_macros::stability(ALPHA)]
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_ext(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        super::neon::EmulatedNeon.u64_ext(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_h(self, abcd: Self::U32x4, efgh: Self::U32x4, wk: Self::U32x4) -> Self::U32x4 {
        super::neon::EmulatedNeon.sha256_h(abcd, efgh, wk)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_h2(self, efgh: Self::U32x4, abcd: Self::U32x4, wk: Self::U32x4) -> Self::U32x4 {
        super::neon::EmulatedNeon.sha256_h2(efgh, abcd, wk)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_su0(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
        super::neon::EmulatedNeon.sha256_su0(a, b)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn sha256_su1(self, a: Self::U32x4, b: Self::U32x4, c: Self::U32x4) -> Self::U32x4 {
        super::neon::EmulatedNeon.sha256_su1(a, b, c)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_table(self, table: Self::U8) -> Self::U8Table {
        super::neon::EmulatedNeon.u8_table(table)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_clmul_lo(self, a: Self::U8, b: Self::U8) -> Self::U16 {
        super::neon::EmulatedNeon.u8_clmul_lo(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u8_clmul_hi(self, a: Self::U8, b: Self::U8) -> Self::U16 {
        super::neon::EmulatedNeon.u8_clmul_hi(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_narrow_pair(self, low: Self::U16, high: Self::U16) -> Self::U8 {
        super::neon::EmulatedNeon.u16_narrow_pair(low, high)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_widen_madd_lo(self, acc: Self::U32, a: Self::U16, b: Self::U16) -> Self::U32 {
        super::neon::EmulatedNeon.u16_widen_madd_lo(acc, a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_widen_madd_hi(self, acc: Self::U32, a: Self::U16, b: Self::U16) -> Self::U32 {
        super::neon::EmulatedNeon.u16_widen_madd_hi(acc, a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u16_doubling_mul_high(self, a: Self::U16, b: Self::U16) -> Self::U16 {
        super::neon::EmulatedNeon.u16_doubling_mul_high(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_eq(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        super::neon::EmulatedNeon.u32_eq(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_eq(self, a: Self::U64, b: Self::U64) -> Self::U64 {
        super::neon::EmulatedNeon.u64_eq(a, b)
    }

    type U32Half = [u32; 2];
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u64_narrow(self, value: Self::U64) -> Self::U32Half {
        super::neon::EmulatedNeon.u64_narrow(value)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_half_splat(self, value: u32) -> Self::U32Half {
        super::neon::EmulatedNeon.u32_half_splat(value)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_half_add(self, a: Self::U32Half, b: Self::U32Half) -> Self::U32Half {
        super::neon::EmulatedNeon.u32_half_add(a, b)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_half_shl<const N: u32>(self, value: Self::U32Half) -> Self::U32Half {
        super::neon::EmulatedNeon.u32_half_shl::<N>(value)
    }
    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_mul(self, a: Self::U32Half, b: Self::U32Half) -> Self::U64 {
        super::neon::EmulatedNeon.u32_widen_mul(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_madd(self, acc: Self::U64, a: Self::U32Half, b: Self::U32Half) -> Self::U64 {
        super::neon::EmulatedNeon.u32_widen_madd(acc, a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_madd_lo(self, acc: Self::U64, a: Self::U32, b: Self::U32) -> Self::U64 {
        super::neon::EmulatedNeon.u32_widen_madd_lo(acc, a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_widen_madd_hi(self, acc: Self::U64, a: Self::U32, b: Self::U32) -> Self::U64 {
        super::neon::EmulatedNeon.u32_widen_madd_hi(acc, a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn u32_doubling_mul_high(self, a: Self::U32, b: Self::U32) -> Self::U32 {
        super::neon::EmulatedNeon.u32_doubling_mul_high(a, b)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn aes_enc(self, state: Self::U8, round_key: Self::U8) -> Self::U8 {
        super::neon::EmulatedNeon.aes_enc(state, round_key)
    }

    #[cfg_attr(fuzzing, inline)]
    #[cfg_attr(not(fuzzing), inline(never))]
    fn aes_mix_columns(self, state: Self::U8) -> Self::U8 {
        super::neon::EmulatedNeon.aes_mix_columns(state)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::test_utils::words, EmulatedArmV9};
    use crate::ArmV9;
    use core::array;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        vec::Vec,
    };

    fn arm<S: ArmV9>(simd: S) {
        // Vary the operands by lane to expose swaps during XOR and rotation.
        let a: Vec<u32> = (0..S::U32_LANES)
            .map(|i| 0xf13a_75c9u32.rotate_left(i as u32 * 3))
            .collect();
        let b: Vec<u32> = (0..S::U32_LANES)
            .map(|i| 0x81fe_2390u32.wrapping_mul(i as u32 + 1))
            .collect();
        let av = simd.u32_load(&a);
        let bv = simd.u32_load(&b);
        macro_rules! rotations { ($($n:literal),*) => { $(
            assert_eq!(words(simd,simd.u32_xor_rotate_right::<$n>(av,bv)),a.iter().zip(&b).map(|(a,b)| (a ^ b).rotate_right($n)).collect::<Vec<_>>());
        )* }; }
        rotations!(0, 1, 7, 8, 12, 16, 31);
        assert!(
            catch_unwind(AssertUnwindSafe(|| simd.u32_xor_rotate_right::<32>(av, bv))).is_err()
        );
        assert!(
            catch_unwind(AssertUnwindSafe(
                || simd.u32_xor_rotate_right::<{ u32::MAX }>(av, bv)
            ))
            .is_err()
        );
        assert_eq!(words(simd, av), a);
        assert_eq!(words(simd, bv), b);

        // Check the fixed-width operation on the same four inputs.
        let a4: [u32; 4] = array::from_fn(|i| a[i]);
        let b4: [u32; 4] = array::from_fn(|i| b[i]);
        let av4 = simd.u32x4_load(&a4);
        let bv4 = simd.u32x4_load(&b4);
        macro_rules! rotations4 { ($($n:literal),*) => { $(
            let mut got = [0u32; 4];
            simd.u32x4_store(simd.u32x4_xor_rotate_right::<$n>(av4, bv4), &mut got);
            assert_eq!(got, array::from_fn(|i| (a4[i] ^ b4[i]).rotate_right($n)));
        )* }; }
        rotations4!(0, 1, 7, 8, 12, 16, 31);
        assert!(
            catch_unwind(AssertUnwindSafe(
                || simd.u32x4_xor_rotate_right::<32>(av4, bv4)
            ))
            .is_err()
        );
        assert!(
            catch_unwind(AssertUnwindSafe(
                || simd.u32x4_xor_rotate_right::<{ u32::MAX }>(av4, bv4)
            ))
            .is_err()
        );
    }

    fn arm_u64<S: ArmV9>(simd: S) {
        fn longs<S: ArmV9>(simd: S, value: S::U64) -> Vec<u64> {
            let mut output = [0; 2];
            simd.u64_store(value, &mut output);
            Vec::from(output)
        }
        let a = [0xf13a_75c9_0e8d_2b46u64, 0x8000_0000_0000_0001];
        let b = [0x81fe_2390_d1b5_4a32u64, 0x7fff_ffff_ffff_fffe];
        let c = [0xff00_f0f0_cccc_aaaau64, 0x0123_4567_89ab_cdef];
        let (av, bv, cv) = (simd.u64_load(&a), simd.u64_load(&b), simd.u64_load(&c));
        macro_rules! rotations { ($($n:literal),*) => { $(
            assert_eq!(longs(simd,simd.u64_xor_rotate_right::<$n>(av,bv)),a.iter().zip(&b).map(|(a,b)| (a ^ b).rotate_right($n)).collect::<Vec<_>>());
        )* }; }
        rotations!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
            46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| simd.u64_xor_rotate_right::<64>(av, bv))).is_err()
        );
        assert!(
            catch_unwind(AssertUnwindSafe(
                || simd.u64_xor_rotate_right::<{ u32::MAX }>(av, bv)
            ))
            .is_err()
        );

        // BCAX complements its third operand, so swapping b and c changes the result.
        assert_eq!(
            longs(simd, simd.u64_bcax(av, bv, cv)),
            (0..2).map(|i| a[i] ^ (b[i] & !c[i])).collect::<Vec<_>>()
        );
        assert_eq!(
            longs(simd, simd.u64_bcax(av, cv, bv)),
            (0..2).map(|i| a[i] ^ (c[i] & !b[i])).collect::<Vec<_>>()
        );
        assert_eq!(
            longs(simd, simd.u64_xor3(av, bv, cv)),
            (0..2).map(|i| a[i] ^ b[i] ^ c[i]).collect::<Vec<_>>()
        );
        assert_eq!(longs(simd, av), a);
        assert_eq!(longs(simd, bv), b);
        assert_eq!(longs(simd, cv), c);
    }

    #[test]
    fn common_contracts() {
        super::super::test_utils::common(EmulatedArmV9);
        super::super::test_utils::basic_common(EmulatedArmV9);
    }

    #[test]
    fn profile_contracts() {
        arm(EmulatedArmV9);
        super::super::test_utils::neon(EmulatedArmV9);
        super::super::test_utils::widening(EmulatedArmV9);
        super::super::test_utils::doubling(EmulatedArmV9);
    }

    #[test]
    fn u64_profile_contracts() {
        arm_u64(EmulatedArmV9);
    }

    #[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
    #[test]
    fn native_u64_profile_contracts() {
        if let Some(simd) = crate::native::NativeArmV9::new() {
            arm_u64(simd);
        }
    }
}
