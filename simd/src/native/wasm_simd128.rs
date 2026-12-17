//! Native implementation of the common instructions with WebAssembly SIMD128.

use super::partial::{load_below_8, store_below_8};
use crate::{Operation, Simd, emulated::EmulatedScalar};
use core::arch::wasm32::*;

/// Native WebAssembly SIMD128 execution token for 128-bit vectors.
///
/// Implements [`Simd`] with 128-bit `v128` vectors. [`Simd::execute`] runs
/// [`Operation::portable`] with 16 byte lanes, eight `u16` lanes, four `u32` lanes,
/// or two `u64` lanes.
///
/// Exists only on `wasm32` builds that enable `simd128`, where
/// [`dispatch`](crate::dispatch()) always selects it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeWasmSimd128(());

impl NativeWasmSimd128 {
    /// Returns a token. The type exists only in builds that enable `simd128`, so
    /// construction needs no feature check.
    #[inline]
    pub const fn new() -> Self {
        Self(())
    }
}

const _: () = crate::core::assert_lane_relation::<NativeWasmSimd128>();

/// Reverses bytes within each 32-bit lane to convert between little-endian and big-endian words.
#[inline(always)]
fn byte_swap_u32x4(value: v128) -> v128 {
    u8x16_shuffle::<3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12>(value, value)
}

/// Expands 32-bit word indices `w` (each `< 8`) into byte indices `4w..4w+4`.
///
/// Multiplying by `0x0404_0404` replicates `4w` (at most 28) into every byte without carry,
/// and adding `0x0302_0100` adds the lane byte offsets (at most 31) without carry.
#[inline(always)]
fn word_bytes(words: v128) -> v128 {
    u32x4_add(
        u32x4_mul(words, u32x4_splat(0x0404_0404)),
        u32x4_splat(0x0302_0100),
    )
}

impl Simd for NativeWasmSimd128 {
    #[inline]
    fn clmul_u64(self, a: u64, b: u64) -> u128 {
        EmulatedScalar.clmul_u64(a, b)
    }

    #[inline]
    fn crc32c_u8(self, crc: u32, byte: u8) -> u32 {
        EmulatedScalar.crc32c_u8(crc, byte)
    }

    #[inline]
    fn crc32c_u16(self, crc: u32, word: u16) -> u32 {
        EmulatedScalar.crc32c_u16(crc, word)
    }

    #[inline]
    fn crc32c_u32(self, crc: u32, word: u32) -> u32 {
        EmulatedScalar.crc32c_u32(crc, word)
    }

    #[inline]
    fn crc32c_u64(self, crc: u32, word: u64) -> u32 {
        EmulatedScalar.crc32c_u64(crc, word)
    }

    type U32x4 = v128;

    #[inline]
    fn u32x4_load(self, input: &[u32]) -> v128 {
        self.u32_load(input)
    }

    #[inline]
    fn u32x4_store(self, value: v128, output: &mut [u32]) {
        self.u32_store(value, output)
    }

    #[inline]
    fn u32x4_add(self, a: v128, b: v128) -> v128 {
        self.u32_add(a, b)
    }

    #[inline]
    fn u32x4_shuffle<const MASK: i32>(self, value: v128) -> v128 {
        assert!((0..256).contains(&MASK));
        let w = |lane: i32| ((MASK >> (2 * lane)) & 3) as u32 * 0x0404_0404 + 0x0302_0100;
        // LLVM folds a constant swizzle mask into a single i8x16.shuffle instruction.
        u8x16_swizzle(value, u32x4(w(0), w(1), w(2), w(3)))
    }

    #[inline]
    fn u32x4_load_be(self, input: &[u8]) -> v128 {
        byte_swap_u32x4(self.u8_load(input))
    }

    #[inline]
    fn u32x4_load_be2(self, input: &[u8]) -> v128 {
        assert!(input.len() >= 8);
        // SAFETY: The slice has at least 8 readable bytes, and v128_load64_zero accepts
        // unaligned memory.
        let bytes = unsafe { v128_load64_zero(input.as_ptr().cast()) };
        byte_swap_u32x4(bytes)
    }

    #[inline]
    fn u32x4_store_be(self, value: v128, output: &mut [u8]) {
        self.u8_store(byte_swap_u32x4(value), output);
    }

    #[inline]
    fn u32x4_align<const N: i32>(self, a: v128, b: v128) -> v128 {
        assert!((0..=4).contains(&N));
        match N {
            0 => a,
            1 => u32x4_shuffle::<1, 2, 3, 4>(a, b),
            2 => u32x4_shuffle::<2, 3, 4, 5>(a, b),
            3 => u32x4_shuffle::<3, 4, 5, 6>(a, b),
            4 => b,
            _ => unreachable!(),
        }
    }

    #[inline]
    fn u32x4_blend<const MASK: i32>(self, a: v128, b: v128) -> v128 {
        assert!((0..16).contains(&MASK));
        match MASK {
            0x0 => a,
            0x1 => u32x4_shuffle::<4, 1, 2, 3>(a, b),
            0x2 => u32x4_shuffle::<0, 5, 2, 3>(a, b),
            0x3 => u32x4_shuffle::<4, 5, 2, 3>(a, b),
            0x4 => u32x4_shuffle::<0, 1, 6, 3>(a, b),
            0x5 => u32x4_shuffle::<4, 1, 6, 3>(a, b),
            0x6 => u32x4_shuffle::<0, 5, 6, 3>(a, b),
            0x7 => u32x4_shuffle::<4, 5, 6, 3>(a, b),
            0x8 => u32x4_shuffle::<0, 1, 2, 7>(a, b),
            0x9 => u32x4_shuffle::<4, 1, 2, 7>(a, b),
            0xa => u32x4_shuffle::<0, 5, 2, 7>(a, b),
            0xb => u32x4_shuffle::<4, 5, 2, 7>(a, b),
            0xc => u32x4_shuffle::<0, 1, 6, 7>(a, b),
            0xd => u32x4_shuffle::<4, 1, 6, 7>(a, b),
            0xe => u32x4_shuffle::<0, 5, 6, 7>(a, b),
            0xf => b,
            _ => unreachable!(),
        }
    }

    #[inline]
    fn u32x4_load_le(self, input: &[u8]) -> v128 {
        self.u32_load_le(input)
    }

    #[inline]
    fn u32x4_store_le(self, value: v128, output: &mut [u8]) {
        self.u32_store_le(value, output)
    }

    #[inline]
    fn u32x4_xor(self, a: v128, b: v128) -> v128 {
        self.u32_xor(a, b)
    }

    #[inline]
    fn u32x4_rotate_right<const N: u32>(self, value: v128) -> v128 {
        self.u32_rotate_right::<N>(value)
    }

    #[inline]
    fn u32x4_zip_lo(self, a: v128, b: v128) -> v128 {
        u32x4_shuffle::<0, 4, 1, 5>(a, b)
    }

    #[inline]
    fn u32x4_zip_hi(self, a: v128, b: v128) -> v128 {
        u32x4_shuffle::<2, 6, 3, 7>(a, b)
    }

    #[inline]
    fn u32x4_zip64_lo(self, a: v128, b: v128) -> v128 {
        u64x2_shuffle::<0, 2>(a, b)
    }

    #[inline]
    fn u32x4_zip64_hi(self, a: v128, b: v128) -> v128 {
        u64x2_shuffle::<1, 3>(a, b)
    }

    #[inline]
    fn u32x4_unzip_lo(self, a: v128, b: v128) -> v128 {
        u32x4_shuffle::<0, 2, 4, 6>(a, b)
    }

    #[inline]
    fn u32x4_unzip_hi(self, a: v128, b: v128) -> v128 {
        u32x4_shuffle::<1, 3, 5, 7>(a, b)
    }

    type U8 = v128;
    type U16 = v128;
    type U32 = v128;
    type U64 = v128;
    const U8_LANES: usize = 16;
    const U16_LANES: usize = 8;
    const U32_LANES: usize = 4;
    const U64_LANES: usize = 2;

    #[inline]
    fn u8_load(self, input: &[u8]) -> v128 {
        assert!(input.len() >= 16);
        // SAFETY: The slice has at least 16 readable bytes, and v128_load accepts unaligned
        // memory.
        unsafe { v128_load(input.as_ptr().cast()) }
    }

    #[inline]
    fn u8_store(self, value: v128, output: &mut [u8]) {
        assert!(output.len() >= 16);
        // SAFETY: The slice has at least 16 writable bytes, and v128_store accepts unaligned
        // memory.
        unsafe { v128_store(output.as_mut_ptr().cast(), value) };
    }

    #[inline]
    fn u8_splat(self, value: u8) -> v128 {
        u8x16_splat(value)
    }

    #[inline]
    fn u8_xor(self, a: v128, b: v128) -> v128 {
        v128_xor(a, b)
    }

    #[inline]
    fn u8_load_partial(self, input: &[u8]) -> v128 {
        assert!(input.len() <= 16);
        if let Some(full) = input.first_chunk::<16>() {
            return self.u8_load(full);
        }
        let (low, high) = match input.split_first_chunk::<8>() {
            Some((low, high)) => (u64::from_le_bytes(*low), load_below_8(high)),
            None => (load_below_8(input), 0),
        };
        // WebAssembly memory is little-endian, so byte k of each u64 occupies byte lane k.
        u64x2(low, high)
    }

    #[inline]
    fn u8_store_partial(self, value: v128, output: &mut [u8]) {
        assert!(output.len() <= 16);
        if let Some(full) = output.first_chunk_mut::<16>() {
            self.u8_store(value, full);
            return;
        }
        let low = u64x2_extract_lane::<0>(value);
        match output.split_first_chunk_mut::<8>() {
            Some((first, rest)) => {
                *first = low.to_le_bytes();
                store_below_8(u64x2_extract_lane::<1>(value), rest);
            }
            None => store_below_8(low, output),
        }
    }

    #[inline]
    fn u8_and(self, a: v128, b: v128) -> v128 {
        v128_and(a, b)
    }

    type U8Table = v128;

    #[inline]
    fn u8_table_load(self, table: &[u8; 16]) -> v128 {
        self.u8_load(table)
    }

    #[inline]
    fn u8_table_lookup(self, table: v128, indices: v128) -> v128 {
        // i8x16.swizzle returns 0 for any index >= 16.
        u8x16_swizzle(table, indices)
    }

    #[inline]
    fn u8_or(self, a: v128, b: v128) -> v128 {
        v128_or(a, b)
    }

    #[inline]
    fn u8_add(self, a: v128, b: v128) -> v128 {
        u8x16_add(a, b)
    }

    #[inline]
    fn u8_sub(self, a: v128, b: v128) -> v128 {
        u8x16_sub(a, b)
    }

    #[inline]
    fn u8_add_saturating(self, a: v128, b: v128) -> v128 {
        u8x16_add_sat(a, b)
    }

    #[inline]
    fn u8_sub_saturating(self, a: v128, b: v128) -> v128 {
        u8x16_sub_sat(a, b)
    }

    #[inline]
    fn u8_min(self, a: v128, b: v128) -> v128 {
        u8x16_min(a, b)
    }

    #[inline]
    fn u8_max(self, a: v128, b: v128) -> v128 {
        u8x16_max(a, b)
    }

    #[inline]
    fn u8_eq(self, a: v128, b: v128) -> v128 {
        u8x16_eq(a, b)
    }

    #[inline]
    fn u8_gt(self, a: v128, b: v128) -> v128 {
        u8x16_gt(a, b)
    }

    #[inline]
    fn u8_movemask(self, value: v128) -> u64 {
        u64::from(u8x16_bitmask(value))
    }

    #[inline]
    fn u8_any(self, value: v128) -> bool {
        v128_any_true(value)
    }

    #[inline]
    fn u8_all(self, value: v128) -> bool {
        u8x16_all_true(value)
    }

    #[inline]
    fn u8_zip_lo(self, a: v128, b: v128) -> v128 {
        u8x16_shuffle::<0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23>(a, b)
    }

    #[inline]
    fn u8_zip_hi(self, a: v128, b: v128) -> v128 {
        u8x16_shuffle::<8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31>(a, b)
    }

    #[inline]
    fn u8_unzip_even(self, a: v128, b: v128) -> v128 {
        u8x16_shuffle::<0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30>(a, b)
    }

    #[inline]
    fn u8_unzip_odd(self, a: v128, b: v128) -> v128 {
        u8x16_shuffle::<1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31>(a, b)
    }

    #[inline]
    fn u8_shl<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 8);
        u8x16_shl(value, N)
    }

    #[inline]
    fn u8_shr<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 8);
        u8x16_shr(value, N)
    }

    #[inline]
    fn u8_xor_fold(self, value: v128) -> u8 {
        let x = u64x2_extract_lane::<0>(value) ^ u64x2_extract_lane::<1>(value);
        let x = (x as u32) ^ ((x >> 32) as u32);
        let x = (x as u16) ^ ((x >> 16) as u16);
        (x as u8) ^ ((x >> 8) as u8)
    }

    #[inline]
    fn u16_load(self, input: &[u16]) -> v128 {
        assert!(input.len() >= 8);
        // SAFETY: The slice has at least 16 readable bytes, and v128_load accepts unaligned
        // memory.
        unsafe { v128_load(input.as_ptr().cast()) }
    }

    #[inline]
    fn u16_store(self, value: v128, output: &mut [u16]) {
        assert!(output.len() >= 8);
        // SAFETY: The slice has at least 16 writable bytes, and v128_store accepts unaligned
        // memory.
        unsafe { v128_store(output.as_mut_ptr().cast(), value) };
    }

    #[inline]
    fn u16_splat(self, value: u16) -> v128 {
        u16x8_splat(value)
    }

    #[inline]
    fn u16_add(self, a: v128, b: v128) -> v128 {
        u16x8_add(a, b)
    }

    #[inline]
    fn u16_sub(self, a: v128, b: v128) -> v128 {
        u16x8_sub(a, b)
    }

    #[inline]
    fn u16_mul(self, a: v128, b: v128) -> v128 {
        u16x8_mul(a, b)
    }

    #[inline]
    fn u16_mul_high(self, a: v128, b: v128) -> v128 {
        // Compute full unsigned 32-bit products for both halves, then gather the odd 16-bit lanes
        // (the high half of each little-endian 32-bit product).
        let low = u32x4_extmul_low_u16x8(a, b);
        let high = u32x4_extmul_high_u16x8(a, b);
        u16x8_shuffle::<1, 3, 5, 7, 9, 11, 13, 15>(low, high)
    }

    #[inline]
    fn u16_mul_add_pairs(self, a: v128, b: v128) -> v128 {
        // i32x4.dot_i16x8_s multiplies signed 16-bit lanes and sums adjacent pairs modulo 2^32.
        i32x4_dot_i16x8(a, b)
    }

    #[inline]
    fn u16_min(self, a: v128, b: v128) -> v128 {
        u16x8_min(a, b)
    }

    #[inline]
    fn u16_and(self, a: v128, b: v128) -> v128 {
        v128_and(a, b)
    }

    #[inline]
    fn u16_xor(self, a: v128, b: v128) -> v128 {
        v128_xor(a, b)
    }

    #[inline]
    fn u16_shl<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 16);
        u16x8_shl(value, N)
    }

    #[inline]
    fn u16_shr<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 16);
        u16x8_shr(value, N)
    }

    #[inline]
    fn u32_load(self, input: &[u32]) -> v128 {
        assert!(input.len() >= 4);
        // SAFETY: The slice has at least 16 readable bytes, and v128_load accepts unaligned
        // memory.
        unsafe { v128_load(input.as_ptr().cast()) }
    }

    #[inline]
    fn u32_store(self, value: v128, output: &mut [u32]) {
        assert!(output.len() >= 4);
        // SAFETY: The slice has at least 16 writable bytes, and v128_store accepts unaligned
        // memory.
        unsafe { v128_store(output.as_mut_ptr().cast(), value) };
    }

    #[inline]
    fn u32_load_le(self, input: &[u8]) -> v128 {
        // WebAssembly memory is little-endian, so a byte load yields little-endian words.
        self.u8_load(input)
    }

    #[inline]
    fn u32_store_le(self, value: v128, output: &mut [u8]) {
        // WebAssembly memory is little-endian, so a byte store writes little-endian words.
        self.u8_store(value, output);
    }

    #[inline]
    fn u32_splat(self, value: u32) -> v128 {
        u32x4_splat(value)
    }

    #[inline]
    fn u32_xor(self, a: v128, b: v128) -> v128 {
        v128_xor(a, b)
    }

    #[inline]
    fn u32_add(self, a: v128, b: v128) -> v128 {
        u32x4_add(a, b)
    }

    #[inline]
    fn u32_rotate_right<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 32);
        match N {
            0 => value,
            8 => {
                u8x16_shuffle::<1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12>(value, value)
            }
            16 => {
                u8x16_shuffle::<2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13>(value, value)
            }
            24 => {
                u8x16_shuffle::<3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14>(value, value)
            }
            _ => v128_or(u32x4_shr(value, N), u32x4_shl(value, 32 - N)),
        }
    }

    #[inline]
    fn u32_sub(self, a: v128, b: v128) -> v128 {
        u32x4_sub(a, b)
    }

    #[inline]
    fn u32_and(self, a: v128, b: v128) -> v128 {
        v128_and(a, b)
    }

    #[inline]
    fn u32_or(self, a: v128, b: v128) -> v128 {
        v128_or(a, b)
    }

    #[inline]
    fn u32_shl<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 32);
        u32x4_shl(value, N)
    }

    #[inline]
    fn u32_shr<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 32);
        u32x4_shr(value, N)
    }

    #[inline]
    fn u32_select(self, mask: v128, a: v128, b: v128) -> v128 {
        v128_bitselect(a, b, mask)
    }

    #[inline]
    fn u32_mul(self, a: v128, b: v128) -> v128 {
        u32x4_mul(a, b)
    }

    #[inline]
    fn u32_mul_even(self, a: v128, b: v128) -> v128 {
        let lo = u64x2_splat(0xffff_ffff);
        u64x2_mul(v128_and(a, lo), v128_and(b, lo))
    }

    #[inline]
    fn u32_mul_odd(self, a: v128, b: v128) -> v128 {
        u64x2_mul(u64x2_shr(a, 32), u64x2_shr(b, 32))
    }

    #[inline]
    fn u32_min(self, a: v128, b: v128) -> v128 {
        u32x4_min(a, b)
    }

    #[inline]
    fn u32_max(self, a: v128, b: v128) -> v128 {
        u32x4_max(a, b)
    }

    #[inline]
    fn u32_permute(self, value: v128, indices: v128) -> v128 {
        let words = v128_and(indices, u32x4_splat(3));
        u8x16_swizzle(value, word_bytes(words))
    }

    #[inline]
    fn u32_permute2(self, a: v128, b: v128, indices: v128) -> v128 {
        // Masking reduces each word index w modulo 8. For w < 4, bytes_a is in 0..16 so swizzle(a)
        // selects a[w] while bytes_b wraps to 240..256 so swizzle(b) yields 0. For w >= 4, bytes_a
        // is in 16..32 so swizzle(a) yields 0 while bytes_b is in 0..16 and selects b[w - 4].
        let words = v128_and(indices, u32x4_splat(7));
        let bytes_a = word_bytes(words);
        let bytes_b = u8x16_sub(bytes_a, u8x16_splat(16));
        v128_or(u8x16_swizzle(a, bytes_a), u8x16_swizzle(b, bytes_b))
    }

    #[inline]
    fn u64_load(self, input: &[u64]) -> v128 {
        assert!(input.len() >= 2);
        // SAFETY: The slice has at least 16 readable bytes, and v128_load accepts unaligned
        // memory.
        unsafe { v128_load(input.as_ptr().cast()) }
    }

    #[inline]
    fn u64_store(self, value: v128, output: &mut [u64]) {
        assert!(output.len() >= 2);
        // SAFETY: The slice has at least 16 writable bytes, and v128_store accepts unaligned
        // memory.
        unsafe { v128_store(output.as_mut_ptr().cast(), value) };
    }

    #[inline]
    fn u64_splat(self, value: u64) -> v128 {
        u64x2_splat(value)
    }

    #[inline]
    fn u64_add(self, a: v128, b: v128) -> v128 {
        u64x2_add(a, b)
    }

    #[inline]
    fn u64_shl<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 64);
        u64x2_shl(value, N)
    }

    #[inline]
    fn u64_shr<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 64);
        u64x2_shr(value, N)
    }

    #[inline]
    fn u64_shl_var(self, value: v128, shift: v128) -> v128 {
        #[inline(always)]
        const fn shl_lane(v: u64, s: u64) -> u64 {
            if s < 64 { v << s } else { 0 }
        }
        u64x2(
            shl_lane(
                u64x2_extract_lane::<0>(value),
                u64x2_extract_lane::<0>(shift),
            ),
            shl_lane(
                u64x2_extract_lane::<1>(value),
                u64x2_extract_lane::<1>(shift),
            ),
        )
    }

    #[inline]
    fn u64_shr_var(self, value: v128, shift: v128) -> v128 {
        #[inline(always)]
        const fn shr_lane(v: u64, s: u64) -> u64 {
            if s < 64 { v >> s } else { 0 }
        }
        u64x2(
            shr_lane(
                u64x2_extract_lane::<0>(value),
                u64x2_extract_lane::<0>(shift),
            ),
            shr_lane(
                u64x2_extract_lane::<1>(value),
                u64x2_extract_lane::<1>(shift),
            ),
        )
    }

    #[inline]
    fn u64_and(self, a: v128, b: v128) -> v128 {
        v128_and(a, b)
    }

    #[inline]
    fn u64_or(self, a: v128, b: v128) -> v128 {
        v128_or(a, b)
    }

    #[inline]
    fn u64_sub(self, a: v128, b: v128) -> v128 {
        u64x2_sub(a, b)
    }

    #[inline]
    fn u64_xor(self, a: v128, b: v128) -> v128 {
        v128_xor(a, b)
    }

    #[inline]
    fn u64_rotate_left<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 64);
        match N {
            0 => value,
            8 => {
                u8x16_shuffle::<7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14>(value, value)
            }
            16 => {
                u8x16_shuffle::<6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13>(value, value)
            }
            24 => {
                u8x16_shuffle::<5, 6, 7, 0, 1, 2, 3, 4, 13, 14, 15, 8, 9, 10, 11, 12>(value, value)
            }
            32 => u32x4_shuffle::<1, 0, 3, 2>(value, value),
            40 => {
                u8x16_shuffle::<3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10>(value, value)
            }
            48 => {
                u8x16_shuffle::<2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9>(value, value)
            }
            56 => {
                u8x16_shuffle::<1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8>(value, value)
            }
            _ => v128_or(u64x2_shl(value, N), u64x2_shr(value, 64 - N)),
        }
    }

    #[inline]
    fn u64_rotate_right<const N: u32>(self, value: v128) -> v128 {
        assert!(N < 64);
        match N {
            0 => value,
            8 => {
                u8x16_shuffle::<1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8>(value, value)
            }
            16 => {
                u8x16_shuffle::<2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9>(value, value)
            }
            24 => {
                u8x16_shuffle::<3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10>(value, value)
            }
            32 => u32x4_shuffle::<1, 0, 3, 2>(value, value),
            40 => {
                u8x16_shuffle::<5, 6, 7, 0, 1, 2, 3, 4, 13, 14, 15, 8, 9, 10, 11, 12>(value, value)
            }
            48 => {
                u8x16_shuffle::<6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13>(value, value)
            }
            56 => {
                u8x16_shuffle::<7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14>(value, value)
            }
            _ => v128_or(u64x2_shr(value, N), u64x2_shl(value, 64 - N)),
        }
    }

    #[inline]
    fn u64_andnot(self, a: v128, b: v128) -> v128 {
        // v128.andnot complements its second operand.
        v128_andnot(a, b)
    }

    #[inline]
    fn u64_xor3(self, a: v128, b: v128, c: v128) -> v128 {
        v128_xor(v128_xor(a, b), c)
    }

    #[inline]
    fn u64_select(self, mask: v128, a: v128, b: v128) -> v128 {
        v128_bitselect(a, b, mask)
    }

    #[inline]
    fn u64_extract<const N: usize>(self, value: v128) -> u64 {
        assert!(N < 2);
        if N == 0 {
            u64x2_extract_lane::<0>(value)
        } else {
            u64x2_extract_lane::<1>(value)
        }
    }

    #[inline]
    fn u64_insert<const N: usize>(self, value: v128, lane: u64) -> v128 {
        assert!(N < 2);
        if N == 0 {
            u64x2_replace_lane::<0>(value, lane)
        } else {
            u64x2_replace_lane::<1>(value, lane)
        }
    }

    #[inline]
    fn u8_as_u16(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u16_as_u8(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u16_as_u32(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u32_as_u16(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u8_as_u32(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u32_as_u8(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u8_as_u64(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u64_as_u8(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u32_as_u64(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn u64_as_u32(self, value: v128) -> v128 {
        value
    }

    #[inline]
    fn execute<O: Operation<Self>>(self, operation: O) -> O::Output {
        operation.portable(self)
    }
}
