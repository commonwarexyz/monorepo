//! Shared array semantics for emulated backends.

pub(super) fn crc32c(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    crc
}

/// Computes the 128-bit carry-less product of `a` and `b` with a fixed 16-step schedule.
#[inline]
pub(super) fn clmul(a: u64, b: u64) -> u128 {
    let a0 = u128::from(a);
    let a1 = a0 << 1;
    let a2 = a0 << 2;
    let a3 = a0 << 3;
    let mut product = 0u128;
    let mut shift = 0u32;
    while shift < 64 {
        let nibble = (b >> shift) & 0x0f;
        let m0 = 0u128.wrapping_sub(u128::from(nibble & 1));
        let m1 = 0u128.wrapping_sub(u128::from((nibble >> 1) & 1));
        let m2 = 0u128.wrapping_sub(u128::from((nibble >> 2) & 1));
        let m3 = 0u128.wrapping_sub(u128::from((nibble >> 3) & 1));
        let term = (a0 & m0) ^ (a1 & m1) ^ (a2 & m2) ^ (a3 & m3);
        product ^= term << shift;
        shift += 4;
    }
    product
}

macro_rules! impl_clmul {
    ($backend:ty) => {
        impl $crate::ClMul for $backend {
            #[cfg_attr(not(fuzzing), inline(never))]
            fn u64_clmul<const A: usize, const B: usize>(
                self,
                a: Self::U64,
                b: Self::U64,
            ) -> Self::U64 {
                const { assert!(A < 2 && B < 2) };
                let mut out = [0; <Self as $crate::Simd>::U64_LANES];
                for (i, pair) in out.as_chunks_mut::<2>().0.iter_mut().enumerate() {
                    let x = a[2 * i + A];
                    let y = b[2 * i + B];
                    let product = super::common::clmul(x, y);
                    *pair = [product as u64, (product >> 64) as u64];
                }
                out
            }
        }
    };
}

pub(super) use impl_clmul;

// Production fallback `EmulatedScalar` passes `inline` explicitly so bounds checks and lane
// arithmetic fold into downstream loops. Wide emulated backends omit the inline argument so
// they stay `#[inline]` under `cfg(fuzzing)` (for differential fuzzers) and use
// `#[inline(never)]` otherwise to keep LLVM from expanding multi-lane array loops into
// consumer kernels during test builds.
#[cfg(not(lawful))]
macro_rules! impl_common {
    (
        $backend:ty,
        $u8_lanes:literal,
        $u16_lanes:literal,
        $u32_lanes:literal,
        $u64_lanes:literal,
        $execute:ident
    ) => {
        #[cfg(fuzzing)]
        super::common::impl_common!(
            $backend, $u8_lanes, $u16_lanes, $u32_lanes, $u64_lanes, $execute, inline
        );
        #[cfg(not(fuzzing))]
        super::common::impl_common!(
            $backend,
            $u8_lanes,
            $u16_lanes,
            $u32_lanes,
            $u64_lanes,
            $execute,
            inline(never)
        );
    };
    (
        $backend:ty,
        $u8_lanes:literal,
        $u16_lanes:literal,
        $u32_lanes:literal,
        $u64_lanes:literal,
        $execute:ident,
        $inline:meta
    ) => {
        const _: () = $crate::core::assert_lane_relation::<$backend>();

        impl $crate::Simd for $backend {
            #[$inline]
            fn clmul_u64(self, a: u64, b: u64) -> u128 {
                super::common::clmul(a, b)
            }

            #[$inline]
            fn crc32c_u8(self, crc: u32, word: u8) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            #[$inline]
            fn crc32c_u16(self, crc: u32, word: u16) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            #[$inline]
            fn crc32c_u32(self, crc: u32, word: u32) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            #[$inline]
            fn crc32c_u64(self, crc: u32, word: u64) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            type U32x4 = [u32; 4];

            #[$inline]
            fn u32x4_load(self, input: &[u32]) -> Self::U32x4 {
                input[..4].try_into().unwrap()
            }

            #[$inline]
            fn u32x4_store(self, value: Self::U32x4, output: &mut [u32]) {
                output[..4].copy_from_slice(&value);
            }

            #[$inline]
            fn u32x4_add(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u32x4_shuffle<const MASK: i32>(self, value: Self::U32x4) -> Self::U32x4 {
                assert!((0..256).contains(&MASK));
                core::array::from_fn(|i| value[((MASK >> (2 * i)) & 3) as usize])
            }

            #[$inline]
            fn u32x4_load_be(self, input: &[u8]) -> Self::U32x4 {
                let input = &input[..16];
                core::array::from_fn(|i| {
                    u32::from_be_bytes(input[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32x4_load_be2(self, input: &[u8]) -> Self::U32x4 {
                let input = &input[..8];
                [
                    u32::from_be_bytes(input[..4].try_into().unwrap()),
                    u32::from_be_bytes(input[4..8].try_into().unwrap()),
                    0,
                    0,
                ]
            }

            #[$inline]
            fn u32x4_store_be(self, value: Self::U32x4, output: &mut [u8]) {
                let output = &mut output[..16];
                for (word, bytes) in value.into_iter().zip(output.as_chunks_mut::<4>().0) {
                    bytes.copy_from_slice(&word.to_be_bytes());
                }
            }

            #[$inline]
            fn u32x4_align<const N: i32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                assert!((0..=4).contains(&N));
                core::array::from_fn(|i| {
                    let j = N as usize + i;
                    if j < 4 { a[j] } else { b[j - 4] }
                })
            }

            #[$inline]
            fn u32x4_blend<const MASK: i32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                assert!((0..16).contains(&MASK));
                core::array::from_fn(|i| if MASK & (1 << i) != 0 { b[i] } else { a[i] })
            }

            #[$inline]
            fn u32x4_load_le(self, input: &[u8]) -> Self::U32x4 {
                let input = &input[..16];
                core::array::from_fn(|i| {
                    u32::from_le_bytes(input[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32x4_store_le(self, value: Self::U32x4, output: &mut [u8]) {
                let output = &mut output[..16];
                for (word, bytes) in value.into_iter().zip(output.as_chunks_mut::<4>().0) {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
            }

            #[$inline]
            fn u32x4_xor(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u32x4_rotate_right<const N: u32>(self, value: Self::U32x4) -> Self::U32x4 {
                assert!(N < 32);
                value.map(|v| v.rotate_right(N))
            }

            #[$inline]
            fn u32x4_zip_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[0], b[0], a[1], b[1]]
            }

            #[$inline]
            fn u32x4_zip_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[2], b[2], a[3], b[3]]
            }

            #[$inline]
            fn u32x4_zip64_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[0], a[1], b[0], b[1]]
            }

            #[$inline]
            fn u32x4_zip64_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[2], a[3], b[2], b[3]]
            }

            #[$inline]
            fn u32x4_unzip_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[0], a[2], b[0], b[2]]
            }

            #[$inline]
            fn u32x4_unzip_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[1], a[3], b[1], b[3]]
            }

            type U8 = [u8; $u8_lanes];
            const U8_LANES: usize = $u8_lanes;

            #[$inline]
            fn u8_load(self, input: &[u8]) -> Self::U8 {
                let mut value = [0; Self::U8_LANES];
                value.copy_from_slice(&input[..Self::U8_LANES]);
                value
            }

            #[$inline]
            fn u8_store(self, value: Self::U8, output: &mut [u8]) {
                output[..Self::U8_LANES].copy_from_slice(&value);
            }

            #[$inline]
            fn u8_splat(self, value: u8) -> Self::U8 {
                [value; $u8_lanes]
            }

            #[$inline]
            fn u8_xor(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u8_load_partial(self, input: &[u8]) -> Self::U8 {
                assert!(input.len() <= Self::U8_LANES);
                let mut value = [0; Self::U8_LANES];
                value[..input.len()].copy_from_slice(input);
                value
            }

            #[$inline]
            fn u8_store_partial(self, value: Self::U8, output: &mut [u8]) {
                assert!(output.len() <= Self::U8_LANES);
                output.copy_from_slice(&value[..output.len()]);
            }

            #[$inline]
            fn u8_and(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            type U8Table = [u8; 16];

            #[$inline]
            fn u8_table_load(self, table: &[u8; 16]) -> Self::U8Table {
                *table
            }

            #[$inline]
            fn u8_table_lookup(self, table: Self::U8Table, indices: Self::U8) -> Self::U8 {
                indices.map(|index| table.get(usize::from(index)).copied().unwrap_or(0))
            }

            #[$inline]
            fn u8_or(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i] | b[i])
            }

            #[$inline]
            fn u8_add(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u8_sub(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u8_add_saturating(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].saturating_add(b[i]))
            }

            #[$inline]
            fn u8_sub_saturating(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].saturating_sub(b[i]))
            }

            #[$inline]
            fn u8_min(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].min(b[i]))
            }

            #[$inline]
            fn u8_max(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].max(b[i]))
            }

            #[$inline]
            fn u8_eq(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| if a[i] == b[i] { u8::MAX } else { 0 })
            }

            #[$inline]
            fn u8_gt(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| if a[i] > b[i] { u8::MAX } else { 0 })
            }

            #[$inline]
            fn u8_movemask(self, value: Self::U8) -> u64 {
                value
                    .iter()
                    .enumerate()
                    .fold(0, |mask, (i, v)| mask | (u64::from(v >> 7) << i))
            }

            #[$inline]
            fn u8_any(self, value: Self::U8) -> bool {
                value.iter().any(|v| *v != 0)
            }

            #[$inline]
            fn u8_all(self, value: Self::U8) -> bool {
                value.iter().all(|v| *v != 0)
            }

            #[$inline]
            fn u8_zip_lo(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| if i % 2 == 0 { a[i / 2] } else { b[i / 2] })
            }

            #[$inline]
            fn u8_zip_hi(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| {
                    let j = Self::U8_LANES + i;
                    if j % 2 == 0 { a[j / 2] } else { b[j / 2] }
                })
            }

            #[$inline]
            fn u8_unzip_even(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| {
                    let j = 2 * i;
                    if j < Self::U8_LANES {
                        a[j]
                    } else {
                        b[j - Self::U8_LANES]
                    }
                })
            }

            #[$inline]
            fn u8_unzip_odd(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| {
                    let j = 2 * i + 1;
                    if j < Self::U8_LANES {
                        a[j]
                    } else {
                        b[j - Self::U8_LANES]
                    }
                })
            }

            #[$inline]
            fn u8_shl<const N: u32>(self, value: Self::U8) -> Self::U8 {
                assert!(N < 8);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u8_shr<const N: u32>(self, value: Self::U8) -> Self::U8 {
                assert!(N < 8);
                value.map(|v| v >> N)
            }

            #[$inline]
            fn u8_xor_fold(self, value: Self::U8) -> u8 {
                value.into_iter().fold(0, |acc, v| acc ^ v)
            }

            type U16 = [u16; $u16_lanes];
            const U16_LANES: usize = $u16_lanes;

            #[$inline]
            fn u16_load(self, input: &[u16]) -> Self::U16 {
                let mut value = [0; Self::U16_LANES];
                value.copy_from_slice(&input[..Self::U16_LANES]);
                value
            }

            #[$inline]
            fn u16_store(self, value: Self::U16, output: &mut [u16]) {
                output[..Self::U16_LANES].copy_from_slice(&value);
            }

            #[$inline]
            fn u16_splat(self, value: u16) -> Self::U16 {
                [value; $u16_lanes]
            }

            #[$inline]
            fn u16_add(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u16_sub(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u16_mul(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].wrapping_mul(b[i]))
            }

            #[$inline]
            fn u16_mul_high(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| ((u32::from(a[i]) * u32::from(b[i])) >> 16) as u16)
            }

            #[$inline]
            fn u16_mul_add_pairs(self, a: Self::U16, b: Self::U16) -> Self::U32 {
                let product = |j: usize| i64::from(a[j] as i16) * i64::from(b[j] as i16);
                core::array::from_fn(|i| (product(2 * i) + product(2 * i + 1)) as u32)
            }

            #[$inline]
            fn u16_min(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].min(b[i]))
            }

            #[$inline]
            fn u16_and(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            #[$inline]
            fn u16_xor(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u16_shl<const N: u32>(self, value: Self::U16) -> Self::U16 {
                assert!(N < 16);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u16_shr<const N: u32>(self, value: Self::U16) -> Self::U16 {
                assert!(N < 16);
                value.map(|v| v >> N)
            }

            type U32 = [u32; $u32_lanes];
            const U32_LANES: usize = $u32_lanes;

            #[$inline]
            fn u32_load(self, input: &[u32]) -> Self::U32 {
                let mut value = [0; Self::U32_LANES];
                value.copy_from_slice(&input[..Self::U32_LANES]);
                value
            }

            #[$inline]
            fn u32_store(self, value: Self::U32, output: &mut [u32]) {
                output[..Self::U32_LANES].copy_from_slice(&value);
            }

            #[$inline]
            fn u32_load_le(self, input: &[u8]) -> Self::U32 {
                let input = &input[..Self::U8_LANES];
                core::array::from_fn(|i| {
                    u32::from_le_bytes(input[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32_store_le(self, value: Self::U32, output: &mut [u8]) {
                let output = &mut output[..Self::U8_LANES];
                for (word, bytes) in value.into_iter().zip(output.as_chunks_mut::<4>().0) {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
            }

            #[$inline]
            fn u32_splat(self, value: u32) -> Self::U32 {
                [value; $u32_lanes]
            }

            #[$inline]
            fn u32_xor(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u32_add(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u32_rotate_right<const N: u32>(self, value: Self::U32) -> Self::U32 {
                assert!(N < 32);
                value.map(|v| v.rotate_right(N))
            }

            #[$inline]
            fn u32_sub(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u32_and(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            #[$inline]
            fn u32_or(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i] | b[i])
            }

            #[$inline]
            fn u32_shl<const N: u32>(self, value: Self::U32) -> Self::U32 {
                assert!(N < 32);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u32_shr<const N: u32>(self, value: Self::U32) -> Self::U32 {
                assert!(N < 32);
                value.map(|v| v >> N)
            }

            #[$inline]
            fn u32_select(self, mask: Self::U32, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| (mask[i] & a[i]) | (!mask[i] & b[i]))
            }

            #[$inline]
            fn u32_mul(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].wrapping_mul(b[i]))
            }

            #[$inline]
            fn u32_mul_even(self, a: Self::U32, b: Self::U32) -> Self::U64 {
                core::array::from_fn(|i| u64::from(a[2 * i]) * u64::from(b[2 * i]))
            }

            #[$inline]
            fn u32_mul_odd(self, a: Self::U32, b: Self::U32) -> Self::U64 {
                core::array::from_fn(|i| u64::from(a[2 * i + 1]) * u64::from(b[2 * i + 1]))
            }

            #[$inline]
            fn u32_min(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].min(b[i]))
            }

            #[$inline]
            fn u32_max(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].max(b[i]))
            }

            #[$inline]
            fn u32_permute(self, value: Self::U32, indices: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| value[indices[i] as usize % Self::U32_LANES])
            }

            #[$inline]
            fn u32_permute2(self, a: Self::U32, b: Self::U32, indices: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| {
                    let index = indices[i] as usize % (2 * Self::U32_LANES);
                    if index < Self::U32_LANES {
                        a[index]
                    } else {
                        b[index - Self::U32_LANES]
                    }
                })
            }

            #[$inline]
            fn u64_and(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            #[$inline]
            fn u64_or(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] | b[i])
            }

            #[$inline]
            fn u64_shl<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u64_shr<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v >> N)
            }

            #[$inline]
            fn u64_shl_var(self, value: Self::U64, shift: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| {
                    if shift[i] < 64 {
                        value[i] << shift[i]
                    } else {
                        0
                    }
                })
            }

            #[$inline]
            fn u64_shr_var(self, value: Self::U64, shift: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| {
                    if shift[i] < 64 {
                        value[i] >> shift[i]
                    } else {
                        0
                    }
                })
            }

            type U64 = [u64; $u64_lanes];

            const U64_LANES: usize = $u64_lanes;

            #[$inline]
            fn u64_load(self, input: &[u64]) -> Self::U64 {
                let input = &input[..Self::U64_LANES];
                let mut value = [0; Self::U64_LANES];
                for (i, lane) in value.iter_mut().enumerate() {
                    *lane = input[i];
                }
                value
            }

            #[$inline]
            fn u64_store(self, value: Self::U64, output: &mut [u64]) {
                let output = &mut output[..Self::U64_LANES];
                for (i, lane) in value.into_iter().enumerate() {
                    output[i] = lane;
                }
            }

            #[$inline]
            fn u64_splat(self, value: u64) -> Self::U64 {
                [value; $u64_lanes]
            }

            #[$inline]
            fn u64_add(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u64_sub(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u64_xor(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u64_rotate_left<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v.rotate_left(N))
            }

            #[$inline]
            fn u64_rotate_right<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v.rotate_right(N))
            }

            #[$inline]
            fn u64_andnot(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] & !b[i])
            }

            #[$inline]
            fn u64_xor3(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] ^ b[i] ^ c[i])
            }

            #[$inline]
            fn u64_select(self, mask: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| (mask[i] & a[i]) | (!mask[i] & b[i]))
            }

            #[$inline]
            fn u64_extract<const N: usize>(self, value: Self::U64) -> u64 {
                assert!(N < Self::U64_LANES);
                value[N]
            }

            #[$inline]
            fn u64_insert<const N: usize>(self, mut value: Self::U64, lane: u64) -> Self::U64 {
                assert!(N < Self::U64_LANES);
                value[N] = lane;
                value
            }

            #[$inline]
            fn u8_as_u16(self, value: Self::U8) -> Self::U16 {
                core::array::from_fn(|i| u16::from_le_bytes([value[2 * i], value[2 * i + 1]]))
            }

            #[$inline]
            fn u16_as_u8(self, value: Self::U16) -> Self::U8 {
                let mut bytes = [0; Self::U8_LANES];
                for (lane, chunk) in value.into_iter().zip(bytes.as_chunks_mut::<2>().0) {
                    chunk.copy_from_slice(&lane.to_le_bytes());
                }
                bytes
            }

            #[$inline]
            fn u16_as_u32(self, value: Self::U16) -> Self::U32 {
                core::array::from_fn(|i| {
                    u32::from(value[2 * i]) | u32::from(value[2 * i + 1]) << 16
                })
            }

            #[$inline]
            fn u32_as_u16(self, value: Self::U32) -> Self::U16 {
                let mut lanes = [0; Self::U16_LANES];
                for (word, pair) in value.into_iter().zip(lanes.as_chunks_mut::<2>().0) {
                    pair[0] = word as u16;
                    pair[1] = (word >> 16) as u16;
                }
                lanes
            }

            #[$inline]
            fn u8_as_u32(self, value: Self::U8) -> Self::U32 {
                core::array::from_fn(|i| {
                    u32::from_le_bytes(value[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32_as_u8(self, value: Self::U32) -> Self::U8 {
                let mut bytes = [0; Self::U8_LANES];
                for (word, chunk) in value.into_iter().zip(bytes.as_chunks_mut::<4>().0) {
                    chunk.copy_from_slice(&word.to_le_bytes());
                }
                bytes
            }

            #[$inline]
            fn u8_as_u64(self, value: Self::U8) -> Self::U64 {
                core::array::from_fn(|i| {
                    u64::from_le_bytes(value[8 * i..8 * i + 8].try_into().unwrap())
                })
            }

            #[$inline]
            fn u64_as_u8(self, value: Self::U64) -> Self::U8 {
                let mut bytes = [0; Self::U8_LANES];
                for (lane, chunk) in value.into_iter().zip(bytes.as_chunks_mut::<8>().0) {
                    chunk.copy_from_slice(&lane.to_le_bytes());
                }
                bytes
            }

            #[$inline]
            fn u32_as_u64(self, value: Self::U32) -> Self::U64 {
                core::array::from_fn(|i| {
                    u64::from(value[2 * i]) | u64::from(value[2 * i + 1]) << 32
                })
            }

            #[$inline]
            fn u64_as_u32(self, value: Self::U64) -> Self::U32 {
                let mut words = [0; Self::U32_LANES];
                for (lane, pair) in value.into_iter().zip(words.as_chunks_mut::<2>().0) {
                    pair[0] = lane as u32;
                    pair[1] = (lane >> 32) as u32;
                }
                words
            }

            #[$inline]
            fn execute<O: $crate::Operation<Self>>(self, operation: O) -> O::Output {
                operation.$execute(self)
            }
        }
    };
}

#[cfg(lawful)]
macro_rules! impl_common {
    (
        $backend:ty,
        $u8_lanes:literal,
        $u16_lanes:literal,
        $u32_lanes:literal,
        $u64_lanes:literal,
        $execute:ident
    ) => {
        #[cfg(fuzzing)]
        super::common::impl_common!(
            $backend, $u8_lanes, $u16_lanes, $u32_lanes, $u64_lanes, $execute, inline
        );
        #[cfg(not(fuzzing))]
        super::common::impl_common!(
            $backend,
            $u8_lanes,
            $u16_lanes,
            $u32_lanes,
            $u64_lanes,
            $execute,
            inline(never)
        );
    };
    (
        $backend:ty,
        $u8_lanes:literal,
        $u16_lanes:literal,
        $u32_lanes:literal,
        $u64_lanes:literal,
        $execute:ident,
        $inline:meta
    ) => {
        const _: () = $crate::core::assert_lane_relation::<$backend>();

        impl $crate::Simd for $backend {
            #[$inline]
            fn clmul_u64(self, a: u64, b: u64) -> u128 {
                super::common::clmul(a, b)
            }

            #[$inline]
            fn crc32c_u8(self, crc: u32, word: u8) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            #[$inline]
            fn crc32c_u16(self, crc: u32, word: u16) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            #[$inline]
            fn crc32c_u32(self, crc: u32, word: u32) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            #[$inline]
            fn crc32c_u64(self, crc: u32, word: u64) -> u32 {
                super::common::crc32c(crc, &word.to_le_bytes())
            }

            type U32x4 = [u32; 4];

            #[$inline]
            fn u32x4_load(self, input: &[u32]) -> Self::U32x4 {
                input[..4].try_into().unwrap()
            }

            #[$inline]
            fn u32x4_store(self, value: Self::U32x4, output: &mut [u32]) {
                output[..4].copy_from_slice(&value);
            }

            #[$inline]
            fn u32x4_add(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u32x4_shuffle<const MASK: i32>(self, value: Self::U32x4) -> Self::U32x4 {
                assert!((0..256).contains(&MASK));
                core::array::from_fn(|i| value[((MASK >> (2 * i)) & 3) as usize])
            }

            #[$inline]
            fn u32x4_load_be(self, input: &[u8]) -> Self::U32x4 {
                let input = &input[..16];
                core::array::from_fn(|i| {
                    u32::from_be_bytes(input[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32x4_load_be2(self, input: &[u8]) -> Self::U32x4 {
                let input = &input[..8];
                [
                    u32::from_be_bytes(input[..4].try_into().unwrap()),
                    u32::from_be_bytes(input[4..8].try_into().unwrap()),
                    0,
                    0,
                ]
            }

            #[$inline]
            fn u32x4_store_be(self, value: Self::U32x4, output: &mut [u8]) {
                let output = &mut output[..16];
                for (word, bytes) in value.into_iter().zip(output.as_chunks_mut::<4>().0) {
                    bytes.copy_from_slice(&word.to_be_bytes());
                }
            }

            #[$inline]
            fn u32x4_align<const N: i32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                assert!((0..=4).contains(&N));
                core::array::from_fn(|i| {
                    let j = N as usize + i;
                    if j < 4 { a[j] } else { b[j - 4] }
                })
            }

            #[$inline]
            fn u32x4_blend<const MASK: i32>(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                assert!((0..16).contains(&MASK));
                core::array::from_fn(|i| if MASK & (1 << i) != 0 { b[i] } else { a[i] })
            }

            #[$inline]
            fn u32x4_load_le(self, input: &[u8]) -> Self::U32x4 {
                let input = &input[..16];
                core::array::from_fn(|i| {
                    u32::from_le_bytes(input[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32x4_store_le(self, value: Self::U32x4, output: &mut [u8]) {
                // Aeneas has no model of an iterator that zips mutable borrows.
                output[..4].copy_from_slice(&value[0].to_le_bytes());
                output[4..8].copy_from_slice(&value[1].to_le_bytes());
                output[8..12].copy_from_slice(&value[2].to_le_bytes());
                output[12..16].copy_from_slice(&value[3].to_le_bytes());
            }

            #[$inline]
            fn u32x4_xor(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u32x4_rotate_right<const N: u32>(self, value: Self::U32x4) -> Self::U32x4 {
                assert!(N < 32);
                value.map(|v| v.rotate_right(N))
            }

            #[$inline]
            fn u32x4_zip_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[0], b[0], a[1], b[1]]
            }

            #[$inline]
            fn u32x4_zip_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[2], b[2], a[3], b[3]]
            }

            #[$inline]
            fn u32x4_zip64_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[0], a[1], b[0], b[1]]
            }

            #[$inline]
            fn u32x4_zip64_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[2], a[3], b[2], b[3]]
            }

            #[$inline]
            fn u32x4_unzip_lo(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[0], a[2], b[0], b[2]]
            }

            #[$inline]
            fn u32x4_unzip_hi(self, a: Self::U32x4, b: Self::U32x4) -> Self::U32x4 {
                [a[1], a[3], b[1], b[3]]
            }

            type U8 = [u8; $u8_lanes];
            const U8_LANES: usize = $u8_lanes;

            #[$inline]
            fn u8_load(self, input: &[u8]) -> Self::U8 {
                let mut value = [0; Self::U8_LANES];
                value.copy_from_slice(&input[..Self::U8_LANES]);
                value
            }

            #[$inline]
            fn u8_store(self, value: Self::U8, output: &mut [u8]) {
                output[..Self::U8_LANES].copy_from_slice(&value);
            }

            #[$inline]
            fn u8_splat(self, value: u8) -> Self::U8 {
                [value; $u8_lanes]
            }

            #[$inline]
            fn u8_xor(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u8_load_partial(self, input: &[u8]) -> Self::U8 {
                assert!(input.len() <= Self::U8_LANES);
                let mut value = [0; Self::U8_LANES];
                value[..input.len()].copy_from_slice(input);
                value
            }

            #[$inline]
            fn u8_store_partial(self, value: Self::U8, output: &mut [u8]) {
                assert!(output.len() <= Self::U8_LANES);
                output.copy_from_slice(&value[..output.len()]);
            }

            #[$inline]
            fn u8_and(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            type U8Table = [u8; 16];

            #[$inline]
            fn u8_table_load(self, table: &[u8; 16]) -> Self::U8Table {
                *table
            }

            #[$inline]
            fn u8_table_lookup(self, table: Self::U8Table, indices: Self::U8) -> Self::U8 {
                indices.map(|index| table.get(usize::from(index)).copied().unwrap_or(0))
            }

            #[$inline]
            fn u8_or(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i] | b[i])
            }

            #[$inline]
            fn u8_add(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u8_sub(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u8_add_saturating(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].saturating_add(b[i]))
            }

            #[$inline]
            fn u8_sub_saturating(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].saturating_sub(b[i]))
            }

            #[$inline]
            fn u8_min(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].min(b[i]))
            }

            #[$inline]
            fn u8_max(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| a[i].max(b[i]))
            }

            #[$inline]
            fn u8_eq(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| if a[i] == b[i] { u8::MAX } else { 0 })
            }

            #[$inline]
            fn u8_gt(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| if a[i] > b[i] { u8::MAX } else { 0 })
            }

            #[$inline]
            fn u8_movemask(self, value: Self::U8) -> u64 {
                value
                    .iter()
                    .enumerate()
                    .fold(0, |mask, (i, v)| mask | (u64::from(v >> 7) << i))
            }

            #[$inline]
            fn u8_any(self, value: Self::U8) -> bool {
                value.iter().any(|v| *v != 0)
            }

            #[$inline]
            fn u8_all(self, value: Self::U8) -> bool {
                value.iter().all(|v| *v != 0)
            }

            #[$inline]
            fn u8_zip_lo(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| if i % 2 == 0 { a[i / 2] } else { b[i / 2] })
            }

            #[$inline]
            fn u8_zip_hi(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| {
                    let j = Self::U8_LANES + i;
                    if j % 2 == 0 { a[j / 2] } else { b[j / 2] }
                })
            }

            #[$inline]
            fn u8_unzip_even(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| {
                    let j = 2 * i;
                    if j < Self::U8_LANES {
                        a[j]
                    } else {
                        b[j - Self::U8_LANES]
                    }
                })
            }

            #[$inline]
            fn u8_unzip_odd(self, a: Self::U8, b: Self::U8) -> Self::U8 {
                core::array::from_fn(|i| {
                    let j = 2 * i + 1;
                    if j < Self::U8_LANES {
                        a[j]
                    } else {
                        b[j - Self::U8_LANES]
                    }
                })
            }

            #[$inline]
            fn u8_shl<const N: u32>(self, value: Self::U8) -> Self::U8 {
                assert!(N < 8);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u8_shr<const N: u32>(self, value: Self::U8) -> Self::U8 {
                assert!(N < 8);
                value.map(|v| v >> N)
            }

            #[$inline]
            fn u8_xor_fold(self, value: Self::U8) -> u8 {
                value.into_iter().fold(0, |acc, v| acc ^ v)
            }

            type U16 = [u16; $u16_lanes];
            const U16_LANES: usize = $u16_lanes;

            #[$inline]
            fn u16_load(self, input: &[u16]) -> Self::U16 {
                let mut value = [0; Self::U16_LANES];
                value.copy_from_slice(&input[..Self::U16_LANES]);
                value
            }

            #[$inline]
            fn u16_store(self, value: Self::U16, output: &mut [u16]) {
                output[..Self::U16_LANES].copy_from_slice(&value);
            }

            #[$inline]
            fn u16_splat(self, value: u16) -> Self::U16 {
                [value; $u16_lanes]
            }

            #[$inline]
            fn u16_add(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u16_sub(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u16_mul(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].wrapping_mul(b[i]))
            }

            #[$inline]
            fn u16_mul_high(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| ((u32::from(a[i]) * u32::from(b[i])) >> 16) as u16)
            }

            #[$inline]
            fn u16_mul_add_pairs(self, a: Self::U16, b: Self::U16) -> Self::U32 {
                let product = |j: usize| i64::from(a[j] as i16) * i64::from(b[j] as i16);
                core::array::from_fn(|i| (product(2 * i) + product(2 * i + 1)) as u32)
            }

            #[$inline]
            fn u16_min(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i].min(b[i]))
            }

            #[$inline]
            fn u16_and(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            #[$inline]
            fn u16_xor(self, a: Self::U16, b: Self::U16) -> Self::U16 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u16_shl<const N: u32>(self, value: Self::U16) -> Self::U16 {
                assert!(N < 16);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u16_shr<const N: u32>(self, value: Self::U16) -> Self::U16 {
                assert!(N < 16);
                value.map(|v| v >> N)
            }

            type U32 = [u32; $u32_lanes];
            const U32_LANES: usize = $u32_lanes;

            #[$inline]
            fn u32_load(self, input: &[u32]) -> Self::U32 {
                let mut value = [0; Self::U32_LANES];
                value.copy_from_slice(&input[..Self::U32_LANES]);
                value
            }

            #[$inline]
            fn u32_store(self, value: Self::U32, output: &mut [u32]) {
                output[..Self::U32_LANES].copy_from_slice(&value);
            }

            #[$inline]
            fn u32_load_le(self, input: &[u8]) -> Self::U32 {
                let input = &input[..Self::U8_LANES];
                core::array::from_fn(|i| {
                    u32::from_le_bytes(input[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32_store_le(self, value: Self::U32, output: &mut [u8]) {
                let output = &mut output[..Self::U8_LANES];
                for (word, bytes) in value.into_iter().zip(output.as_chunks_mut::<4>().0) {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
            }

            #[$inline]
            fn u32_splat(self, value: u32) -> Self::U32 {
                [value; $u32_lanes]
            }

            #[$inline]
            fn u32_xor(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u32_add(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u32_rotate_right<const N: u32>(self, value: Self::U32) -> Self::U32 {
                assert!(N < 32);
                value.map(|v| v.rotate_right(N))
            }

            #[$inline]
            fn u32_sub(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u32_and(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            #[$inline]
            fn u32_or(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i] | b[i])
            }

            #[$inline]
            fn u32_shl<const N: u32>(self, value: Self::U32) -> Self::U32 {
                assert!(N < 32);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u32_shr<const N: u32>(self, value: Self::U32) -> Self::U32 {
                assert!(N < 32);
                value.map(|v| v >> N)
            }

            #[$inline]
            fn u32_select(self, mask: Self::U32, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| (mask[i] & a[i]) | (!mask[i] & b[i]))
            }

            #[$inline]
            fn u32_mul(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].wrapping_mul(b[i]))
            }

            #[$inline]
            fn u32_mul_even(self, a: Self::U32, b: Self::U32) -> Self::U64 {
                core::array::from_fn(|i| u64::from(a[2 * i]) * u64::from(b[2 * i]))
            }

            #[$inline]
            fn u32_mul_odd(self, a: Self::U32, b: Self::U32) -> Self::U64 {
                core::array::from_fn(|i| u64::from(a[2 * i + 1]) * u64::from(b[2 * i + 1]))
            }

            #[$inline]
            fn u32_min(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].min(b[i]))
            }

            #[$inline]
            fn u32_max(self, a: Self::U32, b: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| a[i].max(b[i]))
            }

            #[$inline]
            fn u32_permute(self, value: Self::U32, indices: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| value[indices[i] as usize % Self::U32_LANES])
            }

            #[$inline]
            fn u32_permute2(self, a: Self::U32, b: Self::U32, indices: Self::U32) -> Self::U32 {
                core::array::from_fn(|i| {
                    let index = indices[i] as usize % (2 * Self::U32_LANES);
                    if index < Self::U32_LANES {
                        a[index]
                    } else {
                        b[index - Self::U32_LANES]
                    }
                })
            }

            #[$inline]
            fn u64_and(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] & b[i])
            }

            #[$inline]
            fn u64_or(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] | b[i])
            }

            #[$inline]
            fn u64_shl<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v << N)
            }

            #[$inline]
            fn u64_shr<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v >> N)
            }

            #[$inline]
            fn u64_shl_var(self, value: Self::U64, shift: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| {
                    if shift[i] < 64 {
                        value[i] << shift[i]
                    } else {
                        0
                    }
                })
            }

            #[$inline]
            fn u64_shr_var(self, value: Self::U64, shift: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| {
                    if shift[i] < 64 {
                        value[i] >> shift[i]
                    } else {
                        0
                    }
                })
            }

            type U64 = [u64; $u64_lanes];

            const U64_LANES: usize = $u64_lanes;

            #[$inline]
            fn u64_load(self, input: &[u64]) -> Self::U64 {
                let input = &input[..Self::U64_LANES];
                let mut value = [0; Self::U64_LANES];
                for (i, lane) in value.iter_mut().enumerate() {
                    *lane = input[i];
                }
                value
            }

            #[$inline]
            fn u64_store(self, value: Self::U64, output: &mut [u64]) {
                let output = &mut output[..Self::U64_LANES];
                for (i, lane) in value.into_iter().enumerate() {
                    output[i] = lane;
                }
            }

            #[$inline]
            fn u64_splat(self, value: u64) -> Self::U64 {
                [value; $u64_lanes]
            }

            #[$inline]
            fn u64_add(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i].wrapping_add(b[i]))
            }

            #[$inline]
            fn u64_sub(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i].wrapping_sub(b[i]))
            }

            #[$inline]
            fn u64_xor(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] ^ b[i])
            }

            #[$inline]
            fn u64_rotate_left<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v.rotate_left(N))
            }

            #[$inline]
            fn u64_rotate_right<const N: u32>(self, value: Self::U64) -> Self::U64 {
                assert!(N < 64);
                value.map(|v| v.rotate_right(N))
            }

            #[$inline]
            fn u64_andnot(self, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] & !b[i])
            }

            #[$inline]
            fn u64_xor3(self, a: Self::U64, b: Self::U64, c: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| a[i] ^ b[i] ^ c[i])
            }

            #[$inline]
            fn u64_select(self, mask: Self::U64, a: Self::U64, b: Self::U64) -> Self::U64 {
                core::array::from_fn(|i| (mask[i] & a[i]) | (!mask[i] & b[i]))
            }

            #[$inline]
            fn u64_extract<const N: usize>(self, value: Self::U64) -> u64 {
                assert!(N < Self::U64_LANES);
                value[N]
            }

            #[$inline]
            fn u64_insert<const N: usize>(self, mut value: Self::U64, lane: u64) -> Self::U64 {
                assert!(N < Self::U64_LANES);
                value[N] = lane;
                value
            }

            #[$inline]
            fn u8_as_u16(self, value: Self::U8) -> Self::U16 {
                core::array::from_fn(|i| u16::from_le_bytes([value[2 * i], value[2 * i + 1]]))
            }

            #[$inline]
            fn u16_as_u8(self, value: Self::U16) -> Self::U8 {
                let mut bytes = [0; Self::U8_LANES];
                for (lane, chunk) in value.into_iter().zip(bytes.as_chunks_mut::<2>().0) {
                    chunk.copy_from_slice(&lane.to_le_bytes());
                }
                bytes
            }

            #[$inline]
            fn u16_as_u32(self, value: Self::U16) -> Self::U32 {
                core::array::from_fn(|i| {
                    u32::from(value[2 * i]) | u32::from(value[2 * i + 1]) << 16
                })
            }

            #[$inline]
            fn u32_as_u16(self, value: Self::U32) -> Self::U16 {
                let mut lanes = [0; Self::U16_LANES];
                for (word, pair) in value.into_iter().zip(lanes.as_chunks_mut::<2>().0) {
                    pair[0] = word as u16;
                    pair[1] = (word >> 16) as u16;
                }
                lanes
            }

            #[$inline]
            fn u8_as_u32(self, value: Self::U8) -> Self::U32 {
                core::array::from_fn(|i| {
                    u32::from_le_bytes(value[4 * i..4 * i + 4].try_into().unwrap())
                })
            }

            #[$inline]
            fn u32_as_u8(self, value: Self::U32) -> Self::U8 {
                let mut bytes = [0; Self::U8_LANES];
                for (word, chunk) in value.into_iter().zip(bytes.as_chunks_mut::<4>().0) {
                    chunk.copy_from_slice(&word.to_le_bytes());
                }
                bytes
            }

            #[$inline]
            fn u8_as_u64(self, value: Self::U8) -> Self::U64 {
                core::array::from_fn(|i| {
                    u64::from_le_bytes(value[8 * i..8 * i + 8].try_into().unwrap())
                })
            }

            #[$inline]
            fn u64_as_u8(self, value: Self::U64) -> Self::U8 {
                let mut bytes = [0; Self::U8_LANES];
                for (lane, chunk) in value.into_iter().zip(bytes.as_chunks_mut::<8>().0) {
                    chunk.copy_from_slice(&lane.to_le_bytes());
                }
                bytes
            }

            #[$inline]
            fn u32_as_u64(self, value: Self::U32) -> Self::U64 {
                core::array::from_fn(|i| {
                    u64::from(value[2 * i]) | u64::from(value[2 * i + 1]) << 32
                })
            }

            #[$inline]
            fn u64_as_u32(self, value: Self::U64) -> Self::U32 {
                let mut words = [0; Self::U32_LANES];
                for (lane, pair) in value.into_iter().zip(words.as_chunks_mut::<2>().0) {
                    pair[0] = lane as u32;
                    pair[1] = (lane >> 32) as u32;
                }
                words
            }
        }
    };
}

pub(super) use impl_common;

/// Source byte of each AES state byte after ShiftRows, in column order.
pub(super) const AES_SHIFT_ROWS: [usize; 16] =
    [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];

/// FIPS 197 substitution table for the instruction model. Its lookups depend on the input bytes.
pub(super) const AES_SBOX: [u8; 256] = [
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

#[inline]
pub(super) const fn aes_xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

/// Computes `SubBytes(ShiftRows(block))` on one 16-byte FIPS 197 AES state.
#[inline]
pub(super) fn aes_sub_shift(block: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| AES_SBOX[block[AES_SHIFT_ROWS[i]] as usize])
}

/// Computes `MixColumns(block)` on one 16-byte FIPS 197 AES state.
#[inline]
pub(super) fn aes_mix_columns(block: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for col in 0..4 {
        let c = col * 4;
        let [a, b, cc, d] = [block[c], block[c + 1], block[c + 2], block[c + 3]];
        let sum = a ^ b ^ cc ^ d;
        out[c] = a ^ sum ^ aes_xtime(a ^ b);
        out[c + 1] = b ^ sum ^ aes_xtime(b ^ cc);
        out[c + 2] = cc ^ sum ^ aes_xtime(cc ^ d);
        out[c + 3] = d ^ sum ^ aes_xtime(d ^ a);
    }
    out
}
