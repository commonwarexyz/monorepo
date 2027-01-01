//! Find an exact match in a leaf. Inserts also need a position on a miss, so
//! they use the tree's ordinary binary search.

use crate::prefetch;
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
use core::{any::Any, mem::size_of_val};

// From a 64-key window, each backend selects one group to compare.
//
//     AVX-512    32 keys x 1 bit   -> u32
//     NEON       16 keys x 4 bits  -> u64
const HALF: usize = u32::BITS as usize;
const WINDOW: usize = 2 * HALF;

struct Find<'a, K>(&'a [K; WINDOW], K);

macro_rules! impl_find {
    ($key:ty, $lanes:literal, $load:ident, $splat:ident, $mask:ident, $eq:ident, $bytes:ident) => {
        impl<S: Simd> Operation<S> for Find<'_, $key> {
            type Output = Option<usize>;

            #[inline(always)]
            fn portable(self, _: S) -> Self::Output {
                self.0.binary_search(&self.1).ok()
            }

            #[inline(always)]
            fn x86_v4c(self, simd: S) -> Self::Output
            where
                S: X86V4C,
            {
                // One comparison selects the half that can contain the key.
                let Self(keys, key) = self;
                let start = HALF * usize::from(keys[HALF - 1] < key);
                let half = &keys[start..start + HALF];

                // Concatenate the lane masks in key order. At most one bit is set.
                //
                //     keys        10  20  30  40  ...
                //     == 30        0   0   1   0  ...
                //                          ^ slot 2
                let needle = simd.$splat(key);
                let mut mask = 0u32;
                for (i, chunk) in half.as_chunks::<$lanes>().0.iter().enumerate() {
                    let bits = simd.$mask(simd.$load(chunk), needle);
                    mask |= u32::from(bits) << (i * $lanes);
                }
                (mask != 0).then(|| start + mask.trailing_zeros() as usize)
            }

            #[inline(always)]
            fn neon(self, simd: S) -> Self::Output
            where
                S: Neon,
            {
                // Select the quarter of the window that can contain the key.
                let Self(keys, key) = self;
                let half = HALF * usize::from(keys[HALF - 1] < key);
                let start = half + 16 * usize::from(keys[half + 15] < key);

                // Form four groups of four matches. Each matching lane is all
                // ones, so keeping alternate bytes halves its width losslessly.
                let needle = simd.$splat(key);
                let matches = |i: usize| {
                    let chunk = simd.$load(&keys[start + i..]);
                    simd.$bytes(simd.$eq(chunk, needle))
                };
                let four = |i| {
                    let first = matches(i);
                    if size_of::<$key>() == 8 {
                        simd.u8_unzip_even(first, matches(i + 2))
                    } else {
                        first
                    }
                };

                // Fold each group to one byte per key, then take four bits
                // from each byte in a pair to fit the result in a u64.
                //
                //    16 x 32 bits -> 16 x 8 bits -> 16 x 4 bits
                let lo = simd.u8_unzip_even(four(0), four(4));
                let hi = simd.u8_unzip_even(four(8), four(12));
                let pairs = simd.u8_as_u16(simd.u8_unzip_even(lo, hi));
                let shifted = simd.u16_shr::<4>(pairs);
                let packed = simd.u16_narrow_pair(shifted, shifted);
                let mask = simd.u64_extract::<0>(simd.u8_as_u64(packed));
                (mask != 0).then(|| start + mask.trailing_zeros() as usize / 4)
            }
        }
    };
}

impl_find!(u32, 16, u32_load, u32_splat, u32_eq_mask, u32_eq, u32_as_u8);
impl_find!(u64, 8, u64_load, u64_splat, u64_eq_mask, u64_eq, u64_as_u8);

#[inline]
pub(super) fn find<K: Ord + Copy + 'static>(keys: &[K], key: &K) -> Option<usize> {
    // Equal widths do not imply equal order. Only specialize the two unsigned types.
    let probe = key as &dyn Any;
    if !(probe.is::<u32>() || probe.is::<u64>()) {
        return keys.binary_search(key).ok();
    }

    // A short scan avoids computing an insertion slot or entering the dispatcher.
    if size_of_val(keys) <= prefetch::CACHE_LINE {
        return keys.iter().position(|item| item == key);
    }
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        || !(WINDOW..=2 * WINDOW).contains(&keys.len())
    {
        return keys.binary_search(key).ok();
    }

    // If the first window ends below the key, only the last window can contain it.
    // Overlap keeps every vector load within the leaf.
    //
    //     len = 96     0          32          64          96
    //     first        [-----------------------)
    //     last                     [-----------------------)
    let start = if keys[WINDOW - 1] < *key {
        keys.len() - WINDOW
    } else {
        0
    };
    let window = keys[start..].first_chunk::<WINDOW>().unwrap() as &dyn Any;
    let slot = if let Some(&key) = probe.downcast_ref::<u32>() {
        dispatch(Find(window.downcast_ref::<[u32; WINDOW]>().unwrap(), key))
    } else {
        let key = *probe.downcast_ref::<u64>().unwrap();
        dispatch(Find(window.downcast_ref::<[u64; WINDOW]>().unwrap(), key))
    };
    slot.map(|i| start + i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::{check_consistent, test_dispatch};
    use core::cmp::Reverse;
    use std::vec::Vec;

    fn check_search<K: Copy + Ord + 'static>(mut probes: [K; 257]) {
        // Alternate stored keys with gaps, then move the end through every window.
        probes.sort_unstable();
        let keys: Vec<_> = probes.iter().step_by(2).copied().collect();
        for len in 0..=keys.len() {
            let keys = &keys[..len];
            for key in &probes {
                assert_eq!(find(keys, key), keys.binary_search(key).ok());
            }
        }
    }

    #[test]
    fn hits_and_gaps() {
        // Cross the sign bit and include both unsigned extremes.
        let small = core::array::from_fn(|i| (i as u32).saturating_mul(1 << 24));
        let large = core::array::from_fn(|i| (i as u64).saturating_mul(1 << 56));
        check_search(small);
        check_search(large);

        // Reversing the order keeps the same width and invalidates unsigned comparison.
        check_search(small.map(Reverse));
        check_search(large.map(Reverse));
    }

    #[test]
    fn find_on_every_backend() {
        // Hit both ends of each vector and the gap past the last lane.
        let small = core::array::from_fn(|i| (i as u32) * 2);
        let large = small.map(|key| u64::from(key) << 32);
        for key in 0..=128u32 {
            let expected = small.iter().position(|&item| item == key);
            let a = || Find(&small, key);
            let b = || Find(&large, u64::from(key) << 32);
            check_consistent(a);
            check_consistent(b);
            assert_eq!(test_dispatch(a()), expected);
            assert_eq!(test_dispatch(b()), expected);
            assert_eq!(dispatch(a()), expected);
            assert_eq!(dispatch(b()), expected);
        }
    }
}
