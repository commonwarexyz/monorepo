//! Safe SIMD kernels for dense per-chain and per-voter Multimmit inner loops.
//!
//! Uses `commonware_simd::dispatch` to execute on ARMv9/NEON (Graviton4) or AVX-512/AVX2
//! when available, with portable scalar fallback for all other architectures and wide configs.

use crate::multimmit::types::Position;
use commonware_simd::{Operation, Simd, dispatch};

/// Fixed SIMD vector width covering committees and chain counts up to 64.
pub(crate) const LANE_WIDTH: usize = 64;

/// Checks `values[i] <= limits[i]` for all `i < 64` using unsigned byte lanes.
struct WithinLimitsOp<'a> {
    values: &'a [u8; LANE_WIDTH],
    limits: &'a [u8; LANE_WIDTH],
}

impl<S: Simd> Operation<S> for WithinLimitsOp<'_> {
    type Output = bool;

    fn portable(self, simd: S) -> bool {
        let step = S::U8_LANES;
        let mut exceeded = simd.u8_splat(0);
        let mut offset = 0usize;
        while offset < LANE_WIDTH {
            let v = simd.u8_load(&self.values[offset..]);
            let l = simd.u8_load(&self.limits[offset..]);
            exceeded = simd.u8_or(exceeded, simd.u8_gt(v, l));
            offset += step;
        }
        !simd.u8_any(exceeded)
    }
}

/// Returns a 64-bit bitmask where bit `i` is set iff `i < len && values[i] != reference[i]`.
struct DiffMaskOp<'a> {
    values: &'a [u8; LANE_WIDTH],
    reference: &'a [u8; LANE_WIDTH],
    len: usize,
}

impl<S: Simd> Operation<S> for DiffMaskOp<'_> {
    type Output = u64;

    fn portable(self, simd: S) -> u64 {
        let step = S::U8_LANES;
        let mut eq_mask = 0u64;
        let mut offset = 0usize;
        while offset < LANE_WIDTH {
            let v = simd.u8_load(&self.values[offset..]);
            let r = simd.u8_load(&self.reference[offset..]);
            let eq = simd.u8_eq(v, r);
            eq_mask |= simd.u8_movemask(eq) << offset;
            offset += step;
        }
        let valid_mask = if self.len >= 64 {
            u64::MAX
        } else {
            (1u64 << self.len) - 1
        };
        (!eq_mask) & valid_mask
    }
}

/// Counts how many entries in `values[..len]` satisfy `values[i] >= threshold`.
///
/// The rank calculation runs only in the native consensus engine.
#[cfg(any(test, not(target_arch = "wasm32")))]
struct CountGeOp<'a> {
    values: &'a [u8; LANE_WIDTH],
    len: usize,
    threshold: u8,
}

#[cfg(any(test, not(target_arch = "wasm32")))]
impl<S: Simd> Operation<S> for CountGeOp<'_> {
    type Output = usize;

    fn portable(self, simd: S) -> usize {
        if self.threshold == 0 {
            return self.len;
        }
        let step = S::U8_LANES;
        let thresh = simd.u8_splat(self.threshold);
        let mut ge_mask = 0u64;
        let mut offset = 0usize;
        while offset < LANE_WIDTH {
            let v = simd.u8_load(&self.values[offset..]);
            // Unsigned `v >= threshold` iff `min(v, threshold) == threshold`.
            let clamped = simd.u8_min(v, thresh);
            let ge = simd.u8_eq(clamped, thresh);
            ge_mask |= simd.u8_movemask(ge) << offset;
            offset += step;
        }
        let valid_mask = if self.len >= 64 {
            u64::MAX
        } else {
            (1u64 << self.len) - 1
        };
        (ge_mask & valid_mask).count_ones() as usize
    }
}

/// Returns whether every `positions[i].get() <= limits[i]`.
///
/// Uses SIMD over padded `[u8; 64]` lanes when `positions.len() <= 64` and every value fits in
/// `u8`; falls back to scalar otherwise.
pub(crate) fn positions_within_u32_limits(positions: &[Position], limits: &[u32]) -> bool {
    if positions.len() != limits.len() {
        return false;
    }
    let len = positions.len();
    if len <= LANE_WIDTH {
        let mut v_arr = [0u8; LANE_WIDTH];
        let mut l_arr = [0u8; LANE_WIDTH];
        let mut fits_u8 = true;
        for i in 0..len {
            let p = positions[i].get();
            let l = limits[i];
            if p > u8::MAX as u32 || l > u8::MAX as u32 {
                fits_u8 = false;
                break;
            }
            v_arr[i] = p as u8;
            l_arr[i] = l as u8;
        }
        if fits_u8 {
            return dispatch(WithinLimitsOp {
                values: &v_arr,
                limits: &l_arr,
            });
        }
    }
    positions
        .iter()
        .zip(limits)
        .all(|(pos, limit)| pos.get() <= *limit)
}

/// Returns a bitmask of chains `i < positions.len()` where `positions[i].get() != tips[i]`.
///
/// Returns `None` when `positions.len() > 64` or any value exceeds `u8::MAX`.
pub(crate) fn differing_position_mask(positions: &[Position], tips: &[u32]) -> Option<u64> {
    let len = positions.len();
    if len != tips.len() || len > LANE_WIDTH {
        return None;
    }
    let mut v_arr = [0u8; LANE_WIDTH];
    let mut r_arr = [0u8; LANE_WIDTH];
    for i in 0..len {
        let p = positions[i].get();
        let t = tips[i];
        if p > u8::MAX as u32 || t > u8::MAX as u32 {
            return None;
        }
        v_arr[i] = p as u8;
        r_arr[i] = t as u8;
    }
    Some(dispatch(DiffMaskOp {
        values: &v_arr,
        reference: &r_arr,
        len,
    }))
}

/// Finds the highest position `p in 0..=max_pos` supported by at least `rank` voters in
/// `positions[..count]` using SIMD binary search over unsigned byte lanes.
#[cfg(any(test, not(target_arch = "wasm32")))]
pub(crate) fn rank_position_u8(
    positions: &[u8; LANE_WIDTH],
    count: usize,
    max_pos: u8,
    rank: usize,
) -> Position {
    let mut lo = 0u8;
    let mut hi = max_pos;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let support = dispatch(CountGeOp {
            values: positions,
            len: count,
            threshold: mid,
        });
        if support >= rank {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Position::new(u32::from(lo))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_consistent;

    #[test]
    fn simd_within_limits_matches_across_backends() {
        let mut values = [0u8; LANE_WIDTH];
        let mut limits = [32u8; LANE_WIDTH];
        for i in 0..50 {
            values[i] = (i % 33) as u8;
            limits[i] = 32;
        }
        check_consistent(|| WithinLimitsOp {
            values: &values,
            limits: &limits,
        });
        assert!(dispatch(WithinLimitsOp {
            values: &values,
            limits: &limits,
        }));
        values[49] = 33;
        check_consistent(|| WithinLimitsOp {
            values: &values,
            limits: &limits,
        });
        assert!(!dispatch(WithinLimitsOp {
            values: &values,
            limits: &limits,
        }));
    }

    #[test]
    fn simd_diff_mask_matches_across_backends() {
        let mut values = [16u8; LANE_WIDTH];
        let reference = [16u8; LANE_WIDTH];
        values[0] = 15;
        values[17] = 0;
        values[49] = 3;
        check_consistent(|| DiffMaskOp {
            values: &values,
            reference: &reference,
            len: 50,
        });
        let mask = dispatch(DiffMaskOp {
            values: &values,
            reference: &reference,
            len: 50,
        });
        assert_eq!(mask, (1u64 << 0) | (1u64 << 17) | (1u64 << 49));
    }

    #[test]
    fn simd_count_ge_and_rank_match_scalar() {
        let mut values = [0u8; LANE_WIDTH];
        for (i, slot) in values.iter_mut().take(50).enumerate() {
            *slot = (i % 33) as u8;
        }
        for threshold in [0u8, 1, 10, 16, 32, 33] {
            let expected = values[..50].iter().filter(|&&v| v >= threshold).count();
            check_consistent(|| CountGeOp {
                values: &values,
                len: 50,
                threshold,
            });
            let actual = dispatch(CountGeOp {
                values: &values,
                len: 50,
                threshold,
            });
            assert_eq!(actual, expected);
        }
        // Check rank extraction for every valid rank 1..=50.
        let mut sorted = values[..50].to_vec();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        for rank in 1..=50 {
            let actual = rank_position_u8(&values, 50, 32, rank);
            assert_eq!(actual, Position::new(u32::from(sorted[rank - 1])));
        }
    }
}
