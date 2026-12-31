//! Constant-sum unranking over `{0, ..., W - 1}^L`.
//!
//! Maps an integer rank `r in [0, |C_V|)` bijectively to a signing-position vector `x` whose
//! verification steps `y_i = (W - 1) - x_i` satisfy `sum_i y_i = V`. All codewords have the same
//! digit sum, so no two distinct codewords are coordinate-wise comparable.
//!
//! Cumulative counts use inclusion-exclusion and the hockey-stick identity in exact `u128`
//! arithmetic without heap allocation.

use commonware_utils::Widen;
use core::num::NonZeroUsize;

/// Factorials `0!..=12!`, the divisors for binomials with small `k`.
const FACTORIAL: [u128; 13] = [
    1,
    1,
    2,
    6,
    24,
    120,
    720,
    5_040,
    40_320,
    362_880,
    3_628_800,
    39_916_800,
    479_001_600,
];

/// Computes the exact binomial coefficient `C(n, k)`, returning `None` on `u128` overflow.
#[inline]
pub const fn binom(n: u32, k: u32) -> Option<u128> {
    if k > n {
        return Some(0);
    }
    let k = if k > n - k { n - k } else { k };
    if k == 0 {
        return Some(1);
    }
    if k == 1 {
        return Some(n as u128);
    }

    // For small k, multiply all k falling factors and divide once by k! when the numerator fits in
    // u128.
    if (k as usize) < FACTORIAL.len() {
        let mut num: u128 = 1;
        let mut i: u32 = 0;
        let mut ok = true;
        while i < k {
            match num.checked_mul((n - i) as u128) {
                Some(prod) => num = prod,
                None => {
                    ok = false;
                    break;
                }
            }
            i += 1;
        }
        if ok {
            return Some(num / FACTORIAL[k as usize]);
        }
    }

    // Otherwise, divide after every factor. Each prefix product is itself a binomial coefficient,
    // so the division is exact.
    let mut acc: u128 = 1;
    let mut i: u32 = 1;
    while i <= k {
        let num = (n - k + i) as u128;
        let Some(prod) = acc.checked_mul(num) else {
            return None;
        };
        acc = prod / (i as u128);
        i += 1;
    }
    Some(acc)
}

/// Evaluates `sum_{j = 0..=limit} (-1)^j * C(chains, j) * C(target - j * radix + offset, offset)`
/// in unsigned checked arithmetic, returning `None` on overflow.
const fn alternating_count(chains: u32, radix: u32, target: u32, offset: u32) -> Option<u128> {
    let max_j = target / radix;
    let limit = if max_j < chains { max_j } else { chains };

    // Collect positive and negative terms separately to stay unsigned.
    let mut pos: u128 = 0;
    let mut neg: u128 = 0;
    let mut j: u32 = 0;
    while j <= limit {
        let rem = target - j * radix;
        let Some(top_n) = rem.checked_add(offset) else {
            return None;
        };
        let Some(c1) = binom(chains, j) else {
            return None;
        };
        let Some(c2) = binom(top_n, offset) else {
            return None;
        };
        let Some(term) = c1.checked_mul(c2) else {
            return None;
        };
        if (j & 1) == 0 {
            let Some(next) = pos.checked_add(term) else {
                return None;
            };
            pos = next;
        } else {
            let Some(next) = neg.checked_add(term) else {
                return None;
            };
            neg = next;
        }
        j += 1;
    }
    pos.checked_sub(neg)
}

/// Counts vectors in `{0, ..., radix - 1}^chains` whose entries sum to `sum`.
///
/// Zero `radix` or zero `chains` are handled before width checks. Otherwise returns `None` if
/// `chains` or `radix` exceeds `u32::MAX` or an intermediate term overflows.
pub const fn count_sum(chains: usize, radix: usize, sum: u32) -> Option<u128> {
    if radix == 0 {
        return Some(0);
    }
    if chains == 0 {
        return Some(if sum == 0 { 1 } else { 0 });
    }
    if chains > u32::MAX as usize || radix > u32::MAX as usize {
        return None;
    }
    let max_sum = match (chains as u64).checked_mul((radix - 1) as u64) {
        Some(v) => v,
        None => return None,
    };
    if (sum as u64) > max_sum {
        return Some(0);
    }
    let chains_u32 = chains as u32;
    let radix_u32 = radix as u32;

    // By inclusion-exclusion over the j entries forced to at least radix, the count is
    // sum_j (-1)^j * C(k, j) * C(sum - j * radix + k - 1, k - 1), where k = chains.
    alternating_count(chains_u32, radix_u32, sum, chains_u32 - 1)
}

/// Counts vectors in `{0, ..., radix - 1}^chains` whose entries sum to at most `max_sum`.
///
/// Negative `max_sum`, zero `radix`, and zero `chains` are handled before width checks. Otherwise
/// returns `None` under the same conditions as [count_sum], or if the clamped sum exceeds
/// `u32::MAX`.
#[inline]
pub const fn count_max_sum(chains: usize, radix: usize, max_sum: i64) -> Option<u128> {
    if max_sum < 0 || radix == 0 {
        return Some(0);
    }
    if chains == 0 {
        return Some(1);
    }
    if chains > u32::MAX as usize || radix > u32::MAX as usize {
        return None;
    }
    let full = match (chains as u64).checked_mul((radix - 1) as u64) {
        Some(v) => v,
        None => return None,
    };
    let m_u64 = max_sum as u64;
    let clamped = if m_u64 > full { full } else { m_u64 };
    if clamped > u32::MAX as u64 {
        return None;
    }
    let m = clamped as u32;
    let chains_u32 = chains as u32;
    let radix_u32 = radix as u32;

    // The hockey-stick identity sum_{t = 0..=m} C(t + k - 1, k - 1) = C(m + k, k) folds every sum
    // up to m into the alternating sum of count_sum with one more unit in each binomial index.
    alternating_count(chains_u32, radix_u32, m, chains_u32)
}

/// Maps `rank in [0, count_sum(chains, radix, verify_steps))` bijectively to signing positions
/// `out[0..chains]` in `0..radix` such that `sum_i ((radix - 1) - out[i]) == verify_steps`.
///
/// # Panics
///
/// Panics if `out.len() != chains.get()`, `radix < 2`, `radix - 1 > u16::MAX`,
/// `verify_steps > chains.get() * (radix - 1)`, a required cumulative count returns `None`, or
/// `rank` is out of range for `(chains, radix, verify_steps)`.
pub fn positions(
    mut rank: u128,
    chains: NonZeroUsize,
    radix: usize,
    verify_steps: u32,
    out: &mut [u16],
) {
    let chains = chains.get();
    assert_eq!(out.len(), chains);
    assert!(radix >= 2 && radix - 1 <= usize::from(u16::MAX));

    let max_digit = (radix - 1) as u32;
    let chains_u64: u64 = Widen::widen(chains);
    assert!(
        u64::from(verify_steps) <= chains_u64 * u64::from(max_digit),
        "verify_steps must not exceed chains * (radix - 1)"
    );
    let mut rem_sum = verify_steps;

    // Choose the verify-step digits y_0, ..., y_{L-2} in lexicographic order. For each digit,
    // binary search the number of codewords whose digit is at most d, where D counts vectors with
    // an exact sum (count_sum) and F counts vectors up to a sum (count_max_sum):
    //   prefix(d) = sum_{y = lo_y..=d} D(rem_k, rem_sum - y)
    //             = F(rem_k, rem_sum - lo_y) - F(rem_k, rem_sum - d - 1)
    for (i, slot) in out.iter_mut().take(chains - 1).enumerate() {
        let rem_k = chains - 1 - i;
        let hi_y = max_digit.min(rem_sum);
        let max_rest = (rem_k as u32).saturating_mul(max_digit);
        let lo_y = rem_sum.saturating_sub(max_rest);
        let top = count_max_sum(rem_k, radix, i64::from(rem_sum - lo_y))
            .expect("profile unranking parameters must fit in u128");

        // skipped is the number of codewords whose digit is below lo.
        let mut lo = lo_y;
        let mut hi = hi_y;
        let mut skipped: u128 = 0;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let below = count_max_sum(rem_k, radix, i64::from(rem_sum) - i64::from(mid) - 1)
                .expect("profile unranking parameters must fit in u128");
            let prefix = top - below;
            if prefix > rank {
                hi = mid;
            } else {
                lo = mid + 1;
                skipped = prefix;
            }
        }
        let y = lo;
        debug_assert!(skipped <= rank);
        rank -= skipped;
        *slot = (max_digit - y) as u16;
        rem_sum -= y;
    }

    // The last digit takes the remaining sum, so exactly one codeword is left and the rank must be
    // used up.
    assert_eq!(rank, 0, "rank must be less than the constant-sum count");
    assert!(
        rem_sum <= max_digit,
        "verify_steps must not exceed chains * (radix - 1)"
    );
    out[chains - 1] = (max_digit - rem_sum) as u16;
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::NZUsize;
    use rstest::rstest;
    use std::collections::BTreeSet;

    /// First out-of-range rank for `chains = 4`, `radix = 5`, `verify_steps = 7`.
    const OUT_OF_RANGE_RANK: u128 = 80;

    /// Unranks every rank of small spaces and checks that the codewords are distinct,
    /// lexicographically ordered and pairwise incomparable.
    #[rstest]
    // Balanced 3-chain space.
    #[case::c3_r4_s4(3, 4, 4)]
    // 4-chain space matching the out-of-range rank fixture.
    #[case::c4_r5_s7(4, 5, 7)]
    // Narrow radix with 5 chains.
    #[case::c5_r3_s5(5, 3, 5)]
    // High verify-step sum on 4 chains.
    #[case::c4_r4_s10(4, 4, 10)]
    // Full maximum sum on 3 chains (singleton space).
    #[case::c3_r7_s18(3, 7, 18)]
    // 6-chain space with medium radix.
    #[case::c6_r4_s9(6, 4, 9)]
    // Single-chain space.
    #[case::c1_r5_s3(1, 5, 3)]
    // Zero verify steps (singleton space at tips).
    #[case::c4_r6_s0(4, 6, 0)]
    // Maximum verify steps on 4 chains (singleton space at starts).
    #[case::c4_r6_s20(4, 6, 20)]
    #[test]
    fn exhaustive_bijection_and_incomparability_on_small_spaces(
        #[case] chains: usize,
        #[case] radix: usize,
        #[case] verify_steps: u32,
    ) {
        let total = count_sum(chains, radix, verify_steps).unwrap();
        let mut seen = BTreeSet::new();
        let mut prev_y: Option<Vec<u16>> = None;
        let mut pos = vec![0u16; chains];
        let max_d = (radix - 1) as u16;

        // Enumerate every rank and verify constant sum, bounds, strict ordering, and uniqueness.
        let chains_nz = NonZeroUsize::new(chains).unwrap();
        for rank in 0..total {
            positions(rank, chains_nz, radix, verify_steps, &mut pos);
            let y: Vec<u16> = pos.iter().map(|&p| max_d - p).collect();
            assert!(pos.iter().all(|&p| usize::from(p) < radix));
            assert_eq!(y.iter().map(|&d| u32::from(d)).sum::<u32>(), verify_steps);
            if let Some(ref prev) = prev_y {
                assert!(
                    y > *prev,
                    "verify-step vectors must be strictly lex-ordered"
                );
            }
            assert!(
                seen.insert(pos.clone()),
                "rank {rank} must map to a new codeword"
            );
            prev_y = Some(y);
        }
        let seen_u64: u64 = Widen::widen(seen.len());
        assert_eq!(u128::from(seen_u64), total);

        // Every pair must differ in both directions.
        let words: Vec<Vec<u16>> = seen.into_iter().collect();
        for i in 0..words.len() {
            for j in (i + 1)..words.len() {
                let has_gt = words[i].iter().zip(&words[j]).any(|(a, b)| a > b);
                let has_lt = words[i].iter().zip(&words[j]).any(|(a, b)| a < b);
                assert!(has_gt && has_lt, "distinct codewords must be incomparable");
            }
        }
    }

    /// Checks for every Sugar-QUASI chain layout that the space covers all `word_bits`-bit ranks
    /// and that boundary ranks unrank to valid codewords.
    #[rstest]
    // S3W1024 production profile.
    #[case::s3w1024(8, 1024, 1731, 63)]
    // S3W2048 production profile.
    #[case::s3w2048(7, 2048, 4478, 63)]
    // S3W512Compact production profile.
    #[case::s3w512_compact(7, 512, 1704, 53)]
    // S3W2048Compact production profile.
    #[case::s3w2048_compact(6, 2048, 4253, 53)]
    // S3W512K1Compact production profile.
    #[case::s3w512_k1_compact(8, 512, 1344, 60)]
    // S3W1024K1 / S2W1024Compact production profile.
    #[case::s3w1024_k1(9, 1024, 1929, 72)]
    // S2W1024 production profile.
    #[case::s2w1024(10, 1024, 3259, 86)]
    #[test]
    fn boundary_ranks_on_production_profiles(
        #[case] chains: usize,
        #[case] radix: usize,
        #[case] verify_steps: u32,
        #[case] word_bits: u32,
    ) {
        // Confirm the constant-sum space covers the full rank bit-width without overflow.
        let total = count_sum(chains, radix, verify_steps).unwrap();
        assert!(total >= (1u128 << word_bits));
        assert!(count_max_sum(chains - 1, radix, i64::from(verify_steps)).is_some());

        // Unrank rank 0, the maximum word_bits-bit rank, and the last rank in the full space.
        let max_d = (radix - 1) as u32;
        let mut first = vec![0u16; chains];
        let mut max_word_rank = vec![0u16; chains];
        let mut last = vec![0u16; chains];
        let chains_nz = NonZeroUsize::new(chains).unwrap();
        positions(0, chains_nz, radix, verify_steps, &mut first);
        positions(
            (1u128 << word_bits) - 1,
            chains_nz,
            radix,
            verify_steps,
            &mut max_word_rank,
        );
        positions(total - 1, chains_nz, radix, verify_steps, &mut last);

        // Verify all three boundary codewords are in range, have exact weight, and stay distinct.
        for v in [&first, &max_word_rank, &last] {
            assert!(v.iter().all(|&p| usize::from(p) < radix));
            let steps: u32 = v.iter().map(|&p| max_d - u32::from(p)).sum();
            assert_eq!(steps, verify_steps);
        }
        assert_ne!(first, max_word_rank);
        assert_ne!(max_word_rank, last);
    }

    /// Checks that counts return `None` when intermediate terms overflow, and zero for unreachable
    /// sums.
    #[test]
    fn overflow_returns_none() {
        assert_eq!(count_sum(4, 5, 7), Some(OUT_OF_RANGE_RANK));
        assert_eq!(count_sum(10, 1024, u32::MAX), Some(0));
        assert_eq!(count_sum(200, 1024, 50_000), None);
        assert_eq!(count_max_sum(200, 1024, 50_000), None);
        assert_eq!(
            count_max_sum(10, Widen::widen(u32::MAX), i64::from(u32::MAX)),
            None
        );
    }

    /// Checks that the first rank past the end panics.
    #[test]
    #[should_panic(expected = "rank must be less than the constant-sum count")]
    fn unrank_panics_on_out_of_range_rank() {
        positions(OUT_OF_RANGE_RANK, NZUsize!(4), 5, 7, &mut [0u16; 4]);
    }

    /// Checks that a sum above the maximum of 16 panics.
    #[test]
    #[should_panic(expected = "verify_steps must not exceed chains * (radix - 1)")]
    fn unrank_panics_on_out_of_range_verify_steps() {
        positions(0, NZUsize!(4), 5, 17, &mut [0u16; 4]);
    }
}
