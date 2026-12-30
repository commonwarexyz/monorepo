//! Counter-free constant-sum unranking over `{0, ..., W - 1}^L`.
//!
//! Maps an integer rank `r in [0, |C_V|)` bijectively to a signing-position vector `x` whose
//! verification steps `y_i = (W - 1) - x_i` satisfy `sum_i y_i = V`. Because every codeword
//! has identical digit sum, no two distinct codewords are coordinate-wise comparable.
//!
//! Cumulative counts use the hockey-stick inclusion-exclusion identity in exact `u128`
//! arithmetic, requiring zero heap allocations and zero static lookup tables.

use core::num::NonZeroUsize;

/// Factorials `0! ..= 12!` for single-division small-`k` binomial fast paths.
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

    // For small k (every Sugar profile has k <= 10), multiply all k falling factors and divide
    // once by the constant k! when the numerator fits in u128.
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

/// Counts vectors in `{0, ..., radix - 1}^chains` whose entries sum to `sum`.
///
/// Uses exact inclusion-exclusion over the upper bound `radix`. Returns `None` if an
/// intermediate term overflows `u128`.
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
    let max_j = sum / radix_u32;
    let limit = if max_j < chains_u32 {
        max_j
    } else {
        chains_u32
    };

    let mut pos: u128 = 0;
    let mut neg: u128 = 0;
    let mut j: u32 = 0;
    while j <= limit {
        let rem = sum - j * radix_u32;
        let Some(top_n) = rem.checked_add(chains_u32 - 1) else {
            return None;
        };
        let Some(c1) = binom(chains_u32, j) else {
            return None;
        };
        let Some(c2) = binom(top_n, chains_u32 - 1) else {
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

/// Counts vectors in `{0, ..., radix - 1}^chains` whose entries sum to at most `max_sum`.
///
/// By the hockey-stick identity, `sum_{t = 0..=m} C(t + k - 1, k - 1) = C(m + k, k)`, giving
/// the same short alternating sum with one extra unit in the binomial index.
#[inline]
pub const fn cum_sum(chains: usize, max_sum: i64, radix: usize) -> Option<u128> {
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
    let max_j = m / radix_u32;
    let limit = if max_j < chains_u32 {
        max_j
    } else {
        chains_u32
    };

    let mut pos: u128 = 0;
    let mut neg: u128 = 0;
    let mut j: u32 = 0;
    while j <= limit {
        let rem = m - j * radix_u32;
        let Some(top_n) = rem.checked_add(chains_u32) else {
            return None;
        };
        let Some(c1) = binom(chains_u32, j) else {
            return None;
        };
        let Some(c2) = binom(top_n, chains_u32) else {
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

/// Maps `rank in [0, count_sum(chains, radix, verify_steps))` bijectively to signing positions
/// `out[0..chains]` in `0..radix` such that `sum_i ((radix - 1) - out[i]) == verify_steps`.
///
/// # Panics
///
/// Panics if `out.len() != chains.get()`, `radix < 2`, `radix - 1 > u16::MAX`,
/// `verify_steps > chains.get() * (radix - 1)`, an intermediate `cum_sum` overflows `u128`, or
/// `rank` is out of range for `(chains, radix, verify_steps)`.
pub fn unrank_positions(
    mut rank: u128,
    chains: NonZeroUsize,
    radix: usize,
    verify_steps: u32,
    out: &mut [u16],
) {
    let chains = chains.get();
    assert_eq!(out.len(), chains);
    assert!(radix >= 2 && radix - 1 <= u16::MAX as usize);

    let max_digit = (radix - 1) as u32;
    assert!(
        u64::from(verify_steps) <= (chains as u64) * u64::from(max_digit),
        "verify_steps out of range for constant-sum space"
    );
    let mut rem_sum = verify_steps;

    // Peel off verify-step digits y_0, ..., y_{L-2} in lexicographic order using binary search
    // over cumulative block sizes:
    //   prefix(d) = sum_{y = lo_y..=d} D(rem_k, rem_sum - y)
    //             = F(rem_k, rem_sum - lo_y) - F(rem_k, rem_sum - d - 1)
    for (i, slot) in out.iter_mut().take(chains - 1).enumerate() {
        let rem_k = chains - 1 - i;
        let hi_y = max_digit.min(rem_sum);
        let max_rest = (rem_k as u32).saturating_mul(max_digit);
        let lo_y = rem_sum.saturating_sub(max_rest);
        let top = cum_sum(rem_k, i64::from(rem_sum - lo_y), radix)
            .expect("profile unranking parameters must fit in u128");

        // Maintain invariant: skipped == prefix(lo - 1) whenever lo > lo_y, and 0 when lo == lo_y.
        let mut lo = lo_y;
        let mut hi = hi_y;
        let mut skipped: u128 = 0;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let below = cum_sum(rem_k, i64::from(rem_sum) - i64::from(mid) - 1, radix)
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

    assert_eq!(rank, 0, "rank out of range for constant-sum space");
    assert!(
        rem_sum <= max_digit,
        "verify_steps out of range for constant-sum space"
    );
    out[chains - 1] = (max_digit - rem_sum) as u16;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn exhaustive_bijection_and_incomparability_on_small_spaces() {
        for (chains, radix, verify_steps) in [
            (3, 4, 4),
            (4, 5, 7),
            (5, 3, 5),
            (4, 4, 10),
            (3, 7, 18),
            (6, 4, 9),
            (1, 5, 3),
            (4, 6, 0),
            (4, 6, 20),
        ] {
            let total = count_sum(chains, radix, verify_steps).unwrap();
            let mut seen = BTreeSet::new();
            let mut prev_y: Option<Vec<u16>> = None;
            let mut pos = vec![0u16; chains];
            let max_d = (radix - 1) as u16;

            let chains_nz = NonZeroUsize::new(chains).unwrap();
            for rank in 0..total {
                unrank_positions(rank, chains_nz, radix, verify_steps, &mut pos);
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
                    "duplicate codeword at rank {rank}"
                );
                prev_y = Some(y);
            }
            assert_eq!(seen.len() as u128, total);

            // Check pairwise incomparability directly on small sets.
            let words: Vec<Vec<u16>> = seen.into_iter().collect();
            for i in 0..words.len() {
                for j in (i + 1)..words.len() {
                    let has_gt = words[i].iter().zip(&words[j]).any(|(a, b)| a > b);
                    let has_lt = words[i].iter().zip(&words[j]).any(|(a, b)| a < b);
                    assert!(has_gt && has_lt, "distinct codewords must be incomparable");
                }
            }
        }
    }

    #[test]
    fn boundary_ranks_on_production_profiles() {
        for (chains, radix, verify_steps, word_bits) in [
            (8, 1024, 1731, 63),
            (7, 2048, 4478, 63),
            (7, 512, 1704, 53),
            (6, 2048, 4253, 53),
            (8, 512, 1344, 60),
            (9, 1024, 1929, 72),
            (10, 1024, 3259, 86),
        ] {
            let total = count_sum(chains, radix, verify_steps).unwrap();
            assert!(total >= (1u128 << word_bits));
            assert!(cum_sum(chains - 1, i64::from(verify_steps), radix).is_some());

            let max_d = (radix - 1) as u32;
            let mut first = vec![0u16; chains];
            let mut mid = vec![0u16; chains];
            let mut last = vec![0u16; chains];
            let chains_nz = NonZeroUsize::new(chains).unwrap();
            unrank_positions(0, chains_nz, radix, verify_steps, &mut first);
            unrank_positions(
                (1u128 << word_bits) - 1,
                chains_nz,
                radix,
                verify_steps,
                &mut mid,
            );
            unrank_positions(total - 1, chains_nz, radix, verify_steps, &mut last);

            for v in [&first, &mid, &last] {
                assert!(v.iter().all(|&p| usize::from(p) < radix));
                let steps: u32 = v.iter().map(|&p| max_d - u32::from(p)).sum();
                assert_eq!(steps, verify_steps);
            }
            assert_ne!(first, mid);
            assert_ne!(mid, last);
        }
    }

    #[test]
    fn overflow_returns_none() {
        assert_eq!(count_sum(10, 1024, u32::MAX), Some(0));
        assert_eq!(count_sum(200, 1024, 50_000), None);
        assert_eq!(cum_sum(200, 50_000, 1024), None);
        assert_eq!(cum_sum(10, i64::from(u32::MAX), u32::MAX as usize), None);
    }

    #[test]
    #[should_panic(expected = "rank out of range")]
    fn unrank_panics_on_out_of_range_rank() {
        let total = count_sum(4, 5, 7).unwrap();
        let mut out = [0u16; 4];
        unrank_positions(total, NonZeroUsize::new(4).unwrap(), 5, 7, &mut out);
    }

    #[test]
    #[should_panic(expected = "verify_steps out of range")]
    fn unrank_panics_on_out_of_range_verify_steps() {
        let mut out = [0u16; 4];
        unrank_positions(0, NonZeroUsize::new(4).unwrap(), 5, 17, &mut out);
    }
}
