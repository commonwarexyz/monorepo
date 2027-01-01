//! Exact integer NIST Category 1 soundness bounds for Salted Sugar-QUASI, both classical and in the
//! quantum random oracle model (QROM).
//!
//! Under `N3f1` (`f = (n - 1) / 3`, `q = n - f`), two quorums share at least
//! `g = 2q - n - f = n - 3f` honest voters:
//!
//! ```text
//!   n = 3f + 1 (e.g. 64):  g = 1  (unsound for Sugar-QUASI, needs full-width WOTS+C)
//!   n = 3f + 2 (e.g. 62):  g = 2  (2 honest voters must be fooled simultaneously)
//!   n = 3f + 3 (e.g. 96):  g = 3  (3 honest voters must be fooled simultaneously)
//! ```
//!
//! All checks compare exact `u128` integers scaled by powers of two and return `false` on overflow.

use super::unrank::binom;
use core::num::{NonZeroU32, NonZeroUsize};

/// Returns the guaranteed honest intersection `g = 2q - n - f = n - 3f` of two `N3f1` quorums.
#[inline(always)]
pub const fn honest_overlap(participants: NonZeroU32) -> NonZeroU32 {
    let n = participants.get();
    let f = (n - 1) / 3;
    NonZeroU32::new(n - 3 * f).expect("the honest overlap must be in 1..=3")
}

/// Returns whether `a * 2^a_shift <= b * 2^b_shift`, compared exactly.
#[inline]
const fn le_shifted(a: u128, a_shift: u32, b: u128, b_shift: u32) -> bool {
    if a == 0 {
        return true;
    }
    if b == 0 {
        return false;
    }

    // The value with the higher top bit is larger. When the top bits align, compare the
    // significands.
    let bl_a = 128 - a.leading_zeros();
    let bl_b = 128 - b.leading_zeros();
    let msb_a = bl_a as u64 + a_shift as u64;
    let msb_b = bl_b as u64 + b_shift as u64;
    if msb_a != msb_b {
        return msb_a < msb_b;
    }
    let norm_a = a << (128 - bl_a);
    let norm_b = b << (128 - bl_b);
    norm_a <= norm_b
}

/// Returns whether a committee of `participants` validators over `views` views satisfies every NIST
/// Category 1 soundness condition for Salted Sugar-QUASI under `N3f1`.
///
/// Let `H = n - f` be the honest pool, `g = n - 3f` the honest overlap, `V = views`,
/// `b = word_bits`, `K = stretch_steps` and `M = split_margin_bits`. A 2-stage split fools `c`
/// overlap voters by active search and the other `l = g - c` by passive luck, for `1 <= c < g`.
///
/// ```text
/// overlap            g >= min_overlap >= 2
/// classical break    C(H, g) * 2^128 <= K * 2^(g * b)
/// classical split    V * C(H, l) <= 2^(l * b)  or
///                    C(H, c) * C(H, l) * 2^128 <= K * 2^(g * b)
/// quantum break      8 * C(H, g) * 2^128 <= K^2 * 2^(g * b)
/// multi-view margin  success across V views <= 2^-M at 2^64 quantum queries
/// ```
///
/// Fooling all `g` voters at once must cost at least `2^128` classically and at least `2^64`
/// quantum queries at any depth. The conservative constant `8` also bounds the success probability
/// at NIST `MAXDEPTH = 2^40` by `2^-24`. Each split must cost at least `2^128` classically, unless
/// `V` views leave at most one expected passive success.
///
/// The margin applies separately to passive luck alone and to each split. Stretching multiplies
/// quantum cost by `K^2` but classical cost by `K`, so the margin is checked at `2^64` quantum
/// queries and not at `2^128` classical work.
///
/// Returns `false` if any condition fails or `word_bits > 128`.
pub const fn is_sound(
    participants: NonZeroU32,
    views: NonZeroUsize,
    word_bits: NonZeroU32,
    stretch_steps: NonZeroU32,
    min_overlap: u32,
    split_margin_bits: u32,
) -> bool {
    let word_bits = word_bits.get();
    if word_bits > 128 || min_overlap < 2 {
        return false;
    }

    let n = participants.get();
    let f = (n - 1) / 3;
    let h = n - f;
    let g = honest_overlap(participants).get();
    if g < min_overlap {
        return false;
    }

    let Some(comb_g) = binom(h, g) else {
        return false;
    };
    let k = stretch_steps.get() as u128;
    let k2 = k * k;
    let gb = match g.checked_mul(word_bits) {
        Some(v) => v,
        None => return false,
    };

    // Classical break: C(H, g) * 2^128 <= K * 2^(g * b).
    if !le_shifted(comb_g, 128, k, gb) {
        return false;
    }

    // Quantum break: 8 * C(H, g) * 2^128 <= K^2 * 2^(g * b).
    if !le_shifted(comb_g, 131, k2, gb) {
        return false;
    }

    // Passive luck alone across all views: V * C(H, g) * 2^M <= 2^(g * b).
    let views_u128 = views.get() as u128;
    let Some(v_comb_g) = views_u128.checked_mul(comb_g) else {
        return false;
    };
    if !le_shifted(v_comb_g, split_margin_bits, 1, gb) {
        return false;
    }

    // Splits that fool c voters actively and l = g - c passively.
    let mut c = 1u32;
    while c < g {
        let l = g - c;
        let (Some(comb_c), Some(comb_l)) = (binom(h, c), binom(h, l)) else {
            return false;
        };
        let cb = c * word_bits;
        let lb = l * word_bits;

        // Classical split, by view count or by cost:
        //   V * C(H, l) <= 2^(l * b)  or  C(H, c) * C(H, l) * 2^128 <= K * 2^(g * b)
        let cond_v_classical_break = match views_u128.checked_mul(comb_l) {
            Some(v_comb_l) => le_shifted(v_comb_l, 0, 1, lb),
            None => false,
        };
        if !cond_v_classical_break {
            let Some(comb_cl) = comb_c.checked_mul(comb_l) else {
                return false;
            };
            if !le_shifted(comb_cl, 128, k, gb) {
                return false;
            }
        }

        // Q_sat is the query cost of a certain active success in one view. It is at most 2^64 iff
        //   K^2 * 2^(c * b) <= 8 * C(H, c) * 2^128
        let saturated = le_shifted(k2, cb, comb_c, 131);
        if saturated {
            // Passive luck stays within the margin even with active success in all V views:
            //   V * C(H, l) * 2^M <= 2^(l * b)
            let cond_v = match views_u128.checked_mul(comb_l) {
                Some(v_comb_l) => le_shifted(v_comb_l, split_margin_bits, 1, lb),
                None => false,
            };

            // The query budget allows active success in at most m_opt = 2^64 / Q_sat views:
            //   8 * C(H, c) * C(H, l)^2 * 2^(128 + 2 * M) <= K^2 * 2^((c + 2 * l) * b)
            let cond_q = match split_margin_bits.checked_mul(2) {
                Some(two_m) => match 131u32.checked_add(two_m) {
                    Some(lhs_shift) => match comb_l.checked_mul(comb_l) {
                        Some(cl2) => match comb_c.checked_mul(cl2) {
                            Some(lhs) => {
                                let rhs_shift = (c + 2 * l) * word_bits;
                                le_shifted(lhs, lhs_shift, k2, rhs_shift)
                            }
                            None => false,
                        },
                        None => false,
                    },
                    None => false,
                },
                None => false,
            };
            if !(cond_v || cond_q) {
                return false;
            }
        } else {
            // The budget cannot saturate even one view, so bound the joint success probability:
            //   8 * C(H, c) * C(H, l) * 2^(128 + M) <= K^2 * 2^(g * b)
            let Some(lhs_shift) = 131u32.checked_add(split_margin_bits) else {
                return false;
            };
            let Some(comb_cl) = comb_c.checked_mul(comb_l) else {
                return false;
            };
            if !le_shifted(comb_cl, lhs_shift, k2, gb) {
                return false;
            }
        }
        c += 1;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::{NZU32, NZUsize};

    /// Checks that the overlap is 1, 2 or 3 for `n mod 3` equal to 1, 2 or 0.
    #[test]
    fn honest_overlap_follows_n_mod_3() {
        assert_eq!(honest_overlap(NZU32!(1)).get(), 1);
        assert_eq!(honest_overlap(NZU32!(2)).get(), 2);
        assert_eq!(honest_overlap(NZU32!(3)).get(), 3);
        assert_eq!(honest_overlap(NZU32!(4)).get(), 1);
        assert_eq!(honest_overlap(NZU32!(5)).get(), 2);
        assert_eq!(honest_overlap(NZU32!(6)).get(), 3);
        assert_eq!(honest_overlap(NZU32!(50)).get(), 2);
        assert_eq!(honest_overlap(NZU32!(62)).get(), 2);
        assert_eq!(honest_overlap(NZU32!(63)).get(), 3);
        assert_eq!(honest_overlap(NZU32!(64)).get(), 1);
        assert_eq!(honest_overlap(NZU32!(65)).get(), 2);
        assert_eq!(honest_overlap(NZU32!(96)).get(), 3);
        assert_eq!(honest_overlap(NZU32!(100)).get(), 1);
        assert_eq!(honest_overlap(NZU32!(255)).get(), 3);
    }

    /// Checks zero operands, equal products with different shifts, and products beyond 128 bits.
    #[test]
    fn le_shifted_exact_edge_cases() {
        assert!(le_shifted(0, 1000, 0, 0));
        assert!(le_shifted(0, 1000, 1, 0));
        assert!(!le_shifted(1, 0, 0, 1000));
        assert!(le_shifted(3, 10, 6, 9));
        assert!(le_shifted(6, 9, 3, 10));
        assert!(le_shifted(3, 10, 7, 9));
        assert!(!le_shifted(7, 9, 3, 10));
        assert!(le_shifted(u128::MAX, 100, u128::MAX, 100));
        assert!(!le_shifted(u128::MAX, 101, u128::MAX, 100));
    }

    /// Pins the overlap, view-count and committee-size limits of the S3W1024, S2W1024 and
    /// S2W1024Compact parameters.
    #[test]
    fn soundness_enforces_overlap_and_horizon() {
        let nz32 = |v: u32| NonZeroU32::new(v).unwrap();
        let v_32k = NZUsize!(32_768);
        let b63 = NZU32!(63);
        let b86 = NZU32!(86);
        let k1 = NZU32!(1);
        let k16k = NZU32!(16_384);

        // At V = 32,768, S3W1024 (b = 63, K = 16384, g >= 3, M = 64) must accept n = 3f + 3 up to
        // 258.
        for n in [3, 6, 63, 96, 99, 255, 258] {
            assert!(
                is_sound(nz32(n), v_32k, b63, k16k, 3, 64),
                "n={n} must be sound"
            );
        }

        // It must reject g = 1 (n = 3f + 1) and g = 2 (n = 3f + 2) committees.
        for n in [1, 2, 4, 5, 50, 62, 64, 65, 100, 256] {
            assert!(
                !is_sound(nz32(n), v_32k, b63, k16k, 3, 64),
                "n={n} must be rejected when g >= 3 is required"
            );
        }

        // The query budget bounds S3W1024 splits at any V. S2W1024Compact depends on the view
        // count, so it must pass at V = 32,768 and fail at V = 2^18.
        assert!(is_sound(
            NZU32!(96),
            NZUsize!(1usize << 31),
            b63,
            k16k,
            3,
            64
        ));
        assert!(is_sound(NZU32!(95), v_32k, b63, k16k, 2, 40));
        assert!(!is_sound(
            NZU32!(95),
            NZUsize!(1usize << 18),
            b63,
            k16k,
            2,
            40
        ));

        // At n = 134 (H = 90), C(90, 2) = 4005 <= 4096 meets the classical break bound, whereas
        // C(90, 1)^2 = 8100 > 4096 misses the classical split bound. The committee must fail once
        // V * 90 > 2^63.
        assert!(is_sound(NZU32!(134), v_32k, b63, k16k, 2, 0));
        assert!(!is_sound(
            NZU32!(134),
            NZUsize!(1usize << 57),
            b63,
            k16k,
            2,
            0
        ));

        // Committees and margins that overflow the arithmetic must be rejected without a panic.
        assert!(!is_sound(NZU32!(u32::MAX), v_32k, b63, k16k, 3, 64));
        assert!(!is_sound(NZU32!(6), NZUsize!(1), b63, k16k, 3, u32::MAX));

        // S2W1024 (b = 86, K = 1, g >= 2, M = 64) must accept g = 2 and g = 3 and reject g = 1.
        for n in [2, 3, 5, 6, 50, 62, 63, 65, 96, 255] {
            assert!(
                is_sound(nz32(n), v_32k, b86, k1, 2, 64),
                "n={n} must be sound when g >= 2 is required"
            );
        }
        for n in [1, 4, 64, 100, 256] {
            assert!(
                !is_sound(nz32(n), v_32k, b86, k1, 2, 64),
                "n={n} must be rejected when g >= 2 is required"
            );
        }

        // Pin the largest sound g = 2 committees at V = 32,768 for S2W1024 and S2W1024Compact.
        assert!(is_sound(nz32(191), v_32k, b86, k1, 2, 64));
        assert!(!is_sound(nz32(194), v_32k, b86, k1, 2, 64));
        assert!(is_sound(nz32(134), v_32k, b63, k16k, 2, 40));
        assert!(!is_sound(nz32(137), v_32k, b63, k16k, 2, 40));
    }
}
