//! Exact integer Category 1 QROM and classical soundness bounds for Salted Sugar-QUASI.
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
//! All checks use exact shifted `u128` integer comparisons with zero floating-point operations
//! and fail closed on any overflow.

use super::unrank::binom;

/// Returns the guaranteed honest intersection `g = 2q - n - f = n - 3f` of two `N3f1` quorums,
/// or `0` if `participants == 0`.
#[inline(always)]
pub const fn honest_overlap(participants: u32) -> u32 {
    if participants == 0 {
        return 0;
    }
    let f = (participants - 1) / 3;
    participants - 3 * f
}

/// Exact comparison `a * 2^a_shift <= b * 2^b_shift` for nonnegative `u128` values.
#[inline]
const fn le_shifted(a: u128, a_shift: u32, b: u128, b_shift: u32) -> bool {
    if a == 0 {
        return true;
    }
    if b == 0 {
        return false;
    }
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

/// Returns whether a committee of `participants` validators over `views` views satisfies all
/// NIST Category 1 Salted Sugar-QUASI soundness conditions under `N3f1`:
///
/// 1. Honest overlap `g = n - 3f >= min_overlap` (with `min_overlap >= 2`).
/// 2. Classical single-stage and 2-stage break cost `>= 2^128` across adaptive honest pool
///    `H = n - f`: `C(H, g) * 2^128 <= K * 2^(g * b)` and, for every 2-stage split
///    `1 <= c < g, l = g - c`, either `V * C(H, l) <= 2^(l * b)` or
///    `C(H, c) * C(H, l) * 2^128 <= K * 2^(g * b)`.
/// 3. Depth-unbounded QROM break cost `Q >= 2^64` (conservative constant `8`, which also bounds
///    NIST `MAXDEPTH = 2^40` failure to `<= 2^-24`):
///    `8 * C(H, g) * 2^128 <= K^2 * 2^(g * b)`.
/// 4. Multi-view passive-luck and 2-stage active-passive split probability across `views` views
///    at `Q = 2^64` stays at most `2^-split_margin_bits`. (Because stretching `K` multiplies
///    quantum cost by `K^2` but classical cost by `K`, the `2^-split_margin_bits` split margin
///    is checked at `Q = 2^64`, not `W = 2^128`.)
pub const fn is_sound(
    participants: u32,
    views: usize,
    word_bits: u32,
    stretch_steps: u32,
    min_overlap: u32,
    split_margin_bits: u32,
) -> bool {
    if participants == 0
        || views == 0
        || word_bits == 0
        || word_bits > 128
        || stretch_steps == 0
        || min_overlap < 2
    {
        return false;
    }

    let f = (participants - 1) / 3;
    let h = participants - f;
    let g = participants - 3 * f;
    if g < min_overlap {
        return false;
    }

    let Some(comb_g) = binom(h, g) else {
        return false;
    };
    let k = stretch_steps as u128;
    let k2 = k * k;
    let gb = match g.checked_mul(word_bits) {
        Some(v) => v,
        None => return false,
    };

    // 1. Classical break cost >= 2^128: C(H, g) * 2^128 <= K * 2^(g * b).
    if !le_shifted(comb_g, 128, k, gb) {
        return false;
    }

    // 2. Depth-unbounded quantum break Q >= 2^64 (constant 8) and MAXDEPTH 2^40 <= 2^-24:
    //    8 * C(H, g) * 2^128 <= K^2 * 2^(g * b).
    if !le_shifted(comb_g, 131, k2, gb) {
        return false;
    }

    // 3. Pure passive luck (c = 0) across all views: V * C(H, g) * 2^M <= 2^(g * b).
    let views_u128 = views as u128;
    let Some(v_comb_g) = views_u128.checked_mul(comb_g) else {
        return false;
    };
    if !le_shifted(v_comb_g, split_margin_bits, 1, gb) {
        return false;
    }

    // 4. Active-passive 2-stage multi-view splits (1 <= c < g, l = g - c).
    let mut c = 1u32;
    while c < g {
        let l = g - c;
        let (Some(comb_c), Some(comb_l)) = (binom(h, c), binom(h, l)) else {
            return false;
        };
        let cb = c * word_bits;
        let lb = l * word_bits;

        // Classical 2-stage break bound at W = 2^128: either saturating all V views still keeps
        // passive success <= 1 (V * C(H, l) <= 2^(l * b)), or classical 2-stage cost >= 2^128
        // (C(H, c) * C(H, l) * 2^128 <= K * 2^(g * b)).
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

        // One-view active saturation cost Q_sat <= 2^64 iff K^2 * 2^(c*b) <= 8 * C(H, c) * 2^128.
        let saturated = le_shifted(k2, cb, comb_c, 131);
        if saturated {
            // Either saturating all V views still keeps passive probability <= 2^-M:
            //   V * C(H, l) * 2^M <= 2^(l * b)
            let cond_v = match views_u128.checked_mul(comb_l) {
                Some(v_comb_l) => le_shifted(v_comb_l, split_margin_bits, 1, lb),
                None => false,
            };
            // Or the total query budget caps m_opt = 2^64 / Q_sat below the threshold:
            //   8 * C(H, c) * C(H, l)^2 * 2^(128 + 2*M) <= K^2 * 2^((c + 2*l) * b)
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

    #[test]
    fn honest_overlap_follows_n_mod_3() {
        assert_eq!(honest_overlap(0), 0);
        assert_eq!(honest_overlap(1), 1);
        assert_eq!(honest_overlap(2), 2);
        assert_eq!(honest_overlap(3), 3);
        assert_eq!(honest_overlap(4), 1);
        assert_eq!(honest_overlap(5), 2);
        assert_eq!(honest_overlap(6), 3);
        assert_eq!(honest_overlap(50), 2);
        assert_eq!(honest_overlap(62), 2);
        assert_eq!(honest_overlap(63), 3);
        assert_eq!(honest_overlap(64), 1);
        assert_eq!(honest_overlap(65), 2);
        assert_eq!(honest_overlap(96), 3);
        assert_eq!(honest_overlap(100), 1);
        assert_eq!(honest_overlap(255), 3);
    }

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

    #[test]
    fn soundness_enforces_overlap_and_horizon() {
        // S3W1024 (b=63, K=16384, g>=3, M=64): sound for n = 3f+3 <= 258 at V = 32,768.
        for n in [3, 6, 63, 96, 99, 255, 258] {
            assert!(
                is_sound(n, 32_768, 63, 16_384, 3, 64),
                "expected n={n} sound"
            );
        }
        // Rejects g=1 (square 3f+1) and g=2 (3f+2) committees.
        for n in [0, 1, 2, 4, 5, 50, 62, 64, 65, 100, 256] {
            assert!(
                !is_sound(n, 32_768, 63, 16_384, 3, 64),
                "expected n={n} rejected for g>=3"
            );
        }
        // S3W1024 QROM active 2-stage split is budget-capped independently of V, while
        // S2W1024Compact relies on the view horizon (passes at V = 32,768, fails past V = 2^18).
        assert!(is_sound(96, 1usize << 31, 63, 16_384, 3, 64));
        assert!(is_sound(95, 32_768, 63, 16_384, 2, 40));
        assert!(!is_sound(95, 1usize << 18, 63, 16_384, 2, 40));
        // Classical 2-stage break rejects a tight Condition-1 committee once V exceeds 2^(l*b)/H:
        // at n = 134 (H = 90), C(90, 2) = 4005 <= 4096 passes Condition 1, while
        // C(90, 1) * C(90, 1) = 8100 > 4096 fails classical 2-stage break when V * 90 > 2^63.
        assert!(is_sound(134, 32_768, 63, 16_384, 2, 0));
        #[cfg(target_pointer_width = "64")]
        assert!(!is_sound(134, 1usize << 57, 63, 16_384, 2, 0));
        // Rejects overflow-inducing committees and huge margins safely without panicking.
        assert!(!is_sound(u32::MAX, 32_768, 63, 16_384, 3, 64));
        assert!(!is_sound(6, 1, 63, 16_384, 3, u32::MAX));

        // S2W1024 (b=86, K=1, g>=2, M=64): accepts both g=2 and g=3, rejects g=1.
        for n in [2, 3, 5, 6, 50, 62, 63, 65, 96, 255] {
            assert!(
                is_sound(n, 32_768, 86, 1, 2, 64),
                "expected n={n} sound for g>=2"
            );
        }
        for n in [0, 1, 4, 64, 100, 256] {
            assert!(
                !is_sound(n, 32_768, 86, 1, 2, 64),
                "expected n={n} rejected for g>=2"
            );
        }

        // Exact g = 2 committee upper bounds at V = 32,768 for S2W1024 and S2W1024Compact.
        assert!(is_sound(191, 32_768, 86, 1, 2, 64));
        assert!(!is_sound(194, 32_768, 86, 1, 2, 64));
        assert!(is_sound(134, 32_768, 63, 16_384, 2, 40));
        assert!(!is_sound(137, 32_768, 63, 16_384, 2, 40));
    }
}
