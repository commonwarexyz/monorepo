//! Deterministic QUASI Reed-Solomon encoding over `GF(2^8)` (AES modulus `0x11b`).
//!
//! A 32-byte statement digest is partitioned into `d` balanced stripes, each interpreted as a
//! polynomial over `GF(2^8)`. Party `i` in a committee of size `n` is deterministically
//! assigned evaluation coordinate `t_i = i mod min(n, 256)` and authenticates the `d`-byte
//! evaluation vector `(P_0(t_i), ..., P_{d-1}(t_i))`.

use crate::simd::gf256;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Statement digest length in bytes.
pub const DIGEST_LEN: usize = gf256::DIGEST_LEN;

/// Maximum number of distinct evaluation points in `GF(2^8)`.
pub const MAX_DOMAIN: usize = gf256::MAX_DOMAIN;

/// Returns the evaluation domain size `min(participants, 256)`, or `0` if `participants == 0`.
#[inline(always)]
pub const fn domain_size(participants: u32) -> usize {
    if participants >= MAX_DOMAIN as u32 {
        MAX_DOMAIN
    } else {
        participants as usize
    }
}

/// Returns the deterministic evaluation coordinate `i mod min(participants, 256)` for participant
/// `index`.
///
/// # Panics
///
/// Panics if `participants == 0`.
#[inline(always)]
pub const fn coordinate(participants: u32, index: u32) -> u8 {
    let m = domain_size(participants) as u32;
    (index % m) as u8
}

/// Returns the minimum number of distinct honest coordinates covered by any `N3f1` quorum
/// (`f = (n - 1) / 3`, `h = n - 2f`, maximum multiplicity `ceil(n / min(n, 256))`).
/// Returns `0` if `participants == 0`.
#[inline(always)]
pub const fn min_honest_coordinates(participants: u32) -> u32 {
    if participants == 0 {
        return 0;
    }
    let n = participants as u64;
    let f = (n - 1) / 3;
    let h = n - 2 * f;
    let m = domain_size(participants) as u64;
    let max_mult = n.div_ceil(m);
    h.div_ceil(max_mult) as u32
}

/// Returns whether `symbols` (`0..=32`) satisfies the Deterministic QUASI soundness condition
/// under `N3f1` for `participants`:
/// - `symbols == 0`: valid for any nonempty committee (fixed statement mode).
/// - `1 <= symbols <= 32`: sound iff `ceil(32 / symbols) <= min_honest_coordinates(participants)`.
#[inline(always)]
pub const fn is_sound(participants: u32, symbols: usize) -> bool {
    if participants == 0 || symbols > DIGEST_LEN {
        return false;
    }
    if symbols == 0 {
        return true;
    }
    let max_stripe_len = DIGEST_LEN.div_ceil(symbols) as u32;
    max_stripe_len <= min_honest_coordinates(participants)
}

/// Returns the minimum symbol count `d in 1..=32` sound under `N3f1` for `participants`, or
/// `None` if `participants == 0`.
#[inline(always)]
pub const fn min_symbols(participants: u32) -> Option<usize> {
    let c_min = min_honest_coordinates(participants);
    if c_min == 0 {
        return None;
    }
    Some((DIGEST_LEN as u32).div_ceil(c_min) as usize)
}

/// Precomputed Reed-Solomon evaluations for every evaluation point in `0..domain`.
///
/// Stored in stripe-major layout (`data[stripe * domain + coord]`) so SIMD encoding performs
/// contiguous vector stores and quorum verification indexes each signer's coordinate directly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Codeword {
    symbols: usize,
    domain: usize,
    data: Vec<u8>,
}

impl Codeword {
    /// Evaluates all `symbols` balanced-stripe polynomials for `digest` across
    /// `0..domain_size(participants)`.
    ///
    /// # Panics
    ///
    /// Panics if `participants == 0` or `symbols > 32`.
    pub fn encode(digest: &[u8; DIGEST_LEN], participants: u32, symbols: usize) -> Self {
        assert!(participants > 0, "committee must be nonempty");
        assert!(symbols <= DIGEST_LEN, "symbols must be <= 32");
        let domain = domain_size(participants);
        if symbols == 0 {
            return Self {
                symbols: 0,
                domain,
                data: Vec::new(),
            };
        }
        let mut data = vec![0u8; symbols * domain];
        gf256::encode_all(digest, symbols, domain, &mut data);
        Self {
            symbols,
            domain,
            data,
        }
    }

    /// Number of symbols per participant.
    #[inline(always)]
    pub const fn symbols(&self) -> usize {
        self.symbols
    }

    /// Number of distinct evaluation points in this codeword (`min(participants, 256)`).
    #[inline(always)]
    pub const fn domain(&self) -> usize {
        self.domain
    }

    /// Writes the `symbols` codeword bytes for evaluation coordinate `coord` into `out`.
    ///
    /// # Panics
    ///
    /// Panics if `out.len() != self.symbols()` or `usize::from(coord) >= self.domain()`.
    #[inline]
    pub fn copy_coordinate(&self, coord: u8, out: &mut [u8]) {
        assert_eq!(out.len(), self.symbols);
        let c = usize::from(coord);
        assert!(c < self.domain);
        if self.symbols == 1 {
            out[0] = self.data[c];
            return;
        }
        for (stripe, dst) in out.iter_mut().enumerate() {
            *dst = self.data[stripe * self.domain + c];
        }
    }

    /// Writes the `symbols` codeword bytes for participant `index` into `out`.
    #[inline]
    pub fn copy_participant(&self, index: u32, out: &mut [u8]) {
        let coord = (index as usize % self.domain) as u8;
        self.copy_coordinate(coord, out);
    }
}

/// Evaluates all `symbols` balanced-stripe polynomials for `digest` across
/// `0..domain_size(participants)` into `out` (stripe-major layout, length
/// `symbols * domain_size(participants)`).
///
/// # Panics
///
/// Panics if `participants == 0`, `symbols > 32` or `out.len() != symbols * domain_size(participants)`.
pub fn encode_all(digest: &[u8; DIGEST_LEN], participants: u32, symbols: usize, out: &mut [u8]) {
    assert!(participants > 0, "committee must be nonempty");
    assert!(symbols <= DIGEST_LEN, "symbols must be <= 32");
    let domain = domain_size(participants);
    assert_eq!(out.len(), symbols * domain);
    if symbols == 0 {
        return;
    }
    gf256::encode_all(digest, symbols, domain, out);
}

/// Evaluates the `symbols` codeword bytes for participant `index` in a committee of size
/// `participants` into `out`.
///
/// # Panics
///
/// Panics if `participants == 0`, `symbols > 32` or `out.len() != symbols`.
pub fn encode_party(
    digest: &[u8; DIGEST_LEN],
    participants: u32,
    index: u32,
    symbols: usize,
    out: &mut [u8],
) {
    assert!(participants > 0, "committee must be nonempty");
    assert!(symbols <= DIGEST_LEN, "symbols must be <= 32");
    assert_eq!(out.len(), symbols);
    if symbols == 0 {
        return;
    }
    let coord = coordinate(participants, index);
    gf256::encode_party(digest, symbols, coord, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simd::gf256::{gf_inv_scalar, gf_mul_scalar, gf_pow_scalar, stripe_range};
    use commonware_utils::TestRng;
    use rand_core::Rng as _;

    /// Solves a `k x k` Vandermonde system over `GF(2^8)` at distinct evaluation points `xs`
    /// to recover the polynomial coefficients `coeffs[0..k]`.
    fn interpolate_vandermonde(xs: &[u8], ys: &[u8]) -> Vec<u8> {
        let k = xs.len();
        assert_eq!(ys.len(), k);
        let mut mat = vec![vec![0u8; k + 1]; k];
        for (row, (&x, &y)) in mat.iter_mut().zip(xs.iter().zip(ys.iter())) {
            for (c, cell) in row.iter_mut().enumerate().take(k) {
                *cell = gf_pow_scalar(x, c as u32);
            }
            row[k] = y;
        }
        // Gaussian elimination over GF(2^8).
        for col in 0..k {
            let pivot = (col..k)
                .find(|&r| mat[r][col] != 0)
                .expect("distinct points must yield a nonsingular Vandermonde matrix");
            mat.swap(col, pivot);
            let inv = gf_inv_scalar(mat[col][col]);
            for entry in &mut mat[col][col..=k] {
                *entry = gf_mul_scalar(*entry, inv);
            }
            for r in 0..k {
                if r == col {
                    continue;
                }
                let factor = mat[r][col];
                if factor == 0 {
                    continue;
                }
                for c in col..=k {
                    mat[r][c] ^= gf_mul_scalar(factor, mat[col][c]);
                }
            }
        }
        mat.into_iter().map(|row| row[k]).collect()
    }

    #[test]
    fn min_symbols_and_soundness_hold_for_all_committees_up_to_1000() {
        assert_eq!(min_honest_coordinates(0), 0);
        assert_eq!(min_symbols(0), None);
        assert!(!is_sound(0, 1));
        assert!(!is_sound(100, 33));

        for n in 1u32..=1000 {
            let c_min = min_honest_coordinates(n);
            let d = min_symbols(n).unwrap();
            assert!((1..=DIGEST_LEN).contains(&d));
            assert!(is_sound(n, d), "min_symbols({n})={d} must be sound");
            assert!(DIGEST_LEN.div_ceil(d) as u32 <= c_min);
            if d > 1 {
                assert!(
                    !is_sound(n, d - 1),
                    "d={d} should be minimal for n={n} (c_min={c_min})"
                );
            }
            for bigger in d..=DIGEST_LEN {
                assert!(is_sound(n, bigger));
            }
        }

        // Spot-check key BFT regimes.
        assert_eq!(min_symbols(1), Some(32));
        assert_eq!(min_symbols(4), Some(16));
        assert_eq!(min_symbols(10), Some(8));
        assert_eq!(min_symbols(16), Some(6));
        assert_eq!(min_symbols(22), Some(4));
        assert_eq!(min_symbols(43), Some(3));
        assert_eq!(min_symbols(44), Some(2));
        assert_eq!(min_symbols(46), Some(2));
        assert_eq!(min_symbols(91), Some(2));
        assert_eq!(min_symbols(92), Some(1));
        assert_eq!(min_symbols(94), Some(1));
        assert_eq!(min_symbols(100), Some(1));
        assert_eq!(min_symbols(260), Some(1));
        assert_eq!(min_symbols(u32::MAX), Some(1));
    }

    #[test]
    fn encode_all_and_encode_party_agree_and_mds_recovers_digest() {
        let mut rng = TestRng::new(777);
        let mut digest = [0u8; DIGEST_LEN];
        rng.fill_bytes(&mut digest);

        for &(n, symbols) in &[
            (4u32, 16usize),
            (10, 8),
            (46, 2),
            (94, 1),
            (100, 1),
            (260, 1),
        ] {
            assert!(is_sound(n, symbols));
            let cw = Codeword::encode(&digest, n, symbols);
            assert_eq!(cw.symbols(), symbols);
            assert_eq!(cw.domain(), domain_size(n));

            // Every party's encode_party must match Codeword::copy_participant.
            let mut from_cw = vec![0u8; symbols];
            let mut from_party = vec![0u8; symbols];
            for idx in 0..n {
                cw.copy_participant(idx, &mut from_cw);
                encode_party(&digest, n, idx, symbols, &mut from_party);
                assert_eq!(from_cw, from_party, "n={n}, idx={idx}, symbols={symbols}");
            }

            // MDS property: for every stripe of length k_l, any k_l distinct coordinates uniquely
            // recover the exact stripe bytes from the original digest.
            let mut recovered = [0u8; DIGEST_LEN];
            let coords: Vec<u8> = (0..cw.domain()).map(|i| i as u8).collect();
            for stripe in 0..symbols {
                let (start, k) = stripe_range(symbols, stripe);
                let step = (coords.len() / k).max(1);
                let xs: Vec<u8> = (0..k)
                    .map(|j| coords[(j * step + stripe) % coords.len()])
                    .collect();
                let mut ys = Vec::with_capacity(k);
                let mut tmp = vec![0u8; symbols];
                for &x in &xs {
                    cw.copy_coordinate(x, &mut tmp);
                    ys.push(tmp[stripe]);
                }
                let coeffs = interpolate_vandermonde(&xs, &ys);
                recovered[start..start + k].copy_from_slice(&coeffs);
            }
            assert_eq!(recovered, digest);
        }
    }
}
