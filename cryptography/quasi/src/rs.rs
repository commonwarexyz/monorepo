//! Deterministic QUASI Reed-Solomon encoding over `GF(2^8)` (AES modulus `0x11b`).
//!
//! A 32-byte statement digest is partitioned into `d` balanced stripes, each interpreted as a
//! polynomial over `GF(2^8)`. In a committee of size `n`, participant `i` is assigned evaluation
//! coordinate `t_i = i mod min(n, 256)` and authenticates the `d`-byte vector
//! `(P_0(t_i), ..., P_{d-1}(t_i))`.

use crate::simd::gf256;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_utils::Widen;
use core::num::{NonZeroU32, NonZeroUsize};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Statement digest length in bytes.
pub const DIGEST_LEN: usize = gf256::DIGEST_LEN;

/// Maximum number of distinct evaluation points in `GF(2^8)`.
pub const MAX_DOMAIN: usize = gf256::MAX_DOMAIN;

/// Returns the evaluation domain size `min(participants, 256)`.
#[inline(always)]
pub const fn domain_size(participants: NonZeroU32) -> NonZeroUsize {
    let n = participants.get();
    let d = if n >= MAX_DOMAIN as u32 {
        MAX_DOMAIN
    } else {
        n as usize
    };
    NonZeroUsize::new(d).expect("the evaluation domain must be non-empty")
}

/// Returns the evaluation coordinate `index mod min(participants, 256)`.
#[inline(always)]
pub const fn coordinate(participants: NonZeroU32, index: u32) -> u8 {
    let m = domain_size(participants).get() as u32;
    (index % m) as u8
}

/// Returns a lower bound on the number of distinct honest coordinates in any `N3f1` quorum.
///
/// A quorum holds at least `h = n - 2f` honest signers for `f = (n - 1) / 3`, and at most
/// `ceil(n / min(n, 256))` participants share a coordinate.
#[inline(always)]
pub const fn min_honest_coordinates(participants: NonZeroU32) -> NonZeroU32 {
    let n = participants.get() as u64;
    let f = (n - 1) / 3;
    let h = n - 2 * f;
    let m = domain_size(participants).get() as u64;
    let max_mult = n.div_ceil(m);
    NonZeroU32::new(h.div_ceil(max_mult) as u32)
        .expect("a quorum must cover at least one honest coordinate")
}

/// Returns whether `symbols` (`1..=32`) satisfies the Deterministic QUASI soundness condition
/// under `N3f1` for `participants`: `ceil(32 / symbols) <= min_honest_coordinates(participants)`.
#[inline(always)]
pub const fn is_sound(participants: NonZeroU32, symbols: NonZeroUsize) -> bool {
    let d = symbols.get();
    if d > DIGEST_LEN {
        return false;
    }
    let max_stripe_len = DIGEST_LEN.div_ceil(d) as u32;
    max_stripe_len <= min_honest_coordinates(participants).get()
}

/// Returns the smallest symbol count `d in 1..=32` sound under `N3f1` for `participants`, used
/// to select a [crate::Parameters] profile for a committee size.
#[inline(always)]
pub const fn min_symbols(participants: NonZeroU32) -> NonZeroUsize {
    let c_min = min_honest_coordinates(participants).get();
    NonZeroUsize::new((DIGEST_LEN as u32).div_ceil(c_min) as usize)
        .expect("the minimum symbol count must be non-zero")
}

/// Reed-Solomon evaluations of one digest at every evaluation point in `0..domain`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Codeword {
    /// Number of stripes and of symbols per participant.
    symbols: usize,

    /// Number of evaluation points.
    domain: NonZeroUsize,

    /// Stripe-major evaluations (`data[stripe * domain + coord]`), so each stripe is written
    /// contiguously.
    data: Vec<u8>,
}

impl Codeword {
    /// Evaluates all `symbols` balanced-stripe polynomials for `digest` across
    /// `0..domain_size(participants)`.
    ///
    /// # Panics
    ///
    /// Panics if `symbols > 32`.
    pub fn encode(
        digest: &[u8; DIGEST_LEN],
        participants: NonZeroU32,
        symbols: NonZeroUsize,
    ) -> Self {
        let d = symbols.get();
        assert!(d <= DIGEST_LEN, "symbols must be in 1..=32");
        let domain = domain_size(participants);
        let mut data = vec![0u8; d * domain.get()];
        gf256::encode_all(digest, d, domain.get(), &mut data);
        Self {
            symbols: d,
            domain,
            data,
        }
    }

    /// Returns the number of symbols per participant.
    #[inline(always)]
    pub const fn symbols(&self) -> usize {
        self.symbols
    }

    /// Returns the number of distinct evaluation points (`min(participants, 256)`).
    #[inline(always)]
    pub const fn domain(&self) -> NonZeroUsize {
        self.domain
    }

    /// Writes the `symbols` codeword bytes for evaluation coordinate `coord` into `out`.
    ///
    /// # Panics
    ///
    /// Panics if `out.len() != self.symbols()` or
    /// `usize::from(coord) >= self.domain().get()`.
    #[inline]
    pub fn copy_coordinate(&self, coord: u8, out: &mut [u8]) {
        let d = self.symbols;
        let domain = self.domain.get();
        assert_eq!(out.len(), d);
        let c = usize::from(coord);
        assert!(c < domain);
        if d == 1 {
            out[0] = self.data[c];
            return;
        }
        for (stripe, dst) in out.iter_mut().enumerate() {
            *dst = self.data[stripe * domain + c];
        }
    }

    /// Writes the `symbols` codeword bytes for participant `index` into `out`.
    ///
    /// # Panics
    ///
    /// Panics if `out.len() != self.symbols()`.
    #[inline]
    pub fn copy_participant(&self, index: u32, out: &mut [u8]) {
        let idx: usize = Widen::widen(index);
        let coord = (idx % self.domain) as u8;
        self.copy_coordinate(coord, out);
    }
}

/// Evaluates all `symbols` balanced-stripe polynomials for `digest` across
/// `0..domain_size(participants)` into `out`.
///
/// Writes `out` in stripe-major order, where `out[stripe * domain + coord] = P_stripe(coord)`.
///
/// # Panics
///
/// Panics if `symbols > 32` or `out.len() != symbols * domain_size(participants)`.
pub fn encode_all(
    digest: &[u8; DIGEST_LEN],
    participants: NonZeroU32,
    symbols: NonZeroUsize,
    out: &mut [u8],
) {
    let d = symbols.get();
    assert!(d <= DIGEST_LEN, "symbols must be in 1..=32");
    let domain = domain_size(participants).get();
    assert_eq!(out.len(), d * domain);
    gf256::encode_all(digest, d, domain, out);
}

/// Evaluates the `symbols` codeword bytes for participant `index` in a committee of size
/// `participants` into `out`.
///
/// # Panics
///
/// Panics if `symbols > 32` or `out.len() != symbols`.
pub fn encode_participant(
    digest: &[u8; DIGEST_LEN],
    participants: NonZeroU32,
    index: u32,
    symbols: NonZeroUsize,
    out: &mut [u8],
) {
    let d = symbols.get();
    assert!(d <= DIGEST_LEN, "symbols must be in 1..=32");
    assert_eq!(out.len(), d);
    let coord = coordinate(participants, index);
    gf256::encode_coordinate(digest, d, coord, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simd::gf256::test_helpers::{mul as gf_mul, stripe_range};
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;

    /// Recovers the `k` polynomial coefficients over `GF(2^8)` from evaluations `ys` at distinct
    /// points `xs` by solving a `k x k` Vandermonde system.
    fn interpolate_vandermonde(xs: &[u8], ys: &[u8]) -> Vec<u8> {
        let k = xs.len();
        assert_eq!(ys.len(), k);

        // Augment each row of powers with its evaluation.
        let mut mat = vec![vec![0u8; k + 1]; k];
        for (row, (&x, &y)) in mat.iter_mut().zip(xs.iter().zip(ys.iter())) {
            for (c, cell) in row.iter_mut().enumerate().take(k) {
                *cell = gf256::pow(x, c as u32);
            }
            row[k] = y;
        }

        // Reduce the matrix to the identity by Gauss-Jordan elimination, leaving the coefficients
        // in the last column.
        for col in 0..k {
            let pivot = (col..k)
                .find(|&r| mat[r][col] != 0)
                .expect("distinct points must yield a nonsingular Vandermonde matrix");
            mat.swap(col, pivot);
            let inv = gf256::inv(mat[col][col]);
            for entry in &mut mat[col][col..=k] {
                *entry = gf_mul(*entry, inv);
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
                    mat[r][c] ^= gf_mul(factor, mat[col][c]);
                }
            }
        }
        mat.into_iter().map(|row| row[k]).collect()
    }

    /// Checks that [min_symbols] is sound and minimal, and that every larger symbol count stays
    /// sound.
    #[test]
    fn min_symbols_and_soundness_bounds() {
        let nz32 = |v: u32| NonZeroU32::new(v).unwrap();
        let nz = |v: usize| NonZeroUsize::new(v).unwrap();

        // Reject symbol counts larger than the 32-byte digest.
        assert!(!is_sound(nz32(100), nz(33)));

        // Verify that min_symbols is sound, minimal and monotonic across 1..=1000.
        for n in 1u32..=1000 {
            let n_nz = nz32(n);
            let c_min = min_honest_coordinates(n_nz);
            let d = min_symbols(n_nz);
            assert!((1..=DIGEST_LEN).contains(&d.get()));
            assert!(is_sound(n_nz, d), "min_symbols({n})={d} must be sound");
            assert!(DIGEST_LEN.div_ceil(d.get()) <= Widen::widen(c_min.get()));
            if d.get() > 1 {
                assert!(
                    !is_sound(n_nz, nz(d.get() - 1)),
                    "d={d} must be minimal for n={n} (c_min={c_min})"
                );
            }
            for bigger in d.get()..=DIGEST_LEN {
                assert!(is_sound(n_nz, nz(bigger)));
            }
        }

        // Pin the minimum around the profile thresholds and past the 256-point domain.
        assert_eq!(min_symbols(nz32(1)), nz(32));
        assert_eq!(min_symbols(nz32(4)), nz(16));
        assert_eq!(min_symbols(nz32(10)), nz(8));
        assert_eq!(min_symbols(nz32(16)), nz(6));
        assert_eq!(min_symbols(nz32(22)), nz(4));
        assert_eq!(min_symbols(nz32(43)), nz(3));
        assert_eq!(min_symbols(nz32(44)), nz(2));
        assert_eq!(min_symbols(nz32(46)), nz(2));
        assert_eq!(min_symbols(nz32(91)), nz(2));
        assert_eq!(min_symbols(nz32(92)), nz(1));
        assert_eq!(min_symbols(nz32(94)), nz(1));
        assert_eq!(min_symbols(nz32(100)), nz(1));
        assert_eq!(min_symbols(nz32(260)), nz(1));
        assert_eq!(min_symbols(nz32(u32::MAX)), nz(1));
    }

    /// Checks that both encoders agree and that enough distinct coordinates determine the digest.
    #[rstest]
    // Smallest committee with f = 1 and 16 symbols per signer.
    #[case::n4_d16(4, 16)]
    // Small 10-validator committee with 8 symbols per signer.
    #[case::n10_d8(10, 8)]
    // Mid-size 46-validator committee with 2 symbols per signer.
    #[case::n46_d2(46, 2)]
    // Near-threshold 94-validator committee with 1 symbol per signer.
    #[case::n94_d1(94, 1)]
    // Standard 100-validator committee with 1 symbol per signer.
    #[case::n100_d1(100, 1)]
    // Committee past the 256-point field domain with coordinate wrap-around.
    #[case::n260_d1(260, 1)]
    fn encode_agreement_and_mds_recovery(#[case] n: u32, #[case] symbols: usize) {
        // Sample a deterministic digest and encode it into a codeword.
        let mut rng = TestRng::new(777);
        let mut digest = [0u8; DIGEST_LEN];
        rng.fill_bytes(&mut digest);
        let n_nz = NonZeroU32::new(n).unwrap();
        let d_nz = NonZeroUsize::new(symbols).unwrap();
        assert!(is_sound(n_nz, d_nz));
        let cw = Codeword::encode(&digest, n_nz, d_nz);
        assert_eq!(cw.symbols(), symbols);
        assert_eq!(cw.domain(), domain_size(n_nz));

        // The slice-writing encoder must match the owned codeword buffer byte for byte.
        let mut raw_all = vec![0u8; symbols * cw.domain().get()];
        encode_all(&digest, n_nz, d_nz, &mut raw_all);
        assert_eq!(raw_all, cw.data);

        // Encoding one participant must match reading it from the full codeword.
        let mut from_cw = vec![0u8; symbols];
        let mut from_party = vec![0u8; symbols];
        for idx in 0..n {
            cw.copy_participant(idx, &mut from_cw);
            encode_participant(&digest, n_nz, idx, d_nz, &mut from_party);
            assert_eq!(
                from_cw, from_party,
                "participant encoding must match codeword for n={n}, idx={idx}, symbols={symbols}"
            );
        }

        // A stripe of length `k` is a polynomial of degree below `k`, so any `k` distinct
        // coordinates must recover its bytes.
        let mut recovered = [0u8; DIGEST_LEN];
        let coords: Vec<u8> = (0..cw.domain().get()).map(|i| i as u8).collect();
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
