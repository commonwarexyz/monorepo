//! SIMD-accelerated GF(2^8) polynomial evaluation over the AES field
//! `GF(2)[X] / (X^8 + X^4 + X^3 + X + 1)` (modulus `0x11b`).
//!
//! On `x86_v4c`, hardware GFNI (`VGF2P8MULB`) multiplies 64 field elements per instruction,
//! enabling Horner evaluation with zero table lookups. Portable SIMD backends (AVX2, NEON, Armv9,
//! WASM SIMD128 and scalar) use 4-bit nibble lookup tables with `u8_table_lookup` over an 8 KiB
//! Vandermonde power table.

use commonware_simd::{Operation, Simd, X86V4C, dispatch};

/// Number of bytes in a statement digest.
pub(crate) const DIGEST_LEN: usize = 32;

/// Maximum number of distinct evaluation points in GF(2^8).
pub(crate) const MAX_DOMAIN: usize = 256;

/// Multiplies two elements of `GF(2^8)` modulo `X^8 + X^4 + X^3 + X + 1` (`0x11b`).
#[inline(always)]
pub(crate) const fn gf_mul_scalar(mut a: u8, mut b: u8) -> u8 {
    let mut prod = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            prod ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    prod
}

/// Raises `base` to `exp` in `GF(2^8)` (`0^0 = 1`).
#[cfg(test)]
pub(crate) const fn gf_pow_scalar(mut base: u8, mut exp: u32) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul_scalar(acc, base);
        }
        base = gf_mul_scalar(base, base);
        exp >>= 1;
    }
    acc
}

/// Multiplicative inverse in `GF(2^8)` (`a^254`), returning `0` for `0`.
#[cfg(test)]
pub(crate) const fn gf_inv_scalar(a: u8) -> u8 {
    if a == 0 { 0 } else { gf_pow_scalar(a, 254) }
}

/// Precomputed Vandermonde powers: `VANDERMONDE[j][x] = x^j` in `GF(2^8)` (with `0^0 = 1`).
/// Occupies 8 KiB in L1 cache.
static VANDERMONDE: [[u8; MAX_DOMAIN]; DIGEST_LEN] = {
    let mut table = [[0u8; MAX_DOMAIN]; DIGEST_LEN];
    let mut x = 0usize;
    while x < MAX_DOMAIN {
        table[0][x] = 1;
        let mut j = 1usize;
        while j < DIGEST_LEN {
            table[j][x] = gf_mul_scalar(table[j - 1][x], x as u8);
            j += 1;
        }
        x += 1;
    }
    table
};

/// Low-nibble multiplication tables: `MUL_LO[c][nib] = c * nib` in `GF(2^8)`.
static MUL_LO: [[u8; 16]; 256] = {
    let mut table = [[0u8; 16]; 256];
    let mut c = 0usize;
    while c < 256 {
        let mut nib = 0usize;
        while nib < 16 {
            table[c][nib] = gf_mul_scalar(c as u8, nib as u8);
            nib += 1;
        }
        c += 1;
    }
    table
};

/// High-nibble multiplication tables: `MUL_HI[c][nib] = c * (nib << 4)` in `GF(2^8)`.
static MUL_HI: [[u8; 16]; 256] = {
    let mut table = [[0u8; 16]; 256];
    let mut c = 0usize;
    while c < 256 {
        let mut nib = 0usize;
        while nib < 16 {
            table[c][nib] = gf_mul_scalar(c as u8, (nib as u8) << 4);
            nib += 1;
        }
        c += 1;
    }
    table
};

/// Returns the `(start, len)` slice range in the 32-byte digest for balanced stripe `stripe`
/// out of `symbols` total stripes.
#[inline(always)]
pub(crate) const fn stripe_range(symbols: usize, stripe: usize) -> (usize, usize) {
    let base = DIGEST_LEN / symbols;
    let rem = DIGEST_LEN % symbols;
    let len = base + if stripe < rem { 1 } else { 0 };
    let start = stripe * base + if stripe < rem { stripe } else { rem };
    (start, len)
}

struct EncodeAllOp<'a> {
    digest: &'a [u8; DIGEST_LEN],
    symbols: usize,
    domain: usize,
    out: &'a mut [u8],
}

impl<S: Simd> Operation<S> for EncodeAllOp<'_> {
    type Output = ();

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // Evaluate all stripes in 64-point batches via Horner's method using hardware GFNI.
        let mut chunk_start = 0usize;
        while chunk_start < self.domain {
            let take = (self.domain - chunk_start).min(S::U8_LANES);
            let x_vec = simd.u8_load(&VANDERMONDE[1][chunk_start..]);
            for stripe in 0..self.symbols {
                let (start, len) = stripe_range(self.symbols, stripe);
                let coeffs = &self.digest[start..start + len];
                let mut acc = simd.u8_splat(coeffs[len - 1]);
                for &c in coeffs[..len - 1].iter().rev() {
                    acc = simd.u8_xor(simd.u8_gf_mul(acc, x_vec), simd.u8_splat(c));
                }
                let dst = &mut self.out[stripe * self.domain + chunk_start..][..take];
                if take == S::U8_LANES {
                    simd.u8_store(acc, dst);
                } else {
                    simd.u8_store_partial(acc, dst);
                }
            }
            chunk_start += S::U8_LANES;
        }
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        // Evaluate each stripe as a Vandermonde linear combination so the scalar coefficient
        // selects a pair of 16-byte nibble lookup tables reused across all lanes.
        let mask_lo = simd.u8_splat(0x0f);
        let mut chunk_start = 0usize;
        while chunk_start < self.domain {
            let take = (self.domain - chunk_start).min(S::U8_LANES);
            for stripe in 0..self.symbols {
                let (start, len) = stripe_range(self.symbols, stripe);
                let coeffs = &self.digest[start..start + len];
                let mut acc = simd.u8_splat(coeffs[0]);
                for (j, &c) in coeffs.iter().enumerate().skip(1) {
                    let xj = simd.u8_load(&VANDERMONDE[j][chunk_start..]);
                    let lo = simd.u8_table_load(&MUL_LO[c as usize]);
                    let hi = simd.u8_table_load(&MUL_HI[c as usize]);
                    let prod = simd.u8_xor(
                        simd.u8_table_lookup(lo, simd.u8_and(xj, mask_lo)),
                        simd.u8_table_lookup(hi, simd.u8_shr::<4>(xj)),
                    );
                    acc = simd.u8_xor(acc, prod);
                }
                let dst = &mut self.out[stripe * self.domain + chunk_start..][..take];
                if take == S::U8_LANES {
                    simd.u8_store(acc, dst);
                } else {
                    simd.u8_store_partial(acc, dst);
                }
            }
            chunk_start += S::U8_LANES;
        }
    }
}

/// Evaluates all `symbols` balanced-stripe polynomials across evaluation points `0..domain`.
/// Output is written in stripe-major layout: `out[stripe * domain + coord] = P_stripe(coord)`.
pub(crate) fn encode_all(digest: &[u8; DIGEST_LEN], symbols: usize, domain: usize, out: &mut [u8]) {
    debug_assert!((1..=DIGEST_LEN).contains(&symbols));
    debug_assert!((1..=MAX_DOMAIN).contains(&domain));
    debug_assert_eq!(out.len(), symbols * domain);
    dispatch(EncodeAllOp {
        digest,
        symbols,
        domain,
        out,
    });
}

struct EncodePartyOp<'a> {
    digest: &'a [u8; DIGEST_LEN],
    symbols: usize,
    coord: u8,
    out: &'a mut [u8],
}

impl EncodePartyOp<'_> {
    /// Packs coefficients by degree into `rows[deg][stripe]`, zero-padding shorter stripes
    /// at the top degree so Horner's method evaluates all stripes uniformly.
    #[inline(always)]
    fn pack_by_degree(&self) -> ([[u8; DIGEST_LEN]; DIGEST_LEN], usize) {
        let k_max = DIGEST_LEN.div_ceil(self.symbols);
        let mut rows = [[0u8; DIGEST_LEN]; DIGEST_LEN];
        for stripe in 0..self.symbols {
            let (start, len) = stripe_range(self.symbols, stripe);
            for (row, &coeff) in rows.iter_mut().zip(&self.digest[start..start + len]) {
                row[stripe] = coeff;
            }
        }
        (rows, k_max)
    }
}

impl<S: Simd> Operation<S> for EncodePartyOp<'_> {
    type Output = ();

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        if self.symbols == 1 {
            // Single stripe of 32 bytes: multiply all 32 coefficients by coord^0..coord^31 in one
            // GFNI instruction and XOR-fold the active lanes.
            let mut pows = [0u8; DIGEST_LEN];
            for (j, dst) in pows.iter_mut().enumerate() {
                *dst = VANDERMONDE[j][self.coord as usize];
            }
            let d_vec = simd.u8_load_partial(self.digest);
            let p_vec = simd.u8_load_partial(&pows);
            self.out[0] = simd.u8_xor_fold(simd.u8_gf_mul(d_vec, p_vec));
            return;
        }

        // All symbols (<= 32) fit inside a single 64-byte GFNI register.
        let (rows, k_max) = self.pack_by_degree();
        let x_vec = simd.u8_splat(self.coord);
        let mut acc = simd.u8_load_partial(&rows[k_max - 1][..self.symbols]);
        for row in rows[..k_max - 1].iter().rev() {
            let next = simd.u8_load_partial(&row[..self.symbols]);
            acc = simd.u8_xor(simd.u8_gf_mul(acc, x_vec), next);
        }
        simd.u8_store_partial(acc, self.out);
    }

    #[inline(always)]
    fn portable(self, simd: S) {
        // Because coord is fixed for the entire call, load its nibble tables once and advance
        // all stripes in parallel via Horner's method.
        let (rows, k_max) = self.pack_by_degree();
        let mask_lo = simd.u8_splat(0x0f);
        let lo = simd.u8_table_load(&MUL_LO[self.coord as usize]);
        let hi = simd.u8_table_load(&MUL_HI[self.coord as usize]);
        let mut chunk_start = 0usize;
        while chunk_start < self.symbols {
            let take = (self.symbols - chunk_start).min(S::U8_LANES);
            let mut acc = simd.u8_load_partial(&rows[k_max - 1][chunk_start..chunk_start + take]);
            for row in rows[..k_max - 1].iter().rev() {
                let prod = simd.u8_xor(
                    simd.u8_table_lookup(lo, simd.u8_and(acc, mask_lo)),
                    simd.u8_table_lookup(hi, simd.u8_shr::<4>(acc)),
                );
                let next = simd.u8_load_partial(&row[chunk_start..chunk_start + take]);
                acc = simd.u8_xor(prod, next);
            }
            simd.u8_store_partial(acc, &mut self.out[chunk_start..chunk_start + take]);
            chunk_start += S::U8_LANES;
        }
    }
}

/// Evaluates all `symbols` balanced-stripe polynomials at a single evaluation point `coord`.
pub(crate) fn encode_party(digest: &[u8; DIGEST_LEN], symbols: usize, coord: u8, out: &mut [u8]) {
    debug_assert!((1..=DIGEST_LEN).contains(&symbols));
    debug_assert_eq!(out.len(), symbols);
    dispatch(EncodePartyOp {
        digest,
        symbols,
        coord,
        out,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_dispatch;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;

    fn eval_poly_scalar(coeffs: &[u8], x: u8) -> u8 {
        let mut acc = 0u8;
        for &c in coeffs.iter().rev() {
            acc = gf_mul_scalar(acc, x) ^ c;
        }
        acc
    }

    fn encode_all_reference(digest: &[u8; DIGEST_LEN], symbols: usize, domain: usize) -> Vec<u8> {
        let mut out = vec![0u8; symbols * domain];
        for stripe in 0..symbols {
            let (start, len) = stripe_range(symbols, stripe);
            let coeffs = &digest[start..start + len];
            for coord in 0..domain {
                out[stripe * domain + coord] = eval_poly_scalar(coeffs, coord as u8);
            }
        }
        out
    }

    fn encode_party_reference(digest: &[u8; DIGEST_LEN], symbols: usize, coord: u8) -> Vec<u8> {
        let mut out = vec![0u8; symbols];
        for (stripe, slot) in out.iter_mut().enumerate().take(symbols) {
            let (start, len) = stripe_range(symbols, stripe);
            *slot = eval_poly_scalar(&digest[start..start + len], coord);
        }
        out
    }

    #[derive(Clone, Copy)]
    struct OwnedEncodeAll<'a> {
        digest: &'a [u8; DIGEST_LEN],
        symbols: usize,
        domain: usize,
    }

    impl<S: Simd> Operation<S> for OwnedEncodeAll<'_> {
        type Output = Vec<u8>;

        fn x86_v4c(self, simd: S) -> Vec<u8>
        where
            S: X86V4C,
        {
            let mut out = vec![0u8; self.symbols * self.domain];
            EncodeAllOp {
                digest: self.digest,
                symbols: self.symbols,
                domain: self.domain,
                out: &mut out,
            }
            .x86_v4c(simd);
            out
        }

        fn portable(self, simd: S) -> Vec<u8> {
            let mut out = vec![0u8; self.symbols * self.domain];
            EncodeAllOp {
                digest: self.digest,
                symbols: self.symbols,
                domain: self.domain,
                out: &mut out,
            }
            .portable(simd);
            out
        }
    }

    #[derive(Clone, Copy)]
    struct OwnedEncodeParty<'a> {
        digest: &'a [u8; DIGEST_LEN],
        symbols: usize,
        coord: u8,
    }

    impl<S: Simd> Operation<S> for OwnedEncodeParty<'_> {
        type Output = Vec<u8>;

        fn x86_v4c(self, simd: S) -> Vec<u8>
        where
            S: X86V4C,
        {
            let mut out = vec![0u8; self.symbols];
            EncodePartyOp {
                digest: self.digest,
                symbols: self.symbols,
                coord: self.coord,
                out: &mut out,
            }
            .x86_v4c(simd);
            out
        }

        fn portable(self, simd: S) -> Vec<u8> {
            let mut out = vec![0u8; self.symbols];
            EncodePartyOp {
                digest: self.digest,
                symbols: self.symbols,
                coord: self.coord,
                out: &mut out,
            }
            .portable(simd);
            out
        }
    }

    #[test]
    fn gf256_field_identities_and_tables() {
        // Verify multiplicative inverses, identities and nibble multiplication tables.
        for a in 1u8..=255 {
            assert_eq!(gf_mul_scalar(a, gf_inv_scalar(a)), 1);
            assert_eq!(gf_mul_scalar(a, 1), a);
            assert_eq!(gf_mul_scalar(a, 0), 0);
        }
        assert_eq!(gf_mul_scalar(0x57, 0x83), 0xc1);
        for c in 0usize..256 {
            for x in 0usize..256 {
                let via_nib = MUL_LO[c][x & 0x0f] ^ MUL_HI[c][x >> 4];
                assert_eq!(via_nib, gf_mul_scalar(c as u8, x as u8));
            }
        }
    }

    #[test]
    fn simd_encode_all_matches_scalar_across_all_backends() {
        let mut rng = TestRng::new(25601);
        let mut digest = [0u8; DIGEST_LEN];
        rng.fill_bytes(&mut digest);

        for symbols in [1usize, 2, 3, 4, 6, 8, 16, 32] {
            for domain in [
                1usize, 4, 15, 16, 17, 31, 32, 63, 64, 65, 100, 128, 255, 256,
            ] {
                let expected = encode_all_reference(&digest, symbols, domain);
                let result = check_dispatch(OwnedEncodeAll {
                    digest: &digest,
                    symbols,
                    domain,
                });
                assert_eq!(result, expected, "symbols={symbols}, domain={domain}");
            }
        }
    }

    #[test]
    fn simd_encode_party_matches_scalar_across_all_backends() {
        let mut rng = TestRng::new(25602);
        let mut digest = [0u8; DIGEST_LEN];
        rng.fill_bytes(&mut digest);

        for symbols in 1usize..=32 {
            for coord in [0u8, 1, 2, 15, 16, 45, 93, 127, 128, 254, 255] {
                let expected = encode_party_reference(&digest, symbols, coord);
                let result = check_dispatch(OwnedEncodeParty {
                    digest: &digest,
                    symbols,
                    coord,
                });
                assert_eq!(result, expected, "symbols={symbols}, coord={coord}");
            }
        }
    }
}
