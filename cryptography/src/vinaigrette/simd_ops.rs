//! `commonware-simd` accelerated `GF(256)` linear algebra and UOV verification kernels.
//!
//! Every hot inner loop executes through `commonware_simd::dispatch`, automatically selecting
//! AVX-512 (`X86V4C`), AVX2 (`X86V3`), Armv9 SVE2, NEON, or portable scalar backends with
//! zero `unsafe` code.

use crate::vinaigrette::field::{GF256_HI_TABLE, GF256_LO_TABLE, gf256_inv_ct};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_simd::{Operation, Simd, dispatch};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

/// Branch-free multiplication by `x` in `GF(256)` modulo `x^8 + x^4 + x^3 + x + 1`.
#[inline(always)]
const fn xtime(x: u8) -> u8 {
    let hi = (x >> 7).wrapping_neg();
    (x << 1) ^ (0x1b & hi)
}

/// Synthesizes 16-byte low/high nibble multiplication tables for `a` in registers without
/// secret-indexed memory accesses.
#[inline(always)]
const fn nibble_tables(a: u8) -> ([u8; 16], [u8; 16]) {
    let a1 = a;
    let a2 = xtime(a1);
    let a4 = xtime(a2);
    let a8 = xtime(a4);
    let a16 = xtime(a8);
    let a32 = xtime(a16);
    let a64 = xtime(a32);
    let a128 = xtime(a64);
    let lo = [
        0,
        a1,
        a2,
        a1 ^ a2,
        a4,
        a4 ^ a1,
        a4 ^ a2,
        a4 ^ a1 ^ a2,
        a8,
        a8 ^ a1,
        a8 ^ a2,
        a8 ^ a1 ^ a2,
        a8 ^ a4,
        a8 ^ a4 ^ a1,
        a8 ^ a4 ^ a2,
        a8 ^ a4 ^ a1 ^ a2,
    ];
    let hi = [
        0,
        a16,
        a32,
        a16 ^ a32,
        a64,
        a64 ^ a16,
        a64 ^ a32,
        a64 ^ a16 ^ a32,
        a128,
        a128 ^ a16,
        a128 ^ a32,
        a128 ^ a16 ^ a32,
        a128 ^ a64,
        a128 ^ a64 ^ a16,
        a128 ^ a64 ^ a32,
        a128 ^ a64 ^ a16 ^ a32,
    ];
    (lo, hi)
}

/// Slack bytes appended to UOV key buffers so full-width SIMD loads never read out of bounds
/// (max `Simd::U8_LANES` is 64).
pub const SIMD_SLACK_BYTES: usize = 64;

/// Three-way bytewise XOR `a ^ b ^ c` via `Simd::u64_xor3` (`VPTERNLOGQ 0x96` on AVX-512,
/// SVE2 `EOR3` on Armv9, two vector XORs on NEON / AVX2 / scalar).
#[inline(always)]
fn u8_xor3<S: Simd>(simd: S, a: S::U8, b: S::U8, c: S::U8) -> S::U8 {
    simd.u64_as_u8(simd.u64_xor3(simd.u8_as_u64(a), simd.u8_as_u64(b), simd.u8_as_u64(c)))
}

/// Fused `acc ^= scalar * v` over `GF(256)` using preloaded nibble lookup tables.
#[inline(always)]
fn gf256_madd_vec<S: Simd>(
    simd: S,
    acc: S::U8,
    v: S::U8,
    mask_0f: S::U8,
    lo_tab: S::U8Table,
    hi_tab: S::U8Table,
) -> S::U8 {
    let lo = simd.u8_and(v, mask_0f);
    let hi = simd.u8_shr::<4>(v);
    u8_xor3(
        simd,
        acc,
        simd.u8_table_lookup(lo_tab, lo),
        simd.u8_table_lookup(hi_tab, hi),
    )
}

struct XorBytesOp<'a> {
    dst: &'a mut [u8],
    src: &'a [u8],
}

impl<S: Simd> Operation<S> for XorBytesOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        let lanes = S::U8_LANES;
        let n = self.dst.len();
        let mut off = 0;
        while off + lanes <= n {
            let a = simd.u8_load(&self.dst[off..]);
            let b = simd.u8_load(&self.src[off..]);
            simd.u8_store(simd.u8_xor(a, b), &mut self.dst[off..]);
            off += lanes;
        }
        if off < n {
            let a = simd.u8_load_partial(&self.dst[off..]);
            let b = simd.u8_load_partial(&self.src[off..]);
            simd.u8_store_partial(simd.u8_xor(a, b), &mut self.dst[off..]);
        }
    }
}

/// SIMD XOR in place: `dst[i] ^= src[i]`.
pub fn xor_bytes_in_place(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    dispatch(XorBytesOp { dst, src });
}

struct Gf256VecMulAddOp<'a> {
    acc: &'a mut [u8],
    src: &'a [u8],
    scalar: u8,
}

impl<S: Simd> Operation<S> for Gf256VecMulAddOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        if self.scalar == 0 {
            return;
        }
        let n = self.acc.len();
        let lanes = S::U8_LANES;
        if self.scalar == 1 {
            let mut off = 0;
            while off + lanes <= n {
                let a = simd.u8_load(&self.acc[off..]);
                let b = simd.u8_load(&self.src[off..]);
                simd.u8_store(simd.u8_xor(a, b), &mut self.acc[off..]);
                off += lanes;
            }
            if off < n {
                let a = simd.u8_load_partial(&self.acc[off..]);
                let b = simd.u8_load_partial(&self.src[off..]);
                simd.u8_store_partial(simd.u8_xor(a, b), &mut self.acc[off..]);
            }
            return;
        }
        let mask_0f = simd.u8_splat(0x0f);
        let lo_tab = simd.u8_table_load(&GF256_LO_TABLE[self.scalar as usize]);
        let hi_tab = simd.u8_table_load(&GF256_HI_TABLE[self.scalar as usize]);
        let mut off = 0;
        while off + lanes <= n {
            let a = simd.u8_load(&self.acc[off..]);
            let v = simd.u8_load(&self.src[off..]);
            let r = gf256_madd_vec(simd, a, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store(r, &mut self.acc[off..]);
            off += lanes;
        }
        if off < n {
            let a = simd.u8_load_partial(&self.acc[off..]);
            let v = simd.u8_load_partial(&self.src[off..]);
            let r = gf256_madd_vec(simd, a, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store_partial(r, &mut self.acc[off..]);
        }
    }
}

/// SIMD `acc[i] ^= gf256_mul(scalar, src[i])`.
pub fn gf256_vec_mul_add(acc: &mut [u8], src: &[u8], scalar: u8) {
    debug_assert_eq!(acc.len(), src.len());
    if scalar == 0 {
        return;
    }
    dispatch(Gf256VecMulAddOp { acc, src, scalar });
}

struct Gf256VecScaleOp<'a> {
    dst: &'a mut [u8],
    scalar: u8,
}

impl<S: Simd> Operation<S> for Gf256VecScaleOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        if self.scalar == 1 {
            return;
        }
        if self.scalar == 0 {
            self.dst.fill(0);
            return;
        }
        let n = self.dst.len();
        let lanes = S::U8_LANES;
        let mask_0f = simd.u8_splat(0x0f);
        let lo_tab = simd.u8_table_load(&GF256_LO_TABLE[self.scalar as usize]);
        let hi_tab = simd.u8_table_load(&GF256_HI_TABLE[self.scalar as usize]);
        let zero = simd.u8_splat(0);
        let mut off = 0;
        while off + lanes <= n {
            let v = simd.u8_load(&self.dst[off..]);
            let r = gf256_madd_vec(simd, zero, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store(r, &mut self.dst[off..]);
            off += lanes;
        }
        if off < n {
            let v = simd.u8_load_partial(&self.dst[off..]);
            let r = gf256_madd_vec(simd, zero, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store_partial(r, &mut self.dst[off..]);
        }
    }
}

/// SIMD `dst[i] = gf256_mul(scalar, dst[i])`.
pub fn gf256_vec_scale_in_place(dst: &mut [u8], scalar: u8) {
    dispatch(Gf256VecScaleOp { dst, scalar });
}

struct Gf256MatmulOp<'a> {
    a: &'a [u8],
    a_rows: usize,
    a_cols: usize,
    b: &'a [u8],
    b_cols: usize,
    out: &'a mut [u8],
}

impl<S: Simd> Operation<S> for Gf256MatmulOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        let lanes = S::U8_LANES;
        let mask_0f = simd.u8_splat(0x0f);
        let zero = simd.u8_splat(0);

        // Register-pinned, branch-free, cache-timing-free column-strip matmul: synthesizes the
        // 16-byte nibble tables in registers (no secret branches, no secret-indexed cache tables).
        let mut col = 0usize;
        while col + 4 * lanes <= self.b_cols {
            for i in 0..self.a_rows {
                let a_row = &self.a[i * self.a_cols..(i + 1) * self.a_cols];
                let mut acc0 = zero;
                let mut acc1 = zero;
                let mut acc2 = zero;
                let mut acc3 = zero;
                for (k, &aik) in a_row.iter().enumerate() {
                    let (lo_arr, hi_arr) = nibble_tables(aik);
                    let lo_tab = simd.u8_table_load(&lo_arr);
                    let hi_tab = simd.u8_table_load(&hi_arr);
                    let b_off = k * self.b_cols + col;
                    let b0 = simd.u8_load(&self.b[b_off..]);
                    let b1 = simd.u8_load(&self.b[b_off + lanes..]);
                    let b2 = simd.u8_load(&self.b[b_off + 2 * lanes..]);
                    let b3 = simd.u8_load(&self.b[b_off + 3 * lanes..]);
                    acc0 = gf256_madd_vec(simd, acc0, b0, mask_0f, lo_tab, hi_tab);
                    acc1 = gf256_madd_vec(simd, acc1, b1, mask_0f, lo_tab, hi_tab);
                    acc2 = gf256_madd_vec(simd, acc2, b2, mask_0f, lo_tab, hi_tab);
                    acc3 = gf256_madd_vec(simd, acc3, b3, mask_0f, lo_tab, hi_tab);
                }
                let out_off = i * self.b_cols + col;
                simd.u8_store(acc0, &mut self.out[out_off..]);
                simd.u8_store(acc1, &mut self.out[out_off + lanes..]);
                simd.u8_store(acc2, &mut self.out[out_off + 2 * lanes..]);
                simd.u8_store(acc3, &mut self.out[out_off + 3 * lanes..]);
            }
            col += 4 * lanes;
        }
        while col + lanes <= self.b_cols {
            for i in 0..self.a_rows {
                let a_row = &self.a[i * self.a_cols..(i + 1) * self.a_cols];
                let mut acc = zero;
                for (k, &aik) in a_row.iter().enumerate() {
                    let (lo_arr, hi_arr) = nibble_tables(aik);
                    let lo_tab = simd.u8_table_load(&lo_arr);
                    let hi_tab = simd.u8_table_load(&hi_arr);
                    let b0 = simd.u8_load(&self.b[k * self.b_cols + col..]);
                    acc = gf256_madd_vec(simd, acc, b0, mask_0f, lo_tab, hi_tab);
                }
                simd.u8_store(acc, &mut self.out[i * self.b_cols + col..]);
            }
            col += lanes;
        }
        if col < self.b_cols {
            let tail = self.b_cols - col;
            for i in 0..self.a_rows {
                let a_row = &self.a[i * self.a_cols..(i + 1) * self.a_cols];
                let mut acc = zero;
                for (k, &aik) in a_row.iter().enumerate() {
                    let (lo_arr, hi_arr) = nibble_tables(aik);
                    let lo_tab = simd.u8_table_load(&lo_arr);
                    let hi_tab = simd.u8_table_load(&hi_arr);
                    let b_slice = &self.b[k * self.b_cols + col..k * self.b_cols + col + tail];
                    let b0 = simd.u8_load_partial(b_slice);
                    acc = gf256_madd_vec(simd, acc, b0, mask_0f, lo_tab, hi_tab);
                }
                let out_slice = &mut self.out[i * self.b_cols + col..i * self.b_cols + col + tail];
                simd.u8_store_partial(acc, out_slice);
            }
        }
    }
}

/// High-throughput register-pinned SIMD matrix multiplication over `GF(256)`:
/// `C (a_rows x b_cols) = A (a_rows x a_cols) * B (a_cols x b_cols)`.
pub fn gf256_matmul(a: &[u8], a_rows: usize, a_cols: usize, b: &[u8], b_cols: usize) -> Vec<u8> {
    debug_assert_eq!(a.len(), a_rows * a_cols);
    debug_assert_eq!(b.len(), a_cols * b_cols);
    let mut out = vec![0u8; a_rows * b_cols];
    if a_rows == 0 || a_cols == 0 || b_cols == 0 {
        return out;
    }
    dispatch(Gf256MatmulOp {
        a,
        a_rows,
        a_cols,
        b,
        b_cols,
        out: &mut out,
    });
    out
}

/// Same as [`gf256_matmul`], writing into a pre-allocated output slice (overwriting it).
pub fn gf256_matmul_into(
    a: &[u8],
    a_rows: usize,
    a_cols: usize,
    b: &[u8],
    b_cols: usize,
    out: &mut [u8],
) {
    debug_assert_eq!(a.len(), a_rows * a_cols);
    debug_assert_eq!(b.len(), a_cols * b_cols);
    debug_assert_eq!(out.len(), a_rows * b_cols);
    if a_rows == 0 || a_cols == 0 || b_cols == 0 {
        out.fill(0);
        return;
    }
    dispatch(Gf256MatmulOp {
        a,
        a_rows,
        a_cols,
        b,
        b_cols,
        out,
    });
}

/// SIMD linear combination of `rows` slices of length `row_len` weighted by `coeffs`:
/// `out[j] = sum_i coeffs[i] * rows[i][j]`.
pub fn gf256_linear_comb_slices(coeffs: &[u8], rows: &[&[u8]], row_len: usize) -> Vec<u8> {
    debug_assert_eq!(coeffs.len(), rows.len());
    let mut out = vec![0u8; row_len];
    if row_len == 0 || coeffs.is_empty() {
        return out;
    }
    struct LinearCombOp<'a> {
        coeffs: &'a [u8],
        rows: &'a [&'a [u8]],
        row_len: usize,
        out: &'a mut [u8],
    }
    impl<S: Simd> Operation<S> for LinearCombOp<'_> {
        type Output = ();
        #[inline(always)]
        fn portable(self, simd: S) {
            let lanes = S::U8_LANES;
            let mask_0f = simd.u8_splat(0x0f);
            let zero = simd.u8_splat(0);
            let mut off = 0usize;
            while off + 4 * lanes <= self.row_len {
                let (mut a0, mut a1, mut a2, mut a3) = (zero, zero, zero, zero);
                for (&c, row) in self.coeffs.iter().zip(self.rows.iter()) {
                    if c == 0 {
                        continue;
                    }
                    let v0 = simd.u8_load(&row[off..]);
                    let v1 = simd.u8_load(&row[off + lanes..]);
                    let v2 = simd.u8_load(&row[off + 2 * lanes..]);
                    let v3 = simd.u8_load(&row[off + 3 * lanes..]);
                    if c == 1 {
                        a0 = simd.u8_xor(a0, v0);
                        a1 = simd.u8_xor(a1, v1);
                        a2 = simd.u8_xor(a2, v2);
                        a3 = simd.u8_xor(a3, v3);
                    } else {
                        let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                        let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                        a0 = gf256_madd_vec(simd, a0, v0, mask_0f, lo, hi);
                        a1 = gf256_madd_vec(simd, a1, v1, mask_0f, lo, hi);
                        a2 = gf256_madd_vec(simd, a2, v2, mask_0f, lo, hi);
                        a3 = gf256_madd_vec(simd, a3, v3, mask_0f, lo, hi);
                    }
                }
                simd.u8_store(a0, &mut self.out[off..]);
                simd.u8_store(a1, &mut self.out[off + lanes..]);
                simd.u8_store(a2, &mut self.out[off + 2 * lanes..]);
                simd.u8_store(a3, &mut self.out[off + 3 * lanes..]);
                off += 4 * lanes;
            }
            while off + lanes <= self.row_len {
                let mut acc = zero;
                for (&c, row) in self.coeffs.iter().zip(self.rows.iter()) {
                    if c == 0 {
                        continue;
                    }
                    let v = simd.u8_load(&row[off..]);
                    if c == 1 {
                        acc = simd.u8_xor(acc, v);
                    } else {
                        let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                        let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                        acc = gf256_madd_vec(simd, acc, v, mask_0f, lo, hi);
                    }
                }
                simd.u8_store(acc, &mut self.out[off..]);
                off += lanes;
            }
            if off < self.row_len {
                let mut acc = zero;
                for (&c, row) in self.coeffs.iter().zip(self.rows.iter()) {
                    if c == 0 {
                        continue;
                    }
                    let v = simd.u8_load_partial(&row[off..self.row_len]);
                    if c == 1 {
                        acc = simd.u8_xor(acc, v);
                    } else {
                        let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                        let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                        acc = gf256_madd_vec(simd, acc, v, mask_0f, lo, hi);
                    }
                }
                simd.u8_store_partial(acc, &mut self.out[off..self.row_len]);
            }
        }
    }
    dispatch(LinearCombOp {
        coeffs,
        rows,
        row_len,
        out: &mut out,
    });
    out
}

struct Gf256VecScaleCtOp<'a> {
    dst: &'a mut [u8],
    scalar: u8,
}

impl<S: Simd> Operation<S> for Gf256VecScaleCtOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        let n = self.dst.len();
        let lanes = S::U8_LANES;
        let mask_0f = simd.u8_splat(0x0f);
        let zero = simd.u8_splat(0);
        let (lo_arr, hi_arr) = nibble_tables(self.scalar);
        let lo_tab = simd.u8_table_load(&lo_arr);
        let hi_tab = simd.u8_table_load(&hi_arr);
        let mut off = 0;
        while off + lanes <= n {
            let v = simd.u8_load(&self.dst[off..]);
            let r = gf256_madd_vec(simd, zero, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store(r, &mut self.dst[off..]);
            off += lanes;
        }
        if off < n {
            let v = simd.u8_load_partial(&self.dst[off..]);
            let r = gf256_madd_vec(simd, zero, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store_partial(r, &mut self.dst[off..]);
        }
    }
}

struct Gf256VecMulAddCtOp<'a> {
    acc: &'a mut [u8],
    src: &'a [u8],
    scalar: u8,
}

impl<S: Simd> Operation<S> for Gf256VecMulAddCtOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        let n = self.acc.len();
        let lanes = S::U8_LANES;
        let mask_0f = simd.u8_splat(0x0f);
        let (lo_arr, hi_arr) = nibble_tables(self.scalar);
        let lo_tab = simd.u8_table_load(&lo_arr);
        let hi_tab = simd.u8_table_load(&hi_arr);
        let mut off = 0;
        while off + lanes <= n {
            let a = simd.u8_load(&self.acc[off..]);
            let v = simd.u8_load(&self.src[off..]);
            let r = gf256_madd_vec(simd, a, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store(r, &mut self.acc[off..]);
            off += lanes;
        }
        if off < n {
            let a = simd.u8_load_partial(&self.acc[off..]);
            let v = simd.u8_load_partial(&self.src[off..]);
            let r = gf256_madd_vec(simd, a, v, mask_0f, lo_tab, hi_tab);
            simd.u8_store_partial(r, &mut self.acc[off..]);
        }
    }
}

/// Solves the `n x n` linear system `A * x = rhs` over `GF(256)` via constant-time vectorized
/// Gauss-Jordan elimination (branch-free pivot combination and register-synthesized nibble
/// tables, no secret-indexed cache lookups). Returns `Some(x)` if `A` is invertible, or
/// `None` if singular.
pub fn gf256_solve_square(a: &[u8], rhs: &[u8], n: usize) -> Option<Vec<u8>> {
    debug_assert_eq!(a.len(), n * n);
    debug_assert_eq!(rhs.len(), n);
    let stride = n + 1;
    let mut aug = vec![0u8; n * stride];
    for i in 0..n {
        aug[i * stride..i * stride + n].copy_from_slice(&a[i * n..(i + 1) * n]);
        aug[i * stride + n] = rhs[i];
    }
    let mut singular_acc = 0u8;
    let mut piv_row = vec![0u8; stride];
    for col in 0..n {
        // Branch-free pivot selection via elementary row additions: whenever aug[col][col] == 0,
        // XOR row into col until a non-zero pivot appears.
        for row in (col + 1)..n {
            let cur = aug[col * stride + col];
            let nz = (cur | cur.wrapping_neg()) >> 7;
            let is_zero_mask = (nz ^ 1).wrapping_neg();
            for k in col..stride {
                aug[col * stride + k] ^= aug[row * stride + k] & is_zero_mask;
            }
        }
        let piv_val = aug[col * stride + col];
        let piv_nz = (piv_val | piv_val.wrapping_neg()) >> 7;
        singular_acc |= piv_nz ^ 1;
        let inv = gf256_inv_ct(piv_val);
        dispatch(Gf256VecScaleCtOp {
            dst: &mut aug[col * stride + col..(col + 1) * stride],
            scalar: inv,
        });
        let rem = stride - col;
        piv_row[..rem].copy_from_slice(&aug[col * stride + col..(col + 1) * stride]);
        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = aug[row * stride + col];
            dispatch(Gf256VecMulAddCtOp {
                acc: &mut aug[row * stride + col..(row + 1) * stride],
                src: &piv_row[..rem],
                scalar: factor,
            });
        }
    }
    piv_row.zeroize();
    if singular_acc != 0 {
        aug.zeroize();
        return None;
    }
    let mut x = vec![0u8; n];
    for i in 0..n {
        x[i] = aug[i * stride + n];
    }
    aug.zeroize();
    Some(x)
}

/// Inverts an `n x n` matrix over `GF(256)` via vectorized Gauss-Jordan elimination.
/// Returns `Some(inv)` if invertible, or `None` if singular.
pub fn gf256_invert_square(a: &[u8], n: usize) -> Option<Vec<u8>> {
    debug_assert_eq!(a.len(), n * n);
    let stride = 2 * n;
    let mut aug = vec![0u8; n * stride];
    for i in 0..n {
        aug[i * stride..i * stride + n].copy_from_slice(&a[i * n..(i + 1) * n]);
        aug[i * stride + n + i] = 1;
    }
    for col in 0..n {
        let mut pivot = None;
        for row in col..n {
            if aug[row * stride + col] != 0 {
                pivot = Some(row);
                break;
            }
        }
        let piv = pivot?;
        if piv != col {
            for k in col..stride {
                aug.swap(col * stride + k, piv * stride + k);
            }
        }
        let inv = gf256_inv_ct(aug[col * stride + col]);
        gf256_vec_scale_in_place(&mut aug[col * stride + col..(col + 1) * stride], inv);
        let piv_row = aug[col * stride + col..(col + 1) * stride].to_vec();
        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = aug[row * stride + col];
            if factor != 0 {
                gf256_vec_mul_add(
                    &mut aug[row * stride + col..(row + 1) * stride],
                    &piv_row,
                    factor,
                );
            }
        }
    }
    let mut out = vec![0u8; n * n];
    for i in 0..n {
        out[i * n..(i + 1) * n].copy_from_slice(&aug[i * stride + n..(i + 1) * stride]);
    }
    Some(out)
}

/// Evaluates the UOV public quadratic map `P(s) = u^T P1 u + u^T P2 x + x^T P3 x` in `GF(256)^m`
/// for a batch of `batch` signatures streaming `P1, P2, P3` from memory once per tile.
///
/// `p1`, `p2`, `p3` must have at least [`SIMD_SLACK_BYTES`] trailing padding bytes.
/// Each `sigs[k]` has length `v + o`, and `out` has length `batch * m`.
#[allow(clippy::too_many_arguments)]
pub fn uov_quad_eval_batch(
    p1: &[u8],
    p2: &[u8],
    p3: &[u8],
    v: usize,
    o: usize,
    m: usize,
    sigs: &[&[u8]],
    out: &mut [u8],
) {
    let batch = sigs.len();
    debug_assert_eq!(out.len(), batch * m);
    if batch == 0 {
        return;
    }

    // Tile over 8 signatures at a time so all 8 accumulators stay hot in L1/registers
    // while streaming P1/P2/P3 once per tile.
    const TILE: usize = 8;

    struct EvalTileOp<'a> {
        p1: &'a [u8],
        p2: &'a [u8],
        p3: &'a [u8],
        v: usize,
        o: usize,
        m: usize,
        sigs: &'a [&'a [u8]],
        out: &'a mut [u8],
    }

    impl<S: Simd> Operation<S> for EvalTileOp<'_> {
        type Output = ();
        #[inline(always)]
        fn portable(self, simd: S) {
            let lanes = S::U8_LANES;
            let mask_0f = simd.u8_splat(0x0f);
            let zero = simd.u8_splat(0);
            let b_cnt = self.sigs.len();

            // Precompute bilinear products per signature:
            // Actually factoring out outer variable u[i] reduces scalar multiplications and
            // keeps inner loop as pure `acc ^= s_j * P[idx]`!
            let mut m_off = 0usize;
            while m_off < self.m {
                let tail = (self.m - m_off).min(lanes);
                let full = tail == lanes;
                let mut total = [zero; TILE];

                // P1 (upper triangular v x v) + P2 (v x o), factoring u[i] out of row i:
                let mut p1_idx = 0usize;
                for i in 0..self.v {
                    let mut row_acc = [zero; TILE];
                    for j in i..self.v {
                        let p_vec = if full {
                            simd.u8_load(&self.p1[p1_idx * self.m + m_off..])
                        } else {
                            simd.u8_load_partial(
                                &self.p1[p1_idx * self.m + m_off..p1_idx * self.m + m_off + tail],
                            )
                        };
                        for k in 0..b_cnt {
                            let c = self.sigs[k][j];
                            if c != 0 {
                                if c == 1 {
                                    row_acc[k] = simd.u8_xor(row_acc[k], p_vec);
                                } else {
                                    let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                                    let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                                    row_acc[k] =
                                        gf256_madd_vec(simd, row_acc[k], p_vec, mask_0f, lo, hi);
                                }
                            }
                        }
                        p1_idx += 1;
                    }
                    let p2_row_base = i * self.o;
                    for j in 0..self.o {
                        let idx = p2_row_base + j;
                        let p_vec = if full {
                            simd.u8_load(&self.p2[idx * self.m + m_off..])
                        } else {
                            simd.u8_load_partial(
                                &self.p2[idx * self.m + m_off..idx * self.m + m_off + tail],
                            )
                        };
                        for k in 0..b_cnt {
                            let c = self.sigs[k][self.v + j];
                            if c != 0 {
                                if c == 1 {
                                    row_acc[k] = simd.u8_xor(row_acc[k], p_vec);
                                } else {
                                    let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                                    let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                                    row_acc[k] =
                                        gf256_madd_vec(simd, row_acc[k], p_vec, mask_0f, lo, hi);
                                }
                            }
                        }
                    }
                    for k in 0..b_cnt {
                        let c = self.sigs[k][i];
                        if c != 0 {
                            if c == 1 {
                                total[k] = simd.u8_xor(total[k], row_acc[k]);
                            } else {
                                let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                                let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                                total[k] =
                                    gf256_madd_vec(simd, total[k], row_acc[k], mask_0f, lo, hi);
                            }
                        }
                    }
                }

                // P3 (upper triangular o x o), factoring x[a] out of row a:
                let mut p3_idx = 0usize;
                for a in 0..self.o {
                    let mut row_acc = [zero; TILE];
                    for b in a..self.o {
                        let p_vec = if full {
                            simd.u8_load(&self.p3[p3_idx * self.m + m_off..])
                        } else {
                            simd.u8_load_partial(
                                &self.p3[p3_idx * self.m + m_off..p3_idx * self.m + m_off + tail],
                            )
                        };
                        for k in 0..b_cnt {
                            let c = self.sigs[k][self.v + b];
                            if c != 0 {
                                if c == 1 {
                                    row_acc[k] = simd.u8_xor(row_acc[k], p_vec);
                                } else {
                                    let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                                    let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                                    row_acc[k] =
                                        gf256_madd_vec(simd, row_acc[k], p_vec, mask_0f, lo, hi);
                                }
                            }
                        }
                        p3_idx += 1;
                    }
                    for k in 0..b_cnt {
                        let c = self.sigs[k][self.v + a];
                        if c != 0 {
                            if c == 1 {
                                total[k] = simd.u8_xor(total[k], row_acc[k]);
                            } else {
                                let lo = simd.u8_table_load(&GF256_LO_TABLE[c as usize]);
                                let hi = simd.u8_table_load(&GF256_HI_TABLE[c as usize]);
                                total[k] =
                                    gf256_madd_vec(simd, total[k], row_acc[k], mask_0f, lo, hi);
                            }
                        }
                    }
                }

                for k in 0..b_cnt {
                    if full {
                        simd.u8_store(total[k], &mut self.out[k * self.m + m_off..]);
                    } else {
                        simd.u8_store_partial(
                            total[k],
                            &mut self.out[k * self.m + m_off..k * self.m + m_off + tail],
                        );
                    }
                }
                m_off += lanes;
            }
        }
    }

    let mut start = 0usize;
    while start < batch {
        let end = (start + TILE).min(batch);
        dispatch(EvalTileOp {
            p1,
            p2,
            p3,
            v,
            o,
            m,
            sigs: &sigs[start..end],
            out: &mut out[start * m..end * m],
        });
        start = end;
    }
}

/// Evaluates `y = v^T P1 v` (length `m`) for a single vinegar vector `v` of length `v_len`.
pub fn uov_vinegar_quad_eval(p1: &[u8], v_len: usize, m: usize, v: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; m];
    struct VinegarOp<'a> {
        p1: &'a [u8],
        v_len: usize,
        m: usize,
        v: &'a [u8],
        out: &'a mut [u8],
    }
    impl<S: Simd> Operation<S> for VinegarOp<'_> {
        type Output = ();
        #[inline(always)]
        fn portable(self, simd: S) {
            let lanes = S::U8_LANES;
            let mask_0f = simd.u8_splat(0x0f);
            let zero = simd.u8_splat(0);
            let mut m_off = 0usize;
            while m_off < self.m {
                let tail = (self.m - m_off).min(lanes);
                let full = tail == lanes;
                let mut total = zero;
                let mut idx = 0usize;
                for i in 0..self.v_len {
                    let vi = self.v[i];
                    let mut row_acc = zero;
                    for j in i..self.v_len {
                        let vj = self.v[j];
                        let p_vec = if full {
                            simd.u8_load(&self.p1[idx * self.m + m_off..])
                        } else {
                            simd.u8_load_partial(
                                &self.p1[idx * self.m + m_off..idx * self.m + m_off + tail],
                            )
                        };
                        let (lo_arr, hi_arr) = nibble_tables(vj);
                        let lo = simd.u8_table_load(&lo_arr);
                        let hi = simd.u8_table_load(&hi_arr);
                        row_acc = gf256_madd_vec(simd, row_acc, p_vec, mask_0f, lo, hi);
                        idx += 1;
                    }
                    let (lo_arr, hi_arr) = nibble_tables(vi);
                    let lo = simd.u8_table_load(&lo_arr);
                    let hi = simd.u8_table_load(&hi_arr);
                    total = gf256_madd_vec(simd, total, row_acc, mask_0f, lo, hi);
                }
                if full {
                    simd.u8_store(total, &mut self.out[m_off..]);
                } else {
                    simd.u8_store_partial(total, &mut self.out[m_off..m_off + tail]);
                }
                m_off += lanes;
            }
        }
    }
    dispatch(VinegarOp {
        p1,
        v_len,
        m,
        v,
        out: &mut out,
    });
    out
}

/// Evaluates `out (k x m) = vec_a (1 x v) * mat (v x (k * m))` where `mat` is stored as
/// `v` rows of `k * m` bytes (e.g., `v^T * L` -> `O x M` transposed to `M x O`).
/// Returns `A` in row-major `M x O` layout directly for Gaussian elimination.
pub fn uov_vinegar_times_l(v: &[u8], l_mat: &[u8], v_len: usize, o: usize, m: usize) -> Vec<u8> {
    // v^T * L gives a flat vector of length o * m (grouped by oil index k in 0..o, eq e in 0..m).
    let flat = gf256_matmul(v, 1, v_len, l_mat, o * m);
    let mut a_mxo = vec![0u8; m * o];
    for col in 0..o {
        let src = &flat[col * m..(col + 1) * m];
        for row in 0..m {
            a_mxo[row * o + col] = src[row];
        }
    }
    a_mxo
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vinaigrette::field::gf256_mul_ct;
    use commonware_utils::test_rng;
    use rand::RngExt;

    #[test]
    fn gf256_matmul_matches_scalar_and_all_simd_profiles() {
        let mut rng = test_rng();
        for (r, k, c) in [
            (1, 1, 1),
            (5, 7, 19),
            (16, 45, 45),
            (32, 74, 119),
            (12, 121, 193),
        ] {
            let a: Vec<u8> = (0..r * k).map(|_| rng.random()).collect();
            let b: Vec<u8> = (0..k * c).map(|_| rng.random()).collect();
            let got = gf256_matmul(&a, r, k, &b, c);
            let mut expected = vec![0u8; r * c];
            for i in 0..r {
                for j in 0..c {
                    let mut acc = 0u8;
                    for l in 0..k {
                        acc ^= gf256_mul_ct(a[i * k + l], b[l * c + j]);
                    }
                    expected[i * c + j] = acc;
                }
            }
            assert_eq!(got, expected);
        }

        // Verify cross-profile SIMD consistency.
        struct CheckMatmul<'a> {
            a: &'a [u8],
            b: &'a [u8],
        }
        impl<S: Simd> Operation<S> for CheckMatmul<'_> {
            type Output = Vec<u8>;
            fn portable(self, simd: S) -> Vec<u8> {
                let mut out = vec![0u8; 5 * 73];
                Gf256MatmulOp {
                    a: self.a,
                    a_rows: 5,
                    a_cols: 11,
                    b: self.b,
                    b_cols: 73,
                    out: &mut out,
                }
                .portable(simd);
                out
            }
        }
        let a: Vec<u8> = (0..5 * 11).map(|_| rng.random()).collect();
        let b: Vec<u8> = (0..11 * 73).map(|_| rng.random()).collect();
        commonware_simd::check_consistent(|| CheckMatmul { a: &a, b: &b });
    }

    #[test]
    fn gf256_invert_and_solve_square_exact() {
        let mut rng = test_rng();
        let n = 45usize;
        loop {
            let a: Vec<u8> = (0..n * n).map(|_| rng.random()).collect();
            let rhs: Vec<u8> = (0..n).map(|_| rng.random()).collect();
            if let Some(inv) = gf256_invert_square(&a, n) {
                let prod = gf256_matmul(&a, n, n, &inv, n);
                for i in 0..n {
                    for j in 0..n {
                        assert_eq!(prod[i * n + j], if i == j { 1 } else { 0 });
                    }
                }
                let x = gf256_solve_square(&a, &rhs, n).expect("invertible");
                let check = gf256_matmul(&a, n, n, &x, 1);
                assert_eq!(check, rhs);
                break;
            }
        }
    }
}
