//! `commonware-simd` accelerated `GF(16)` and `GF(2^128)` linear algebra kernels.
//!
//! Every hot inner loop in MAYO and Vinaigrette executes through `commonware_simd::dispatch`,
//! automatically selecting AVX-512 (`X86V4C`), AVX2 (`X86V3`), Armv9 SVE2, NEON, or portable
//! scalar backends with zero `unsafe` code in this crate.

use crate::vinaigrette::field::{GF16_HI_TABLE, GF16_LO_TABLE, Gf128, gf16_inv_ct, gf16_mul_ct};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_simd::{ArmV9, Operation, Simd, X86V4C, dispatch};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Slack bytes appended to packed MAYO key buffers so full-width SIMD loads
/// never read out of bounds (max `Simd::U8_LANES` is 64).
pub const SIMD_SLACK_BYTES: usize = 64;

/// Build an inverted bit-plane mask: `0x00` when bit `bit` of `nibble` is 1, `0xff` when 0.
///
/// Pairing this with [`XorAndNot`] gives a single-instruction fused accumulate on both
/// AVX-512 (`VPTERNLOGQ 0xB4`) and Armv9 SVE2 (`BCAX`), and `VBIC`+`VEOR` / `VPANDN`+`VPXOR`
/// on NEON and AVX2.
#[inline(always)]
const fn inv_bit_mask(nibble: u8, bit: u32) -> u8 {
    0u8.wrapping_sub(((nibble >> bit) & 1) ^ 1)
}

/// `acc ^= b & !inv_mask` using:
/// - `VPTERNLOGQ 0xB4` (1 instruction) on x86-64 AVX-512 (`X86V4C`),
/// - `BCAX` (1 instruction) on Armv9 SVE2 (`ArmV9`),
/// - `u64_andnot` + `u64_xor` (`VBIC`+`VEOR` on ARM NEON, `VPANDN`+`VPXOR` on AVX2).
struct XorAndNot<S: Simd> {
    acc: S::U8,
    b: S::U8,
    inv_mask: S::U8,
}

impl<S: Simd> Operation<S> for XorAndNot<S> {
    type Output = S::U8;

    #[inline(always)]
    fn portable(self, simd: S) -> S::U8 {
        let masked = simd.u64_andnot(simd.u8_as_u64(self.b), simd.u8_as_u64(self.inv_mask));
        simd.u64_as_u8(simd.u64_xor(simd.u8_as_u64(self.acc), masked))
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> S::U8
    where
        S: X86V4C,
    {
        // Truth table for a ^ (b & !c), indexed by (a << 2) | (b << 1) | c:
        // (111->1, 110->0, 101->1, 100->1, 011->0, 010->1, 001->0, 000->0) = 0b1011_0100 = 0xB4
        let r = simd.u64_ternary::<0xB4>(
            simd.u8_as_u64(self.acc),
            simd.u8_as_u64(self.b),
            simd.u8_as_u64(self.inv_mask),
        );
        simd.u64_as_u8(r)
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> S::U8
    where
        S: ArmV9,
    {
        let r = simd.u64_bcax(
            simd.u8_as_u64(self.acc),
            simd.u8_as_u64(self.b),
            simd.u8_as_u64(self.inv_mask),
        );
        simd.u64_as_u8(r)
    }
}

/// Three-way bytewise XOR `a ^ b ^ c` via `Simd::u64_xor3` (`VPTERNLOGQ 0x96` on AVX-512,
/// SVE2 `EOR3` on Armv9, and two native vector XORs on NEON / AVX2 / scalar).
#[inline(always)]
fn u8_xor3<S: Simd>(simd: S, a: S::U8, b: S::U8, c: S::U8) -> S::U8 {
    simd.u64_as_u8(simd.u64_xor3(simd.u8_as_u64(a), simd.u8_as_u64(b), simd.u8_as_u64(c)))
}

/// Multiply every packed `GF(16)` nibble in `v` by a public constant whose low/high tables
/// are preloaded in `lo_tab` and `hi_tab`.
#[inline(always)]
fn simd_gf16_mul_const<S: Simd>(
    simd: S,
    v: S::U8,
    mask_0f: S::U8,
    lo_tab: S::U8Table,
    hi_tab: S::U8Table,
) -> S::U8 {
    let lo = simd.u8_and(v, mask_0f);
    let hi = simd.u8_shr::<4>(v);
    simd.u8_xor(
        simd.u8_table_lookup(lo_tab, lo),
        simd.u8_table_lookup(hi_tab, hi),
    )
}

/// Preloaded tables for multiplying packed `GF(16)` vectors by `x`, `x^2`, `x^3`.
#[derive(Clone, Copy)]
struct BitPlaneTables<S: Simd> {
    mask_0f: S::U8,
    x1_lo: S::U8Table,
    x1_hi: S::U8Table,
    x2_lo: S::U8Table,
    x2_hi: S::U8Table,
    x3_lo: S::U8Table,
    x3_hi: S::U8Table,
}

impl<S: Simd> BitPlaneTables<S> {
    #[inline(always)]
    fn new(simd: S) -> Self {
        Self {
            mask_0f: simd.u8_splat(0x0f),
            x1_lo: simd.u8_table_load(&GF16_LO_TABLE[2]),
            x1_hi: simd.u8_table_load(&GF16_HI_TABLE[2]),
            x2_lo: simd.u8_table_load(&GF16_LO_TABLE[4]),
            x2_hi: simd.u8_table_load(&GF16_HI_TABLE[4]),
            x3_lo: simd.u8_table_load(&GF16_LO_TABLE[8]),
            x3_hi: simd.u8_table_load(&GF16_HI_TABLE[8]),
        }
    }

    /// Combine 4 bit-plane accumulators `acc0 + x*acc1 + x^2*acc2 + x^3*acc3`.
    #[inline(always)]
    fn combine(self, simd: S, a0: S::U8, a1: S::U8, a2: S::U8, a3: S::U8) -> S::U8 {
        let p1 = simd_gf16_mul_const(simd, a1, self.mask_0f, self.x1_lo, self.x1_hi);
        let p2 = simd_gf16_mul_const(simd, a2, self.mask_0f, self.x2_lo, self.x2_hi);
        let p3 = simd_gf16_mul_const(simd, a3, self.mask_0f, self.x3_lo, self.x3_hi);
        let t = u8_xor3(simd, a0, p1, p2);
        simd.u8_xor(t, p3)
    }

    /// Build all 16 scalar multiples `c * p` for `c in 0..16` in 3 `mul_x` + 14 XORs.
    #[inline(always)]
    fn build_16_multiples(self, simd: S, p: S::U8) -> [S::U8; 16] {
        let z = simd.u8_splat(0);
        let p1 = p;
        let p2 = simd_gf16_mul_const(simd, p1, self.mask_0f, self.x1_lo, self.x1_hi);
        let p3 = simd.u8_xor(p2, p1);
        let p4 = simd_gf16_mul_const(simd, p1, self.mask_0f, self.x2_lo, self.x2_hi);
        let p5 = simd.u8_xor(p4, p1);
        let p6 = simd.u8_xor(p4, p2);
        let p7 = simd.u8_xor(p4, p3);
        let p8 = simd_gf16_mul_const(simd, p1, self.mask_0f, self.x3_lo, self.x3_hi);
        let p9 = simd.u8_xor(p8, p1);
        let p10 = simd.u8_xor(p8, p2);
        let p11 = simd.u8_xor(p8, p3);
        let p12 = simd.u8_xor(p8, p4);
        let p13 = simd.u8_xor(p8, p5);
        let p14 = simd.u8_xor(p8, p6);
        let p15 = simd.u8_xor(p8, p7);
        [
            z, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15,
        ]
    }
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

/// SIMD XOR in place: `dst[i] ^= src[i]` for `i in 0..dst.len()`.
pub fn xor_bytes_in_place(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    dispatch(XorBytesOp { dst, src });
}

struct Gf16VecMulAddOp<'a> {
    acc: &'a mut [u8],
    src: &'a [u8],
    scalar: u8,
}

impl<S: Simd> Operation<S> for Gf16VecMulAddOp<'_> {
    type Output = ();
    #[inline(always)]
    fn portable(self, simd: S) {
        let tabs = BitPlaneTables::new(simd);
        let s = self.scalar & 0x0f;
        let m0 = simd.u8_splat(0u8.wrapping_sub(s & 1));
        let m1 = simd.u8_splat(0u8.wrapping_sub((s >> 1) & 1));
        let m2 = simd.u8_splat(0u8.wrapping_sub((s >> 2) & 1));
        let m3 = simd.u8_splat(0u8.wrapping_sub((s >> 3) & 1));
        let lanes = S::U8_LANES;
        let n = self.acc.len();
        let mut off = 0;
        while off + lanes <= n {
            let v = simd.u8_load(&self.src[off..]);
            let prod = tabs.combine(
                simd,
                simd.u8_and(v, m0),
                simd.u8_and(v, m1),
                simd.u8_and(v, m2),
                simd.u8_and(v, m3),
            );
            let cur = simd.u8_load(&self.acc[off..]);
            simd.u8_store(simd.u8_xor(cur, prod), &mut self.acc[off..]);
            off += lanes;
        }
        if off < n {
            let v = simd.u8_load_partial(&self.src[off..]);
            let prod = tabs.combine(
                simd,
                simd.u8_and(v, m0),
                simd.u8_and(v, m1),
                simd.u8_and(v, m2),
                simd.u8_and(v, m3),
            );
            let cur = simd.u8_load_partial(&self.acc[off..]);
            simd.u8_store_partial(simd.u8_xor(cur, prod), &mut self.acc[off..]);
        }
    }
}

/// Constant-time SIMD `acc[i] ^= scalar * src[i]` over packed `GF(16)` nibbles.
///
/// Uses 4-bit-plane masking so memory access patterns never depend on `scalar`.
pub fn gf16_vec_mul_add_ct(acc: &mut [u8], src: &[u8], scalar: u8) {
    debug_assert_eq!(acc.len(), src.len());
    dispatch(Gf16VecMulAddOp { acc, src, scalar });
}

/// Constant-time SIMD `GF(16)` matrix multiplication: `C ^= A * B` (or overwrites if `C` is zeroed).
///
/// - `a_unpacked`: `a_rows x a_cols` row-major unpacked nibbles (`0..16`).
/// - `b_packed`: `a_cols x b_row_bytes` row-major packed `GF(16)` bytes (2 nibbles/byte).
/// - `c_packed`: `a_rows x b_row_bytes` row-major packed `GF(16)` bytes (XOR-accumulated into).
///
/// Because `GF(16)` scalar multiplication of `GF(2^128)` MACs is identical to packed
/// nibble-wise `GF(16)` multiplication across 16 bytes per entry, this same kernel accelerates
/// both base `GF(16)` matrices and SPDZ MAC matrices (`b_row_bytes = 16 * b_cols`).
struct Gf16MatmulPackedOp<'a> {
    a: &'a [u8],
    a_rows: usize,
    a_cols: usize,
    b: &'a [u8],
    b_row_bytes: usize,
    c: &'a mut [u8],
}

impl<S: Simd> Operation<S> for Gf16MatmulPackedOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let tabs = BitPlaneTables::new(simd);
        let lanes = S::U8_LANES;
        let zero = simd.u8_splat(0);

        // Tile over column strips of width `lanes` (up to 64 bytes = 128 GF(16) elements).
        let mut col_off = 0;
        while col_off < self.b_row_bytes {
            let chunk = (self.b_row_bytes - col_off).min(lanes);
            let full = chunk == lanes;

            // Process 2 rows of A per pass so each load of B is reused across 2 rows.
            let mut i = 0;
            while i + 1 < self.a_rows {
                let a_row0 = &self.a[i * self.a_cols..(i + 1) * self.a_cols];
                let a_row1 = &self.a[(i + 1) * self.a_cols..(i + 2) * self.a_cols];
                let (mut p0, mut p1, mut p2, mut p3) = (zero, zero, zero, zero);
                let (mut q0, mut q1, mut q2, mut q3) = (zero, zero, zero, zero);

                for k in 0..self.a_cols {
                    let b_slice = &self.b[k * self.b_row_bytes + col_off..];
                    let bv = if full {
                        simd.u8_load(b_slice)
                    } else {
                        simd.u8_load_partial(&b_slice[..chunk])
                    };

                    let av0 = a_row0[k] & 0x0f;
                    p0 = simd.execute(XorAndNot {
                        acc: p0,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av0, 0)),
                    });
                    p1 = simd.execute(XorAndNot {
                        acc: p1,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av0, 1)),
                    });
                    p2 = simd.execute(XorAndNot {
                        acc: p2,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av0, 2)),
                    });
                    p3 = simd.execute(XorAndNot {
                        acc: p3,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av0, 3)),
                    });

                    let av1 = a_row1[k] & 0x0f;
                    q0 = simd.execute(XorAndNot {
                        acc: q0,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av1, 0)),
                    });
                    q1 = simd.execute(XorAndNot {
                        acc: q1,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av1, 1)),
                    });
                    q2 = simd.execute(XorAndNot {
                        acc: q2,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av1, 2)),
                    });
                    q3 = simd.execute(XorAndNot {
                        acc: q3,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av1, 3)),
                    });
                }

                let res0 = tabs.combine(simd, p0, p1, p2, p3);
                let res1 = tabs.combine(simd, q0, q1, q2, q3);

                let c0_off = i * self.b_row_bytes + col_off;
                let c1_off = (i + 1) * self.b_row_bytes + col_off;
                if full {
                    let cur0 = simd.u8_load(&self.c[c0_off..]);
                    simd.u8_store(simd.u8_xor(cur0, res0), &mut self.c[c0_off..]);
                    let cur1 = simd.u8_load(&self.c[c1_off..]);
                    simd.u8_store(simd.u8_xor(cur1, res1), &mut self.c[c1_off..]);
                } else {
                    let cur0 = simd.u8_load_partial(&self.c[c0_off..c0_off + chunk]);
                    simd.u8_store_partial(
                        simd.u8_xor(cur0, res0),
                        &mut self.c[c0_off..c0_off + chunk],
                    );
                    let cur1 = simd.u8_load_partial(&self.c[c1_off..c1_off + chunk]);
                    simd.u8_store_partial(
                        simd.u8_xor(cur1, res1),
                        &mut self.c[c1_off..c1_off + chunk],
                    );
                }
                i += 2;
            }

            // Remainder odd row of A
            if i < self.a_rows {
                let a_row = &self.a[i * self.a_cols..(i + 1) * self.a_cols];
                let (mut p0, mut p1, mut p2, mut p3) = (zero, zero, zero, zero);
                for k in 0..self.a_cols {
                    let b_slice = &self.b[k * self.b_row_bytes + col_off..];
                    let bv = if full {
                        simd.u8_load(b_slice)
                    } else {
                        simd.u8_load_partial(&b_slice[..chunk])
                    };
                    let av = a_row[k] & 0x0f;
                    p0 = simd.execute(XorAndNot {
                        acc: p0,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av, 0)),
                    });
                    p1 = simd.execute(XorAndNot {
                        acc: p1,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av, 1)),
                    });
                    p2 = simd.execute(XorAndNot {
                        acc: p2,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av, 2)),
                    });
                    p3 = simd.execute(XorAndNot {
                        acc: p3,
                        b: bv,
                        inv_mask: simd.u8_splat(inv_bit_mask(av, 3)),
                    });
                }
                let res = tabs.combine(simd, p0, p1, p2, p3);
                let c_off = i * self.b_row_bytes + col_off;
                if full {
                    let cur = simd.u8_load(&self.c[c_off..]);
                    simd.u8_store(simd.u8_xor(cur, res), &mut self.c[c_off..]);
                } else {
                    let cur = simd.u8_load_partial(&self.c[c_off..c_off + chunk]);
                    simd.u8_store_partial(simd.u8_xor(cur, res), &mut self.c[c_off..c_off + chunk]);
                }
            }

            col_off += lanes;
        }
    }
}

pub fn gf16_matmul_packed_ct(
    a_unpacked: &[u8],
    a_rows: usize,
    a_cols: usize,
    b_packed: &[u8],
    b_row_bytes: usize,
    c_packed: &mut [u8],
) {
    debug_assert_eq!(a_unpacked.len(), a_rows * a_cols);
    debug_assert_eq!(b_packed.len(), a_cols * b_row_bytes);
    debug_assert_eq!(c_packed.len(), a_rows * b_row_bytes);
    if a_rows == 0 || a_cols == 0 || b_row_bytes == 0 {
        return;
    }

    dispatch(Gf16MatmulPackedOp {
        a: a_unpacked,
        a_rows,
        a_cols,
        b: b_packed,
        b_row_bytes,
        c: c_packed,
    });
}

/// Evaluate `SPS[b][r, c] = s^{(b)}_r^T * P * s^{(b)}_c` for a tile of `batch` signatures
/// under the SAME expanded public key `(p1, p2, p3)` in one cache-friendly SIMD pass.
///
/// - `p1`: `v*(v+1)/2 * m_bytes + SIMD_SLACK_BYTES` bytes (upper triangular `P1`)
/// - `p2`: `v*o * m_bytes + SIMD_SLACK_BYTES` bytes (`P2`)
/// - `p3`: `o*(o+1)/2 * m_bytes + SIMD_SLACK_BYTES` bytes (upper triangular `P3`)
/// - `s_batch`: `batch` signatures, each `k * n` unpacked nibbles (`s[b * k * n + r * n + j]`)
/// - `sps_out`: `batch * k * k * m_bytes` zeroed output buffer
///
/// Key optimization: each entry `P[i, j]` is loaded ONCE, expanded into all 16 scalar
/// multiples `p_mul[0..16]` in SIMD registers, and XOR-accumulated across all `batch * k`
/// signature vectors using a single SIMD XOR per non-zero public nibble.
#[allow(clippy::too_many_arguments)]
pub fn eval_sps_batched(
    p1: &[u8],
    p2: &[u8],
    p3: &[u8],
    v: usize,
    o: usize,
    k: usize,
    m_bytes: usize,
    s_batch: &[u8],
    batch: usize,
    sps_out: &mut [u8],
) {
    let n = v + o;
    let total_cols = batch * k;
    debug_assert_eq!(s_batch.len(), total_cols * n);
    debug_assert_eq!(sps_out.len(), batch * k * k * m_bytes);
    if batch == 0 {
        return;
    }

    // Transpose S to row-major `n x total_cols` so inner loop over `col in 0..total_cols`
    // reads contiguous bytes.
    let mut s_t = vec![0u8; n * total_cols];
    for col in 0..total_cols {
        let src = &s_batch[col * n..(col + 1) * n];
        for j in 0..n {
            s_t[j * total_cols + col] = src[j] & 0x0f;
        }
    }

    dispatch(EvalSpsBatchedOp {
        p1,
        p2,
        p3,
        v,
        o,
        n,
        k,
        m_bytes,
        s_t: &s_t,
        batch,
        total_cols,
        sps_out,
    });
}

struct EvalSpsBatchedOp<'a> {
    p1: &'a [u8],
    p2: &'a [u8],
    p3: &'a [u8],
    v: usize,
    o: usize,
    n: usize,
    k: usize,
    m_bytes: usize,
    s_t: &'a [u8],
    batch: usize,
    total_cols: usize,
    sps_out: &'a mut [u8],
}

impl<S: Simd> Operation<S> for EvalSpsBatchedOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let tabs = BitPlaneTables::new(simd);
        let lanes = S::U8_LANES;
        let zero = simd.u8_splat(0);
        let total_cols = self.total_cols;
        let m_bytes = self.m_bytes;

        // Process m_bytes in strips of `lanes` bytes (1 strip for MAYO-1/2/3 on AVX-512!).
        let mut m_off = 0;
        while m_off < m_bytes {
            let chunk = (m_bytes - m_off).min(lanes);
            let full = chunk == lanes;

            // PS accumulator for one row `i` across all `total_cols` vectors,
            // plus SPS accumulators for all `batch * k * k` outputs in this strip.
            let mut ps_row = vec![zero; total_cols];
            let mut sps_acc = vec![zero; self.batch * self.k * self.k];

            let mut p1_idx = 0usize;
            let mut p2_idx = 0usize;
            let mut p3_idx = 0usize;

            // Helper closure-style macro to accumulate one P entry across all `total_cols`.
            macro_rules! accum_p_entry {
                ($p_buf:expr, $entry_idx:expr, $j:expr) => {{
                    let byte_off = $entry_idx * m_bytes + m_off;
                    let p_vec = if full {
                        simd.u8_load(&$p_buf[byte_off..])
                    } else {
                        simd.u8_load_partial(&$p_buf[byte_off..byte_off + chunk])
                    };
                    let pm = tabs.build_16_multiples(simd, p_vec);
                    let s_row = &self.s_t[$j * total_cols..($j + 1) * total_cols];
                    for col in 0..total_cols {
                        let sv = s_row[col] as usize;
                        if sv != 0 {
                            ps_row[col] = simd.u8_xor(ps_row[col], pm[sv]);
                        }
                    }
                }};
            }

            // Helper macro to contract completed `ps_row` into `sps_acc`:
            // For each signature `b` and each `r, c in 0..k`:
            //   SPS[b][r, c] ^= s[b][r, i] * ps_row[b * k + c]
            macro_rules! contract_row {
                ($i:expr) => {{
                    let s_row_i = &self.s_t[$i * total_cols..($i + 1) * total_cols];
                    for b in 0..self.batch {
                        let col_base = b * self.k;
                        let sps_base = b * self.k * self.k;
                        for c in 0..self.k {
                            let ps_val = ps_row[col_base + c];
                            let ps_mul = tabs.build_16_multiples(simd, ps_val);
                            for r in 0..self.k {
                                let sv = s_row_i[col_base + r] as usize;
                                if sv != 0 {
                                    let dst_idx = sps_base + r * self.k + c;
                                    sps_acc[dst_idx] = simd.u8_xor(sps_acc[dst_idx], ps_mul[sv]);
                                }
                            }
                        }
                    }
                }};
            }

            // Rows 0..v: P1 (upper triangle j in i..v) and P2 (j in v..n)
            for i in 0..self.v {
                ps_row.fill(zero);
                for j in i..self.v {
                    accum_p_entry!(self.p1, p1_idx, j);
                    p1_idx += 1;
                }
                for j in self.v..self.n {
                    accum_p_entry!(self.p2, p2_idx, j);
                    p2_idx += 1;
                }
                contract_row!(i);
            }

            // Rows v..n: P3 (upper triangle j in i..n)
            for i in 0..self.o {
                ps_row.fill(zero);
                for j in i..self.o {
                    accum_p_entry!(self.p3, p3_idx, self.v + j);
                    p3_idx += 1;
                }
                contract_row!(self.v + i);
            }

            // Store this m-strip back to `sps_out`.
            for (idx, &val) in sps_acc.iter().enumerate() {
                let dst_off = idx * m_bytes + m_off;
                if full {
                    simd.u8_store(val, &mut self.sps_out[dst_off..]);
                } else {
                    simd.u8_store_partial(val, &mut self.sps_out[dst_off..dst_off + chunk]);
                }
            }

            m_off += lanes;
        }
    }
}

/// Evaluate `P1 * O` (constant-time) or `(P1 + P1^T) * O + P2` (constant-time) using SIMD.
///
/// Computes for every row `i in 0..v` and column `c in 0..o`:
/// - if `symmetric == false`: `out[i * o + c] ^= sum_{j >= i} P1[i, j] * O[j, c]`
/// - if `symmetric == true`:  `out[i * o + c] ^= sum_{j != i} P1_sym[i, j] * O[j, c]`
///   where `P1_sym = P1 + P1^T` (zero diagonal in char 2, symmetric off-diagonal).
#[allow(clippy::too_many_arguments)]
pub fn mul_p1_by_matrix_ct(
    p1: &[u8],
    v: usize,
    m_bytes: usize,
    mat_unpacked: &[u8],
    mat_cols: usize,
    symmetric: bool,
    out: &mut [u8],
) {
    debug_assert_eq!(mat_unpacked.len(), v * mat_cols);
    debug_assert_eq!(out.len(), v * mat_cols * m_bytes);

    dispatch(MulP1ByMatrixOp {
        p1,
        v,
        m_bytes,
        mat: mat_unpacked,
        mat_cols,
        symmetric,
        out,
    });
}

struct MulP1ByMatrixOp<'a> {
    p1: &'a [u8],
    v: usize,
    m_bytes: usize,
    mat: &'a [u8],
    mat_cols: usize,
    symmetric: bool,
    out: &'a mut [u8],
}

impl<S: Simd> Operation<S> for MulP1ByMatrixOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let tabs = BitPlaneTables::new(simd);
        let lanes = S::U8_LANES;
        let zero = simd.u8_splat(0);
        let m_bytes = self.m_bytes;
        let cols = self.mat_cols;

        let mut m_off = 0;
        while m_off < m_bytes {
            let chunk = (m_bytes - m_off).min(lanes);
            let full = chunk == lanes;

            // 4 bit-plane accumulators per (row, col)
            let total = self.v * cols;
            let mut acc0 = vec![zero; total];
            let mut acc1 = vec![zero; total];
            let mut acc2 = vec![zero; total];
            let mut acc3 = vec![zero; total];

            let mut p1_idx = 0usize;
            for i in 0..self.v {
                for j in i..self.v {
                    let byte_off = p1_idx * m_bytes + m_off;
                    let pv = if full {
                        simd.u8_load(&self.p1[byte_off..])
                    } else {
                        simd.u8_load_partial(&self.p1[byte_off..byte_off + chunk])
                    };
                    p1_idx += 1;

                    if !self.symmetric || i != j {
                        // Accumulate P1[i, j] * mat[j, :] into row i
                        let m_row_j = &self.mat[j * cols..(j + 1) * cols];
                        let dst_i = i * cols;
                        for (c, &mj) in m_row_j.iter().enumerate() {
                            let mv = mj & 0x0f;
                            let idx = dst_i + c;
                            acc0[idx] = simd.execute(XorAndNot {
                                acc: acc0[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 0)),
                            });
                            acc1[idx] = simd.execute(XorAndNot {
                                acc: acc1[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 1)),
                            });
                            acc2[idx] = simd.execute(XorAndNot {
                                acc: acc2[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 2)),
                            });
                            acc3[idx] = simd.execute(XorAndNot {
                                acc: acc3[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 3)),
                            });
                        }
                    }

                    if self.symmetric && i != j {
                        // Also accumulate P1[i, j] * mat[i, :] into row j
                        let m_row_i = &self.mat[i * cols..(i + 1) * cols];
                        let dst_j = j * cols;
                        for (c, &mi) in m_row_i.iter().enumerate() {
                            let mv = mi & 0x0f;
                            let idx = dst_j + c;
                            acc0[idx] = simd.execute(XorAndNot {
                                acc: acc0[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 0)),
                            });
                            acc1[idx] = simd.execute(XorAndNot {
                                acc: acc1[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 1)),
                            });
                            acc2[idx] = simd.execute(XorAndNot {
                                acc: acc2[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 2)),
                            });
                            acc3[idx] = simd.execute(XorAndNot {
                                acc: acc3[idx],
                                b: pv,
                                inv_mask: simd.u8_splat(inv_bit_mask(mv, 3)),
                            });
                        }
                    }
                }
            }

            for idx in 0..total {
                let combined = tabs.combine(simd, acc0[idx], acc1[idx], acc2[idx], acc3[idx]);
                let dst_off = idx * m_bytes + m_off;
                if full {
                    let cur = simd.u8_load(&self.out[dst_off..]);
                    simd.u8_store(simd.u8_xor(cur, combined), &mut self.out[dst_off..]);
                } else {
                    let cur = simd.u8_load_partial(&self.out[dst_off..dst_off + chunk]);
                    simd.u8_store_partial(
                        simd.u8_xor(cur, combined),
                        &mut self.out[dst_off..dst_off + chunk],
                    );
                }
            }

            m_off += lanes;
        }
    }
}

struct SpdzMacInnerProdOp<'a> {
    chis: &'a [Gf128],
    macs: &'a [&'a [Gf128]],
    out: &'a mut [Gf128],
}

impl<S: Simd> Operation<S> for SpdzMacInnerProdOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let tabs = BitPlaneTables::new(simd);
        let lanes = S::U8_LANES;
        let zero = simd.u8_splat(0);
        let parties = self.macs.len();
        let len = self.chis.len();
        if parties == 0 || len == 0 {
            return;
        }

        // Pack as many 16-byte Gf128 party MACs into one SIMD vector as fit (4 on AVX-512,
        // 2 on AVX2, 1 on NEON/scalar). Every party shares the same public challenge chi_j.
        let group_cap = (lanes / 16).max(1);
        let mut p_base = 0usize;
        let mut buf = [0u8; 64];

        while p_base < parties {
            let group_size = (parties - p_base).min(group_cap);
            let mut acc = [zero; 32];

            if lanes >= 16 {
                for (j, chi) in self.chis.iter().enumerate() {
                    for g in 0..group_size {
                        buf[g * 16..(g + 1) * 16]
                            .copy_from_slice(self.macs[p_base + g][j].as_bytes());
                    }
                    for b in &mut buf[group_size * 16..lanes] {
                        *b = 0;
                    }
                    let mv = simd.u8_load(&buf[..lanes]);
                    let lut = tabs.build_16_multiples(simd, mv);
                    for (byte_idx, &byte) in chi.0.iter().enumerate() {
                        let lo = (byte & 0x0f) as usize;
                        if lo != 0 {
                            acc[2 * byte_idx] = simd.u8_xor(acc[2 * byte_idx], lut[lo]);
                        }
                        let hi = (byte >> 4) as usize;
                        if hi != 0 {
                            acc[2 * byte_idx + 1] = simd.u8_xor(acc[2 * byte_idx + 1], lut[hi]);
                        }
                    }
                }

                for (k, &v) in acc.iter().enumerate() {
                    simd.u8_store(v, &mut buf[..lanes]);
                    let yk = Gf128::from_y_power(k);
                    for g in 0..group_size {
                        let a_k = Gf128(buf[g * 16..(g + 1) * 16].try_into().expect("16 bytes"));
                        if !a_k.is_zero() {
                            self.out[p_base + g] ^= a_k * yk;
                        }
                    }
                }
            } else {
                for g in 0..group_size {
                    let party_mac = self.macs[p_base + g];
                    let mut deg_acc = [Gf128::ZERO; 32];
                    for (j, chi) in self.chis.iter().enumerate() {
                        let m = party_mac[j];
                        let mut lut = [Gf128::ZERO; 16];
                        lut[1] = m;
                        lut[2] = m.scale_gf16(2);
                        lut[3] = lut[2] ^ lut[1];
                        lut[4] = m.scale_gf16(4);
                        lut[5] = lut[4] ^ lut[1];
                        lut[6] = lut[4] ^ lut[2];
                        lut[7] = lut[4] ^ lut[3];
                        lut[8] = m.scale_gf16(8);
                        for idx in 9..16 {
                            lut[idx] = lut[8] ^ lut[idx - 8];
                        }
                        for (byte_idx, &byte) in chi.0.iter().enumerate() {
                            let lo = (byte & 0x0f) as usize;
                            if lo != 0 {
                                deg_acc[2 * byte_idx] ^= lut[lo];
                            }
                            let hi = (byte >> 4) as usize;
                            if hi != 0 {
                                deg_acc[2 * byte_idx + 1] ^= lut[hi];
                            }
                        }
                    }
                    for (k, &a_k) in deg_acc.iter().enumerate() {
                        if !a_k.is_zero() {
                            self.out[p_base + g] ^= a_k * Gf128::from_y_power(k);
                        }
                    }
                }
            }

            p_base += group_size;
        }
    }
}

/// Compute `out[p] ^= sum_j chis[j] * macs[p][j]` in `GF(2^128)` for all parties simultaneously
/// via `commonware-simd`.
///
/// Exploits `chi_j = sum_{k=0}^{31} c_{j,k} Y^k` with public `c_{j,k} in GF(16)` so the inner
/// loop executes only nibble-wise SIMD XORs across up to 4 parties per 512-bit vector, reducing
/// full `GF(2^128)` multiplications from `O(N * parties)` down to a constant `32 * parties`.
pub fn spdz_mac_inner_product_simd(chis: &[Gf128], macs: &[&[Gf128]], out: &mut [Gf128]) {
    debug_assert_eq!(macs.len(), out.len());
    dispatch(SpdzMacInnerProdOp { chis, macs, out });
}

/// Constant-time `sample_solution(A, y, r)` over `GF(16)` (MAYO Algorithm 2).
///
/// Finds `x in GF(16)^cols` such that `A * x = y`, randomized uniformly over the
/// affine solution fiber using `r in GF(16)^cols`.
/// Returns `true` if `rank(A) == rows` (solution written to `x_out`), `false` otherwise.
///
/// - `a`: `rows x cols` unpacked `GF(16)` matrix (modified in place)
/// - `y`: `rows` unpacked `GF(16)` vector (modified in place)
/// - `r`: `cols` unpacked `GF(16)` randomizer
/// - `x_out`: `cols` unpacked `GF(16)` output
pub fn gf16_sample_solution_ct(
    a: &mut [u8],
    rows: usize,
    cols: usize,
    y: &mut [u8],
    r: &[u8],
    x_out: &mut [u8],
) -> bool {
    debug_assert_eq!(a.len(), rows * cols);
    debug_assert_eq!(y.len(), rows);
    debug_assert_eq!(r.len(), cols);
    debug_assert_eq!(x_out.len(), cols);

    // 1. Randomize: x <- r, y <- y - A * r
    x_out.copy_from_slice(r);
    for i in 0..rows {
        let mut dot = 0u8;
        let row = &a[i * cols..(i + 1) * cols];
        for j in 0..cols {
            dot ^= gf16_mul_ct(row[j], r[j]);
        }
        y[i] = (y[i] ^ dot) & 0x0f;
    }

    // Augmented matrix `aug` of shape `rows x (cols + 1)`, packed into rows of `aug_cols`
    // unpacked bytes for simple constant-time row operations.
    let aug_cols = cols + 1;
    let mut aug = vec![0u8; rows * aug_cols];
    for i in 0..rows {
        aug[i * aug_cols..i * aug_cols + cols].copy_from_slice(&a[i * cols..(i + 1) * cols]);
        aug[i * aug_cols + cols] = y[i] & 0x0f;
    }

    // 2. Constant-time Echelon Form (EF) with leading 1s
    let mut pivot_row = 0usize;
    for pivot_col in 0..cols {
        if pivot_row >= rows {
            break;
        }
        // Make sure aug[pivot_row, pivot_col] is non-zero if any row >= pivot_row has a
        // non-zero entry in pivot_col (constant-time conditional XOR into pivot_row).
        for r_idx in (pivot_row + 1)..rows {
            let cur_zero = ct_is_zero_mask(aug[pivot_row * aug_cols + pivot_col]);
            let cand_nz = !ct_is_zero_mask(aug[r_idx * aug_cols + pivot_col]);
            let mask = cur_zero & cand_nz;
            let p_base = pivot_row * aug_cols;
            let r_base = r_idx * aug_cols;
            for c in pivot_col..aug_cols {
                aug[p_base + c] ^= aug[r_base + c] & mask;
            }
        }

        let pivot_val = aug[pivot_row * aug_cols + pivot_col];
        let inv = gf16_inv_ct(pivot_val);
        // Scale pivot row by inv (if pivot_val == 0, inv == 0 leaves row unchanged? Wait:
        // if pivot_val == 0 we MUST NOT zero the row! Use mask = is_nonzero(pivot_val).)
        let nz_mask = !ct_is_zero_mask(pivot_val);
        let p_base = pivot_row * aug_cols;
        for c in pivot_col..aug_cols {
            let scaled = gf16_mul_ct(aug[p_base + c], inv);
            aug[p_base + c] = (scaled & nz_mask) | (aug[p_base + c] & !nz_mask);
        }

        // Eliminate all rows below pivot_row
        for r_idx in (pivot_row + 1)..rows {
            let factor = aug[r_idx * aug_cols + pivot_col] & nz_mask;
            let r_base = r_idx * aug_cols;
            for c in pivot_col..aug_cols {
                aug[r_base + c] ^= gf16_mul_ct(factor, aug[p_base + c]);
            }
        }

        // Advance pivot_row iff pivot_val != 0 (note: rank deficiency is public in MAYO)
        pivot_row += (nz_mask & 1) as usize;
    }

    // 3. Check full rank: row `rows - 1` must have a non-zero entry in `0..cols`
    if pivot_row < rows {
        return false;
    }

    // 4. Back-substitution (constant-time scan for leading 1 in each row)
    for r_idx in (0..rows).rev() {
        let r_base = r_idx * aug_cols;
        let rhs = aug[r_base + cols];
        // Find first non-zero column (leading 1) without secret branches
        let mut found = 0u8;
        let mut pivot_col = 0usize;
        for c in 0..cols {
            let is_nz = !ct_is_zero_mask(aug[r_base + c]);
            let take = is_nz & !found;
            x_out[c] ^= rhs & take;
            // Record pivot_col (constant-time select)
            let take_usize = 0usize.wrapping_sub((take & 1) as usize);
            pivot_col = (pivot_col & !take_usize) | (c & take_usize);
            found |= is_nz;
        }
        // Eliminate pivot_col from all rows above r_idx
        for above in 0..r_idx {
            let factor = aug[above * aug_cols + pivot_col];
            aug[above * aug_cols + cols] ^= gf16_mul_ct(factor, rhs);
        }
    }

    true
}

/// Returns `0xff` if `x & 0x0f == 0`, else `0x00` (constant-time).
#[inline(always)]
const fn ct_is_zero_mask(x: u8) -> u8 {
    let v = (x & 0x0f) as u16;
    let nz = ((v | v.wrapping_neg()) >> 15) as u8; // 1 if non-zero, 0 if zero
    nz.wrapping_sub(1) // 0 if non-zero, 0xff if zero
}

/// Output of computing a right-inverse and right kernel basis for a public `s x r` matrix `T`.
pub struct RightInverseAndKernel {
    /// Rank of `T`.
    pub rank: usize,
    /// If `rank == s`, a right inverse `T_inv` of shape `r x s` (unpacked) such that `T * T_inv = I_s`.
    pub right_inv: Vec<u8>,
    /// If `rank == s`, a basis of `ker(T)` consisting of `r - s` vectors of length `r` (unpacked).
    /// Stored as `(r - s) x r` row-major (`kernel[i * r .. (i + 1) * r]` is basis vector `beta_i`).
    pub kernel: Vec<u8>,
}

/// Compute `rank(T)`, a right-inverse `T^{-1} in GF(16)^{r x s}`, and a basis of `ker(T)`
/// for a PUBLIC `s x r` matrix `T` (with `s <= r`), as used in Vinaigrette's `Pi_Solve` Step 6.
///
/// Uses SIMD-accelerated row XOR-mul-add over packed rows when `r` is large.
pub fn gf16_right_inverse_and_kernel(t: &[u8], s: usize, r: usize) -> RightInverseAndKernel {
    debug_assert!(s <= r);
    debug_assert_eq!(t.len(), s * r);

    // Build augmented [T | I_s] of shape s x (r + s) packed into bytes for SIMD elimination!
    // Actually, for unpacked row operations with SIMD XOR-mul-add, packing 2 nibbles/byte
    // doubles SIMD width and keeps everything cleanly aligned.
    let aug_cols = r + s;
    let aug_bytes = aug_cols.div_ceil(2);
    let mut aug = vec![0u8; s * aug_bytes];
    for row in 0..s {
        let dst = &mut aug[row * aug_bytes..(row + 1) * aug_bytes];
        let src = &t[row * r..(row + 1) * r];
        for col in 0..r {
            let v = src[col] & 0x0f;
            if (col & 1) == 0 {
                dst[col >> 1] |= v;
            } else {
                dst[col >> 1] |= v << 4;
            }
        }
        // Set I_s[row, row] = 1 at column r + row
        let ic = r + row;
        if (ic & 1) == 0 {
            dst[ic >> 1] |= 1;
        } else {
            dst[ic >> 1] |= 1 << 4;
        }
    }

    #[inline(always)]
    const fn get_nib(row: &[u8], col: usize) -> u8 {
        let b = row[col >> 1];
        if (col & 1) == 0 { b & 0x0f } else { b >> 4 }
    }

    let mut pivot_cols = Vec::with_capacity(s);
    let mut is_pivot_col = vec![false; r];
    let mut pivot_row = 0usize;

    for (col, is_piv) in is_pivot_col.iter_mut().enumerate() {
        if pivot_row == s {
            break;
        }
        // Find a pivot row >= pivot_row with non-zero entry in `col` (T is public!)
        let mut found = None;
        for cand in pivot_row..s {
            let v = get_nib(&aug[cand * aug_bytes..(cand + 1) * aug_bytes], col);
            if v != 0 {
                found = Some((cand, v));
                break;
            }
        }
        let Some((cand, pval)) = found else {
            continue;
        };

        // Swap cand and pivot_row if different
        if cand != pivot_row {
            let (lo, hi) = if pivot_row < cand {
                (pivot_row, cand)
            } else {
                (cand, pivot_row)
            };
            let (left, right) = aug.split_at_mut(hi * aug_bytes);
            left[lo * aug_bytes..(lo + 1) * aug_bytes].swap_with_slice(&mut right[..aug_bytes]);
        }

        // Scale pivot row by pval^{-1}
        let inv = gf16_inv_ct(pval);
        if inv != 1 {
            let row_slice = &mut aug[pivot_row * aug_bytes..(pivot_row + 1) * aug_bytes];
            let lo_t = &GF16_LO_TABLE[inv as usize];
            let hi_t = &GF16_HI_TABLE[inv as usize];
            for b in row_slice.iter_mut() {
                *b = lo_t[(*b & 0x0f) as usize] | hi_t[(*b >> 4) as usize];
            }
        }

        // Eliminate column `col` from ALL other rows (full RREF!) using SIMD
        let pivot_copy = aug[pivot_row * aug_bytes..(pivot_row + 1) * aug_bytes].to_vec();
        for other in 0..s {
            if other == pivot_row {
                continue;
            }
            let other_slice = &mut aug[other * aug_bytes..(other + 1) * aug_bytes];
            let factor = get_nib(other_slice, col);
            if factor != 0 {
                if factor == 1 {
                    xor_bytes_in_place(other_slice, &pivot_copy);
                } else {
                    gf16_vec_mul_add_ct(other_slice, &pivot_copy, factor);
                }
            }
        }

        pivot_cols.push(col);
        *is_piv = true;
        pivot_row += 1;
    }

    let rank = pivot_row;
    if rank < s {
        return RightInverseAndKernel {
            rank,
            right_inv: Vec::new(),
            kernel: Vec::new(),
        };
    }

    // Now RREF([T | I_s]) = [R | U] where U * T = R, and R has identity columns at `pivot_cols`.
    // Therefore setting T_inv[pivot_cols[i], :] = U[i, :] (and 0 for non-pivot rows) gives:
    //   (T * T_inv)[a, b] = sum_i T[a, pivot_cols[i]] * U[i, b]
    // Wait: U * T = R means (U * T)[:, pivot_cols[i]] = e_i, so T * T_inv = U^{-1} * R * T_inv = U^{-1} * U = I_s!
    let mut right_inv = vec![0u8; r * s];
    for (i, &pcol) in pivot_cols.iter().enumerate() {
        let row_slice = &aug[i * aug_bytes..(i + 1) * aug_bytes];
        for j in 0..s {
            right_inv[pcol * s + j] = get_nib(row_slice, r + j);
        }
    }

    // Kernel basis: for each free (non-pivot) column `f`, define `beta` with:
    //   beta[f] = 1
    //   beta[pivot_cols[i]] = R[i, f] (in char 2, -R[i, f] = R[i, f])
    //   beta[other free cols] = 0
    // Check: (R * beta)[i] = 1 * R[i, f] + R[i, f] * 1 = 0 => T * beta = U^{-1} R beta = 0!
    let ker_dim = r - s;
    let mut kernel = vec![0u8; ker_dim * r];
    let mut k_idx = 0usize;
    for f in 0..r {
        if is_pivot_col[f] {
            continue;
        }
        let beta = &mut kernel[k_idx * r..(k_idx + 1) * r];
        beta[f] = 1;
        for (i, &pcol) in pivot_cols.iter().enumerate() {
            let row_slice = &aug[i * aug_bytes..(i + 1) * aug_bytes];
            beta[pcol] = get_nib(row_slice, f);
        }
        k_idx += 1;
    }

    RightInverseAndKernel {
        rank,
        right_inv,
        kernel,
    }
}

/// Pack unpacked `GF(16)` nibbles (`0..16`) into 2-nibbles-per-byte representation.
#[inline]
pub fn pack_nibbles(unpacked: &[u8], packed: &mut [u8]) {
    let pairs = unpacked.len() / 2;
    for i in 0..pairs {
        packed[i] = (unpacked[2 * i] & 0x0f) | ((unpacked[2 * i + 1] & 0x0f) << 4);
    }
    if unpacked.len() % 2 == 1 {
        packed[pairs] = unpacked[unpacked.len() - 1] & 0x0f;
    }
}

/// Unpack 2-nibbles-per-byte representation into `unpacked.len()` `GF(16)` nibbles (`0..16`).
#[inline]
pub fn unpack_nibbles(packed: &[u8], unpacked: &mut [u8]) {
    let pairs = unpacked.len() / 2;
    for i in 0..pairs {
        let b = packed[i];
        unpacked[2 * i] = b & 0x0f;
        unpacked[2 * i + 1] = b >> 4;
    }
    if unpacked.len() % 2 == 1 {
        unpacked[unpacked.len() - 1] = packed[pairs] & 0x0f;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::test_rng;
    use rand::RngExt as _;

    struct CheckSpdzMac<'a> {
        chis: &'a [Gf128],
        macs: &'a [&'a [Gf128]],
        parties: usize,
    }

    impl<S: Simd> Operation<S> for CheckSpdzMac<'_> {
        type Output = Vec<Gf128>;

        fn portable(self, simd: S) -> Self::Output {
            let mut out = vec![Gf128::ZERO; self.parties];
            simd.execute(SpdzMacInnerProdOp {
                chis: self.chis,
                macs: self.macs,
                out: &mut out,
            });
            out
        }
    }

    struct CheckMatmul<'a> {
        a: &'a [u8],
        a_rows: usize,
        a_cols: usize,
        b: &'a [u8],
        b_row_bytes: usize,
    }

    impl<S: Simd> Operation<S> for CheckMatmul<'_> {
        type Output = Vec<u8>;

        fn portable(self, simd: S) -> Self::Output {
            let mut c = vec![0u8; self.a_rows * self.b_row_bytes];
            simd.execute(Gf16MatmulPackedOp {
                a: self.a,
                a_rows: self.a_rows,
                a_cols: self.a_cols,
                b: self.b,
                b_row_bytes: self.b_row_bytes,
                c: &mut c,
            });
            c
        }
    }

    struct CheckTernary<'a> {
        a: &'a [u8],
        b: &'a [u8],
        c: &'a [u8],
    }

    impl<S: Simd> Operation<S> for CheckTernary<'_> {
        type Output = (Vec<u8>, Vec<u8>);

        fn portable(self, simd: S) -> Self::Output {
            let lanes = S::U8_LANES;
            let mut out_xa = vec![0u8; self.a.len()];
            let mut out_x3 = vec![0u8; self.a.len()];
            let mut off = 0;
            while off + lanes <= self.a.len() {
                let va = simd.u8_load(&self.a[off..]);
                let vb = simd.u8_load(&self.b[off..]);
                let vc = simd.u8_load(&self.c[off..]);
                let r1 = simd.execute(XorAndNot {
                    acc: va,
                    b: vb,
                    inv_mask: vc,
                });
                let r2 = u8_xor3(simd, va, vb, vc);
                simd.u8_store(r1, &mut out_xa[off..]);
                simd.u8_store(r2, &mut out_x3[off..]);
                off += lanes;
            }
            (out_xa, out_x3)
        }
    }

    #[test]
    fn simd_matmul_matches_scalar_reference() {
        let mut rng = test_rng();
        for (a_rows, a_cols, b_cols) in [
            (1usize, 1usize, 1usize),
            (7, 13, 19),
            (32, 64, 80),
            (45, 78, 130),
        ] {
            let b_row_bytes = b_cols.div_ceil(2);
            let mut a = vec![0u8; a_rows * a_cols];
            let mut b_unpacked = vec![0u8; a_cols * b_cols];
            for x in &mut a {
                *x = rng.random::<u8>() & 0x0f;
            }
            for x in &mut b_unpacked {
                *x = rng.random::<u8>() & 0x0f;
            }
            let mut b_packed = vec![0u8; a_cols * b_row_bytes];
            for row in 0..a_cols {
                pack_nibbles(
                    &b_unpacked[row * b_cols..(row + 1) * b_cols],
                    &mut b_packed[row * b_row_bytes..(row + 1) * b_row_bytes],
                );
            }

            let mut c_simd = vec![0u8; a_rows * b_row_bytes];
            gf16_matmul_packed_ct(&a, a_rows, a_cols, &b_packed, b_row_bytes, &mut c_simd);

            // Reference scalar multiply
            let mut c_ref_unpacked = vec![0u8; a_rows * b_cols];
            for i in 0..a_rows {
                for j in 0..b_cols {
                    let mut acc = 0u8;
                    for k in 0..a_cols {
                        acc ^= gf16_mul_ct(a[i * a_cols + k], b_unpacked[k * b_cols + j]);
                    }
                    c_ref_unpacked[i * b_cols + j] = acc;
                }
            }
            let mut c_ref = vec![0u8; a_rows * b_row_bytes];
            for i in 0..a_rows {
                pack_nibbles(
                    &c_ref_unpacked[i * b_cols..(i + 1) * b_cols],
                    &mut c_ref[i * b_row_bytes..(i + 1) * b_row_bytes],
                );
            }
            assert_eq!(c_simd, c_ref);
        }
    }

    #[test]
    fn simd_kernels_consistent_across_all_profiles() {
        // Verify custom X86V4C VPTERNLOGD overrides (XorAnd, Xor3) and matmul match portable
        // across every emulated SIMD profile in commonware-simd.
        let mut rng = test_rng();
        let a: Vec<u8> = (0..64).map(|_| rng.random::<u8>()).collect();
        let b: Vec<u8> = (0..64).map(|_| rng.random::<u8>()).collect();
        let c: Vec<u8> = (0..64).map(|_| rng.random::<u8>()).collect();

        commonware_simd::check_consistent(|| CheckTernary {
            a: &a,
            b: &b,
            c: &c,
        });
        let (out_xa, out_x3) = dispatch(CheckTernary {
            a: &a,
            b: &b,
            c: &c,
        });
        for i in 0..64 {
            assert_eq!(out_xa[i], a[i] ^ (b[i] & !c[i]));
            assert_eq!(out_x3[i], a[i] ^ b[i] ^ c[i]);
        }

        // Verify spdz_mac_inner_product_simd matches naive Gf128 dot product across 5 parties.
        let len = 37usize;
        let parties = 5usize;
        let chis: Vec<Gf128> = (0..len)
            .map(|_| {
                let mut b = [0u8; 16];
                for x in &mut b {
                    *x = rng.random::<u8>();
                }
                Gf128(b)
            })
            .collect();
        let mac_vecs: Vec<Vec<Gf128>> = (0..parties)
            .map(|_| {
                (0..len)
                    .map(|_| {
                        let mut b = [0u8; 16];
                        for x in &mut b {
                            *x = rng.random::<u8>();
                        }
                        Gf128(b)
                    })
                    .collect()
            })
            .collect();
        let mac_slices: Vec<&[Gf128]> = mac_vecs.iter().map(Vec::as_slice).collect();
        let mut out_simd = vec![Gf128::ZERO; parties];
        spdz_mac_inner_product_simd(&chis, &mac_slices, &mut out_simd);
        // Also verify SpdzMacInnerProdOp and Gf16MatmulPackedOp match across ALL emulated
        // SIMD profiles (Scalar, X86V3, X86V4C, Neon, ArmV9).
        commonware_simd::check_consistent(|| CheckSpdzMac {
            chis: &chis,
            macs: &mac_slices,
            parties,
        });
        let a_mat: Vec<u8> = (0..5 * 7).map(|_| rng.random::<u8>() & 0x0f).collect();
        let b_mat: Vec<u8> = (0..7 * 19).map(|_| rng.random::<u8>()).collect();
        commonware_simd::check_consistent(|| CheckMatmul {
            a: &a_mat,
            a_rows: 5,
            a_cols: 7,
            b: &b_mat,
            b_row_bytes: 19,
        });
        for p in 0..parties {
            let mut expected = Gf128::ZERO;
            for j in 0..len {
                expected ^= chis[j] * mac_vecs[p][j];
            }
            assert_eq!(out_simd[p], expected);
        }
    }

    #[test]
    fn right_inverse_and_kernel_correctness() {
        let mut rng = test_rng();
        let (s, r) = (16, 22);
        // Sample random full-rank matrix
        let mut t = vec![0u8; s * r];
        loop {
            for x in &mut t {
                *x = rng.random::<u8>() & 0x0f;
            }
            let res = gf16_right_inverse_and_kernel(&t, s, r);
            if res.rank == s {
                // Verify T * right_inv == I_s
                for i in 0..s {
                    for j in 0..s {
                        let mut acc = 0u8;
                        for k in 0..r {
                            acc ^= gf16_mul_ct(t[i * r + k], res.right_inv[k * s + j]);
                        }
                        assert_eq!(acc, if i == j { 1 } else { 0 });
                    }
                }
                // Verify T * beta_b == 0 for every kernel basis vector
                assert_eq!(res.kernel.len(), (r - s) * r);
                for b in 0..(r - s) {
                    let beta = &res.kernel[b * r..(b + 1) * r];
                    for i in 0..s {
                        let mut acc = 0u8;
                        for k in 0..r {
                            acc ^= gf16_mul_ct(t[i * r + k], beta[k]);
                        }
                        assert_eq!(acc, 0);
                    }
                }
                break;
            }
        }
    }

    #[test]
    fn sample_solution_ct_solves_system() {
        let mut rng = test_rng();
        let (rows, cols) = (20, 26);
        let mut a = vec![0u8; rows * cols];
        let mut y = vec![0u8; rows];
        let mut r = vec![0u8; cols];
        let mut x = vec![0u8; cols];
        loop {
            for v in &mut a {
                *v = rng.random::<u8>() & 0x0f;
            }
            for v in &mut y {
                *v = rng.random::<u8>() & 0x0f;
            }
            for v in &mut r {
                *v = rng.random::<u8>() & 0x0f;
            }
            let a_orig = a.clone();
            let y_orig = y.clone();
            if gf16_sample_solution_ct(&mut a, rows, cols, &mut y, &r, &mut x) {
                for i in 0..rows {
                    let mut acc = 0u8;
                    for j in 0..cols {
                        acc ^= gf16_mul_ct(a_orig[i * cols + j], x[j]);
                    }
                    assert_eq!(acc, y_orig[i]);
                }
                break;
            }
        }
    }
}
