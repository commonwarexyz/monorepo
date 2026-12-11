//! FAEST v3.0 VOLE commit, reconstruct, CRT transform, and bit-matrix transpose.

use super::{
    bavc::{Bavc, bavc_commit, bavc_reconstruct},
    fields::{bf2_matrix_mul_tbl, bf2_poly_mul, bit_word_mask, load_src_word},
    params::{IV_SIZE, MAX_LAMBDA_BYTES, MAX_TAU, N_MASK, N_MASK_BYTES, Params},
    prg_batch,
    ro::{h5_batch_prover, h5_batch_verifier},
};
use alloc::vec;
use commonware_simd::{Operation, Simd, dispatch};
use zeroize::Zeroize;

const TWEAK_OFFSET: u32 = 0x8000_0000;

/// Extracts `bits` bits (1..=16) starting at bit `offset` in `src`.
#[inline]
pub(crate) fn extract_bit_slice(src: &[u8], offset: usize, bits: usize) -> u16 {
    let bit_offset = offset & 7;
    let byte_idx = offset >> 3;
    let mut val = u32::from(src[byte_idx] >> bit_offset);
    if bit_offset + bits > 8 {
        val |= u32::from(src[byte_idx + 1]) << (8 - bit_offset);
    }
    if bit_offset + bits > 16 {
        val |= u32::from(src[byte_idx + 2]) << (16 - bit_offset);
    }
    (val & ((1u32 << bits) - 1)) as u16
}

#[inline]
fn insert_bit_slice(dst: &mut [u8], offset: usize, value: u16, bits: usize) {
    let bit_offset = offset & 7;
    let byte_idx = offset >> 3;
    let shifted = u32::from(value) << bit_offset;
    dst[byte_idx] |= shifted as u8;
    if bit_offset + bits > 8 {
        dst[byte_idx + 1] |= (shifted >> 8) as u8;
    }
    if bit_offset + bits > 16 {
        dst[byte_idx + 2] |= (shifted >> 16) as u8;
    }
}

/// Decodes `chall_3` into `params.tau` tree-leaf indices.
pub(crate) fn decode_all_chall_3(out: &mut [u16; MAX_TAU], chall: &[u8], params: &Params) {
    let t1 = params.tau1;
    let k = params.k;
    for (i, slot) in out.iter_mut().enumerate().take(params.tau) {
        let (lo, hi) = if i < t1 {
            (i * k, (i + 1) * k)
        } else {
            let t = i - t1;
            (t1 * k + t * (k - 1), t1 * k + (t + 1) * (k - 1))
        };
        *slot = extract_bit_slice(chall, lo, hi - lo);
    }
}

#[inline]
fn reduce_tree_product(mut value: u32, modulus: u16, degree: usize) -> u16 {
    for bit in ((degree + 1)..=(2 * degree)).rev() {
        let mask = 0u32.wrapping_sub((value >> (bit - 1)) & 1);
        value ^= (u32::from(modulus) << (bit - degree - 1)) & mask;
    }
    value as u16
}

#[inline(always)]
fn xor_slice_simd<S: Simd>(simd: S, out: &mut [u8], a: &[u8], b: &[u8]) {
    let len = out.len();
    let lanes = S::U8_LANES;
    let mut i = 0;
    while i + lanes <= len {
        let va = simd.u8_load(&a[i..]);
        let vb = simd.u8_load(&b[i..]);
        simd.u8_store(simd.u8_xor(va, vb), &mut out[i..]);
        i += lanes;
    }
    while i < len {
        out[i] = a[i] ^ b[i];
        i += 1;
    }
}

#[inline(always)]
fn xor_slice_inplace_simd<S: Simd>(simd: S, out: &mut [u8], a: &[u8]) {
    let len = out.len();
    let lanes = S::U8_LANES;
    let mut i = 0;
    while i + lanes <= len {
        let vo = simd.u8_load(&out[i..]);
        let va = simd.u8_load(&a[i..]);
        simd.u8_store(simd.u8_xor(vo, va), &mut out[i..]);
        i += lanes;
    }
    while i < len {
        out[i] ^= a[i];
        i += 1;
    }
}

struct XorOp<'a>(&'a mut [u8], &'a [u8], &'a [u8]);

impl<S: Simd> Operation<S> for XorOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        xor_slice_simd(simd, self.0, self.1, self.2);
    }
}

struct XorInplaceOp<'a>(&'a mut [u8], &'a [u8]);

impl<S: Simd> Operation<S> for XorInplaceOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        xor_slice_inplace_simd(simd, self.0, self.1);
    }
}

struct MaskedXorOp<'a>(&'a mut [u8], &'a [u8], u8);

impl<S: Simd> Operation<S> for MaskedXorOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let len = self.0.len();
        let lanes = S::U8_LANES;
        let vm = simd.u8_splat(self.2);
        let mut i = 0;
        while i + lanes <= len {
            let vo = simd.u8_load(&self.0[i..]);
            let va = simd.u8_load(&self.1[i..]);
            simd.u8_store(simd.u8_xor(vo, simd.u8_and(va, vm)), &mut self.0[i..]);
            i += lanes;
        }
        while i < len {
            self.0[i] ^= self.1[i] & self.2;
            i += 1;
        }
    }
}

struct CrtTransformOp<'a> {
    dst: &'a mut [u8],
    dst_stride: usize,
    src: &'a [u8],
    src_stride: usize,
    row_bytes: usize,
    rows: usize,
    w_crt: &'static [u64],
    w_crt_words: usize,
}

impl<S: Simd> Operation<S> for CrtTransformOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let word_count = self.rows.div_ceil(64);
        for out in 0..self.rows {
            let dst_row = &mut self.dst[out * self.dst_stride..out * self.dst_stride + self.row_bytes];
            dst_row.fill(0);
            let coeff_base = out * self.w_crt_words;
            for word in 0..word_count {
                let mut bits =
                    self.w_crt[coeff_base + word] & bit_word_mask((self.rows - word * 64).min(64));
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let src_row_idx = word * 64 + bit;
                    let src_row = &self.src
                        [src_row_idx * self.src_stride..src_row_idx * self.src_stride + self.row_bytes];
                    xor_slice_inplace_simd(simd, dst_row, src_row);
                }
            }
        }
    }
}

struct VoleFoldOp<'a> {
    v: &'a mut [u8],
    r: &'a mut [u8],
    num_instances: usize,
    depth: usize,
    outlen: usize,
}

impl<S: Simd> Operation<S> for VoleFoldOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let outlen = self.outlen;
        self.v[..self.depth * outlen].fill(0);
        for j in 0..self.depth {
            let depth_loop = self.num_instances >> (j + 1);
            let vj = &mut self.v[j * outlen..(j + 1) * outlen];
            for idx in 0..depth_loop {
                let odd_start = (2 * idx + 1) * outlen;
                let even_start = (2 * idx) * outlen;
                xor_slice_inplace_simd(simd, vj, &self.r[odd_start..odd_start + outlen]);
                if idx == 0 {
                    let (dst_r, rest) = self.r.split_at_mut(outlen);
                    xor_slice_inplace_simd(simd, dst_r, &rest[..outlen]);
                } else {
                    let (left, right) = self.r.split_at_mut(even_start);
                    let dst_r = &mut left[idx * outlen..(idx + 1) * outlen];
                    let r_even = &right[..outlen];
                    let r_odd = &right[outlen..2 * outlen];
                    xor_slice_simd(simd, dst_r, r_even, r_odd);
                }
            }
        }
    }
}

/// Computes `out[i] = a[i] ^ b[i]` using `commonware-simd`.
pub(crate) fn xor_slice(out: &mut [u8], a: &[u8], b: &[u8]) {
    if out.len() < 32 {
        for i in 0..out.len() {
            out[i] = a[i] ^ b[i];
        }
        return;
    }
    dispatch(XorOp(out, a, b));
}

/// Computes `out[i] ^= a[i]` using `commonware-simd`.
pub(crate) fn xor_slice_inplace(out: &mut [u8], a: &[u8]) {
    if out.len() < 32 {
        for i in 0..out.len() {
            out[i] ^= a[i];
        }
        return;
    }
    dispatch(XorInplaceOp(out, a));
}

/// Computes `out[i] ^= a[i] & mask` in constant time.
pub(crate) fn masked_xor_inplace(out: &mut [u8], a: &[u8], mask_bit: u8) {
    let mask = 0u8.wrapping_sub(mask_bit & 1);
    if out.len() < 32 {
        for i in 0..out.len() {
            out[i] ^= a[i] & mask;
        }
        return;
    }
    dispatch(MaskedXorOp(out, a, mask));
}

/// Transposes an 8x8 bit block packed in little-endian row order inside a `u64`.
#[inline]
const fn transpose_8x8(mut x: u64) -> u64 {
    let t = (x ^ (x >> 7)) & 0x00aa_00aa_00aa_00aa;
    x ^= t ^ (t << 7);
    let t = (x ^ (x >> 14)) & 0x0000_cccc_0000_cccc;
    x ^= t ^ (t << 14);
    let t = (x ^ (x >> 28)) & 0x0000_0000_f0f0_f0f0;
    x ^= t ^ (t << 28);
    x
}

/// Transposes a 64x64 bit matrix stored as 64 little-endian `u64` rows in place.
fn transpose_64x64(m: &mut [u64; 64]) {
    let mut step = 32usize;
    let mut mask = 0x0000_0000_ffff_ffffu64;
    while step > 0 {
        let mut i = 0;
        while i < 64 {
            for j in 0..step {
                let a = m[i + j];
                let b = m[i + j + step];
                let t = ((a >> step) ^ b) & mask;
                m[i + j] = a ^ (t << step);
                m[i + j + step] = b ^ t;
            }
            i += 2 * step;
        }
        step >>= 1;
        mask ^= mask << step;
    }
}

/// Transposes a bit matrix `src` (`rows` rows, stride `src_stride`, `cols` bits per row)
/// into `dst` (`cols` rows, stride `dst_stride`, `rows` bits per row).
pub(crate) fn transpose_matrix(
    src: &[u8],
    src_stride: usize,
    dst: &mut [u8],
    dst_stride: usize,
    rows: usize,
    cols: usize,
) {
    let full_rows_64 = rows & !63;
    let full_cols_64 = cols & !63;

    let mut block = [0u64; 64];
    for row in (0..full_rows_64).step_by(64) {
        let dst_byte = row / 8;
        for col in (0..full_cols_64).step_by(64) {
            let src_byte = col / 8;
            for (idx, word) in block.iter_mut().enumerate() {
                let off = (row + idx) * src_stride + src_byte;
                *word = u64::from_le_bytes(src[off..off + 8].try_into().unwrap());
            }
            transpose_64x64(&mut block);
            for (idx, &word) in block.iter().enumerate() {
                let off = (col + idx) * dst_stride + dst_byte;
                dst[off..off + 8].copy_from_slice(&word.to_le_bytes());
            }
        }
    }
    block.zeroize();

    let full_rows_8 = rows & !7;
    for row in (0..full_rows_8).step_by(8) {
        let dst_byte = row / 8;
        let first_col = if row < full_rows_64 { full_cols_64 } else { 0 };
        for col in (first_col..cols).step_by(8) {
            let src_byte = col / 8;
            let count = (cols - col).min(8);
            let mut blk = 0u64;
            for bit in 0..8 {
                blk |= u64::from(src[(row + bit) * src_stride + src_byte]) << (bit * 8);
            }
            blk = transpose_8x8(blk);
            for bit in 0..count {
                dst[(col + bit) * dst_stride + dst_byte] = (blk >> (bit * 8)) as u8;
            }
        }
    }

    let rem_rows = rows - full_rows_8;
    if rem_rows != 0 {
        let dst_byte = full_rows_8 / 8;
        let mask = ((1u16 << rem_rows) - 1) as u8;
        for col in 0..cols {
            let mut val = 0u8;
            for bit in 0..rem_rows {
                let b = (src[(full_rows_8 + bit) * src_stride + (col >> 3)] >> (col & 7)) & 1;
                val |= b << bit;
            }
            let d = &mut dst[col * dst_stride + dst_byte];
            *d = (*d & !mask) | val;
        }
    }
}

fn crt_transform_rows(
    dst: &mut [u8],
    dst_stride: usize,
    src: &[u8],
    src_stride: usize,
    row_bytes: usize,
    rows: usize,
    params: &Params,
) {
    dispatch(CrtTransformOp {
        dst,
        dst_stride,
        src,
        src_stride,
        row_bytes,
        rows,
        w_crt: params.tables.w_crt,
        w_crt_words: params.tables.w_crt_words,
    });
}

#[allow(clippy::too_many_arguments)]
fn convert_to_vole_with_scratch(
    iv: &[u8; IV_SIZE],
    sd: &[u8],
    i: usize,
    outlen: usize,
    u: Option<&mut [u8]>,
    v: &mut [u8],
    params: &Params,
    r: &mut [u8],
) -> usize {
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let num_instances = params.max_node_index(i);
    let depth = params.max_node_depth(i);
    let tweak = (i as u32) ^ TWEAK_OFFSET;

    if u.is_none() {
        r[..outlen].fill(0);
        prg_batch(
            &sd[lb..num_instances * lb],
            lb,
            iv,
            tweak,
            0,
            &mut r[outlen..num_instances * outlen],
            outlen,
            num_instances - 1,
            lambda,
        );
    } else {
        prg_batch(
            &sd[..num_instances * lb],
            lb,
            iv,
            tweak,
            0,
            &mut r[..num_instances * outlen],
            outlen,
            num_instances,
            lambda,
        );
    }

    dispatch(VoleFoldOp {
        v,
        r,
        num_instances,
        depth,
        outlen,
    });

    if let Some(u_out) = u {
        u_out[..outlen].copy_from_slice(&r[..outlen]);
    }
    depth
}

/// Reduces each tree's degree-`deg` polynomial product modulo `tree_moduli[t]` into `dst`.
fn project_tree_products(columns: &[u8], dst: &mut [u8], lmw_bytes: usize, params: &Params) {
    let mut bit_idx = 0usize;
    for t in 0..params.tau {
        let deg = params.max_node_depth(t);
        let mut acc = 0u32;
        for d in 0..deg {
            let row = &columns[d * lmw_bytes..(d + 1) * lmw_bytes];
            acc ^= u32::from(extract_bit_slice(row, bit_idx, deg)) << d;
        }
        let reduced = reduce_tree_product(acc, params.tables.tree_moduli[t], deg);
        insert_bit_slice(dst, bit_idx, reduced, deg);
        bit_idx += deg;
    }
}

/// Runs FAEST v3.0 `VOLE.Commit`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn vole_commit(
    root_key: &[u8],
    iv: &[u8; IV_SIZE],
    params: &Params,
    c: &mut [u8],
    c_mult: &mut [u8],
    u: &mut [u8],
    v_dest: &mut [u8],
    v_dest_stride: usize,
    u_bar: &mut [u8],
    v_bar: &mut [u8],
) -> Bavc {
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let ell = params.ell;
    let ell_bytes = params.ell_bytes();
    let ell_hat = params.ell_hat();
    let ell_hat_bytes = params.ell_hat_bytes();
    let tau = params.tau;
    let n_mult = params.n_mult;
    let n_mult_bytes = params.n_mult_bytes();
    let w_grind = params.w_grind;
    let w_grind_bytes = w_grind.div_ceil(8);
    let lmw = lambda - w_grind;
    let lmw_bytes = lmw.div_ceil(8);

    let bavc = bavc_commit(root_key, iv, params);

    let mut ui = vec![0u8; tau * ell_hat_bytes];
    let mut v = vec![0u8; lambda * ell_hat_bytes];
    let mut scratch = vec![0u8; params.max_node_index(0) * ell_hat_bytes];

    let mut v_idx = 0usize;
    let mut sd_off = 0usize;
    for i in 0..tau {
        let depth = convert_to_vole_with_scratch(
            iv,
            &bavc.sd[sd_off..],
            i,
            ell_hat_bytes,
            Some(&mut ui[i * ell_hat_bytes..(i + 1) * ell_hat_bytes]),
            &mut v[v_idx * ell_hat_bytes..],
            params,
            &mut scratch,
        );
        v_idx += depth;
        sd_off += lb * params.max_node_index(i);
    }
    scratch.zeroize();

    let mask_bits = ell_hat - ell;
    let mut v_columns = vec![0u8; mask_bits * lmw_bytes];
    transpose_matrix(
        &v[ell_bytes..],
        ell_hat_bytes,
        &mut v_columns,
        lmw_bytes,
        lmw,
        mask_bits,
    );

    u[..ell_bytes].copy_from_slice(&ui[..ell_bytes]);
    for i in 1..tau {
        xor_slice(
            &mut c[(i - 1) * ell_bytes..i * ell_bytes],
            &u[..ell_bytes],
            &ui[i * ell_hat_bytes..i * ell_hat_bytes + ell_bytes],
        );
    }

    let u_hi_len = (N_MASK * w_grind).div_ceil(8);
    let mut u_hi_all = vec![0u8; u_hi_len];
    prg_batch(root_key, lb, iv, TWEAK_OFFSET - 1, 0, &mut u_hi_all, u_hi_len, 1, lambda);
    let mut u_hi = vec![0u8; N_MASK * w_grind_bytes];
    for m in 0..N_MASK {
        let bits = extract_bit_slice(&u_hi_all, m * w_grind, w_grind);
        insert_bit_slice(&mut u_hi[m * w_grind_bytes..], 0, bits, w_grind);
    }

    let mut u_low = vec![0u8; N_MASK * lb];
    let mut r_tilde = vec![0u8; N_MASK * lmw_bytes];
    let max_depth0 = params.max_node_depth(0);

    for m in 0..N_MASK {
        let ell_m = m * max_depth0;
        let mut bit_idx = 0usize;
        for t in 0..tau {
            let depth = params.max_node_depth(t);
            let slice = extract_bit_slice(&ui[t * ell_hat_bytes..], ell + ell_m, depth);
            insert_bit_slice(&mut u_low[m * lb..], bit_idx, slice, depth);
            bit_idx += depth;
        }

        let mut first_prod = [0u8; MAX_LAMBDA_BYTES];
        bf2_matrix_mul_tbl(
            &mut first_prod[..lb],
            &u_low[m * lb..(m + 1) * lb],
            params.tables.w_crt,
            lmw,
            lambda,
            params.tables.w_crt_words,
        );
        let mut second_prod = [0u8; MAX_LAMBDA_BYTES];
        bf2_poly_mul(
            &mut second_prod[..lb],
            &u_hi[m * w_grind_bytes..(m + 1) * w_grind_bytes],
            w_grind,
            params.tables.m_tree,
            lmw + 1,
        );
        xor_slice(
            &mut u_bar[m * lb..(m + 1) * lb],
            &first_prod[..lb],
            &second_prod[..lb],
        );
        first_prod.zeroize();
        second_prod.zeroize();

        project_tree_products(
            &v_columns[ell_m * lmw_bytes..],
            &mut r_tilde[m * lmw_bytes..],
            lmw_bytes,
            params,
        );
    }

    debug_assert_eq!(n_mult % 8, 0);
    for m in 0..N_MASK {
        let cm = &mut c_mult[m * n_mult_bytes..(m + 1) * n_mult_bytes];
        bf2_matrix_mul_tbl(
            cm,
            &u_bar[m * lb..(m + 1) * lb],
            params.tables.f,
            lambda,
            n_mult,
            params.tables.f_words,
        );
    }

    let mut v_tilde = vec![0u8; n_mult * N_MASK_BYTES];
    let mut c_mult_diff = vec![0u8; n_mult * N_MASK_BYTES];
    let g = params.tables.g;
    let g_words = params.tables.g_words;

    let mut l_e_all = vec![[0u8; MAX_LAMBDA_BYTES]; n_mult];
    for (e, l_e_zero) in l_e_all.iter_mut().enumerate() {
        let g_base = e * g_words;
        for w_idx in 0..g_words {
            let row_off = w_idx * 64;
            let w_bits = (lmw - row_off).min(64);
            let mut coeff = g[g_base + w_idx] & bit_word_mask(w_bits);
            while coeff != 0 {
                let bit = coeff.trailing_zeros() as usize;
                coeff &= coeff - 1;
                let r_off = (row_off + bit) * ell_hat_bytes;
                for j in 0..lb {
                    l_e_zero[j] ^= v[r_off + j];
                }
            }
        }
    }
    h5_batch_prover(iv, &l_e_all, u, &mut v_tilde, &mut c_mult_diff, lambda);
    for slot in &mut l_e_all {
        slot.zeroize();
    }

    crt_transform_rows(v_dest, v_dest_stride, &v, ell_hat_bytes, ell_bytes, lmw, params);
    v.zeroize();

    let mut gate_inputs = vec![0u8; N_MASK * n_mult_bytes];
    transpose_matrix(&c_mult_diff, N_MASK_BYTES, &mut gate_inputs, n_mult_bytes, n_mult, N_MASK);
    xor_slice_inplace(&mut c_mult[..N_MASK * n_mult_bytes], &gate_inputs);
    c_mult_diff.zeroize();

    transpose_matrix(&v_tilde, N_MASK_BYTES, &mut gate_inputs, n_mult_bytes, n_mult, N_MASK);
    v_tilde.zeroize();

    for m in 0..N_MASK {
        let mut first_prod = [0u8; MAX_LAMBDA_BYTES];
        bf2_matrix_mul_tbl(
            &mut first_prod[..lb],
            &r_tilde[m * lmw_bytes..(m + 1) * lmw_bytes],
            params.tables.w_tree,
            lmw,
            lambda,
            params.tables.w_tree_words,
        );
        let mut second_prod = [0u8; MAX_LAMBDA_BYTES];
        bf2_matrix_mul_tbl(
            &mut second_prod[..lb],
            &gate_inputs[m * n_mult_bytes..(m + 1) * n_mult_bytes],
            params.tables.w_gate,
            n_mult,
            lambda,
            params.tables.w_gate_words,
        );
        xor_slice(
            &mut v_bar[m * lb..(m + 1) * lb],
            &first_prod[..lb],
            &second_prod[..lb],
        );
        first_prod.zeroize();
        second_prod.zeroize();
    }

    gate_inputs.zeroize();
    v_columns.zeroize();
    ui.zeroize();
    u_hi_all.zeroize();
    u_hi.zeroize();
    u_low.zeroize();
    r_tilde.zeroize();

    bavc
}

/// Runs FAEST v3.0 `VOLE.Reconstruct`. Returns `Some(hcom)` on valid decommitment.
#[allow(clippy::too_many_arguments)]
pub(crate) fn vole_reconstruct(
    q_dest: &mut [u8],
    q_dest_stride: usize,
    iv: &[u8; IV_SIZE],
    chall_3: &[u8],
    decom_i: &[u8],
    c: &[u8],
    c_mult: &[u8],
    q_bar: &mut [u8],
    delta: &mut [u8],
    params: &Params,
) -> Option<[u8; MAX_LAMBDA_BYTES * 2]> {
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let ell = params.ell;
    let ell_bytes = params.ell_bytes();
    let ell_hat = params.ell_hat();
    let ell_hat_bytes = params.ell_hat_bytes();
    let tau = params.tau;
    let n_mult = params.n_mult;
    let n_mult_bytes = params.n_mult_bytes();
    let lmw = lambda - params.w_grind;
    let lmw_bytes = lmw.div_ceil(8);

    let mut i_delta = [0u16; MAX_TAU];
    decode_all_chall_3(&mut i_delta, chall_3, params);

    bf2_matrix_mul_tbl(
        &mut delta[..lb],
        chall_3,
        params.tables.w_crt,
        lmw,
        lambda,
        params.tables.w_crt_words,
    );

    let bavc_rec = bavc_reconstruct(decom_i, &i_delta[..tau], iv, params)?;

    let mut sd = vec![0u8; params.max_node_index(0) * lb];
    let mut scratch = vec![0u8; params.max_node_index(0) * ell_hat_bytes];
    let mut q = vec![0u8; lambda * ell_hat_bytes];

    let mut q_idx = 0usize;
    let mut sd_off = 0usize;
    for i in 0..tau {
        let ni = params.max_node_index(i);
        let id = usize::from(i_delta[i]);
        for j in 0..ni {
            if j < id {
                let dst_slot = (j ^ id) * lb;
                sd[dst_slot..dst_slot + lb]
                    .copy_from_slice(&bavc_rec.s[sd_off + j * lb..sd_off + (j + 1) * lb]);
            } else if j > id {
                let dst_slot = (j ^ id) * lb;
                sd[dst_slot..dst_slot + lb]
                    .copy_from_slice(&bavc_rec.s[sd_off + (j - 1) * lb..sd_off + j * lb]);
            }
        }

        let ki = convert_to_vole_with_scratch(
            iv,
            &sd,
            i,
            ell_hat_bytes,
            None,
            &mut q[q_idx * ell_hat_bytes..],
            params,
            &mut scratch,
        );
        if i != 0 {
            let c_i = &c[(i - 1) * ell_bytes..i * ell_bytes];
            for d in 0..ki {
                let row = &mut q[q_idx * ell_hat_bytes..q_idx * ell_hat_bytes + ell_bytes];
                masked_xor_inplace(row, c_i, ((id >> d) & 1) as u8);
                q_idx += 1;
            }
        } else {
            q_idx += ki;
        }
        sd_off += (ni - 1) * lb;
    }

    let mask_bits = ell_hat - ell;
    let mut q_columns = vec![0u8; mask_bits * lmw_bytes];
    transpose_matrix(
        &q[ell_bytes..],
        ell_hat_bytes,
        &mut q_columns,
        lmw_bytes,
        lmw,
        mask_bits,
    );

    let mut r_tilde_prime = vec![0u8; N_MASK * lmw_bytes];
    let max_depth0 = params.max_node_depth(0);
    for m in 0..N_MASK {
        let ell_m = m * max_depth0;
        project_tree_products(
            &q_columns[ell_m * lmw_bytes..],
            &mut r_tilde_prime[m * lmw_bytes..],
            lmw_bytes,
            params,
        );
    }

    let mut c_mult_by_e = vec![0u8; n_mult * N_MASK_BYTES];
    let mut q_tilde = vec![0u8; n_mult * N_MASK_BYTES];
    transpose_matrix(c_mult, n_mult_bytes, &mut c_mult_by_e, N_MASK_BYTES, N_MASK, n_mult);

    let g = params.tables.g;
    let g_words = params.tables.g_words;
    let mut l_e_all = vec![[0u8; MAX_LAMBDA_BYTES]; n_mult];
    let mut gamma_masks = vec![0u8; n_mult];
    for e in 0..n_mult {
        let l_e_prime = &mut l_e_all[e];
        let mut gamma_acc = 0u64;
        let g_base = e * g_words;
        for w_idx in 0..g_words {
            let row_off = w_idx * 64;
            let w_bits = (lmw - row_off).min(64);
            let mut coeff = g[g_base + w_idx] & bit_word_mask(w_bits);
            gamma_acc ^= coeff & load_src_word(chall_3, w_idx, lmw);
            while coeff != 0 {
                let bit = coeff.trailing_zeros() as usize;
                coeff &= coeff - 1;
                let r_off = (row_off + bit) * ell_hat_bytes;
                for j in 0..lb {
                    l_e_prime[j] ^= q[r_off + j];
                }
            }
        }
        gamma_masks[e] = 0u8.wrapping_sub((gamma_acc.count_ones() & 1) as u8);
    }
    h5_batch_verifier(iv, &l_e_all, &gamma_masks, &c_mult_by_e, &mut q_tilde, lambda);

    crt_transform_rows(q_dest, q_dest_stride, &q, ell_hat_bytes, ell_bytes, lmw, params);

    let mut gate_inputs = vec![0u8; N_MASK * n_mult_bytes];
    transpose_matrix(&q_tilde, N_MASK_BYTES, &mut gate_inputs, n_mult_bytes, n_mult, N_MASK);

    for m in 0..N_MASK {
        let mut first_prod = [0u8; MAX_LAMBDA_BYTES];
        bf2_matrix_mul_tbl(
            &mut first_prod[..lb],
            &r_tilde_prime[m * lmw_bytes..(m + 1) * lmw_bytes],
            params.tables.w_tree,
            lmw,
            lambda,
            params.tables.w_tree_words,
        );
        let mut second_prod = [0u8; MAX_LAMBDA_BYTES];
        bf2_matrix_mul_tbl(
            &mut second_prod[..lb],
            &gate_inputs[m * n_mult_bytes..(m + 1) * n_mult_bytes],
            params.tables.w_gate,
            n_mult,
            lambda,
            params.tables.w_gate_words,
        );
        xor_slice(
            &mut q_bar[m * lb..(m + 1) * lb],
            &first_prod[..lb],
            &second_prod[..lb],
        );
    }

    Some(bavc_rec.h)
}
