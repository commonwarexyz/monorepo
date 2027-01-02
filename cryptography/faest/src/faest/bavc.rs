//! Batch All-but-one Vector Commitment (BAVC) for FAEST v3.0.
//!
//! Batched AES expands seeds and commits leaves. The leaf hashes use the same
//! carry-less multiplication as the field operations.

use super::{
    buffer::Buffer,
    fields::{LeafWords, get_bit, leaf_hash_128_with, leaf_hash_192_with, leaf_hash_256_with},
    params::{IV_SIZE, MAX_LAMBDA_BYTES, Params},
    prg_batch,
    ro::{DOMAIN_H0, DOMAIN_H1, ShakeCtx, shake_h1_batch},
};
use alloc::{vec, vec::Vec};
use commonware_simd::{Operation, Simd, dispatch};

/// A seed tree with the commitments to its leaves. An opening publishes part of it.
pub(crate) struct Bavc {
    /// Digest of the commitments, which the signature binds.
    pub h: [u8; MAX_LAMBDA_BYTES * 2],
    /// Seeds of all nodes in heap order.
    pub k: Buffer<u8>,
    /// Commitments to the leaves in tree order.
    pub com: Buffer<u8>,
    /// Seeds that the leaves expand to, in tree order.
    pub sd: Buffer<u8>,
}

pub(crate) struct BavcRec {
    pub h: [u8; MAX_LAMBDA_BYTES * 2],
    pub s: Vec<u8>,
}

#[inline]
const fn pos_in_tree(i: usize, j: usize, params: &Params) -> usize {
    let half = 1usize << (params.k - 1);
    if j < half {
        params.l - 1 + params.tau * j + i
    } else {
        let mask = half - 1;
        params.l - 1 + params.tau * half + params.tau1 * (j & mask) + i
    }
}

#[inline]
const fn set_bit(buf: &mut [u8], idx: usize, val: u8) {
    let shift = idx & 7;
    buf[idx >> 3] = (buf[idx >> 3] & !(1u8 << shift)) | ((val & 1) << shift);
}

fn compute_uhash(uhash: &mut [u8], iv: &[u8; IV_SIZE], lambda: usize) {
    let mut ctx = ShakeCtx::new(lambda);
    ctx.update(iv);
    ctx.finalize_domain(DOMAIN_H0, uhash);
}

/// Expands all parents at a level in one AES-CTR batch. Each parent supplies the keys for its two
/// children.
fn generate_seeds(root_seed: &[u8], iv: &[u8; IV_SIZE], params: &Params) -> Buffer<u8> {
    let lb = params.lambda_bytes();
    let total_nodes = 2 * params.l - 1;
    let mut nodes = Buffer::new(total_nodes * lb);
    nodes[..lb].copy_from_slice(&root_seed[..lb]);

    // Heap indices give each parent a distinct tweak and its children consecutive output slots.
    let limit = params.l - 1;
    let mut level_start = 0usize;
    let mut level_len = 1usize;
    while level_start < limit {
        let count = level_len.min(limit - level_start);
        let child_start = 2 * level_start + 1;
        let (parents, children) = nodes.split_at_mut(child_start * lb);
        prg_batch(
            &parents[level_start * lb..(level_start + count) * lb],
            lb,
            iv,
            level_start as u32,
            1,
            &mut children[..count * 2 * lb],
            2 * lb,
            count,
            params.lambda,
        );
        level_start += level_len;
        level_len <<= 1;
    }
    nodes
}

/// Computes `count` FAEST (non-EM) leaf hashes and seed extractions inside one SIMD dispatch.
///
/// A verifier dispatches this. The words of a hash are a local then, which the compiler can keep in
/// registers. A signer dispatches [SecretLeafHashBatch] and wipes the words.
struct LeafHashBatch<'a> {
    sd_out: &'a mut [u8],
    com_out: &'a mut [u8],
    prg_buf: &'a [u8],
    uhash: &'a [u8],
    count: usize,
    lambda: usize,
}

impl LeafHashBatch<'_> {
    #[inline(always)]
    fn run<const LAMBDA: usize, S: Simd>(self, words: &mut LeafWords, simd: S) {
        let lb = LAMBDA / 8;
        let com_size = 3 * lb;
        let prg_stride = 4 * lb;
        for j in 0..self.count {
            let buf = &self.prg_buf[j * prg_stride..(j + 1) * prg_stride];
            let com = &mut self.com_out[j * com_size..(j + 1) * com_size];
            match LAMBDA {
                128 => leaf_hash_128_with(com, self.uhash, buf, words, simd),
                192 => leaf_hash_192_with(com, self.uhash, buf, words, simd),
                256 => leaf_hash_256_with(com, self.uhash, buf, words, simd),
                _ => unreachable!(),
            }
            self.sd_out[j * lb..(j + 1) * lb].copy_from_slice(&buf[..lb]);
        }
    }
}

impl<S: Simd> Operation<S> for LeafHashBatch<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.lambda {
            128 => self.run::<128, S>(&mut LeafWords::blank(), simd),
            192 => self.run::<192, S>(&mut LeafWords::blank(), simd),
            256 => self.run::<256, S>(&mut LeafWords::blank(), simd),
            _ => unreachable!(),
        }
    }
}

/// A [LeafHashBatch] over secret seeds. The caller wipes the words.
struct SecretLeafHashBatch<'a> {
    words: &'a mut LeafWords,
    batch: LeafHashBatch<'a>,
}

impl<S: Simd> Operation<S> for SecretLeafHashBatch<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let Self { words, batch } = self;
        match batch.lambda {
            128 => batch.run::<128, S>(words, simd),
            192 => batch.run::<192, S>(words, simd),
            256 => batch.run::<256, S>(words, simd),
            _ => unreachable!(),
        }
    }
}

/// Commits to all `L` leaves of the BAVC tree.
pub(crate) fn bavc_commit(
    words: &mut LeafWords,
    root_key: &[u8],
    iv: &[u8; IV_SIZE],
    params: &Params,
) -> Bavc {
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let com_size = params.com_size();
    let nodes = generate_seeds(root_key, iv, params);

    let mut com = Buffer::new(params.l * com_size);
    let mut sd = Buffer::new(params.l * lb);
    let mut h1_com_ctx = ShakeCtx::new(lambda);

    // Even-Mansour uses leaf seeds directly. The AES variants derive both seeds and commitments
    // from the expanded leaves.
    if params.is_em {
        let mut offset = 0usize;
        for i in 0..params.tau {
            let n_i = params.max_node_index(i);
            let sd_slice = &mut sd[offset * lb..(offset + n_i) * lb];
            for j in 0..n_i {
                let alpha = pos_in_tree(i, j, params);
                sd_slice[j * lb..(j + 1) * lb]
                    .copy_from_slice(&nodes[alpha * lb..(alpha + 1) * lb]);
            }
            let com_slice = &mut com[offset * com_size..(offset + n_i) * com_size];
            prg_batch(
                sd_slice,
                lb,
                iv,
                (i + params.l - 1) as u32,
                0,
                com_slice,
                com_size,
                n_i,
                lambda,
            );
            offset += n_i;
        }
    } else {
        let max_n = params.max_node_index(0);
        let mut leaf_keys = Buffer::new(max_n * lb);
        let mut uhash = [0u8; MAX_LAMBDA_BYTES * 3];
        compute_uhash(&mut uhash[..3 * lb], iv, lambda);
        let mut prg_buf = Buffer::new(max_n * 4 * lb);

        let mut offset = 0usize;
        for i in 0..params.tau {
            let n_i = params.max_node_index(i);
            for j in 0..n_i {
                let alpha = pos_in_tree(i, j, params);
                leaf_keys[j * lb..(j + 1) * lb]
                    .copy_from_slice(&nodes[alpha * lb..(alpha + 1) * lb]);
            }
            prg_batch(
                &leaf_keys[..n_i * lb],
                lb,
                iv,
                (i + params.l - 1) as u32,
                0,
                &mut prg_buf[..n_i * 4 * lb],
                4 * lb,
                n_i,
                lambda,
            );
            let sd_slice = &mut sd[offset * lb..(offset + n_i) * lb];
            let com_slice = &mut com[offset * com_size..(offset + n_i) * com_size];
            dispatch(SecretLeafHashBatch {
                words,
                batch: LeafHashBatch {
                    sd_out: sd_slice,
                    com_out: com_slice,
                    prg_buf: &prg_buf[..n_i * 4 * lb],
                    uhash: &uhash[..3 * lb],
                    count: n_i,
                    lambda,
                },
            });
            offset += n_i;
        }
    }

    // Group equal-depth trees so the inputs to each batch of H1 have the same length.
    let mut hi_all = [[0u8; MAX_LAMBDA_BYTES * 2]; super::params::MAX_TAU];
    let mut slices: [&[u8]; super::params::MAX_TAU] = [&[]; super::params::MAX_TAU];
    let mut offset = 0usize;
    for (i, slot) in slices.iter_mut().enumerate().take(params.tau) {
        let len = params.max_node_index(i) * com_size;
        *slot = &com[offset..offset + len];
        offset += len;
    }
    if params.tau1 > 0 {
        shake_h1_batch(&slices[..params.tau1], lambda, &mut hi_all[..params.tau1]);
    }
    if params.tau > params.tau1 {
        shake_h1_batch(
            &slices[params.tau1..params.tau],
            lambda,
            &mut hi_all[params.tau1..params.tau],
        );
    }

    // Bind the per-tree digests in tree order, independent of batch width.
    for hi in &hi_all[..params.tau] {
        h1_com_ctx.update(&hi[..2 * lb]);
    }

    let mut h = [0u8; MAX_LAMBDA_BYTES * 2];
    h1_com_ctx.finalize_domain(DOMAIN_H1, &mut h[..2 * lb]);
    Bavc {
        h,
        k: nodes,
        com,
        sd,
    }
}

/// Opens all but one leaf per tree. Returns `false` if the opening needs more than `t_open` sibling
/// seeds.
///
/// `s` has a bit for each node. A signer that tries several openings uses it again.
pub(crate) fn bavc_open(
    decom_i: &mut [u8],
    vc: &Bavc,
    i_delta: &[u16],
    s: &mut [u8],
    params: &Params,
) -> bool {
    let l = params.l;
    let lb = params.lambda_bytes();
    let tau = params.tau;
    let com_size = params.com_size();

    // Count each node on a hidden path once. Paths can share ancestors.
    s.fill(0);
    let mut nh = 0usize;

    for (i, &delta_i) in i_delta.iter().enumerate().take(tau) {
        let mut alpha = pos_in_tree(i, usize::from(delta_i), params);
        set_bit(s, alpha, 1);
        nh += 1;
        while alpha > 0 && get_bit(s, (alpha - 1) / 2) == 0 {
            alpha = (alpha - 1) / 2;
            set_bit(s, alpha, 1);
            nh += 1;
        }
    }

    // The marked tree has tau leaves and tau - 1 branching nodes. Each remaining node has exactly
    // one unmarked child whose seed must appear in the opening.
    if nh - 2 * tau + 1 > params.t_open {
        return false;
    }

    // Write the hidden commitments first, then the sibling seeds in descending parent order.
    let mut pos = 0usize;
    let mut com_off = 0usize;
    for (i, &delta_i) in i_delta.iter().enumerate().take(tau) {
        let src_off = com_off + usize::from(delta_i) * com_size;
        decom_i[pos..pos + com_size].copy_from_slice(&vc.com[src_off..src_off + com_size]);
        pos += com_size;
        com_off += params.max_node_index(i) * com_size;
    }

    for i in (0..(l - 1)).rev() {
        let b_left = get_bit(s, 2 * i + 1);
        let b_right = get_bit(s, 2 * i + 2);
        if (b_left ^ b_right) == 1 {
            let alpha = 2 * i + 1 + usize::from(b_left);
            decom_i[pos..pos + lb].copy_from_slice(&vc.k[alpha * lb..(alpha + 1) * lb]);
            pos += lb;
        }
    }

    // Pad the opening to its fixed encoded size.
    let total_len = com_size * tau + params.t_open * lb;
    decom_i[pos..total_len].fill(0);
    true
}

fn reconstruct_keys(
    leaves: &mut [u8],
    decom_i: &[u8],
    i_delta: &[u16],
    iv: &[u8; IV_SIZE],
    params: &Params,
) -> bool {
    let l = params.l;
    let lb = params.lambda_bytes();
    let tau = params.tau;
    let nodes_start = params.com_size() * tau;
    let nodes_end = nodes_start + params.t_open * lb;

    let mut s = vec![0u8; (2 * l - 1).div_ceil(8)];
    for (i, &delta_i) in i_delta.iter().enumerate().take(tau) {
        let alpha = pos_in_tree(i, usize::from(delta_i), params);
        set_bit(&mut s, alpha, 1);
    }

    // Collect revealed subtree roots in reverse tree-index order and validate decommitment padding.
    let mut revealed = Vec::with_capacity(params.t_open);
    let mut cursor = nodes_start;
    for i in (0..(l - 1)).rev() {
        let b_left = get_bit(&s, 2 * i + 1);
        let b_right = get_bit(&s, 2 * i + 2);
        set_bit(&mut s, i, b_left | b_right);
        if (b_left ^ b_right) == 1 {
            if cursor == nodes_end {
                return false;
            }
            let alpha = 2 * i + 1 + usize::from(b_left);
            revealed.push((alpha, cursor));
            cursor += lb;
        }
    }

    // Trailing unused decommitment bytes must be zero.
    if decom_i[cursor..nodes_end].iter().any(|&b| b != 0) {
        return false;
    }

    // Expand one level at a time. The revealed roots are in descending node order, so popping them
    // gives the next level in ascending order.
    let mut nodes = vec![0u8; (2 * l - 1) * lb];
    let limit = l - 1;
    let mut level_start = 0usize;
    let mut level_len = 1usize;
    let mut active = false;
    while level_start < limit {
        let count = level_len.min(limit - level_start);
        let level_end = level_start + count;
        while let Some(&(alpha, off)) = revealed.last() {
            if alpha >= level_end {
                break;
            }
            revealed.pop();
            nodes[alpha * lb..(alpha + 1) * lb].copy_from_slice(&decom_i[off..off + lb]);
            active = true;
        }
        if active {
            let child_start = 2 * level_start + 1;
            let (parents, children) = nodes.split_at_mut(child_start * lb);
            prg_batch(
                &parents[level_start * lb..level_end * lb],
                lb,
                iv,
                level_start as u32,
                1,
                &mut children[..count * 2 * lb],
                2 * lb,
                count,
                params.lambda,
            );
        }
        level_start += level_len;
        level_len <<= 1;
    }

    // Copy revealed leaves that needed no expansion.
    for (alpha, off) in revealed {
        nodes[alpha * lb..(alpha + 1) * lb].copy_from_slice(&decom_i[off..off + lb]);
    }

    // Return leaves in tree order, skipping the hidden leaf in each tree.
    let mut out_idx = 0usize;
    for (i, &delta_i) in i_delta.iter().enumerate().take(tau) {
        let n_i = params.max_node_index(i);
        let hidden = usize::from(delta_i);
        for j in 0..n_i {
            if j != hidden {
                let alpha = pos_in_tree(i, j, params);
                leaves[out_idx * lb..(out_idx + 1) * lb]
                    .copy_from_slice(&nodes[alpha * lb..(alpha + 1) * lb]);
                out_idx += 1;
            }
        }
    }
    true
}

/// Reconstructs all revealed leaves and recomputes the root commitment `h`.
pub(crate) fn bavc_reconstruct(
    decom_i: &[u8],
    i_delta: &[u16],
    iv: &[u8; IV_SIZE],
    params: &Params,
) -> Option<BavcRec> {
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let com_size = params.com_size();
    let mut leaves = vec![0u8; (params.l - params.tau) * lb];

    // Reject malformed openings before deriving any leaf commitments.
    if !reconstruct_keys(&mut leaves, decom_i, i_delta, iv, params) {
        return None;
    }

    let mut com_all = vec![0u8; params.l * com_size];
    let max_n = params.max_node_index(0);

    // Insert the supplied commitment at each hidden index and recompute the other commitments.
    if params.is_em {
        let mut leaf_off = 0usize;
        let mut com_off = 0usize;
        for i in 0..params.tau {
            let n_i = params.max_node_index(i);
            let revealed = n_i - 1;
            let hidden = usize::from(i_delta[i]);
            let dst = &mut com_all[com_off..com_off + n_i * com_size];
            prg_batch(
                &leaves[leaf_off * lb..(leaf_off + revealed) * lb],
                lb,
                iv,
                (i + params.l - 1) as u32,
                0,
                &mut dst[..revealed * com_size],
                com_size,
                revealed,
                lambda,
            );
            dst.copy_within(
                hidden * com_size..revealed * com_size,
                (hidden + 1) * com_size,
            );
            dst[hidden * com_size..(hidden + 1) * com_size]
                .copy_from_slice(&decom_i[i * com_size..(i + 1) * com_size]);
            leaf_off += revealed;
            com_off += n_i * com_size;
        }
    } else {
        let mut uhash = [0u8; MAX_LAMBDA_BYTES * 3];
        compute_uhash(&mut uhash[..3 * lb], iv, lambda);
        let mut prg_buf = vec![0u8; max_n * 4 * lb];

        let mut leaf_off = 0usize;
        let mut com_off = 0usize;
        for i in 0..params.tau {
            let n_i = params.max_node_index(i);
            let revealed = n_i - 1;
            let hidden = usize::from(i_delta[i]);
            let leaf_slice = &mut leaves[leaf_off * lb..(leaf_off + revealed) * lb];
            let dst = &mut com_all[com_off..com_off + n_i * com_size];
            prg_batch(
                leaf_slice,
                lb,
                iv,
                (i + params.l - 1) as u32,
                0,
                &mut prg_buf[..revealed * 4 * lb],
                4 * lb,
                revealed,
                lambda,
            );
            dispatch(LeafHashBatch {
                sd_out: leaf_slice,
                com_out: &mut dst[..revealed * com_size],
                prg_buf: &prg_buf[..revealed * 4 * lb],
                uhash: &uhash[..3 * lb],
                count: revealed,
                lambda,
            });
            dst.copy_within(
                hidden * com_size..revealed * com_size,
                (hidden + 1) * com_size,
            );
            dst[hidden * com_size..(hidden + 1) * com_size]
                .copy_from_slice(&decom_i[i * com_size..(i + 1) * com_size]);
            leaf_off += revealed;
            com_off += n_i * com_size;
        }
    }

    // Hash each complete tree with the same grouping and order as the commitment.
    let mut hi_all = [[0u8; MAX_LAMBDA_BYTES * 2]; super::params::MAX_TAU];
    let mut slices: [&[u8]; super::params::MAX_TAU] = [&[]; super::params::MAX_TAU];
    let mut com_off = 0usize;
    for (i, slot) in slices.iter_mut().enumerate().take(params.tau) {
        let len = params.max_node_index(i) * com_size;
        *slot = &com_all[com_off..com_off + len];
        com_off += len;
    }
    if params.tau1 > 0 {
        shake_h1_batch(&slices[..params.tau1], lambda, &mut hi_all[..params.tau1]);
    }
    if params.tau > params.tau1 {
        shake_h1_batch(
            &slices[params.tau1..params.tau],
            lambda,
            &mut hi_all[params.tau1..params.tau],
        );
    }

    let mut h1_com_ctx = ShakeCtx::new(lambda);
    for hi in &hi_all[..params.tau] {
        h1_com_ctx.update(&hi[..2 * lb]);
    }
    let mut h = [0u8; MAX_LAMBDA_BYTES * 2];
    h1_com_ctx.finalize_domain(DOMAIN_H1, &mut h[..2 * lb]);
    Some(BavcRec { h, s: leaves })
}
