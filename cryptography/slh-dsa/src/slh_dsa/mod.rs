//! Core FIPS 205 SLH-DSA algorithms parameterized over a [HashSuite] and [ParamSpec].

mod blake3_simd;
pub(crate) mod hashes;
mod sha2_simd;
mod shake_simd;

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use hashes::HashSuite;

/// Maximum hash output length `n` across all FIPS 205 parameter sets (Category 5 = 32 B).
pub(crate) const MAX_N: usize = 32;

/// Maximum message digest length `m` across all FIPS 205 parameter sets (256f = 49 B).
pub(crate) const MAX_M: usize = 49;

/// Maximum WOTS+ chain count `len = 2 * n + 3` across all FIPS 205 parameter sets (256 = 67).
const MAX_WOTS_LEN: usize = 2 * MAX_N + 3;

/// Full FIPS 205 address length in bytes.
pub(crate) const ADRS_LEN: usize = 32;

/// Compressed FIPS 205 address length for SHA-2 parameter sets in bytes.
pub(crate) const ADRS_COMPRESSED_LEN: usize = 22;

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

/// FIPS 205 32-byte address (`ADRS`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Adrs {
    bytes: [u8; ADRS_LEN],
}

impl Adrs {
    #[inline]
    pub(crate) const fn as_bytes(&self) -> &[u8; ADRS_LEN] {
        &self.bytes
    }

    /// Returns the 22-byte compressed address `ADRS^c` used by SHA-2 parameter sets.
    #[inline]
    pub(crate) fn compressed(&self) -> [u8; ADRS_COMPRESSED_LEN] {
        let mut out = [0u8; ADRS_COMPRESSED_LEN];
        out[0] = self.bytes[3];
        out[1..9].copy_from_slice(&self.bytes[8..16]);
        out[9] = self.bytes[19];
        out[10..22].copy_from_slice(&self.bytes[20..32]);
        out
    }

    #[inline]
    pub(crate) fn set_layer_address(&mut self, layer: u32) {
        self.bytes[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    #[inline]
    pub(crate) fn set_tree_address(&mut self, tree: u64) {
        self.bytes[4..8].fill(0);
        self.bytes[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    #[inline]
    pub(crate) fn set_type_and_clear(&mut self, ty: u32) {
        self.bytes[16..20].copy_from_slice(&ty.to_be_bytes());
        self.bytes[20..32].fill(0);
    }

    #[inline]
    pub(crate) fn set_key_pair_address(&mut self, kp: u32) {
        self.bytes[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    pub(crate) const fn key_pair_address(&self) -> u32 {
        u32::from_be_bytes([
            self.bytes[20],
            self.bytes[21],
            self.bytes[22],
            self.bytes[23],
        ])
    }

    #[inline]
    pub(crate) fn set_chain_address(&mut self, chain: u32) {
        self.bytes[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    pub(crate) fn set_hash_address(&mut self, hash: u32) {
        self.bytes[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    #[inline]
    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.bytes[24..28].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.bytes[28..32].copy_from_slice(&index.to_be_bytes());
    }
}

/// Compile-time FIPS 205 parameter set constants (Table 2).
#[derive(Clone, Copy, Debug)]
pub struct ParamSpec {
    pub(crate) n: usize,
    pub(crate) h: usize,
    pub(crate) d: usize,
    pub(crate) h_prime: usize,
    pub(crate) a: usize,
    pub(crate) k: usize,
    pub(crate) m: usize,
}

impl ParamSpec {
    pub(crate) const fn wots_len(&self) -> usize {
        2 * self.n + 3
    }

    pub(crate) const fn sig_len(&self) -> usize {
        let fors = self.k * (1 + self.a) * self.n;
        let ht = self.d * (self.wots_len() + self.h_prime) * self.n;
        self.n + fors + ht
    }
}

pub(crate) const SPEC_128S: ParamSpec = ParamSpec {
    n: 16,
    h: 63,
    d: 7,
    h_prime: 9,
    a: 12,
    k: 14,
    m: 30,
};

pub(crate) const SPEC_128F: ParamSpec = ParamSpec {
    n: 16,
    h: 66,
    d: 22,
    h_prime: 3,
    a: 6,
    k: 33,
    m: 34,
};

pub(crate) const SPEC_192S: ParamSpec = ParamSpec {
    n: 24,
    h: 63,
    d: 7,
    h_prime: 9,
    a: 14,
    k: 17,
    m: 39,
};

pub(crate) const SPEC_192F: ParamSpec = ParamSpec {
    n: 24,
    h: 66,
    d: 22,
    h_prime: 3,
    a: 8,
    k: 33,
    m: 42,
};

pub(crate) const SPEC_256S: ParamSpec = ParamSpec {
    n: 32,
    h: 64,
    d: 8,
    h_prime: 8,
    a: 14,
    k: 22,
    m: 47,
};

pub(crate) const SPEC_256F: ParamSpec = ParamSpec {
    n: 32,
    h: 68,
    d: 17,
    h_prime: 4,
    a: 9,
    k: 35,
    m: 49,
};

/// FIPS 205 Algorithm 4: `base_2^b(X, b, out_len)`.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    let mut inp = 0usize;
    let mut bits = 0usize;
    let mut total = 0u64;
    let mask = (1u64 << b) - 1;
    for slot in out.iter_mut() {
        while bits < b {
            total = (total << 8) | u64::from(x[inp]);
            inp += 1;
            bits += 8;
        }
        bits -= b;
        *slot = ((total >> bits) & mask) as u32;
    }
}

/// Computes the WOTS+ message + checksum base-16 digits (`len = 2 * n + 3`).
fn wots_digits(msg: &[u8], n: usize, digits: &mut [u32; MAX_WOTS_LEN]) {
    let len1 = 2 * n;
    let mut csum = 0u32;
    for i in 0..n {
        let hi = u32::from(msg[i] >> 4);
        let lo = u32::from(msg[i] & 0x0f);
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi) + (15 - lo);
    }
    // len2 = 3, lg_w = 4 -> csum <<= 4, 2 big-endian bytes, extract 3 nibbles.
    let csum_shifted = (csum << 4) as u16;
    let csum_bytes = csum_shifted.to_be_bytes();
    digits[len1] = u32::from(csum_bytes[0] >> 4);
    digits[len1 + 1] = u32::from(csum_bytes[0] & 0x0f);
    digits[len1 + 2] = u32::from(csum_bytes[1] >> 4);
}

/// FIPS 205 Algorithm 5: WOTS+ chaining function.
#[inline]
fn chain<H: HashSuite>(
    ctx: &H::Context,
    val: &mut [u8; MAX_N],
    start: u32,
    steps: u32,
    adrs: &mut Adrs,
    n: usize,
) {
    let mut tmp = [0u8; MAX_N];
    for j in start..start + steps {
        adrs.set_hash_address(j);
        H::f(ctx, adrs, &val[..n], n, &mut tmp[..n]);
        val[..n].copy_from_slice(&tmp[..n]);
    }
}

/// FIPS 205 Algorithm 6: `wots_pkGen`, batched 16 chains at a time.
fn wots_pk_gen<H: HashSuite>(
    ctx: &H::Context,
    sk_seed: &[u8],
    adrs: &Adrs,
    n: usize,
    out: &mut [u8; MAX_N],
) {
    let len = 2 * n + 3;
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());

    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    hash_adrs.set_key_pair_address(adrs.key_pair_address());

    let mut tmp = [0u8; MAX_WOTS_LEN * MAX_N];
    let mut batch_sk_adrs = [sk_adrs; 16];
    let mut batch_hash_adrs = [hash_adrs; 16];
    let mut vals = [[0u8; MAX_N]; 16];

    let mut chain_idx = 0usize;
    while chain_idx < len {
        let count = (len - chain_idx).min(16);
        for lane in 0..count {
            let c = (chain_idx + lane) as u32;
            batch_sk_adrs[lane].set_chain_address(c);
            batch_hash_adrs[lane].set_chain_address(c);
        }
        H::prf_batch(ctx, sk_seed, &batch_sk_adrs, count, n, &mut vals);
        H::f_chain_batch(ctx, &mut batch_hash_adrs, count, &mut vals, 0, 15, n);
        for (lane, val) in vals.iter().enumerate().take(count) {
            let off = (chain_idx + lane) * n;
            tmp[off..off + n].copy_from_slice(&val[..n]);
        }
        chain_idx += count;
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    H::t_l(ctx, &pk_adrs, &tmp[..len * n], n, &mut out[..n]);
}

/// FIPS 205 Algorithm 7: `wots_sign`, writing `len * n` bytes into `sig_out`.
fn wots_sign<H: HashSuite>(
    ctx: &H::Context,
    msg: &[u8],
    sk_seed: &[u8],
    adrs: &Adrs,
    n: usize,
    sig_out: &mut [u8],
) {
    let len = 2 * n + 3;
    let mut digits = [0u32; MAX_WOTS_LEN];
    wots_digits(msg, n, &mut digits);

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());

    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    hash_adrs.set_key_pair_address(adrs.key_pair_address());

    // Batch-derive all secret chain starts in groups of 16.
    let mut batch_sk_adrs = [sk_adrs; 16];
    let mut vals = [[0u8; MAX_N]; 16];
    let mut chain_idx = 0usize;
    while chain_idx < len {
        let count = (len - chain_idx).min(16);
        for (lane, a) in batch_sk_adrs.iter_mut().enumerate().take(count) {
            a.set_chain_address((chain_idx + lane) as u32);
        }
        H::prf_batch(ctx, sk_seed, &batch_sk_adrs, count, n, &mut vals);
        for (lane, val) in vals.iter_mut().enumerate().take(count) {
            let idx = chain_idx + lane;
            hash_adrs.set_chain_address(idx as u32);
            chain::<H>(ctx, val, 0, digits[idx], &mut hash_adrs, n);
            sig_out[idx * n..(idx + 1) * n].copy_from_slice(&val[..n]);
        }
        chain_idx += count;
    }
}

/// FIPS 205 Algorithm 8: `wots_pkFromSig`.
fn wots_pk_from_sig<H: HashSuite>(
    ctx: &H::Context,
    sig: &[u8],
    msg: &[u8],
    adrs: &Adrs,
    n: usize,
    out: &mut [u8; MAX_N],
) {
    let len = 2 * n + 3;
    let mut digits = [0u32; MAX_WOTS_LEN];
    wots_digits(msg, n, &mut digits);

    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    hash_adrs.set_key_pair_address(adrs.key_pair_address());

    let mut tmp = [0u8; MAX_WOTS_LEN * MAX_N];
    let mut val = [0u8; MAX_N];
    for (i, &d) in digits.iter().enumerate().take(len) {
        val[..n].copy_from_slice(&sig[i * n..(i + 1) * n]);
        hash_adrs.set_chain_address(i as u32);
        chain::<H>(ctx, &mut val, d, 15 - d, &mut hash_adrs, n);
        tmp[i * n..(i + 1) * n].copy_from_slice(&val[..n]);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    H::t_l(ctx, &pk_adrs, &tmp[..len * n], n, &mut out[..n]);
}

/// Computes an XMSS subtree root (height `h_prime <= 9`) in one pass and optionally records the
/// authentication path for `target_leaf` into `auth_out`.
#[allow(clippy::too_many_arguments)]
fn xmss_tree<H: HashSuite>(
    ctx: &H::Context,
    sk_seed: &[u8],
    adrs: &Adrs,
    h_prime: usize,
    n: usize,
    target_leaf: Option<u32>,
    mut auth_out: Option<&mut [u8]>,
    root_out: &mut [u8; MAX_N],
) {
    let num_leaves = 1usize << h_prime;
    let mut stack = [[0u8; MAX_N]; 16];
    let mut heights = [0usize; 16];
    let mut top = 0usize;

    let mut leaf_adrs = *adrs;
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);

    for leaf in 0..num_leaves {
        leaf_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        leaf_adrs.set_key_pair_address(leaf as u32);
        let mut node = [0u8; MAX_N];
        wots_pk_gen::<H>(ctx, sk_seed, &leaf_adrs, n, &mut node);

        let mut height = 0usize;
        let mut idx = leaf as u32;
        if let (Some(target), Some(auth)) = (target_leaf, auth_out.as_deref_mut())
            && idx == (target ^ 1)
        {
            auth[..n].copy_from_slice(&node[..n]);
        }

        while top > 0 && heights[top - 1] == height {
            top -= 1;
            let left = stack[top];
            idx >>= 1;
            height += 1;
            tree_adrs.set_tree_height(height as u32);
            tree_adrs.set_tree_index(idx);
            let mut parent = [0u8; MAX_N];
            H::h(ctx, &tree_adrs, &left[..n], &node[..n], n, &mut parent[..n]);
            node = parent;

            if let (Some(target), Some(auth)) = (target_leaf, auth_out.as_deref_mut())
                && height < h_prime
                && idx == ((target >> height) ^ 1)
            {
                auth[height * n..(height + 1) * n].copy_from_slice(&node[..n]);
            }
        }
        stack[top] = node;
        heights[top] = height;
        top += 1;
    }

    debug_assert_eq!(top, 1);
    root_out[..n].copy_from_slice(&stack[0][..n]);
}

/// FIPS 205 Algorithm 11: `xmss_pkFromSig`.
#[allow(clippy::too_many_arguments)]
fn xmss_pk_from_sig<H: HashSuite>(
    ctx: &H::Context,
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8],
    adrs: &Adrs,
    h_prime: usize,
    n: usize,
    root_out: &mut [u8; MAX_N],
) {
    let wots_bytes = (2 * n + 3) * n;
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    wots_adrs.set_key_pair_address(idx);
    let mut node = [0u8; MAX_N];
    wots_pk_from_sig::<H>(ctx, &sig_xmss[..wots_bytes], msg, &wots_adrs, n, &mut node);

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    let auth = &sig_xmss[wots_bytes..];
    let mut cur_idx = idx;
    let mut parent = [0u8; MAX_N];
    for k in 0..h_prime {
        let sib = &auth[k * n..(k + 1) * n];
        let is_right = (cur_idx & 1) == 1;
        cur_idx >>= 1;
        tree_adrs.set_tree_height((k + 1) as u32);
        tree_adrs.set_tree_index(cur_idx);
        if is_right {
            H::h(ctx, &tree_adrs, sib, &node[..n], n, &mut parent[..n]);
        } else {
            H::h(ctx, &tree_adrs, &node[..n], sib, n, &mut parent[..n]);
        }
        node[..n].copy_from_slice(&parent[..n]);
    }
    root_out[..n].copy_from_slice(&node[..n]);
}

/// Computes one FORS tree (height `a <= 14`) using 16-lane SIMD leaf generation, writing the
/// secret value and authentication path for `target_local` into `sig_tree_out` and returning the
/// tree root.
#[allow(clippy::too_many_arguments)]
fn fors_tree_sign<H: HashSuite>(
    ctx: &H::Context,
    sk_seed: &[u8],
    adrs: &Adrs,
    tree_idx: u32,
    a: usize,
    n: usize,
    target_local: u32,
    sig_tree_out: &mut [u8],
    root_out: &mut [u8; MAX_N],
) {
    let leaves = 1usize << a;
    let base_idx = tree_idx << a;

    let mut stack = [[0u8; MAX_N]; 20];
    let mut heights = [0usize; 20];
    let mut top = 0usize;

    let mut sk_adrs_tmpl = *adrs;
    sk_adrs_tmpl.set_type_and_clear(ADRS_FORS_PRF);
    sk_adrs_tmpl.set_key_pair_address(adrs.key_pair_address());

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_FORS_TREE);
    tree_adrs.set_key_pair_address(adrs.key_pair_address());

    let mut batch_sk_adrs = [sk_adrs_tmpl; 16];
    let mut batch_leaf_adrs = [tree_adrs; 16];
    let mut sk_vals = [[0u8; MAX_N]; 16];
    let mut leaf_vals = [[0u8; MAX_N]; 16];

    let mut leaf_base = 0usize;
    while leaf_base < leaves {
        let count = (leaves - leaf_base).min(16);
        for lane in 0..count {
            let global_idx = base_idx + (leaf_base + lane) as u32;
            batch_sk_adrs[lane].set_tree_index(global_idx);
            batch_leaf_adrs[lane].set_tree_height(0);
            batch_leaf_adrs[lane].set_tree_index(global_idx);
        }
        H::prf_batch(ctx, sk_seed, &batch_sk_adrs, count, n, &mut sk_vals);
        H::f_batch(ctx, &batch_leaf_adrs, count, &sk_vals, n, &mut leaf_vals);

        for lane in 0..count {
            let local_idx = (leaf_base + lane) as u32;
            if local_idx == target_local {
                sig_tree_out[..n].copy_from_slice(&sk_vals[lane][..n]);
            }
            let mut node = leaf_vals[lane];
            let mut height = 0usize;
            let mut idx_in_tree = local_idx;
            if idx_in_tree == (target_local ^ 1) {
                sig_tree_out[n..2 * n].copy_from_slice(&node[..n]);
            }

            while top > 0 && heights[top - 1] == height {
                top -= 1;
                let left = stack[top];
                idx_in_tree >>= 1;
                height += 1;
                tree_adrs.set_tree_height(height as u32);
                tree_adrs.set_tree_index((tree_idx << (a - height)) + idx_in_tree);
                let mut parent = [0u8; MAX_N];
                H::h(ctx, &tree_adrs, &left[..n], &node[..n], n, &mut parent[..n]);
                node = parent;

                if height < a && idx_in_tree == ((target_local >> height) ^ 1) {
                    let off = (1 + height) * n;
                    sig_tree_out[off..off + n].copy_from_slice(&node[..n]);
                }
            }
            stack[top] = node;
            heights[top] = height;
            top += 1;
        }
        leaf_base += count;
    }

    debug_assert_eq!(top, 1);
    root_out[..n].copy_from_slice(&stack[0][..n]);
}

/// FIPS 205 Algorithm 16 + 17 combined: signs `md` with FORS and returns the FORS public key.
fn fors_sign_and_pk<H: HashSuite>(
    ctx: &H::Context,
    md: &[u8],
    sk_seed: &[u8],
    adrs: &Adrs,
    spec: &ParamSpec,
    sig_fors_out: &mut [u8],
    fors_pk_out: &mut [u8; MAX_N],
) {
    let mut indices = [0u32; 35];
    base_2b(md, spec.a, &mut indices[..spec.k]);

    let tree_sig_len = (1 + spec.a) * spec.n;
    let mut roots = [0u8; 35 * MAX_N];
    let mut root = [0u8; MAX_N];
    for i in 0..spec.k {
        fors_tree_sign::<H>(
            ctx,
            sk_seed,
            adrs,
            i as u32,
            spec.a,
            spec.n,
            indices[i],
            &mut sig_fors_out[i * tree_sig_len..(i + 1) * tree_sig_len],
            &mut root,
        );
        roots[i * spec.n..(i + 1) * spec.n].copy_from_slice(&root[..spec.n]);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    H::t_l(
        ctx,
        &pk_adrs,
        &roots[..spec.k * spec.n],
        spec.n,
        &mut fors_pk_out[..spec.n],
    );
}

/// FIPS 205 Algorithm 17: `fors_pkFromSig`.
fn fors_pk_from_sig<H: HashSuite>(
    ctx: &H::Context,
    sig_fors: &[u8],
    md: &[u8],
    adrs: &Adrs,
    spec: &ParamSpec,
    fors_pk_out: &mut [u8; MAX_N],
) {
    let mut indices = [0u32; 35];
    base_2b(md, spec.a, &mut indices[..spec.k]);

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_FORS_TREE);
    tree_adrs.set_key_pair_address(adrs.key_pair_address());

    let tree_sig_len = (1 + spec.a) * spec.n;
    let mut roots = [0u8; 35 * MAX_N];
    let mut node = [0u8; MAX_N];
    let mut parent = [0u8; MAX_N];

    for (i, &local_idx) in indices.iter().enumerate().take(spec.k) {
        let entry = &sig_fors[i * tree_sig_len..(i + 1) * tree_sig_len];
        let sk_val = &entry[..spec.n];
        let auth = &entry[spec.n..];

        let mut global_idx = ((i as u32) << spec.a) + local_idx;
        tree_adrs.set_tree_height(0);
        tree_adrs.set_tree_index(global_idx);
        H::f(ctx, &tree_adrs, sk_val, spec.n, &mut node[..spec.n]);

        for j in 0..spec.a {
            let sib = &auth[j * spec.n..(j + 1) * spec.n];
            let is_right = (local_idx >> j) & 1 == 1;
            global_idx >>= 1;
            tree_adrs.set_tree_height((j + 1) as u32);
            tree_adrs.set_tree_index(global_idx);
            if is_right {
                H::h(
                    ctx,
                    &tree_adrs,
                    sib,
                    &node[..spec.n],
                    spec.n,
                    &mut parent[..spec.n],
                );
            } else {
                H::h(
                    ctx,
                    &tree_adrs,
                    &node[..spec.n],
                    sib,
                    spec.n,
                    &mut parent[..spec.n],
                );
            }
            node[..spec.n].copy_from_slice(&parent[..spec.n]);
        }
        roots[i * spec.n..(i + 1) * spec.n].copy_from_slice(&node[..spec.n]);
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    H::t_l(
        ctx,
        &pk_adrs,
        &roots[..spec.k * spec.n],
        spec.n,
        &mut fors_pk_out[..spec.n],
    );
}

/// Parses `(md, idx_tree, idx_leaf)` from the `m`-byte `H_msg` digest.
fn split_digest(digest: &[u8], spec: &ParamSpec) -> (usize, u64, u32) {
    let ka_bytes = (spec.k * spec.a).div_ceil(8);
    let tree_bits = spec.h - spec.h_prime;
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bytes = spec.h_prime.div_ceil(8);

    let mut idx_tree = 0u64;
    for &b in &digest[ka_bytes..ka_bytes + tree_bytes] {
        idx_tree = (idx_tree << 8) | u64::from(b);
    }
    if tree_bits < 64 {
        idx_tree &= (1u64 << tree_bits) - 1;
    }

    let mut idx_leaf = 0u32;
    for &b in &digest[ka_bytes + tree_bytes..ka_bytes + tree_bytes + leaf_bytes] {
        idx_leaf = (idx_leaf << 8) | u32::from(b);
    }
    idx_leaf &= (1u32 << spec.h_prime) - 1;

    (ka_bytes, idx_tree, idx_leaf)
}

/// FIPS 205 Algorithm 18: `slh_keygen_internal`.
///
/// Computes `PK.root` from `(SK.seed, PK.seed)` and returns `PK.root[..n]`.
pub(crate) fn keygen_internal<H: HashSuite>(
    sk_seed: &[u8],
    pk_seed: &[u8],
    spec: &ParamSpec,
) -> [u8; MAX_N] {
    let ctx = H::context(pk_seed, spec.n);
    let mut adrs = Adrs::default();
    adrs.set_layer_address((spec.d - 1) as u32);
    let mut root = [0u8; MAX_N];
    xmss_tree::<H>(
        &ctx,
        sk_seed,
        &adrs,
        spec.h_prime,
        spec.n,
        None,
        None,
        &mut root,
    );
    root
}

/// FIPS 205 Algorithm 19: `slh_sign_internal` over `prefix || msg`, with caller-supplied
/// `opt_rand` (pass `pk_seed` for deterministic signing).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_internal<H: HashSuite>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    opt_rand: &[u8],
    prefix: &[u8],
    msg: &[u8],
    spec: &ParamSpec,
) -> Vec<u8> {
    let ctx = H::context(pk_seed, spec.n);
    let mut sig = vec![0u8; spec.sig_len()];

    // R = PRF_msg(SK.prf, opt_rand, M')
    H::prf_msg(sk_prf, opt_rand, prefix, msg, spec.n, &mut sig[..spec.n]);

    // digest = H_msg(R, PK.seed, PK.root, M')
    let mut digest = [0u8; MAX_M];
    H::h_msg(
        &sig[..spec.n],
        pk_seed,
        pk_root,
        prefix,
        msg,
        spec.n,
        &mut digest[..spec.m],
    );
    let (ka_bytes, mut idx_tree, mut idx_leaf) = split_digest(&digest[..spec.m], spec);

    // FORS signature + public key
    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let fors_len = spec.k * (1 + spec.a) * spec.n;
    let mut current_root = [0u8; MAX_N];
    fors_sign_and_pk::<H>(
        &ctx,
        &digest[..ka_bytes],
        sk_seed,
        &adrs,
        spec,
        &mut sig[spec.n..spec.n + fors_len],
        &mut current_root,
    );

    // Hypertree signature (d XMSS layers)
    let wots_bytes = spec.wots_len() * spec.n;
    let xmss_sig_len = (spec.wots_len() + spec.h_prime) * spec.n;
    let leaf_mask = (1u64 << spec.h_prime) - 1;
    let mut off = spec.n + fors_len;

    for layer in 0..spec.d {
        let mut layer_adrs = Adrs::default();
        layer_adrs.set_layer_address(layer as u32);
        layer_adrs.set_tree_address(idx_tree);

        let mut wots_adrs = layer_adrs;
        wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        wots_adrs.set_key_pair_address(idx_leaf);

        let xmss_slice = &mut sig[off..off + xmss_sig_len];
        let (sig_wots, auth) = xmss_slice.split_at_mut(wots_bytes);
        wots_sign::<H>(
            &ctx,
            &current_root[..spec.n],
            sk_seed,
            &wots_adrs,
            spec.n,
            sig_wots,
        );

        let mut next_root = [0u8; MAX_N];
        xmss_tree::<H>(
            &ctx,
            sk_seed,
            &layer_adrs,
            spec.h_prime,
            spec.n,
            Some(idx_leaf),
            Some(auth),
            &mut next_root,
        );
        current_root = next_root;
        off += xmss_sig_len;

        if layer + 1 < spec.d {
            idx_leaf = (idx_tree & leaf_mask) as u32;
            idx_tree >>= spec.h_prime;
        }
    }

    sig
}

/// FIPS 205 Algorithm 20: `slh_verify_internal` over `prefix || msg`.
pub(crate) fn verify_internal<H: HashSuite>(
    pk_seed: &[u8],
    pk_root: &[u8],
    prefix: &[u8],
    msg: &[u8],
    sig: &[u8],
    spec: &ParamSpec,
) -> bool {
    if sig.len() != spec.sig_len() {
        return false;
    }

    let ctx = H::context(pk_seed, spec.n);
    let r = &sig[..spec.n];

    let mut digest = [0u8; MAX_M];
    H::h_msg(
        r,
        pk_seed,
        pk_root,
        prefix,
        msg,
        spec.n,
        &mut digest[..spec.m],
    );
    let (ka_bytes, mut idx_tree, mut idx_leaf) = split_digest(&digest[..spec.m], spec);

    let fors_len = spec.k * (1 + spec.a) * spec.n;
    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let mut node = [0u8; MAX_N];
    fors_pk_from_sig::<H>(
        &ctx,
        &sig[spec.n..spec.n + fors_len],
        &digest[..ka_bytes],
        &adrs,
        spec,
        &mut node,
    );

    let xmss_sig_len = (spec.wots_len() + spec.h_prime) * spec.n;
    let leaf_mask = (1u64 << spec.h_prime) - 1;
    let mut off = spec.n + fors_len;
    let mut next_node = [0u8; MAX_N];

    for layer in 0..spec.d {
        let mut layer_adrs = Adrs::default();
        layer_adrs.set_layer_address(layer as u32);
        layer_adrs.set_tree_address(idx_tree);

        xmss_pk_from_sig::<H>(
            &ctx,
            idx_leaf,
            &sig[off..off + xmss_sig_len],
            &node[..spec.n],
            &layer_adrs,
            spec.h_prime,
            spec.n,
            &mut next_node,
        );
        node = next_node;
        off += xmss_sig_len;

        if layer + 1 < spec.d {
            idx_leaf = (idx_tree & leaf_mask) as u32;
            idx_tree >>= spec.h_prime;
        }
    }

    node[..spec.n] == pk_root[..spec.n]
}

/// FIPS 205 Section 10.2.1 pure SLH-DSA deterministic signing with `context` (`len <= 255`).
pub(crate) fn sign_pure<H: HashSuite>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    context: &[u8],
    msg: &[u8],
    spec: &ParamSpec,
) -> Vec<u8> {
    assert!(context.len() <= 255, "SLH-DSA context exceeds 255 bytes");
    let mut prefix = [0u8; 257];
    prefix[0] = 0x00;
    prefix[1] = context.len() as u8;
    prefix[2..2 + context.len()].copy_from_slice(context);
    sign_internal::<H>(
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
        pk_seed,
        &prefix[..2 + context.len()],
        msg,
        spec,
    )
}

/// FIPS 205 Section 10.3 pure SLH-DSA verification with `context` (`len <= 255`).
pub(crate) fn verify_pure<H: HashSuite>(
    pk_seed: &[u8],
    pk_root: &[u8],
    context: &[u8],
    msg: &[u8],
    sig: &[u8],
    spec: &ParamSpec,
) -> bool {
    if context.len() > 255 {
        return false;
    }
    let mut prefix = [0u8; 257];
    prefix[0] = 0x00;
    prefix[1] = context.len() as u8;
    prefix[2..2 + context.len()].copy_from_slice(context);
    verify_internal::<H>(
        pk_seed,
        pk_root,
        &prefix[..2 + context.len()],
        msg,
        sig,
        spec,
    )
}
