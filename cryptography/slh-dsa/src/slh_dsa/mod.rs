//! The [HashSuite] and [ParamSpec] select a FIPS 205 SLH-DSA or BLAKE3-based SLH-DSA-B variant.
//!
//! # Filling hash lanes across leaves
//!
//! Each leaf of an XMSS tree is a WOTS+ public key. For a 16-byte node, a key has 35 chains, one
//! per message or checksum digit. Computing four leaves together gives the hash kernel 140
//! independent chains. Each carries its own leaf and chain address through all 15 steps.
//!
//! ```text
//! leaf index         0             1             2             3
//! chain starts   [0..=34]      [0..=34]      [0..=34]      [0..=34]
//!                    |             |             |             |
//!              15 steps per chain, batched across all four leaves
//!                    |             |             |             |
//! compress ends    leaf 0        leaf 1        leaf 2        leaf 3
//!                    +------+------+             +------+------+
//!                           |                           |
//!                        parent 0                    parent 1
//!                           +-------------+-------------+
//!                                         |
//!                                    next parent
//! ```
//!
//! Each leaf combines only its own chain ends, in chain order. At each Merkle level, the signer
//! saves the sibling for the authentication path before replacing the children with their parents.
//!
//! # Refilling lanes within a signature
//!
//! A WOTS+ digit `d` selects the node after `d` steps. Signing stops there and verification
//! performs the remaining `15 - d` steps. For mixed lengths, the scheduler starts the longest
//! public chains first and fills each freed lane with another chain. A zero-step chain already has
//! its result. Saving by the original chain index preserves the order of the signature and the
//! reconstructed public key.

mod blake3_simd;
pub(crate) mod hashes;
mod lanes;
mod sha2_simd;
mod shake_simd;

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use hashes::HashSuite;
use lanes::{MAX_JOBS, ONE_STEP, chunks};

/// Clear the batch in one pass. The barrier keeps the stores observable
/// without requiring a separate volatile write for each byte or word.
fn clear_rows<T: zeroize::DefaultIsZeroes, const N: usize>(rows: &mut [[T; N]]) {
    rows.fill([T::default(); N]);
    zeroize::optimization_barrier(rows);
}

/// Maximum hash output length `n` across all FIPS 205 parameter sets (Category 5 = 32 B).
pub(crate) const MAX_N: usize = 32;

/// Maximum message digest length `m` across all FIPS 205 parameter sets (256f = 49 B).
pub(crate) const MAX_M: usize = 49;

/// Maximum WOTS+ chain count `len = 2 * n + 3` across all FIPS 205 parameter sets (256 = 67).
const MAX_WOTS_LEN: usize = 2 * MAX_N + 3;

/// XMSS leaves whose WOTS+ chains one batched call computes.
const LEAF_GROUP: usize = 4;

/// Full FIPS 205 address length in bytes.
pub(crate) const ADRS_LEN: usize = 32;

/// Compressed FIPS 205 address length for SHA-2 parameter sets in bytes.
pub(crate) const ADRS_COMPRESSED_LEN: usize = 22;

/// Domain for a step of a WOTS+ chain.
const ADRS_WOTS_HASH: u32 = 0;

/// Domain for compressing WOTS+ chain ends into a public key.
const ADRS_WOTS_PK: u32 = 1;

/// Domain for XMSS parent nodes.
const ADRS_TREE: u32 = 2;

/// Domain for FORS leaves and parents.
const ADRS_FORS_TREE: u32 = 3;

/// Domain for combining the FORS tree roots.
const ADRS_FORS_ROOTS: u32 = 4;

/// Domain for deriving WOTS+ chain starts.
const ADRS_WOTS_PRF: u32 = 5;

/// Domain for deriving FORS secret values.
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
    pub(crate) const fn hash_address(&self) -> u32 {
        u32::from_be_bytes([
            self.bytes[28],
            self.bytes[29],
            self.bytes[30],
            self.bytes[31],
        ])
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
        self.n + self.fors_len() + self.d * self.xmss_len()
    }

    /// Length of the FORS signature in bytes.
    pub(crate) const fn fors_len(&self) -> usize {
        self.k * (1 + self.a) * self.n
    }

    /// Length of one XMSS signature (WOTS+ signature and authentication path) in bytes.
    pub(crate) const fn xmss_len(&self) -> usize {
        (self.wots_len() + self.h_prime) * self.n
    }

    /// Byte range of part `j` of a signature: the FORS signature for `j = 0` and the XMSS
    /// signature at hypertree layer `j - 1` for `1 <= j <= d`.
    pub(crate) const fn part_range(&self, j: usize) -> core::ops::Range<usize> {
        if j == 0 {
            self.n..self.n + self.fors_len()
        } else {
            let start = self.n + self.fors_len() + (j - 1) * self.xmss_len();
            start..start + self.xmss_len()
        }
    }
}

/// Maximum number of hypertree layers `d` across all parameter sets (128f and 192f = 22).
pub(crate) const MAX_D: usize = 22;

/// Tree dimensions for the 128s profile across all hash families.
pub(crate) const SPEC_128S: ParamSpec = ParamSpec {
    n: 16,
    h: 63,
    d: 7,
    h_prime: 9,
    a: 12,
    k: 14,
    m: 30,
};

/// Tree dimensions for the 128f profile across all hash families.
pub(crate) const SPEC_128F: ParamSpec = ParamSpec {
    n: 16,
    h: 66,
    d: 22,
    h_prime: 3,
    a: 6,
    k: 33,
    m: 34,
};

/// Tree dimensions for the 192s profile across all hash families.
pub(crate) const SPEC_192S: ParamSpec = ParamSpec {
    n: 24,
    h: 63,
    d: 7,
    h_prime: 9,
    a: 14,
    k: 17,
    m: 39,
};

/// Tree dimensions for the 192f profile across all hash families.
pub(crate) const SPEC_192F: ParamSpec = ParamSpec {
    n: 24,
    h: 66,
    d: 22,
    h_prime: 3,
    a: 8,
    k: 33,
    m: 42,
};

/// Tree dimensions for the 256s profile across all hash families.
pub(crate) const SPEC_256S: ParamSpec = ParamSpec {
    n: 32,
    h: 64,
    d: 8,
    h_prime: 8,
    a: 14,
    k: 22,
    m: 47,
};

/// Tree dimensions for the 256f profile across all hash families.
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

    // The checksum occupies three base-16 digits. Align them with the top three nibbles of the
    // big-endian word.
    let csum_shifted = (csum << 4) as u16;
    let csum_bytes = csum_shifted.to_be_bytes();
    digits[len1] = u32::from(csum_bytes[0] >> 4);
    digits[len1 + 1] = u32::from(csum_bytes[0] & 0x0f);
    digits[len1 + 2] = u32::from(csum_bytes[1] >> 4);
}

/// Returns `adrs` retyped to `ty` (clearing the trailing words) with its key pair address kept.
fn retype(adrs: &Adrs, ty: u32) -> Adrs {
    let mut out = *adrs;
    out.set_type_and_clear(ty);
    out.set_key_pair_address(adrs.key_pair_address());
    out
}

/// FIPS 205 Algorithm 6 (`wots_pkGen`) for the `out.len() <= LEAF_GROUP` key pairs starting at
/// `first`, under `adrs`'s layer and tree. All their chains run as one batch.
fn wots_pk_gen_many<H: HashSuite>(
    ctx: &H::Context,
    sk_seed: &[u8],
    adrs: &Adrs,
    first: u32,
    n: usize,
    out: &mut [[u8; MAX_N]],
) {
    /// All chains for one group of XMSS leaves.
    const MAX_CHAINS: usize = LEAF_GROUP * MAX_WOTS_LEN;

    let len = 2 * n + 3;
    let chains = out.len() * len;
    debug_assert!(out.len() <= LEAF_GROUP);

    // Derive the secret starts under the PRF address and run every chain to its end.
    let mut chain_adrs = [Adrs::default(); MAX_CHAINS];
    let mut vals = [[0u8; MAX_N]; MAX_CHAINS];
    for ty in [ADRS_WOTS_PRF, ADRS_WOTS_HASH] {
        for (i, a) in chain_adrs[..chains].iter_mut().enumerate() {
            *a = *adrs;
            a.set_type_and_clear(ty);
            a.set_key_pair_address(first + (i / len) as u32);
            a.set_chain_address((i % len) as u32);
        }
        if ty == ADRS_WOTS_PRF {
            H::prf_many(ctx, sk_seed, &chain_adrs[..chains], n, &mut vals[..chains]);
        } else {
            let steps = [15u8; MAX_CHAINS];
            H::chains(
                ctx,
                &chain_adrs[..chains],
                &steps[..chains],
                n,
                &mut vals[..chains],
            );
        }
    }

    // Compress the chain ends of each key pair into one XMSS leaf.
    let mut tmp = [0u8; MAX_WOTS_LEN * MAX_N];
    for (leaf, (node, ends)) in out.iter_mut().zip(vals.chunks(len)).enumerate() {
        for (dst, end) in tmp.chunks_mut(n).zip(ends) {
            dst.copy_from_slice(&end[..n]);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
        pk_adrs.set_key_pair_address(first + leaf as u32);
        H::t_l(ctx, &pk_adrs, &tmp[..len * n], n, &mut node[..n]);
    }
    clear_rows(&mut vals);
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

    // Derive the chain starts with the PRF address for this key pair.
    let mut chain_adrs = [retype(adrs, ADRS_WOTS_PRF); MAX_WOTS_LEN];
    for (i, a) in chain_adrs[..len].iter_mut().enumerate() {
        a.set_chain_address(i as u32);
    }
    let mut vals = [[0u8; MAX_N]; MAX_WOTS_LEN];
    H::prf_many(ctx, sk_seed, &chain_adrs[..len], n, &mut vals[..len]);

    // The message and checksum digits select the signature point on each chain.
    let mut steps = [0u8; MAX_WOTS_LEN];
    for (i, a) in chain_adrs[..len].iter_mut().enumerate() {
        *a = retype(adrs, ADRS_WOTS_HASH);
        a.set_chain_address(i as u32);
        steps[i] = digits[i] as u8;
    }
    H::chains(ctx, &chain_adrs[..len], &steps[..len], n, &mut vals[..len]);
    for (dst, val) in sig_out.chunks_mut(n).zip(&vals[..len]) {
        dst.copy_from_slice(&val[..n]);
    }
    clear_rows(&mut vals);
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

    // Each signature value starts at its digit and has 15 minus that digit steps remaining.
    let mut chain_adrs = [retype(adrs, ADRS_WOTS_HASH); MAX_WOTS_LEN];
    let mut steps = [0u8; MAX_WOTS_LEN];
    let mut vals = [[0u8; MAX_N]; MAX_WOTS_LEN];
    for (i, &digit) in digits[..len].iter().enumerate() {
        chain_adrs[i].set_chain_address(i as u32);
        chain_adrs[i].set_hash_address(digit);
        steps[i] = (15 - digit) as u8;
        vals[i][..n].copy_from_slice(&sig[i * n..(i + 1) * n]);
    }
    H::chains(ctx, &chain_adrs[..len], &steps[..len], n, &mut vals[..len]);

    // Compress the recovered chain ends in their original order.
    let mut tmp = [0u8; MAX_WOTS_LEN * MAX_N];
    for (dst, val) in tmp.chunks_mut(n).zip(&vals[..len]) {
        dst.copy_from_slice(&val[..n]);
    }
    H::t_l(
        ctx,
        &retype(adrs, ADRS_WOTS_PK),
        &tmp[..len * n],
        n,
        &mut out[..n],
    );
}

/// Reduces `2^height` leaves in place. When `target` and `auth_out` are both present, writes the
/// target's authentication path in `height * n` bytes.
///
/// The address supplies the tree type and key pair. Node `j` at height `z` has tree index
/// `(offset >> z) + j`.
#[allow(clippy::too_many_arguments)]
fn merkle_root<H: HashSuite>(
    ctx: &H::Context,
    adrs: &Adrs,
    nodes: &mut [[u8; MAX_N]],
    height: usize,
    offset: u32,
    target: Option<u32>,
    mut auth_out: Option<&mut [u8]>,
    n: usize,
    root_out: &mut [u8; MAX_N],
) {
    debug_assert_eq!(nodes.len(), 1 << height);
    let mut parents = vec![[0u8; MAX_N]; nodes.len() / 2];
    let mut node_adrs = [*adrs; MAX_JOBS];
    for z in 0..height {
        // Save the sibling before overwriting the level with its parents.
        if let (Some(target), Some(auth)) = (target, auth_out.as_deref_mut()) {
            let sibling = ((target >> z) ^ 1) as usize;
            auth[z * n..(z + 1) * n].copy_from_slice(&nodes[sibling][..n]);
        }

        // A node address identifies its height and position across the entire forest.
        let width = nodes.len() >> (z + 1);
        for jobs in chunks(width) {
            for (a, j) in node_adrs.iter_mut().zip(jobs.clone()) {
                a.set_tree_height((z + 1) as u32);
                a.set_tree_index((offset >> (z + 1)) + j as u32);
            }
            H::h_pairs(
                ctx,
                &node_adrs[..jobs.len()],
                &nodes[2 * jobs.start..2 * jobs.end],
                n,
                &mut parents[jobs],
            );
        }
        nodes[..width].copy_from_slice(&parents[..width]);
    }
    root_out[..n].copy_from_slice(&nodes[0][..n]);
}

/// Computes an XMSS subtree root (height `h_prime <= 9`) and optionally records the
/// authentication path for `target_leaf` into `auth_out`.
#[allow(clippy::too_many_arguments)]
fn xmss_tree<H: HashSuite>(
    ctx: &H::Context,
    sk_seed: &[u8],
    adrs: &Adrs,
    h_prime: usize,
    n: usize,
    target_leaf: Option<u32>,
    auth_out: Option<&mut [u8]>,
    root_out: &mut [u8; MAX_N],
) {
    // Generate a group of WOTS+ public keys at a time to fill the hash lanes.
    let mut nodes = vec![[0u8; MAX_N]; 1 << h_prime];
    for (group, leaves) in nodes.chunks_mut(LEAF_GROUP).enumerate() {
        let first = (group * LEAF_GROUP) as u32;
        wots_pk_gen_many::<H>(ctx, sk_seed, adrs, first, n, leaves);
    }

    // Use the tree domain when the leaves become XMSS children.
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    merkle_root::<H>(
        ctx,
        &tree_adrs,
        &mut nodes,
        h_prime,
        0,
        target_leaf,
        auth_out,
        n,
        root_out,
    );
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
    // Recover the WOTS+ public key at the challenged leaf.
    let wots_bytes = (2 * n + 3) * n;
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    wots_adrs.set_key_pair_address(idx);
    let mut node = [0u8; MAX_N];
    wots_pk_from_sig::<H>(ctx, &sig_xmss[..wots_bytes], msg, &wots_adrs, n, &mut node);

    // The low bit of the index determines the sibling order at each level.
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
    let n = spec.n;
    let mut indices = [0u32; 35];
    base_2b(md, spec.a, &mut indices[..spec.k]);

    let sk_adrs = retype(adrs, ADRS_FORS_PRF);
    let tree_adrs = retype(adrs, ADRS_FORS_TREE);
    let tree_sig_len = (1 + spec.a) * n;
    let mut roots = [0u8; 35 * MAX_N];
    let mut root = [0u8; MAX_N];
    let mut leaves = vec![[0u8; MAX_N]; 1 << spec.a];
    let mut leaf_adrs = [sk_adrs; MAX_JOBS];
    for (i, sig_tree) in sig_fors_out
        .chunks_mut(tree_sig_len)
        .enumerate()
        .take(spec.k)
    {
        let offset = (i as u32) << spec.a;
        let target = indices[i];

        // Save the secret at the selected index before applying F to all the leaves.
        for jobs in chunks(leaves.len()) {
            let leaf_adrs = &mut leaf_adrs[..jobs.len()];
            let leaves = &mut leaves[jobs.clone()];
            for (a, j) in leaf_adrs.iter_mut().zip(jobs.clone()) {
                *a = sk_adrs;
                a.set_tree_index(offset + j as u32);
            }
            H::prf_many(ctx, sk_seed, leaf_adrs, n, leaves);
            if jobs.contains(&(target as usize)) {
                sig_tree[..n].copy_from_slice(&leaves[target as usize - jobs.start][..n]);
            }
            for (a, j) in leaf_adrs.iter_mut().zip(jobs.clone()) {
                *a = tree_adrs;
                a.set_tree_index(offset + j as u32);
            }
            H::chains(ctx, leaf_adrs, &ONE_STEP[..jobs.len()], n, leaves);
        }

        // The signature carries the siblings of the selected leaf, from the leaf up.
        merkle_root::<H>(
            ctx,
            &tree_adrs,
            &mut leaves,
            spec.a,
            offset,
            Some(target),
            Some(&mut sig_tree[n..]),
            n,
            &mut root,
        );
        roots[i * n..(i + 1) * n].copy_from_slice(&root[..n]);
    }
    clear_rows(&mut leaves);

    // Compress the roots of all FORS trees into the message signed by XMSS.
    H::t_l(
        ctx,
        &retype(adrs, ADRS_FORS_ROOTS),
        &roots[..spec.k * n],
        n,
        &mut fors_pk_out[..n],
    );
}

/// FIPS 205 Algorithm 17: `fors_pkFromSig`, climbing all `k` trees together.
fn fors_pk_from_sig<H: HashSuite>(
    ctx: &H::Context,
    sig_fors: &[u8],
    md: &[u8],
    adrs: &Adrs,
    spec: &ParamSpec,
    fors_pk_out: &mut [u8; MAX_N],
) {
    /// Maximum number of FORS trees in any profile.
    const MAX_K: usize = 35;

    let n = spec.n;
    let k = spec.k;
    let mut indices = [0u32; MAX_K];
    base_2b(md, spec.a, &mut indices[..k]);

    // Each tree contributes one secret value followed by its authentication path.
    let tree_sig_len = (1 + spec.a) * n;
    let entries = || sig_fors.chunks(tree_sig_len).take(k);
    let mut node_adrs = [retype(adrs, ADRS_FORS_TREE); MAX_K];
    let mut nodes = [[0u8; MAX_N]; MAX_K];
    for (i, entry) in entries().enumerate() {
        node_adrs[i].set_tree_height(0);
        node_adrs[i].set_tree_index(((i as u32) << spec.a) + indices[i]);
        nodes[i][..n].copy_from_slice(&entry[..n]);
    }
    H::chains(ctx, &node_adrs[..k], &ONE_STEP[..k], n, &mut nodes[..k]);

    // Combine all paths at the same height in one batch, preserving left and right order.
    let mut pairs = [[0u8; MAX_N]; 2 * MAX_K];
    for z in 0..spec.a {
        for (i, entry) in entries().enumerate() {
            let sibling = &entry[(1 + z) * n..(2 + z) * n];
            let global = ((i as u32) << spec.a) + indices[i];
            let (left, right) = pairs[2 * i..2 * i + 2].split_at_mut(1);
            let (node, sib) = if (indices[i] >> z) & 1 == 1 {
                (&mut right[0], &mut left[0])
            } else {
                (&mut left[0], &mut right[0])
            };
            node[..n].copy_from_slice(&nodes[i][..n]);
            sib[..n].copy_from_slice(sibling);
            node_adrs[i].set_tree_height((z + 1) as u32);
            node_adrs[i].set_tree_index(global >> (z + 1));
        }
        H::h_pairs(ctx, &node_adrs[..k], &pairs[..2 * k], n, &mut nodes[..k]);
    }

    // Hash the recovered roots in tree order.
    let mut roots = [0u8; MAX_K * MAX_N];
    for (dst, node) in roots.chunks_mut(n).zip(&nodes[..k]) {
        dst.copy_from_slice(&node[..n]);
    }
    H::t_l(
        ctx,
        &retype(adrs, ADRS_FORS_ROOTS),
        &roots[..k * n],
        n,
        &mut fors_pk_out[..n],
    );
}

/// Returns the length of the FORS digest in bytes and the tree and leaf indices from `H_msg`.
fn split_digest(digest: &[u8], spec: &ParamSpec) -> (usize, u64, u32) {
    let ka_bytes = (spec.k * spec.a).div_ceil(8);
    let tree_bits = spec.h - spec.h_prime;
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bytes = spec.h_prime.div_ceil(8);

    // A 256f tree index fills all 64 bits. Only narrower fields need a mask.
    let mut idx_tree = 0u64;
    for &b in &digest[ka_bytes..ka_bytes + tree_bytes] {
        idx_tree = (idx_tree << 8) | u64::from(b);
    }
    if tree_bits < 64 {
        idx_tree &= (1u64 << tree_bits) - 1;
    }

    // The leaf index starts at the next byte boundary.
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

/// FIPS 205 Algorithm 19: deterministic `slh_sign_internal` (`opt_rand = pk_seed`) over
/// `prefix || msg`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_internal<H: HashSuite>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    prefix: &[u8],
    msg: &[u8],
    spec: &ParamSpec,
) -> Vec<u8> {
    let ctx = H::context(pk_seed, spec.n);
    let mut sig = vec![0u8; spec.sig_len()];

    // Derive the signature randomizer R with the public seed as opt_rand.
    H::prf_msg(sk_prf, pk_seed, prefix, msg, spec.n, &mut sig[..spec.n]);

    // Hash R with the public key and message to select the FORS leaves and hypertree path.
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

    // The FORS public key becomes the message for the first XMSS layer.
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

    // Each layer signs the root from the preceding step and provides its own authentication path.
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

        // The low bits of the current tree index select the next leaf.
        if layer + 1 < spec.d {
            idx_leaf = (idx_tree & leaf_mask) as u32;
            idx_tree >>= spec.h_prime;
        }
    }

    sig
}

/// The FORS digest and hypertree path that `H_msg` selects for one signature.
pub(crate) struct Selection {
    digest: [u8; MAX_M],
    ka_bytes: usize,
    idx_tree: u64,
    idx_leaf: u32,
}

impl Selection {
    /// Returns the tree and leaf index of the XMSS signature at hypertree `layer`.
    fn layer(&self, spec: &ParamSpec, layer: usize) -> (u64, u32) {
        let leaf_mask = (1u64 << spec.h_prime) - 1;
        let (mut idx_tree, mut idx_leaf) = (self.idx_tree, self.idx_leaf);
        for _ in 0..layer {
            idx_leaf = (idx_tree & leaf_mask) as u32;
            idx_tree >>= spec.h_prime;
        }
        (idx_tree, idx_leaf)
    }
}

/// Recomputes `H_msg(R, PK.seed, PK.root, prefix || msg)` and the indices it selects.
pub(crate) fn select<H: HashSuite>(
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    prefix: &[u8],
    msg: &[u8],
    spec: &ParamSpec,
) -> Selection {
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
    let (ka_bytes, idx_tree, idx_leaf) = split_digest(&digest[..spec.m], spec);
    Selection {
        digest,
        ka_bytes,
        idx_tree,
        idx_leaf,
    }
}

/// Recovers the FORS public key `r_0` from the FORS signature at the selected key pair.
pub(crate) fn fors_root<H: HashSuite>(
    ctx: &H::Context,
    sel: &Selection,
    sig_fors: &[u8],
    spec: &ParamSpec,
    out: &mut [u8; MAX_N],
) {
    let mut adrs = Adrs::default();
    adrs.set_tree_address(sel.idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(sel.idx_leaf);
    fors_pk_from_sig::<H>(ctx, sig_fors, &sel.digest[..sel.ka_bytes], &adrs, spec, out);
}

/// One iteration of FIPS 205 Algorithm 13: recovers the root at hypertree `layer` from the XMSS
/// signature `sig_xmss` on `node`, the root recovered one step below.
pub(crate) fn xmss_root<H: HashSuite>(
    ctx: &H::Context,
    sel: &Selection,
    layer: usize,
    node: &[u8],
    sig_xmss: &[u8],
    spec: &ParamSpec,
    out: &mut [u8; MAX_N],
) {
    let (idx_tree, idx_leaf) = sel.layer(spec, layer);
    let mut layer_adrs = Adrs::default();
    layer_adrs.set_layer_address(layer as u32);
    layer_adrs.set_tree_address(idx_tree);
    xmss_pk_from_sig::<H>(
        ctx,
        idx_leaf,
        sig_xmss,
        &node[..spec.n],
        &layer_adrs,
        spec.h_prime,
        spec.n,
        out,
    );
}

/// FIPS 205 Algorithm 20 without the final comparison: writes the FORS public key `r_0` and the
/// XMSS roots `r_1..=r_d` into `roots[..=d]`. Returns `false` if the signature length is wrong.
pub(crate) fn trace_internal<H: HashSuite>(
    pk_seed: &[u8],
    pk_root: &[u8],
    prefix: &[u8],
    msg: &[u8],
    sig: &[u8],
    spec: &ParamSpec,
    roots: &mut [[u8; MAX_N]],
) -> bool {
    if sig.len() != spec.sig_len() || roots.len() <= spec.d {
        return false;
    }

    // Recompute the message digest to select the leaves and authentication paths.
    let ctx = H::context(pk_seed, spec.n);
    let sel = select::<H>(&sig[..spec.n], pk_seed, pk_root, prefix, msg, spec);

    // Recover the FORS public key, then use each recovered root as the next layer's message.
    fors_root::<H>(&ctx, &sel, &sig[spec.part_range(0)], spec, &mut roots[0]);
    for layer in 0..spec.d {
        let (below, above) = roots.split_at_mut(layer + 1);
        xmss_root::<H>(
            &ctx,
            &sel,
            layer,
            &below[layer][..spec.n],
            &sig[spec.part_range(layer + 1)],
            spec,
            &mut above[0],
        );
    }
    true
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
    // The final root must match the one in the public key.
    let mut roots = [[0u8; MAX_N]; MAX_D + 1];
    trace_internal::<H>(pk_seed, pk_root, prefix, msg, sig, spec, &mut roots)
        && roots[spec.d][..spec.n] == pk_root[..spec.n]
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
    assert!(
        context.len() <= 255,
        "SLH-DSA context must not exceed 255 bytes"
    );
    let mut prefix = [0u8; 257];
    prefix[0] = 0x00;
    prefix[1] = context.len() as u8;
    prefix[2..2 + context.len()].copy_from_slice(context);
    sign_internal::<H>(
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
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
