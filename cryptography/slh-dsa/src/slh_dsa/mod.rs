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
//!
//! # Secrets
//!
//! Key generation and signing derive the secret values of both trees from `SK.seed`. A signature
//! publishes some of them, and a verifier computes what lies above:
//!
//! ```text
//!     FORS    SK.seed --PRF--> value --F--> leaf --H--> ... --> root
//!                              secret       public
//!                              (one per tree is in the signature)
//!
//!     WOTS+   SK.seed --PRF--> start --F--> ... --F--> node d --F--> ... --F--> end --T_l--> leaf
//!                              secret                  public
//!                                                      (in the signature, for digit d)
//! ```
//!
//! The signature holds only the siblings of its path, and a verifier derives only the nodes on the
//! path. The other leaves and nodes are not secret either, because a signature on another path
//! reveals them or lets a verifier compute them.
//!
//! [Scratch] and [Nodes] hold the secret values of the trees of an operation, the nodes that replace
//! them, and the digest of the message. They are wiped once, on return and on unwind. The hashes of
//! the message keep a guarded state of their own, and the key stays in its `Secret`. Verification
//! uses the same hash suites with buffers that it does not wipe. Hash kernels do not wipe their
//! vectors, schedules and states.

mod blake3_simd;
pub(crate) mod hashes;
mod lanes;
mod sha2_simd;
mod shake_simd;

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography::secret::WipeOnDrop;
use hashes::HashSuite;
use lanes::{MAX_JOBS, ONE_STEP, chunks};
use zeroize::{Zeroize, optimization_barrier};

/// Maximum hash output length `n` across all FIPS 205 parameter sets (Category 5 = 32 B).
pub(crate) const MAX_N: usize = 32;

/// Maximum message digest length `m` across all FIPS 205 parameter sets (256f = 49 B).
pub(crate) const MAX_M: usize = 49;

/// Maximum number of FORS trees across all parameter sets.
const MAX_K: usize = 35;

/// Maximum WOTS+ chain count `len = 2 * n + 3` across all FIPS 205 parameter sets (256 = 67).
const MAX_WOTS_LEN: usize = 2 * MAX_N + 3;

/// XMSS leaves whose WOTS+ chains one batched call computes.
const LEAF_GROUP: usize = 4;

/// All chains for one group of XMSS leaves.
const MAX_CHAINS: usize = LEAF_GROUP * MAX_WOTS_LEN;

/// The parts of a message, which is their concatenation.
pub(crate) type Message<'a> = [&'a [u8]; 5];

/// Working values of one key generation or signature on the stack.
struct Scratch<H: HashSuite> {
    /// Chain values from their secret starts on.
    chains: [[u8; MAX_N]; MAX_CHAINS],
    lanes: H::Lanes,
    /// Digest of the message, and the FORS leaves that it selects.
    digest: [u8; MAX_M],
    indices: [u32; MAX_K],
}

impl<H: HashSuite> Scratch<H> {
    const BLANK: Self = Self {
        chains: [[0; MAX_N]; MAX_CHAINS],
        lanes: H::BLANK,
        digest: [0; MAX_M],
        indices: [0; MAX_K],
    };
}

impl<H: HashSuite> Zeroize for Scratch<H> {
    fn zeroize(&mut self) {
        *self = Self::BLANK;
        optimization_barrier(self);
    }
}

/// The nodes of one tree at a time and space for half as many parents, wiped on drop.
///
/// The leaves of a FORS tree start as its secret values. One block serves every tree of an
/// operation.
struct Nodes(Vec<[u8; MAX_N]>);

impl Nodes {
    /// Returns space for trees of at most `height`.
    fn new(height: usize) -> Self {
        let leaves = 1 << height;
        Self(vec![[0; MAX_N]; leaves + leaves / 2])
    }

    /// Returns the nodes of a tree of `height` and the space for their parents.
    fn tree(&mut self, height: usize) -> (&mut [[u8; MAX_N]], &mut [[u8; MAX_N]]) {
        let leaves = 1 << height;
        self.0[..leaves + leaves / 2].split_at_mut(leaves)
    }
}

impl Drop for Nodes {
    fn drop(&mut self) {
        // One pass over the whole block. A write for each byte would be slow here.
        self.0.fill([0; MAX_N]);
        optimization_barrier(self.0.as_slice());
    }
}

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
        let fors = self.k * (1 + self.a) * self.n;
        let ht = self.d * (self.wots_len() + self.h_prime) * self.n;
        self.n + fors + ht
    }
}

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
    scratch: &mut Scratch<H>,
) {
    let len = 2 * n + 3;
    let chains = out.len() * len;
    debug_assert!(out.len() <= LEAF_GROUP);

    // Derive the secret starts under the PRF address and run every chain to its end.
    let mut chain_adrs = [Adrs::default(); MAX_CHAINS];
    let vals = &mut scratch.chains[..chains];
    for ty in [ADRS_WOTS_PRF, ADRS_WOTS_HASH] {
        for (i, a) in chain_adrs[..chains].iter_mut().enumerate() {
            *a = *adrs;
            a.set_type_and_clear(ty);
            a.set_key_pair_address(first + (i / len) as u32);
            a.set_chain_address((i % len) as u32);
        }
        if ty == ADRS_WOTS_PRF {
            H::prf_many(
                ctx,
                sk_seed,
                &chain_adrs[..chains],
                n,
                vals,
                &mut scratch.lanes,
            );
        } else {
            let steps = [15u8; MAX_CHAINS];
            H::chains(
                ctx,
                &chain_adrs[..chains],
                &steps[..chains],
                n,
                vals,
                &mut scratch.lanes,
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
}

/// FIPS 205 Algorithm 7: `wots_sign`, writing `len * n` bytes into `sig_out`.
fn wots_sign<H: HashSuite>(
    ctx: &H::Context,
    msg: &[u8],
    sk_seed: &[u8],
    adrs: &Adrs,
    n: usize,
    sig_out: &mut [u8],
    scratch: &mut Scratch<H>,
) {
    let len = 2 * n + 3;
    let mut digits = [0u32; MAX_WOTS_LEN];
    wots_digits(msg, n, &mut digits);

    // Derive the chain starts with the PRF address for this key pair.
    let mut chain_adrs = [retype(adrs, ADRS_WOTS_PRF); MAX_WOTS_LEN];
    for (i, a) in chain_adrs[..len].iter_mut().enumerate() {
        a.set_chain_address(i as u32);
    }
    let Scratch { chains, lanes, .. } = scratch;
    let vals = &mut chains[..len];
    H::prf_many(ctx, sk_seed, &chain_adrs[..len], n, vals, lanes);

    // The message and checksum digits select the signature point on each chain.
    let mut steps = [0u8; MAX_WOTS_LEN];
    for (i, a) in chain_adrs[..len].iter_mut().enumerate() {
        *a = retype(adrs, ADRS_WOTS_HASH);
        a.set_chain_address(i as u32);
        steps[i] = digits[i] as u8;
    }
    H::chains(ctx, &chain_adrs[..len], &steps[..len], n, vals, lanes);
    for (dst, val) in sig_out.chunks_mut(n).zip(vals.iter()) {
        dst.copy_from_slice(&val[..n]);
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
    lanes: &mut H::Lanes,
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
    H::chains(
        ctx,
        &chain_adrs[..len],
        &steps[..len],
        n,
        &mut vals[..len],
        lanes,
    );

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

/// Reduces `2^height` leaves in place, with space for half as many `parents`. When `target` and
/// `auth_out` are both present, writes the target's authentication path in `height * n` bytes.
///
/// The address supplies the tree type and key pair. Node `j` at height `z` has tree index
/// `(offset >> z) + j`.
#[allow(clippy::too_many_arguments)]
fn merkle_root<H: HashSuite>(
    ctx: &H::Context,
    adrs: &Adrs,
    (nodes, parents): (&mut [[u8; MAX_N]], &mut [[u8; MAX_N]]),
    height: usize,
    offset: u32,
    target: Option<u32>,
    mut auth_out: Option<&mut [u8]>,
    n: usize,
    root_out: &mut [u8; MAX_N],
    lanes: &mut H::Lanes,
) {
    debug_assert_eq!(nodes.len(), 1 << height);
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
                lanes,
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
    nodes: &mut Nodes,
    scratch: &mut Scratch<H>,
) {
    // Generate a group of WOTS+ public keys at a time to fill the hash lanes.
    let (nodes, parents) = nodes.tree(h_prime);
    for (group, leaves) in nodes.chunks_mut(LEAF_GROUP).enumerate() {
        let first = (group * LEAF_GROUP) as u32;
        wots_pk_gen_many::<H>(ctx, sk_seed, adrs, first, n, leaves, scratch);
    }

    // Use the tree domain when the leaves become XMSS children.
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(ADRS_TREE);
    merkle_root::<H>(
        ctx,
        &tree_adrs,
        (nodes, parents),
        h_prime,
        0,
        target_leaf,
        auth_out,
        n,
        root_out,
        &mut scratch.lanes,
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
    lanes: &mut H::Lanes,
) {
    // Recover the WOTS+ public key at the challenged leaf.
    let wots_bytes = (2 * n + 3) * n;
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
    wots_adrs.set_key_pair_address(idx);
    let mut node = [0u8; MAX_N];
    wots_pk_from_sig::<H>(
        ctx,
        &sig_xmss[..wots_bytes],
        msg,
        &wots_adrs,
        n,
        &mut node,
        lanes,
    );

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

/// FIPS 205 Algorithm 16 + 17 combined: signs the start of `scratch.digest` with FORS and returns the
/// FORS public key.
#[allow(clippy::too_many_arguments)]
fn fors_sign_and_pk<H: HashSuite>(
    ctx: &H::Context,
    sk_seed: &[u8],
    adrs: &Adrs,
    spec: &ParamSpec,
    sig_fors_out: &mut [u8],
    fors_pk_out: &mut [u8; MAX_N],
    nodes: &mut Nodes,
    scratch: &mut Scratch<H>,
) {
    let n = spec.n;
    let Scratch {
        lanes,
        digest,
        indices,
        ..
    } = scratch;
    base_2b(digest, spec.a, &mut indices[..spec.k]);

    let sk_adrs = retype(adrs, ADRS_FORS_PRF);
    let tree_adrs = retype(adrs, ADRS_FORS_TREE);
    let tree_sig_len = (1 + spec.a) * n;
    let mut roots = [0u8; MAX_K * MAX_N];
    let mut root = [0u8; MAX_N];
    let (leaves, parents) = nodes.tree(spec.a);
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
            H::prf_many(ctx, sk_seed, leaf_adrs, n, leaves, lanes);
            if jobs.contains(&(target as usize)) {
                sig_tree[..n].copy_from_slice(&leaves[target as usize - jobs.start][..n]);
            }
            for (a, j) in leaf_adrs.iter_mut().zip(jobs.clone()) {
                *a = tree_adrs;
                a.set_tree_index(offset + j as u32);
            }
            H::chains(ctx, leaf_adrs, &ONE_STEP[..jobs.len()], n, leaves, lanes);
        }

        // The signature carries the siblings of the selected leaf, from the leaf up.
        merkle_root::<H>(
            ctx,
            &tree_adrs,
            (&mut *leaves, &mut *parents),
            spec.a,
            offset,
            Some(target),
            Some(&mut sig_tree[n..]),
            n,
            &mut root,
            lanes,
        );
        roots[i * n..(i + 1) * n].copy_from_slice(&root[..n]);
    }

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
    lanes: &mut H::Lanes,
) {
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
    H::chains(
        ctx,
        &node_adrs[..k],
        &ONE_STEP[..k],
        n,
        &mut nodes[..k],
        lanes,
    );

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
        H::h_pairs(
            ctx,
            &node_adrs[..k],
            &pairs[..2 * k],
            n,
            &mut nodes[..k],
            lanes,
        );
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
    let mut scratch = Scratch::<H>::BLANK;
    keygen_with(sk_seed, pk_seed, spec, &mut scratch)
}

/// Computes [keygen_internal] in a blank `scratch`, and wipes it on return and unwind.
fn keygen_with<H: HashSuite>(
    sk_seed: &[u8],
    pk_seed: &[u8],
    spec: &ParamSpec,
    scratch: &mut Scratch<H>,
) -> [u8; MAX_N] {
    let mut scratch = WipeOnDrop::new(scratch);
    let mut nodes = Nodes::new(spec.h_prime);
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
        &mut nodes,
        &mut scratch,
    );
    root
}

/// FIPS 205 Algorithm 19: deterministic `slh_sign_internal` (`opt_rand = pk_seed`).
///
/// The message can be secret, and its digest stays in the scratch. The tree and the leaf that the
/// digest selects also go into the addresses of the hashes, which are not wiped.
pub(crate) fn sign_internal<H: HashSuite>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    message: &Message<'_>,
    spec: &ParamSpec,
) -> Vec<u8> {
    let mut scratch = Scratch::<H>::BLANK;
    sign_with(
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
        message,
        spec,
        &mut scratch,
    )
}

/// Computes [sign_internal] in a blank `scratch`, and wipes it on return and unwind.
fn sign_with<H: HashSuite>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    message: &Message<'_>,
    spec: &ParamSpec,
    scratch: &mut Scratch<H>,
) -> Vec<u8> {
    let mut scratch = WipeOnDrop::new(scratch);
    let mut nodes = Nodes::new(spec.a.max(spec.h_prime));
    let ctx = H::context(pk_seed, spec.n);
    let mut sig = vec![0u8; spec.sig_len()];

    // Derive the signature randomizer R with the public seed as opt_rand.
    H::prf_msg(sk_prf, pk_seed, message, spec.n, &mut sig[..spec.n]);

    // Hash R with the public key and message to select the FORS leaves and hypertree path.
    H::h_msg_secret(
        &sig[..spec.n],
        pk_seed,
        pk_root,
        message,
        spec.n,
        &mut scratch.digest[..spec.m],
    );
    let (_, mut idx_tree, mut idx_leaf) = split_digest(&scratch.digest[..spec.m], spec);

    // The FORS public key becomes the message for the first XMSS layer.
    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let fors_len = spec.k * (1 + spec.a) * spec.n;
    let mut current_root = [0u8; MAX_N];
    fors_sign_and_pk::<H>(
        &ctx,
        sk_seed,
        &adrs,
        spec,
        &mut sig[spec.n..spec.n + fors_len],
        &mut current_root,
        &mut nodes,
        &mut scratch,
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
            &mut scratch,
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
            &mut nodes,
            &mut scratch,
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

/// FIPS 205 Algorithm 20: `slh_verify_internal`. This treats its inputs as public and wipes nothing.
pub(crate) fn verify_internal<H: HashSuite>(
    pk_seed: &[u8],
    pk_root: &[u8],
    message: &Message<'_>,
    sig: &[u8],
    spec: &ParamSpec,
) -> bool {
    if sig.len() != spec.sig_len() {
        return false;
    }

    // Recompute the message digest to select the leaves and authentication paths.
    let ctx = H::context(pk_seed, spec.n);
    let r = &sig[..spec.n];

    let mut digest = [0u8; MAX_M];
    H::h_msg(r, pk_seed, pk_root, message, spec.n, &mut digest[..spec.m]);
    let (ka_bytes, mut idx_tree, mut idx_leaf) = split_digest(&digest[..spec.m], spec);

    // Recover the FORS public key from the first signature section after R.
    let fors_len = spec.k * (1 + spec.a) * spec.n;
    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let mut lanes = H::BLANK;
    let mut node = [0u8; MAX_N];
    fors_pk_from_sig::<H>(
        &ctx,
        &sig[spec.n..spec.n + fors_len],
        &digest[..ka_bytes],
        &adrs,
        spec,
        &mut node,
        &mut lanes,
    );

    // Use each recovered XMSS root as the message for the next layer.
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
            &mut lanes,
        );
        node = next_node;
        off += xmss_sig_len;

        if layer + 1 < spec.d {
            idx_leaf = (idx_tree & leaf_mask) as u32;
            idx_tree >>= spec.h_prime;
        }
    }

    // The final root must match the one in the public key.
    node[..spec.n] == pk_root[..spec.n]
}

/// FIPS 205 Section 10.2.1 pure SLH-DSA deterministic signing with `context` (`len <= 255`) over
/// the concatenation of the parts in `message`.
pub(crate) fn sign_pure<H: HashSuite>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    context: &[u8],
    message: [&[u8]; 3],
    spec: &ParamSpec,
) -> Vec<u8> {
    let length = u8::try_from(context.len()).expect("SLH-DSA context must not exceed 255 bytes");
    let [m0, m1, m2] = message;
    let message = [&[0, length], context, m0, m1, m2];
    sign_internal::<H>(sk_seed, sk_prf, pk_seed, pk_root, &message, spec)
}

/// FIPS 205 Section 10.3 pure SLH-DSA verification with `context` (`len <= 255`) over the
/// concatenation of the parts in `message`.
pub(crate) fn verify_pure<H: HashSuite>(
    pk_seed: &[u8],
    pk_root: &[u8],
    context: &[u8],
    message: [&[u8]; 3],
    sig: &[u8],
    spec: &ParamSpec,
) -> bool {
    let Ok(length) = u8::try_from(context.len()) else {
        return false;
    };
    let [m0, m1, m2] = message;
    let message = [&[0, length], context, m0, m1, m2];
    verify_internal::<H>(pk_seed, pk_root, &message, sig, spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind, panic_any},
    };

    std::thread_local! {
        /// Number of batches that [Limited] hashes before it unwinds.
        static LEFT: Cell<usize> = const { Cell::new(0) };
    }

    /// What [Limited] unwinds with.
    struct Stopped;

    fn count() {
        let left = LEFT.get();
        if left == 0 {
            panic_any(Stopped);
        }
        LEFT.set(left - 1);
    }

    /// A suite that unwinds after a number of batches. The batch itself still runs, so that its
    /// secrets are in the lanes.
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    struct Limited<H>(H);

    impl<H: HashSuite> HashSuite for Limited<H> {
        type Context = H::Context;
        type Lanes = H::Lanes;

        const BLANK: Self::Lanes = H::BLANK;

        fn context(pk_seed: &[u8], n: usize) -> Self::Context {
            H::context(pk_seed, n)
        }

        fn prf_msg(
            sk_prf: &[u8],
            opt_rand: &[u8],
            message: &Message<'_>,
            n: usize,
            out: &mut [u8],
        ) {
            H::prf_msg(sk_prf, opt_rand, message, n, out);
        }

        fn h_msg(_: &[u8], _: &[u8], _: &[u8], _: &Message<'_>, _: usize, _: &mut [u8]) {
            unreachable!("a signer hashes its message with h_msg_secret");
        }

        fn h_msg_secret(
            r: &[u8],
            pk_seed: &[u8],
            pk_root: &[u8],
            message: &Message<'_>,
            n: usize,
            out: &mut [u8],
        ) {
            H::h_msg_secret(r, pk_seed, pk_root, message, n, out);
        }

        fn f(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], n: usize, out: &mut [u8]) {
            H::f(ctx, adrs, m1, n, out);
        }

        fn h(ctx: &Self::Context, adrs: &Adrs, m1: &[u8], m2: &[u8], n: usize, out: &mut [u8]) {
            H::h(ctx, adrs, m1, m2, n, out);
        }

        fn t_l(ctx: &Self::Context, adrs: &Adrs, m: &[u8], n: usize, out: &mut [u8]) {
            H::t_l(ctx, adrs, m, n, out);
        }

        fn prf_many(
            ctx: &Self::Context,
            sk_seed: &[u8],
            adrs: &[Adrs],
            n: usize,
            out: &mut [[u8; MAX_N]],
            lanes: &mut Self::Lanes,
        ) {
            H::prf_many(ctx, sk_seed, adrs, n, out, lanes);
            count();
        }

        fn chains(
            ctx: &Self::Context,
            adrs: &[Adrs],
            steps: &[u8],
            n: usize,
            vals: &mut [[u8; MAX_N]],
            lanes: &mut Self::Lanes,
        ) {
            H::chains(ctx, adrs, steps, n, vals, lanes);
            count();
        }

        fn h_pairs(
            ctx: &Self::Context,
            adrs: &[Adrs],
            input: &[[u8; MAX_N]],
            n: usize,
            out: &mut [[u8; MAX_N]],
            lanes: &mut Self::Lanes,
        ) {
            H::h_pairs(ctx, adrs, input, n, out, lanes);
            count();
        }
    }

    /// Returns whether `lanes` hold only zeros.
    type Blank<H> = fn(&<H as HashSuite>::Lanes) -> bool;

    /// Runs key generation and signing to the end and until they unwind, and checks the scratch.
    fn check<H: HashSuite>(n: usize, blank: Blank<H>) {
        // Small trees keep the test short. The signature has no security.
        let spec = ParamSpec {
            n,
            h: 4,
            d: 2,
            h_prime: 2,
            a: 3,
            k: 3,
            m: 6,
        };
        let [sk_seed, sk_prf, pk_seed] = [1, 2, 3].map(|byte| [byte; MAX_N]);
        let message: Message<'_> = [&[], &[], b"length", b"namespace", b"message"];
        let assert_blank = |scratch: &Scratch<Limited<H>>| {
            assert_eq!(scratch.chains, [[0; MAX_N]; MAX_CHAINS]);
            assert!(blank(&scratch.lanes));
            assert_eq!((scratch.digest, scratch.indices), ([0; MAX_M], [0; MAX_K]));
        };

        // A batch that is not wiped leaves the secrets in the lanes.
        let mut lanes = H::BLANK;
        assert!(blank(&lanes));
        let ctx = H::context(&pk_seed, spec.n);
        let mut out = [[0; MAX_N]];
        H::prf_many(
            &ctx,
            &sk_seed,
            &[Adrs::default()],
            spec.n,
            &mut out,
            &mut lanes,
        );
        assert!(!blank(&lanes));

        let mut root = [0; MAX_N];
        for left in [usize::MAX, 0, 1, 2] {
            LEFT.set(left);
            let mut scratch = Scratch::<Limited<H>>::BLANK;
            let result = catch_unwind(AssertUnwindSafe(|| {
                keygen_with(&sk_seed, &pk_seed, &spec, &mut scratch)
            }));
            assert_blank(&scratch);
            assert_eq!(result.is_err(), left != usize::MAX);
            match result {
                Ok(generated) => root = generated,
                Err(panic) => assert!(panic.is::<Stopped>()),
            }
        }

        // The first batches derive the secret values of a FORS tree, and the later ones chains.
        for left in [usize::MAX, 0, 1, 15, 16, 17, 20] {
            LEFT.set(left);
            let mut scratch = Scratch::<Limited<H>>::BLANK;
            let result = catch_unwind(AssertUnwindSafe(|| {
                sign_with(
                    &sk_seed,
                    &sk_prf,
                    &pk_seed,
                    &root,
                    &message,
                    &spec,
                    &mut scratch,
                )
            }));
            assert_blank(&scratch);
            assert_eq!(result.is_err(), left != usize::MAX);
            match result {
                Ok(sig) => assert!(verify_internal::<H>(&pk_seed, &root, &message, &sig, &spec)),
                Err(panic) => assert!(panic.is::<Stopped>()),
            }
        }
    }

    #[test]
    fn signer_wipes_its_scratch() {
        // BLAKE3 keeps chain values of 16 bytes in a buffer of their own.
        for n in [16, 24] {
            check::<hashes::Sha2>(n, sha2_simd::Lanes::is_blank);
            check::<hashes::Shake>(n, shake_simd::Lanes::is_blank);
            check::<hashes::Blake3>(n, blake3_simd::Lanes::is_blank);
        }
    }

    /// One block serves trees of every height up to the largest.
    #[test]
    fn nodes_split_by_height() {
        let mut nodes = Nodes::new(3);
        for height in 1..=3 {
            let (leaves, parents) = nodes.tree(height);
            assert_eq!(
                (leaves.len(), parents.len()),
                (1 << height, 1 << (height - 1))
            );
        }
    }
}
