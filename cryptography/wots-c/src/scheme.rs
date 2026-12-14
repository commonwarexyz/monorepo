use crate::simd::{self, ChainJob, MAX_N, extract_digits};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write, varint::UInt,
};
use commonware_cryptography::Secret;
use commonware_cryptography_keccak::{sha3_256, shake256};
use commonware_formatting::Hex;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Seed length in bytes for deriving WOTS+C secret chains.
pub const SEED_LEN: usize = 32;

/// Per-key or per-session randomizer length in bytes.
pub const LABEL_LEN: usize = 16;

/// Public randomizer that separates keys across signers or sessions.
pub type Label = [u8; LABEL_LEN];

/// Maximum number of chains `l` across all parameter sets (`W16` and `W256_256` have `l = 32`).
pub(crate) const MAX_L: usize = 32;

/// Derives the public tweak shared by the chains at one counter.
const DOMAIN_CHAIN_KEY: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CHAIN_KEY";

/// Expands the secret seed into initial chain nodes.
const DOMAIN_CHAIN_START: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CHAIN_START";

/// Binds the message digest to the label and counter before salt search.
const DOMAIN_BASE_KEY: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_BASE_KEY";

/// Derives a secret salt key for one counter.
const DOMAIN_SALT_KEY: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_SALT_KEY";

/// Derives the message-specific prefix of a standalone salt.
const DOMAIN_SALT_PREFIX: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_SALT_PREFIX";

/// Commits the chain tips to a public key.
const DOMAIN_PK: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_PK";

/// Separates standalone messages from votes and chain records.
const DOMAIN_STANDALONE_MSG: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_MSG";

/// Binds the next public key to the record digest.
const DOMAIN_CHAINED_MSG: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_CHAINED_MSG";

/// Errors returned by WOTS+C chained signing operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The 64-bit chain counter has been exhausted.
    #[error("WOTS+C chain counter exhausted")]
    CounterExhausted,
}

/// Hash family powering a WOTS+C instantiation.
///
/// Sealed to [Blake3], [Sha256], and [Sha3].
pub trait HashFamily:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedHash
{
    /// Stable identifier distinguishing this hash family in domain-separated transcripts.
    const ID: u8;
}

/// WOTS+C security and parameter profile.
///
/// Sealed to [W512], [W256], [W256Balanced], [W16], [W256_192], and [W256_256].
pub trait Parameters:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Node and hash output width in bytes (`16`, `24`, or `32`).
    const N: usize;

    /// Winternitz parameter (`16`, `256`, or `512`).
    const W: usize;

    /// Number of hash chains (`14`, `16`, `24`, or `32`).
    const L: usize;

    /// Fixed target sum `S` of all `L` message digits.
    const TARGET_SUM: u32;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded one-time signature (`(L + 1) * N` bytes).
    type Signature: Array;

    /// Encoded chained signature of `(L + 1) * N + 4` bytes.
    type ChainedSignature: Array;
}

/// A full WOTS+C variant combining a [HashFamily] and a [Parameters] profile.
///
/// Sealed to [WotsC].
pub trait Variant:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedVariant
{
    /// Underlying hash family ([Blake3], [Sha256], or [Sha3]).
    type Hash: HashFamily;

    /// Parameter profile ([W512], [W256], [W256Balanced], [W16], [W256_192], or [W256_256]).
    type Params: Parameters;

    /// Node and hash output width in bytes.
    const N: usize = Self::Params::N;

    /// Winternitz parameter.
    const W: usize = Self::Params::W;

    /// Number of hash chains.
    const L: usize = Self::Params::L;

    /// Target digit sum.
    const TARGET_SUM: u32 = Self::Params::TARGET_SUM;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded one-time signature.
    type Signature: Array;

    /// Encoded chained signature.
    type ChainedSignature: Array;
}

pub(crate) mod private {
    use super::ChainJob;
    use crate::simd::MAX_N;

    pub trait HashSuite: Copy + Send + Sync + 'static {
        /// Hashes concatenated parts into a 32-byte digest.
        fn hash_32(parts: &[&[u8]]) -> [u8; 32];

        /// Hashes secret inputs to a 32-byte digest. Implementations with explicit state erasure
        /// can clear the hasher here.
        fn hash_secret_32(parts: &[&[u8]]) -> [u8; 32] {
            Self::hash_32(parts)
        }

        /// Hashes concatenated parts into `n <= 32` bytes.
        fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
            let full = Self::hash_32(parts);
            let mut out = [0u8; MAX_N];
            out[..n].copy_from_slice(&full[..n]);
            out
        }

        /// Evaluates the single-salt message digest used during verification.
        fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N];

        /// Finds the first four-byte counter suffix that satisfies the digit constraints.
        fn grind_salt(
            base_key: &[u8; 32],
            salt_prefix: &[u8],
            n: usize,
            w: usize,
            target_sum: u32,
        ) -> (u32, [u8; MAX_N]);

        /// Derives `l` secret starting nodes of `n` bytes each from the key material.
        fn derive_chain_starts(
            domain: &[u8],
            seed: &[u8; 32],
            label: &[u8; 16],
            counter: u64,
            l: usize,
            n: usize,
            out: &mut [[u8; MAX_N]],
        );

        /// Advances independent chains in place. When recording a table, jobs occupy consecutive
        /// columns for each word of a node.
        ///
        /// ```text
        ///   column(step, word) = (step * (n / 4) + word) * total_jobs
        ///   index              = column(step, word) + job
        /// ```
        fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>);

        /// Advances two groups of 16 chains with 16-byte nodes. Each key has its own table of
        /// `W * 4 * 16` words.
        fn run_two_keys_16(
            jobs_a: &mut [ChainJob; 16],
            jobs_b: &mut [ChainJob; 16],
            tbl_a: &mut [u32],
            tbl_b: &mut [u32],
        ) {
            Self::run_chains(jobs_a, 16, Some((tbl_a, 16)));
            Self::run_chains(jobs_b, 16, Some((tbl_b, 16)));
        }
    }

    pub trait SealedHash {
        type Suite: HashSuite;
    }

    pub trait SealedParams {}

    pub trait SealedVariant {
        type Suite: HashSuite;
    }
}

/// BLAKE3 with keyed, single-block chain steps and multiple salt candidates per output block.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

impl private::HashSuite for Blake3 {
    fn hash_32(parts: &[&[u8]]) -> [u8; 32] {
        *commonware_cryptography_blake3::hash_parts(parts).as_bytes()
    }

    fn hash_secret_32(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = commonware_cryptography_blake3::Hasher::new();
        for p in parts {
            h.update(p);
        }
        let digest = *h.finalize().as_bytes();
        h.zeroize();
        digest
    }

    fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        simd::blake3_salt_hash_scalar(base_key, salt, n, &mut out);
        out
    }

    fn grind_salt(
        base_key: &[u8; 32],
        salt_prefix: &[u8],
        n: usize,
        w: usize,
        target_sum: u32,
    ) -> (u32, [u8; MAX_N]) {
        simd::blake3_grind_salt(base_key, salt_prefix, n, w, target_sum)
    }

    fn derive_chain_starts(
        domain: &[u8],
        seed: &[u8; 32],
        label: &[u8; 16],
        counter: u64,
        l: usize,
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        simd::blake3_derive_chain_starts(domain, seed, label, counter, l, n, out);
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
        simd::blake3_run_chains(jobs, n, table);
    }

    fn run_two_keys_16(
        jobs_a: &mut [ChainJob; 16],
        jobs_b: &mut [ChainJob; 16],
        tbl_a: &mut [u32],
        tbl_b: &mut [u32],
    ) {
        simd::blake3_run_two_keys_16(jobs_a, jobs_b, tbl_a, tbl_b);
    }
}

impl private::SealedHash for Blake3 {
    type Suite = Self;
}
impl HashFamily for Blake3 {
    const ID: u8 = 0;
}

/// SHA-256 with separate compression blocks for the key and the chain step.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256;

impl private::HashSuite for Sha256 {
    fn hash_32(parts: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest as _, Sha256 as H};
        let mut h = H::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        simd::sha256_salt_hash_scalar(base_key, salt, n, &mut out);
        out
    }

    fn grind_salt(
        base_key: &[u8; 32],
        salt_prefix: &[u8],
        n: usize,
        w: usize,
        target_sum: u32,
    ) -> (u32, [u8; MAX_N]) {
        simd::sha256_grind_salt(base_key, salt_prefix, n, w, target_sum)
    }

    fn derive_chain_starts(
        domain: &[u8],
        seed: &[u8; 32],
        label: &[u8; 16],
        counter: u64,
        l: usize,
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        use sha2::{Digest as _, Sha256 as H};

        // All output blocks share the same secret prefix.
        let mut base = H::new();
        base.update(domain);
        base.update(seed);
        base.update(label);
        base.update(counter.to_le_bytes());
        let mut flat = [0u8; MAX_L * MAX_N];
        let total = l * n;
        let mut off = 0usize;
        let mut blk = 0u32;

        // Hash consecutive block numbers until the stream holds every starting node.
        while off < total {
            let mut h = base.clone();
            h.update(blk.to_le_bytes());
            let digest = h.finalize();
            let take = (total - off).min(32);
            flat[off..off + take].copy_from_slice(&digest[..take]);
            off += take;
            blk += 1;
        }

        // A node can straddle two digest blocks. Split the stream only after concatenation.
        for (i, slot) in out.iter_mut().enumerate().take(l) {
            slot[..n].copy_from_slice(&flat[i * n..(i + 1) * n]);
        }
        flat.zeroize();
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
        simd::sha256_run_chains(jobs, n, table);
    }
}

impl private::SealedHash for Sha256 {
    type Suite = Self;
}
impl HashFamily for Sha256 {
    const ID: u8 = 1;
}

/// SHA3-256 with SHAKE256 expansion of the secret chain starts.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha3;

impl private::HashSuite for Sha3 {
    fn hash_32(parts: &[&[u8]]) -> [u8; 32] {
        sha3_256(parts)
    }

    fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        simd::sha3_salt_hash_scalar(base_key, salt, n, &mut out);
        out
    }

    fn grind_salt(
        base_key: &[u8; 32],
        salt_prefix: &[u8],
        n: usize,
        w: usize,
        target_sum: u32,
    ) -> (u32, [u8; MAX_N]) {
        simd::sha3_grind_salt(base_key, salt_prefix, n, w, target_sum)
    }

    fn derive_chain_starts(
        domain: &[u8],
        seed: &[u8; 32],
        label: &[u8; 16],
        counter: u64,
        l: usize,
        n: usize,
        out: &mut [[u8; MAX_N]],
    ) {
        // Derive every start in one SHAKE256 stream.
        let mut buf = [0u8; MAX_L * MAX_N];
        shake256(
            &[domain, seed, label, &counter.to_le_bytes()],
            &mut buf[..l * n],
        );

        // Store the active bytes of each node and erase the contiguous copy.
        for (i, slot) in out.iter_mut().enumerate().take(l) {
            slot[..n].copy_from_slice(&buf[i * n..(i + 1) * n]);
        }
        buf.zeroize();
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
        simd::sha3_run_chains(jobs, n, table);
    }
}

impl private::SealedHash for Sha3 {
    type Suite = Self;
}
impl HashFamily for Sha3 {
    const ID: u8 = 2;
}

/// Fourteen chains with 16-byte nodes give a 240-byte signature. The low 126 bits encode fourteen
/// nine-bit digits. The top two bits must be zero. The target sum of 4,900 leaves exactly 2,254
/// verification steps.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W512;

impl private::SealedParams for W512 {}
impl Parameters for W512 {
    const N: usize = 16;
    const W: usize = 512;
    const L: usize = 14;
    const TARGET_SUM: u32 = 4900;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<240>;
    type ChainedSignature = FixedBytes<244>;
}

/// Sixteen chains with 16-byte nodes give a 272-byte signature. The target sum of 2,585 leaves
/// 1,495 verification steps. The balanced profile leaves 2,040.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256;

impl private::SealedParams for W256 {}
impl Parameters for W256 {
    const N: usize = 16;
    const W: usize = 256;
    const L: usize = 16;
    const TARGET_SUM: u32 = 2585;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<272>;
    type ChainedSignature = FixedBytes<276>;
}

/// Sixteen chains with 16-byte nodes and a midpoint sum of 2,040. The signature occupies 272 bytes.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256Balanced;

impl private::SealedParams for W256Balanced {}
impl Parameters for W256Balanced {
    const N: usize = 16;
    const W: usize = 256;
    const L: usize = 16;
    const TARGET_SUM: u32 = 2040;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<272>;
    type ChainedSignature = FixedBytes<276>;
}

/// Thirty-two chains of at most 15 steps each. The 528-byte signature uses 16-byte nodes and a
/// target sum of 240.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W16;

impl private::SealedParams for W16 {}
impl Parameters for W16 {
    const N: usize = 16;
    const W: usize = 16;
    const L: usize = 32;
    const TARGET_SUM: u32 = 240;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<528>;
    type ChainedSignature = FixedBytes<532>;
}

/// Twenty-four chains with 24-byte nodes and a target sum of 3,060. The signature occupies 600
/// bytes.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256_192;

impl private::SealedParams for W256_192 {}
impl Parameters for W256_192 {
    const N: usize = 24;
    const W: usize = 256;
    const L: usize = 24;
    const TARGET_SUM: u32 = 3060;
    type PublicKey = FixedBytes<24>;
    type Signature = FixedBytes<600>;
    type ChainedSignature = FixedBytes<604>;
}

/// Thirty-two chains with 32-byte nodes and a target sum of 4,080. The signature occupies 1,056
/// bytes.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256_256;

impl private::SealedParams for W256_256 {}
impl Parameters for W256_256 {
    const N: usize = 32;
    const W: usize = 256;
    const L: usize = 32;
    const TARGET_SUM: u32 = 4080;
    type PublicKey = FixedBytes<32>;
    type Signature = FixedBytes<1056>;
    type ChainedSignature = FixedBytes<1060>;
}

/// Generic WOTS+C variant parameterized over hash family `H` and profile `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WotsC<H: HashFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: HashFamily, P: Parameters> private::SealedVariant for WotsC<H, P> {
    type Suite = H::Suite;
}

impl<H: HashFamily, P: Parameters> Variant for WotsC<H, P> {
    type Hash = H;
    type Params = P;
    type PublicKey = P::PublicKey;
    type Signature = P::Signature;
    type ChainedSignature = P::ChainedSignature;
}

/// BLAKE3 with the `W512` profile.
pub type WotsCBlake3W512 = WotsC<Blake3, W512>;

/// BLAKE3 with the `W256` profile.
pub type WotsCBlake3W256 = WotsC<Blake3, W256>;

/// BLAKE3 with the `W256Balanced` profile.
pub type WotsCBlake3W256Balanced = WotsC<Blake3, W256Balanced>;

/// BLAKE3 with the `W16` profile.
pub type WotsCBlake3W16 = WotsC<Blake3, W16>;

/// BLAKE3 with the `W256_192` profile.
pub type WotsCBlake3_192 = WotsC<Blake3, W256_192>;

/// BLAKE3 with the `W256_256` profile.
pub type WotsCBlake3_256 = WotsC<Blake3, W256_256>;

/// SHA-256 with the `W512` profile.
pub type WotsCSha256W512 = WotsC<Sha256, W512>;

/// SHA-256 with the `W256` profile.
pub type WotsCSha256W256 = WotsC<Sha256, W256>;

/// SHA-256 with the `W256Balanced` profile.
pub type WotsCSha256W256Balanced = WotsC<Sha256, W256Balanced>;

/// SHA-256 with the `W16` profile.
pub type WotsCSha256W16 = WotsC<Sha256, W16>;

/// SHA-256 with the `W256_192` profile.
pub type WotsCSha256_192 = WotsC<Sha256, W256_192>;

/// SHA-256 with the `W256_256` profile.
pub type WotsCSha256_256 = WotsC<Sha256, W256_256>;

/// SHA3-256 with the `W512` profile.
pub type WotsCSha3W512 = WotsC<Sha3, W512>;

/// SHA3-256 with the `W256` profile.
pub type WotsCSha3W256 = WotsC<Sha3, W256>;

/// SHA3-256 with the `W256Balanced` profile.
pub type WotsCSha3W256Balanced = WotsC<Sha3, W256Balanced>;

/// SHA3-256 with the `W16` profile.
pub type WotsCSha3W16 = WotsC<Sha3, W16>;

/// SHA3-256 with the `W256_192` profile.
pub type WotsCSha3_192 = WotsC<Sha3, W256_192>;

/// SHA3-256 with the `W256_256` profile.
pub type WotsCSha3_256 = WotsC<Sha3, W256_256>;

#[inline]
pub(crate) fn derive_key_tweak<S: private::HashSuite>(label: &Label, counter: u64) -> [u8; 32] {
    S::hash_32(&[DOMAIN_CHAIN_KEY, label, &counter.to_le_bytes()])
}

/// Encodes `(chain_idx, pos)` into a unique 32-bit step tweak (`chain_idx < 32`, `pos < W <= 512`).
#[inline(always)]
const fn chain_tweak(chain: usize, pos: u32) -> u32 {
    ((chain as u32) << 16) | pos
}

#[inline]
pub(crate) fn hash_message_digest<S: private::HashSuite>(namespace: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut prefix = [0u8; 10];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        10 - cursor.len()
    };
    S::hash_32(&[DOMAIN_STANDALONE_MSG, &prefix[..prefix_len], namespace, msg])
}

#[inline]
pub(crate) fn compute_base_key<S: private::HashSuite>(
    label: &Label,
    counter: u64,
    msg_digest: &[u8; 32],
) -> [u8; 32] {
    S::hash_32(&[DOMAIN_BASE_KEY, label, &counter.to_le_bytes(), msg_digest])
}

#[inline]
fn compute_salt_key<S: private::HashSuite>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
) -> [u8; 32] {
    S::hash_secret_32(&[DOMAIN_SALT_KEY, seed, label, &counter.to_le_bytes()])
}

/// Derives the salt prefix from a secret key and the message digest. Standalone and consensus
/// signatures reveal the prefix alongside the winning counter.
#[inline]
fn compute_secret_salt_prefix<S: private::HashSuite>(
    salt_key: &[u8; 32],
    label: &Label,
    counter: u64,
    msg_digest: &[u8; 32],
    n: usize,
) -> [u8; MAX_N] {
    let mut full = S::hash_secret_32(&[
        DOMAIN_SALT_PREFIX,
        salt_key,
        label,
        &counter.to_le_bytes(),
        msg_digest,
    ]);
    let mut out = [0u8; MAX_N];
    out[..n].copy_from_slice(&full[..n]);
    full.zeroize();
    out
}

#[inline]
pub(crate) fn hash_pk_from_tips<V: Variant>(
    label: &Label,
    counter: u64,
    tips: &[[u8; MAX_N]],
) -> PublicKey<V> {
    let n = V::N;
    let l = V::L;
    let mut flat = [0u8; MAX_L * MAX_N];

    // Commit just the active bytes of each tip, in chain order.
    for (i, tip) in tips.iter().enumerate().take(l) {
        flat[i * n..(i + 1) * n].copy_from_slice(&tip[..n]);
    }
    let pk = <V::Suite as private::HashSuite>::hash_n(
        &[DOMAIN_PK, label, &counter.to_le_bytes(), &flat[..l * n]],
        n,
    );
    PublicKey::decode(Copying(&pk[..n])).expect("derived public key must match variant size")
}

/// One-time WOTS+C public key (`N`-byte commitment to the `L` chain tips).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::PublicKey,
}

impl<V: Variant> PublicKey<V> {
    /// Returns an all-zero placeholder key used internally when initializing fixed-size buffers.
    #[inline]
    pub(crate) fn zero() -> Self {
        Self::decode(Copying(&[0u8; MAX_N][..V::N]))
            .expect("zero bytes must match variant public key size")
    }

    /// Verifies a one-time WOTS+C signature for `(label, counter, namespace, msg)`.
    pub fn verify(
        &self,
        label: Label,
        counter: u64,
        namespace: &[u8],
        msg: &[u8],
        sig: &Signature<V>,
    ) -> bool {
        sig.recover_public_key(label, counter, namespace, msg)
            .is_some_and(|pk| pk == *self)
    }
}

impl<V: Variant> Write for PublicKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for PublicKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::PublicKey::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for PublicKey<V> {
    const SIZE: usize = V::PublicKey::SIZE;
}

impl<V: Variant> Span for PublicKey<V> {}
impl<V: Variant> Array for PublicKey<V> {}

impl<V: Variant> AsRef<[u8]> for PublicKey<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for PublicKey<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for PublicKey<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut buf = [0u8; MAX_N];
        u.fill_buffer(&mut buf[..V::N])?;
        Ok(Self::decode(Copying(&buf[..V::N]))
            .expect("any node of the required width must decode as a public key"))
    }
}

/// One-time WOTS+C signature (`salt[N] || node_0[N] || ... || node_{L-1}[N]`).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::Signature,
}

impl<V: Variant> Signature<V> {
    /// Recovers a candidate public key for `(label, counter, namespace, msg)`. Returns `None` if
    /// the salt fails the digit sum or the profile's unused bits are nonzero.
    pub fn recover_public_key(
        &self,
        label: Label,
        counter: u64,
        namespace: &[u8],
        msg: &[u8],
    ) -> Option<PublicKey<V>> {
        let msg_digest = hash_message_digest::<V::Suite>(namespace, msg);
        self.recover_public_key_digest(label, counter, &msg_digest)
    }

    pub(crate) fn recover_public_key_digest(
        &self,
        label: Label,
        counter: u64,
        msg_digest: &[u8; 32],
    ) -> Option<PublicKey<V>> {
        let n = V::N;
        let raw = self.raw.as_ref();
        recover_public_key_with_salt::<V>(label, counter, msg_digest, &raw[..n], &raw[n..])
    }
}

impl<V: Variant> Write for Signature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for Signature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::Signature::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for Signature<V> {
    const SIZE: usize = V::Signature::SIZE;
}

impl<V: Variant> Span for Signature<V> {}
impl<V: Variant> Array for Signature<V> {}

impl<V: Variant> AsRef<[u8]> for Signature<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for Signature<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for Signature<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut buf = vec![0u8; V::Signature::SIZE];
        u.fill_buffer(&mut buf)?;
        Ok(Self::decode(Copying(buf.as_slice())).expect("a full-length signature must decode"))
    }
}

fn recover_public_key_with_salt<V: Variant>(
    label: Label,
    counter: u64,
    msg_digest: &[u8; 32],
    salt: &[u8],
    nodes: &[u8],
) -> Option<PublicKey<V>> {
    let n = V::N;
    let l = V::L;
    let w = V::W;

    // Check the salt and digit constraints before evaluating the chains.
    let base_key = compute_base_key::<V::Suite>(&label, counter, msg_digest);
    let digest = <V::Suite as private::HashSuite>::salt_hash(&base_key, salt, n);
    let mut digits = [0u16; MAX_L];
    if extract_digits(&digest, n, w, &mut digits[..l]) != Some(V::TARGET_SUM) {
        return None;
    }

    // Continue each supplied node from its public digit to the chain tip.
    let key = derive_key_tweak::<V::Suite>(&label, counter);
    let mut jobs = [ChainJob {
        key,
        val: [0u8; MAX_N],
        start_pos: 0,
        steps: 0,
    }; MAX_L];
    for i in 0..l {
        let d = u32::from(digits[i]);
        let mut val = [0u8; MAX_N];
        val[..n].copy_from_slice(&nodes[i * n..(i + 1) * n]);
        jobs[i] = ChainJob {
            key,
            val,
            start_pos: chain_tweak(i, d),
            steps: (w as u32 - 1) - d,
        };
    }
    <V::Suite as private::HashSuite>::run_chains(&mut jobs[..l], n, None);

    // The candidate key commits to every tip, even for chains with no remaining steps.
    let mut tips = [[0u8; MAX_N]; MAX_L];
    for i in 0..l {
        tips[i] = jobs[i].val;
    }
    Some(hash_pk_from_tips::<V>(&label, counter, &tips[..l]))
}

/// A chained signature authenticates the message and the next public key. The next key supplies
/// the randomness described in [ChainSigner], so the first `N - 4` salt bytes are zero and omitted.
///
/// ```text
///   next public key  |  salt counter (LE)  |  chain nodes
///       N bytes      |       4 bytes       |  L * N bytes
/// ```
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ChainedSignature<V: Variant> {
    raw: V::ChainedSignature,
}

impl<V: Variant> ChainedSignature<V> {
    /// Returns the committed next public key `K_{c+1}`.
    pub fn next_public_key(&self) -> PublicKey<V> {
        PublicKey::decode(Copying(&self.raw.as_ref()[..V::N]))
            .expect("the next key must occupy the first N bytes")
    }

    /// Returns the 4-byte little-endian salt grind counter.
    pub fn salt_counter(&self) -> u32 {
        let raw = self.raw.as_ref();
        u32::from_le_bytes(
            raw[V::N..V::N + 4]
                .try_into()
                .expect("the four-byte counter must follow the next key"),
        )
    }

    #[inline]
    fn nodes(&self) -> &[u8] {
        &self.raw.as_ref()[V::N + 4..]
    }
}

impl<V: Variant> Write for ChainedSignature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for ChainedSignature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::ChainedSignature::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for ChainedSignature<V> {
    const SIZE: usize = V::ChainedSignature::SIZE;
}

impl<V: Variant> Span for ChainedSignature<V> {}
impl<V: Variant> Array for ChainedSignature<V> {}

impl<V: Variant> AsRef<[u8]> for ChainedSignature<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for ChainedSignature<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for ChainedSignature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for ChainedSignature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for ChainedSignature<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut buf = vec![0u8; V::ChainedSignature::SIZE];
        u.fill_buffer(&mut buf)?;
        Ok(Self::decode(Copying(buf.as_slice()))
            .expect("a full-length chained signature must decode"))
    }
}

/// A one-time key with all `L * W` chain positions precomputed. Signing selects one node per chain
/// after finding a valid salt. The key clears its table on drop.
///
/// Use this key for one message only. Signing different messages with the same key can expose
/// enough chain nodes to forge signatures.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreparedKey<V: Variant> {
    /// Public randomizer for this chain set.
    #[zeroize(skip)]
    label: Label,
    /// Position of this key in its session or tree.
    #[zeroize(skip)]
    counter: u64,
    /// Commitment to all chain tips.
    #[zeroize(skip)]
    public_key: PublicKey<V>,
    /// Secret salt derivation key. Chained signatures use a zero prefix and leave this field zero.
    salt_key: [u8; 32],
    /// Each row holds one word from the same position in all chains.
    ///
    /// ```text
    ///   row   = position * (V::N / 4) + word
    ///   index = row * V::L + chain
    /// ```
    table: Vec<u32>,
}

impl<V: Variant> PreparedKey<V> {
    /// Generates a precomputed key table and its `PublicKey<V>` for `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        let table = vec![0u32; V::W * (V::N / 4) * V::L];
        Self::generate_with_table(seed, label, counter, table, true)
    }

    fn generate_with_table(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        mut table: Vec<u32>,
        with_salt_key: bool,
    ) -> Self {
        // Reused storage must hold every word of every chain position.
        let n = V::N;
        let l = V::L;
        let w = V::W;
        let needed = w * (n / 4) * l;
        if table.len() != needed {
            table.resize(needed, 0);
        }

        // The public tweak is common to all chains. Each chain starts from a separate secret node.
        let key = derive_key_tweak::<V::Suite>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        <V::Suite as private::HashSuite>::derive_chain_starts(
            DOMAIN_CHAIN_START,
            seed,
            &label,
            counter,
            l,
            n,
            &mut starts[..l],
        );

        // Record every step, including the initial node at position zero.
        let mut jobs = [ChainJob {
            key,
            val: [0u8; MAX_N],
            start_pos: 0,
            steps: 0,
        }; MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: (w - 1) as u32,
            };
        }
        starts.zeroize();
        <V::Suite as private::HashSuite>::run_chains(&mut jobs[..l], n, Some((&mut table, l)));

        // Only standalone keys need a secret salt prefix.
        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        let public_key = hash_pk_from_tips::<V>(&label, counter, &tips[..l]);
        let salt_key = if with_salt_key {
            compute_salt_key::<V::Suite>(seed, &label, counter)
        } else {
            [0u8; 32]
        };

        Self {
            label,
            counter,
            public_key,
            salt_key,
            table,
        }
    }

    /// Fills two reusable tables for keys with 16 chains of 16-byte nodes each.
    fn generate_pair_with_tables(
        seed: &[u8; SEED_LEN],
        label: Label,
        c0: u64,
        c1: u64,
        mut tbl0: Vec<u32>,
        mut tbl1: Vec<u32>,
    ) -> (Self, Self) {
        debug_assert_eq!(V::N, 16);
        debug_assert_eq!(V::L, 16);
        let w = V::W;
        let needed = w * 4 * 16;
        if tbl0.len() != needed {
            tbl0.resize(needed, 0);
        }
        if tbl1.len() != needed {
            tbl1.resize(needed, 0);
        }

        // Derive independent chain starts for the two counters.
        let key0 = derive_key_tweak::<V::Suite>(&label, c0);
        let key1 = derive_key_tweak::<V::Suite>(&label, c1);
        let mut s0 = [[0u8; MAX_N]; MAX_L];
        let mut s1 = [[0u8; MAX_N]; MAX_L];
        <V::Suite as private::HashSuite>::derive_chain_starts(
            DOMAIN_CHAIN_START,
            seed,
            &label,
            c0,
            16,
            16,
            &mut s0[..16],
        );
        <V::Suite as private::HashSuite>::derive_chain_starts(
            DOMAIN_CHAIN_START,
            seed,
            &label,
            c1,
            16,
            16,
            &mut s1[..16],
        );

        // Advance both keys together while preserving separate tables.
        let mut j0 = [ChainJob {
            key: key0,
            val: [0u8; MAX_N],
            start_pos: 0,
            steps: 0,
        }; 16];
        let mut j1 = [ChainJob {
            key: key1,
            val: [0u8; MAX_N],
            start_pos: 0,
            steps: 0,
        }; 16];
        for i in 0..16 {
            j0[i] = ChainJob {
                key: key0,
                val: s0[i],
                start_pos: chain_tweak(i, 0),
                steps: (w - 1) as u32,
            };
            j1[i] = ChainJob {
                key: key1,
                val: s1[i],
                start_pos: chain_tweak(i, 0),
                steps: (w - 1) as u32,
            };
        }
        s0.zeroize();
        s1.zeroize();
        <V::Suite as private::HashSuite>::run_two_keys_16(&mut j0, &mut j1, &mut tbl0, &mut tbl1);

        // Commit the two sets of tips under their respective counters.
        let mut tips0 = [[0u8; MAX_N]; 16];
        let mut tips1 = [[0u8; MAX_N]; 16];
        for i in 0..16 {
            tips0[i] = j0[i].val;
            tips1[i] = j1[i].val;
        }
        let pk0 = hash_pk_from_tips::<V>(&label, c0, &tips0);
        let pk1 = hash_pk_from_tips::<V>(&label, c1, &tips1);
        (
            Self {
                label,
                counter: c0,
                public_key: pk0,
                salt_key: [0u8; 32],
                table: tbl0,
            },
            Self {
                label,
                counter: c1,
                public_key: pk1,
                salt_key: [0u8; 32],
                table: tbl1,
            },
        )
    }

    /// Computes only the `PublicKey<V>` for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        let key = derive_key_tweak::<V::Suite>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        <V::Suite as private::HashSuite>::derive_chain_starts(
            DOMAIN_CHAIN_START,
            seed,
            &label,
            counter,
            l,
            n,
            &mut starts[..l],
        );

        // Run each chain to its tip without recording intermediate positions.
        let mut jobs = [ChainJob {
            key,
            val: [0u8; MAX_N],
            start_pos: 0,
            steps: 0,
        }; MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: (w - 1) as u32,
            };
        }
        starts.zeroize();
        <V::Suite as private::HashSuite>::run_chains(&mut jobs[..l], n, None);

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        hash_pk_from_tips::<V>(&label, counter, &tips[..l])
    }

    /// Derives public keys for `count` consecutive counters starting at `start_counter`. Chains
    /// from different keys can share a batch.
    pub(crate) fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<PublicKey<V>> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        // Keep each counter's chains together so their tips can be recovered in slot order.
        let mut jobs = Vec::with_capacity(count * l);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        for k in 0..count {
            let counter = start_counter + k as u64;
            let key = derive_key_tweak::<V::Suite>(&label, counter);
            <V::Suite as private::HashSuite>::derive_chain_starts(
                DOMAIN_CHAIN_START,
                seed,
                &label,
                counter,
                l,
                n,
                &mut starts[..l],
            );
            for (i, &start) in starts.iter().enumerate().take(l) {
                jobs.push(ChainJob {
                    key,
                    val: start,
                    start_pos: chain_tweak(i, 0),
                    steps: (w - 1) as u32,
                });
            }
        }
        starts.zeroize();
        <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, None);

        // Separate the tips by key before hashing them with their counter.
        let mut pks = Vec::with_capacity(count);
        let mut tips = [[0u8; MAX_N]; MAX_L];
        for k in 0..count {
            let counter = start_counter + k as u64;
            for i in 0..l {
                tips[i] = jobs[k * l + i].val;
            }
            pks.push(hash_pk_from_tips::<V>(&label, counter, &tips[..l]));
        }
        pks
    }

    /// Returns the public key for this prepared table.
    pub fn public_key(&self) -> PublicKey<V> {
        self.public_key.clone()
    }

    /// Returns the randomizer label bound to this key.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the chain counter bound to this key.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Deterministically signs one message and consumes the prepared key. Save the signature for
    /// retries. Recreating the key from the same seed, label and counter bypasses this protection.
    ///
    /// ```compile_fail,E0382
    /// use commonware_cryptography_wots_c::{PreparedKey, WotsCBlake3W256};
    ///
    /// let key = PreparedKey::<WotsCBlake3W256>::generate(&[1; 32], [2; 16], 0);
    /// key.sign(b"example", b"first");
    /// key.sign(b"example", b"second");
    /// ```
    pub fn sign(self, namespace: &[u8], msg: &[u8]) -> Signature<V> {
        // Bind the namespace and message before deriving the salt.
        let msg_digest = &hash_message_digest::<V::Suite>(namespace, msg);
        let n = V::N;
        let l = V::L;
        let w = V::W;

        // Find the first valid counter for this message and secret salt prefix.
        let base_key = compute_base_key::<V::Suite>(&self.label, self.counter, msg_digest);
        let salt_prefix = compute_secret_salt_prefix::<V::Suite>(
            &self.salt_key,
            &self.label,
            self.counter,
            msg_digest,
            n,
        );
        let (ctr, digest) = <V::Suite as private::HashSuite>::grind_salt(
            &base_key,
            &salt_prefix,
            n,
            w,
            V::TARGET_SUM,
        );

        // The public digits select one precomputed node per chain.
        let mut digits = [0u16; MAX_L];
        let sum = extract_digits(&digest, n, w, &mut digits[..l]);
        debug_assert_eq!(sum, Some(V::TARGET_SUM));

        let mut sig_bytes = [0u8; (MAX_L + 1) * MAX_N];
        let sig_len = V::Signature::SIZE;
        sig_bytes[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
        sig_bytes[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
        self.write_nodes(&digits[..l], &mut sig_bytes[n..sig_len]);

        Signature::decode(Copying(&sig_bytes[..sig_len]))
            .expect("constructed signature must match variant size")
    }

    fn write_nodes(&self, digits: &[u16], dst: &mut [u8]) {
        let n = V::N;
        let l = V::L;
        let val_words = n / 4;

        // Gather the selected rows in chain order and serialize each node little-endian.
        for (i, &digit) in digits.iter().enumerate().take(l) {
            let pos = usize::from(digit);
            let off = i * n;
            for word_idx in 0..val_words {
                let word = self.table[(pos * val_words + word_idx) * l + i];
                dst[off + word_idx * 4..off + word_idx * 4 + 4]
                    .copy_from_slice(&word.to_le_bytes());
            }
        }
    }

    /// The next key supplies the unpredictable input to the chained digest. Only the counter
    /// suffix of the salt travels with the signature.
    fn sign_chained_digest(
        &self,
        next_public_key: &PublicKey<V>,
        msg_digest: &[u8; 32],
    ) -> ChainedSignature<V> {
        const {
            assert!(V::ChainedSignature::SIZE == (V::L + 1) * V::N + 4);
        }
        let n = V::N;
        let l = V::L;
        let w = V::W;

        // Chained signatures use an implicit zero prefix for the salt.
        let base_key = compute_base_key::<V::Suite>(&self.label, self.counter, msg_digest);
        let zero_prefix = [0u8; MAX_N];
        let (ctr, digest) = <V::Suite as private::HashSuite>::grind_salt(
            &base_key,
            &zero_prefix,
            n,
            w,
            V::TARGET_SUM,
        );

        let mut digits = [0u16; MAX_L];
        let sum = extract_digits(&digest, n, w, &mut digits[..l]);
        debug_assert_eq!(sum, Some(V::TARGET_SUM));

        // The next public key takes the place of a full salt on the wire.
        let mut buf = [0u8; (MAX_L + 1) * MAX_N + 4];
        let total_len = V::ChainedSignature::SIZE;
        buf[..n].copy_from_slice(next_public_key.as_ref());
        buf[n..n + 4].copy_from_slice(&ctr.to_le_bytes());
        self.write_nodes(&digits[..l], &mut buf[n + 4..total_len]);

        ChainedSignature::decode(Copying(&buf[..total_len]))
            .expect("constructed chained signature must match variant size")
    }

    /// Signs directly from `(seed, label, counter)`. Use this tuple for only one message and
    /// variant.
    pub fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        namespace: &[u8],
        msg: &[u8],
    ) -> Signature<V> {
        let msg_digest = hash_message_digest::<V::Suite>(namespace, msg);
        Self::sign_stateless_digest(seed, label, counter, &msg_digest)
    }

    pub(crate) fn sign_stateless_digest(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        msg_digest: &[u8; 32],
    ) -> Signature<V> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        // Use the same salt search as a prepared key.
        let base_key = compute_base_key::<V::Suite>(&label, counter, msg_digest);
        let salt_key = Zeroizing::new(compute_salt_key::<V::Suite>(seed, &label, counter));
        let salt_prefix =
            compute_secret_salt_prefix::<V::Suite>(&salt_key, &label, counter, msg_digest, n);
        let (ctr, digest) = <V::Suite as private::HashSuite>::grind_salt(
            &base_key,
            &salt_prefix,
            n,
            w,
            V::TARGET_SUM,
        );

        let mut digits = [0u16; MAX_L];
        let sum = extract_digits(&digest, n, w, &mut digits[..l]);
        debug_assert_eq!(sum, Some(V::TARGET_SUM));

        // Advance each chain only as far as its selected digit.
        let key = derive_key_tweak::<V::Suite>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        <V::Suite as private::HashSuite>::derive_chain_starts(
            DOMAIN_CHAIN_START,
            seed,
            &label,
            counter,
            l,
            n,
            &mut starts[..l],
        );
        let mut jobs = [ChainJob {
            key,
            val: [0u8; MAX_N],
            start_pos: 0,
            steps: 0,
        }; MAX_L];
        for (i, &digit) in digits.iter().enumerate().take(l) {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: u32::from(digit),
            };
        }
        starts.zeroize();
        <V::Suite as private::HashSuite>::run_chains(&mut jobs[..l], n, None);

        // Encode the salt and the selected nodes in chain order.
        let mut sig_bytes = [0u8; (MAX_L + 1) * MAX_N];
        let sig_len = V::Signature::SIZE;
        sig_bytes[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
        sig_bytes[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
        for i in 0..l {
            sig_bytes[(i + 1) * n..(i + 2) * n].copy_from_slice(&jobs[i].val[..n]);
        }

        Signature::decode(Copying(&sig_bytes[..sig_len]))
            .expect("constructed signature must match variant size")
    }
}

/// Recovers one candidate key per signature. Only signatures with valid digits enter the shared
/// batch. Rejected signatures retain their positions in the result as `None`.
pub(crate) fn recover_public_keys_batch_digests<V: Variant>(
    items: &[(Label, u64, [u8; 32], &Signature<V>)],
) -> Vec<Option<PublicKey<V>>> {
    let n = V::N;
    let l = V::L;
    let w = V::W;

    // Preserve the input indices of accepted salts while pooling the chain jobs.
    let mut valid_indices = Vec::with_capacity(items.len());
    let mut jobs = Vec::with_capacity(items.len() * l);

    for (idx, (label, counter, msg_digest, sig)) in items.iter().enumerate() {
        let raw = sig.as_ref();
        let salt = &raw[..n];
        let base_key = compute_base_key::<V::Suite>(label, *counter, msg_digest);
        let digest = <V::Suite as private::HashSuite>::salt_hash(&base_key, salt, n);
        let mut digits = [0u16; MAX_L];
        if extract_digits(&digest, n, w, &mut digits[..l]) != Some(V::TARGET_SUM) {
            continue;
        }
        valid_indices.push(idx);
        let key = derive_key_tweak::<V::Suite>(label, *counter);
        for i in 0..l {
            let d = u32::from(digits[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&raw[(i + 1) * n..(i + 2) * n]);
            jobs.push(ChainJob {
                key,
                val,
                start_pos: chain_tweak(i, d),
                steps: (w as u32 - 1) - d,
            });
        }
    }

    <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, None);

    // Scatter the recovered keys back into input order. Invalid salts stay empty.
    let mut out = vec![None; items.len()];
    let mut tips = [[0u8; MAX_N]; MAX_L];
    for (slot, &orig_idx) in valid_indices.iter().enumerate() {
        let (label, counter, _, _) = &items[orig_idx];
        for i in 0..l {
            tips[i] = jobs[slot * l + i].val;
        }
        out[orig_idx] = Some(hash_pk_from_tips::<V>(label, *counter, &tips[..l]));
    }
    out
}

/// One entry for cross-signature SIMD batch verification.
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a, V: Variant> {
    /// Expected one-time public key.
    pub public_key: &'a PublicKey<V>,
    /// Per-key randomizer label.
    pub label: Label,
    /// Chain counter.
    pub counter: u64,
    /// Signing namespace.
    pub namespace: &'a [u8],
    /// Signed message.
    pub message: &'a [u8],
    /// Candidate WOTS+C signature.
    pub signature: &'a Signature<V>,
}

/// Checks the signatures in a batch and returns one verdict per input in the same order.
pub fn verify_batch<V: Variant>(items: &[BatchItem<'_, V>]) -> Vec<bool> {
    // Reduce each variable-length message to its framed digest.
    let prepared: Vec<(Label, u64, [u8; 32], &Signature<V>)> = items
        .iter()
        .map(|item| {
            (
                item.label,
                item.counter,
                hash_message_digest::<V::Suite>(item.namespace, item.message),
                item.signature,
            )
        })
        .collect();

    // Compare each recovered key with the one supplied for that message.
    let recovered = recover_public_keys_batch_digests::<V>(&prepared);
    items
        .iter()
        .zip(recovered)
        .map(|(item, got)| got.is_some_and(|pk| pk == *item.public_key))
        .collect()
}

#[inline]
fn chained_digest_parts<V: Variant>(
    next_pk: &PublicKey<V>,
    namespace: &[u8],
    parts: &[&[u8]],
) -> [u8; 32] {
    // Hash the concatenated payload independently of its segmentation, then bind the digest to the
    // namespace and next key.
    let msg_hash = <V::Suite as private::HashSuite>::hash_32(parts);
    let mut prefix = [0u8; 10];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        10 - cursor.len()
    };
    <V::Suite as private::HashSuite>::hash_32(&[
        DOMAIN_CHAINED_MSG,
        next_pk.as_ref(),
        &prefix[..prefix_len],
        namespace,
        &msg_hash,
    ])
}

/// Signs an ordered sequence of messages. Each signature commits to the next public key.
///
/// The next key must remain unpredictable until the current message is fixed. It replaces
/// the secret salt prefix used for standalone signatures. Revealing it early lets an attacker
/// search for two messages with the same chain positions before requesting a signature.
///
/// ```text
///   current public key    message fixed    revealed in signature
///   K[i]              -> message[i]     -> K[i+1], salt counter, nodes
/// ```
///
/// [Self::sign] prepares the next key before returning if a counter remains. [Self::sign_deferred]
/// lets the sender transmit a signature before calling [Self::prepare_next] to replenish the cache.
pub struct ChainSigner<V: Variant> {
    seed: Secret<[u8; SEED_LEN]>,
    current: PreparedKey<V>,
    next: Option<PreparedKey<V>>,
    next2: Option<PreparedKey<V>>,
    spare0: Vec<u32>,
    spare1: Vec<u32>,
}

impl<V: Variant> Drop for ChainSigner<V> {
    fn drop(&mut self) {
        self.spare0.zeroize();
        self.spare1.zeroize();
    }
}

impl<V: Variant> ChainSigner<V> {
    /// Prepares keys 0 and 1. Use a fresh secret seed for each chain, including after a restart.
    /// Keep future public keys private until the signature that introduces them.
    pub fn new(seed: [u8; SEED_LEN], label: Label) -> Self {
        // The first signature needs both the current key and the next public key.
        let needed = V::W * (V::N / 4) * V::L;
        let (current, next) = if V::N == 16 && V::L == 16 {
            PreparedKey::generate_pair_with_tables(
                &seed,
                label,
                0,
                1,
                vec![0u32; needed],
                vec![0u32; needed],
            )
        } else {
            (
                PreparedKey::generate_with_table(&seed, label, 0, vec![0u32; needed], false),
                PreparedKey::generate_with_table(&seed, label, 1, vec![0u32; needed], false),
            )
        };
        Self {
            seed: Secret::new(seed),
            current,
            next: Some(next),
            next2: None,
            spare0: Vec::new(),
            spare1: Vec::new(),
        }
    }

    /// Returns the current verification key. Preparing future keys does not expose them.
    pub fn public_key(&self) -> PublicKey<V> {
        self.current.public_key()
    }

    /// Returns the session label.
    pub const fn label(&self) -> Label {
        self.current.label()
    }

    /// Returns the next counter that will be signed.
    pub const fn counter(&self) -> u64 {
        self.current.counter()
    }

    /// Prepares the next key if one exists. For 16 chains of 16-byte nodes, a refill can generate
    /// two keys together and reuse the consumed tables.
    pub fn prepare_next(&mut self) {
        // Use a key left over from a paired refill before deriving more keys.
        if self.next.is_some() {
            return;
        }
        if let Some(k) = self.next2.take() {
            self.next = Some(k);
            return;
        }

        // At the last counter there is no successor to prepare.
        let Some(c1) = self.current.counter().checked_add(1) else {
            return;
        };
        let label = self.current.label();

        // A paired refill needs room for both counters.
        if V::N == 16
            && V::L == 16
            && let Some(c2) = c1.checked_add(1)
        {
            let b0 = core::mem::take(&mut self.spare0);
            let b1 = core::mem::take(&mut self.spare1);
            let (k1, k2) = self
                .seed
                .expose(|s| PreparedKey::generate_pair_with_tables(s, label, c1, c2, b0, b1));
            self.next = Some(k1);
            self.next2 = Some(k2);
        } else {
            let buf = core::mem::take(&mut self.spare0);
            self.next = Some(
                self.seed
                    .expose(|s| PreparedKey::generate_with_table(s, label, c1, buf, false)),
            );
        }
    }

    /// Signs `(namespace, msg)` and advances one key. Leaves any refill to [Self::prepare_next] or
    /// the next signing call.
    pub fn sign_deferred(
        &mut self,
        namespace: &[u8],
        msg: &[u8],
    ) -> Result<ChainedSignature<V>, Error> {
        self.sign_deferred_parts(namespace, &[msg])
    }

    /// Signs the concatenation of `parts` under `namespace` without assembling a contiguous
    /// message. Advances one key on success.
    pub fn sign_deferred_parts(
        &mut self,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Result<ChainedSignature<V>, Error> {
        // Reserve the next key before using the current one to sign.
        self.prepare_next();
        let next = self.next.take().ok_or(Error::CounterExhausted)?;
        let next_public_key = next.public_key();
        let digest = chained_digest_parts::<V>(&next_public_key, namespace, parts);
        let sig = self.current.sign_chained_digest(&next_public_key, &digest);

        // Keep up to two consumed tables for the next refill. The signer wipes spare storage on
        // drop.
        let mut old = core::mem::replace(&mut self.current, next);
        let recycled = core::mem::take(&mut old.table);
        if self.spare0.is_empty() {
            self.spare0 = recycled;
        } else if self.spare1.is_empty() {
            self.spare1 = recycled;
        } else {
            old.table = recycled;
        }
        Ok(sig)
    }

    /// Signs `(namespace, msg)`, advances one key and prepares its successor if one exists.
    pub fn sign(&mut self, namespace: &[u8], msg: &[u8]) -> Result<ChainedSignature<V>, Error> {
        let sig = self.sign_deferred(namespace, msg)?;
        self.prepare_next();
        Ok(sig)
    }
}

/// Ordered chained WOTS+C verifier tracking the expected `PublicKey<V>` and counter.
#[derive(Clone, Debug)]
pub struct ChainVerifier<V: Variant> {
    label: Label,
    counter: u64,
    expected_pk: PublicKey<V>,
}

impl<V: Variant> ChainVerifier<V> {
    /// Initializes a chain verifier anchored at `K_0 = initial_pk`.
    pub const fn new(label: Label, initial_pk: PublicKey<V>) -> Self {
        Self::from_counter(label, 0, initial_pk)
    }

    /// Starts from an authenticated checkpoint binding `label`, `counter` and `expected_pk`.
    pub const fn from_counter(label: Label, counter: u64, expected_pk: PublicKey<V>) -> Self {
        Self {
            label,
            counter,
            expected_pk,
        }
    }

    /// Returns the label bound to this verifier.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the next expected counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns the expected public key at the current counter.
    pub const fn expected_public_key(&self) -> &PublicKey<V> {
        &self.expected_pk
    }

    /// Verifies `sig` over `(namespace, msg)` at the current counter and advances to
    /// `sig.next_public_key()` only if verification succeeds.
    pub fn verify(&mut self, namespace: &[u8], msg: &[u8], sig: &ChainedSignature<V>) -> bool {
        // A valid record must be able to advance to a successor counter.
        let Some(next_counter) = self.counter.checked_add(1) else {
            return false;
        };

        // Reconstruct the omitted salt prefix and authenticate the next key with the message.
        let n = V::N;
        let next_public_key = sig.next_public_key();
        let digest = chained_digest_parts::<V>(&next_public_key, namespace, &[msg]);
        let mut salt = [0u8; MAX_N];
        salt[n - 4..n].copy_from_slice(&sig.salt_counter().to_le_bytes());
        let ok = recover_public_key_with_salt::<V>(
            self.label,
            self.counter,
            &digest,
            &salt[..n],
            sig.nodes(),
        )
        .is_some_and(|pk| pk == self.expected_pk);

        // A failed verification leaves both the expected key and counter unchanged.
        if ok {
            self.expected_pk = next_public_key;
            self.counter = next_counter;
        }
        ok
    }
}

macro_rules! impl_fixed_array {
    ($($ty:ty),+ $(,)?) => {$(
        impl From<[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: [u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode_fixed(bytes).expect("any bytes of the encoded size must decode")
            }
        }

        impl From<&[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: &[u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode(Copying(bytes.as_slice()))
                    .expect("any bytes of the encoded size must decode")
            }
        }

        impl TryFrom<&[u8]> for $ty {
            type Error = CodecError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Self::decode(Copying(bytes))
            }
        }

        impl From<$ty> for [u8; <$ty as FixedSize>::SIZE] {
            fn from(value: $ty) -> Self {
                value.encode_fixed()
            }
        }

        impl From<&$ty> for [u8; <$ty as FixedSize>::SIZE] {
            fn from(value: &$ty) -> Self {
                value.encode_fixed()
            }
        }
    )+};
}

impl_fixed_array!(
    PublicKey<WotsCBlake3W512>,
    Signature<WotsCBlake3W512>,
    PublicKey<WotsCSha256W512>,
    Signature<WotsCSha256W512>,
    PublicKey<WotsCSha3W512>,
    Signature<WotsCSha3W512>,
    PublicKey<WotsCBlake3W256>,
    Signature<WotsCBlake3W256>,
    PublicKey<WotsCBlake3W256Balanced>,
    Signature<WotsCBlake3W256Balanced>,
    PublicKey<WotsCBlake3W16>,
    Signature<WotsCBlake3W16>,
    PublicKey<WotsCBlake3_192>,
    Signature<WotsCBlake3_192>,
    PublicKey<WotsCBlake3_256>,
    Signature<WotsCBlake3_256>,
    PublicKey<WotsCSha256W256>,
    Signature<WotsCSha256W256>,
    PublicKey<WotsCSha256W256Balanced>,
    Signature<WotsCSha256W256Balanced>,
    PublicKey<WotsCSha256W16>,
    Signature<WotsCSha256W16>,
    PublicKey<WotsCSha256_192>,
    Signature<WotsCSha256_192>,
    PublicKey<WotsCSha256_256>,
    Signature<WotsCSha256_256>,
    PublicKey<WotsCSha3W256>,
    Signature<WotsCSha3W256>,
    PublicKey<WotsCSha3W256Balanced>,
    Signature<WotsCSha3W256Balanced>,
    PublicKey<WotsCSha3W16>,
    Signature<WotsCSha3W16>,
    PublicKey<WotsCSha3_192>,
    Signature<WotsCSha3_192>,
    PublicKey<WotsCSha3_256>,
    Signature<WotsCSha3_256>,
);

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode;
    use commonware_formatting::hex;
    use rstest::rstest;

    /// Reproducible key material for the cross-profile checks.
    const SEED: [u8; SEED_LEN] = [0x11u8; SEED_LEN];

    /// Public label shared by the test keys.
    const LABEL: Label = [0x22u8; LABEL_LEN];

    /// Namespace for framing the test message.
    const NS: &[u8] = b"wots-c-test";

    /// Input shared by the signing and verification checks.
    const MSG: &[u8] = b"hello post-quantum world";

    #[rstest]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>)]
    #[case::sha256_w512(PhantomData::<WotsCSha256W512>)]
    #[case::sha3_w512(PhantomData::<WotsCSha3W512>)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w256_bal(PhantomData::<WotsCBlake3W256Balanced>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::blake3_192(PhantomData::<WotsCBlake3_192>)]
    #[case::blake3_256(PhantomData::<WotsCBlake3_256>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha256_w256_bal(PhantomData::<WotsCSha256W256Balanced>)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>)]
    #[case::sha256_192(PhantomData::<WotsCSha256_192>)]
    #[case::sha256_256(PhantomData::<WotsCSha256_256>)]
    #[case::sha3_w256(PhantomData::<WotsCSha3W256>)]
    #[case::sha3_w256_bal(PhantomData::<WotsCSha3W256Balanced>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    #[case::sha3_192(PhantomData::<WotsCSha3_192>)]
    #[case::sha3_256(PhantomData::<WotsCSha3_256>)]
    fn sign_verify_and_stateless_equivalence<V: Variant>(#[case] _v: PhantomData<V>) {
        // Generating the public key alone must agree with building the entire lookup table.
        let prepared = PreparedKey::<V>::generate(&SEED, LABEL, 7);
        let pk_only = PreparedKey::<V>::public_key_only(&SEED, LABEL, 7);
        assert_eq!(prepared.public_key(), pk_only);

        // The signature must be identical with or without precomputation.
        let sig = prepared.sign(NS, MSG);
        let sig_stateless = PreparedKey::<V>::sign_stateless(&SEED, LABEL, 7, NS, MSG);
        assert_eq!(sig, sig_stateless);
        assert!(pk_only.verify(LABEL, 7, NS, MSG, &sig));

        // The signature binds its namespace, message, counter and label.
        assert!(!pk_only.verify(LABEL, 7, b"other", MSG, &sig));
        assert!(!pk_only.verify(LABEL, 7, NS, b"other", &sig));
        assert!(!pk_only.verify(LABEL, 8, NS, MSG, &sig));
        assert!(!pk_only.verify([0x33u8; LABEL_LEN], 7, NS, MSG, &sig));

        // A modified node can decode but must fail verification.
        let mut raw = sig.encode().to_vec();
        let mid = raw.len() / 2;
        raw[mid] ^= 1;
        let bad = Signature::<V>::decode(Copying(raw.as_slice())).unwrap();
        assert!(!pk_only.verify(LABEL, 7, NS, MSG, &bad));
    }

    #[rstest]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>)]
    #[case::sha256_w512(PhantomData::<WotsCSha256W512>)]
    #[case::sha3_w512(PhantomData::<WotsCSha3W512>)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn batch_verify_matches_individual<V: Variant>(#[case] _v: PhantomData<V>) {
        // Generate a distinct message and valid signature for each counter.
        let count = 16usize;
        let pks = PreparedKey::<V>::public_keys_batch(&SEED, LABEL, 0, count);
        let mut sigs = Vec::with_capacity(count);
        let mut msgs = Vec::with_capacity(count);
        for (c, pk) in pks.iter().enumerate() {
            let msg = format!("msg-{c}").into_bytes();
            let sig = PreparedKey::<V>::sign_stateless(&SEED, LABEL, c as u64, NS, &msg);
            assert!(pk.verify(LABEL, c as u64, NS, &msg, &sig));
            msgs.push(msg);
            sigs.push(sig);
        }

        // Corrupt entry 5 (wrong node) and entry 11 (wrong salt).
        let mut bad5 = sigs[5].encode().to_vec();
        bad5[V::N + 3] ^= 0x80;
        sigs[5] = Signature::decode(Copying(bad5.as_slice())).unwrap();
        let mut bad11 = sigs[11].encode().to_vec();
        bad11[0] ^= 0x01;
        sigs[11] = Signature::decode(Copying(bad11.as_slice())).unwrap();

        let items: Vec<_> = (0..count)
            .map(|c| BatchItem {
                public_key: &pks[c],
                label: LABEL,
                counter: c as u64,
                namespace: NS,
                message: msgs[c].as_slice(),
                signature: &sigs[c],
            })
            .collect();
        let results = verify_batch::<V>(&items);
        for (c, &ok) in results.iter().enumerate() {
            let expected = c != 5 && c != 11;
            assert_eq!(
                ok, expected,
                "the batch verdict must match the expected result at index {c}"
            );
        }
    }

    #[rstest]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn chained_signer_verifier_roundtrip<V: Variant>(#[case] _v: PhantomData<V>) {
        let mut signer = ChainSigner::<V>::new(SEED, LABEL);
        let mut verifier = ChainVerifier::<V>::new(LABEL, signer.public_key());

        for i in 0..5u64 {
            // Both signing modes reveal the next key when they sign the current message.
            let current = signer.public_key();
            let msg = format!("frame-{i}").into_bytes();
            let sig = if i % 2 == 0 {
                signer.sign(NS, &msg).unwrap()
            } else {
                let sig = signer.sign_deferred(NS, &msg).unwrap();
                assert_eq!(sig.next_public_key(), signer.public_key());
                signer.prepare_next();
                sig
            };
            assert_eq!(signer.counter(), i + 1);
            assert_eq!(sig.next_public_key(), signer.public_key());

            // Changing just the next key must leave the verifier at the current key.
            let mut raw = sig.encode().to_vec();
            assert_eq!(raw.len(), ChainedSignature::<V>::SIZE);
            raw[0] ^= 1;
            let altered = ChainedSignature::<V>::decode(Copying(raw.as_slice())).unwrap();
            assert!(!verifier.verify(NS, &msg, &altered));
            assert_eq!(verifier.expected_public_key(), &current);
            assert_eq!(verifier.counter(), i);

            // Wrong message fails without advancing verifier state.
            assert!(!verifier.verify(NS, b"tampered", &sig));
            assert_eq!(verifier.counter(), i);

            // Only the authentic frame advances the verifier to the advertised key.
            assert!(verifier.verify(NS, &msg, &sig));
            assert_eq!(verifier.counter(), i + 1);
            assert_eq!(verifier.expected_public_key(), &signer.public_key());

            // Replay of the same signature fails at the new counter.
            assert!(!verifier.verify(NS, &msg, &sig));
        }
    }

    #[test]
    fn kat_vectors_deterministic() {
        // Check the deterministic signature vectors for all three hash families.
        let b3_pk = PreparedKey::<WotsCBlake3W256>::public_key_only(&SEED, LABEL, 0);
        let b3_sig = PreparedKey::<WotsCBlake3W256>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(b3_pk.verify(LABEL, 0, NS, MSG, &b3_sig));

        let s2_pk = PreparedKey::<WotsCSha256W256>::public_key_only(&SEED, LABEL, 0);
        let s2_sig = PreparedKey::<WotsCSha256W256>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s2_pk.verify(LABEL, 0, NS, MSG, &s2_sig));

        let s3_pk = PreparedKey::<WotsCSha3W16>::public_key_only(&SEED, LABEL, 0);
        let s3_sig = PreparedKey::<WotsCSha3W16>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s3_pk.verify(LABEL, 0, NS, MSG, &s3_sig));

        let b3_w16_pk = PreparedKey::<WotsCBlake3W16>::public_key_only(&SEED, LABEL, 0);
        let b3_w16_sig = PreparedKey::<WotsCBlake3W16>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(b3_w16_pk.verify(LABEL, 0, NS, MSG, &b3_w16_sig));

        let s2_w16_pk = PreparedKey::<WotsCSha256W16>::public_key_only(&SEED, LABEL, 0);
        let s2_w16_sig = PreparedKey::<WotsCSha256W16>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s2_w16_pk.verify(LABEL, 0, NS, MSG, &s2_w16_sig));

        let s3_w256_pk = PreparedKey::<WotsCSha3W256>::public_key_only(&SEED, LABEL, 0);
        let s3_w256_sig = PreparedKey::<WotsCSha3W256>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s3_w256_pk.verify(LABEL, 0, NS, MSG, &s3_w256_sig));

        assert_eq!(hex(&b3_pk), "bd34d9881fc6e680ea3f7a1f4d737332");
        assert_eq!(
            hex(&b3_sig.as_ref()[..32]),
            "0a34db0d8b626fbd7f39807d990600005d8aeb4943b164fba814ee555d4ecf9b"
        );
        assert_eq!(hex(&b3_w16_pk), "a3896be3a2e4e85318a1a8c731c6ac27");
        assert_eq!(
            hex(&b3_w16_sig.as_ref()[..32]),
            "0a34db0d8b626fbd7f39807d3f0000001280f64b360131c54f426a4dd17071a3"
        );
        assert_eq!(hex(&s2_pk), "65c63c2df3be24e5ac7ce204b6f64366");
        assert_eq!(
            hex(&s2_sig.as_ref()[..32]),
            "1cb2fc64c32ce9e7830e38b79c09000031eff4fb0f1f7d3b007b6a70920e8fa6"
        );
        assert_eq!(hex(&s2_w16_pk), "5d415d4d69fc020a6840a0cc94cde3d9");
        assert_eq!(
            hex(&s2_w16_sig.as_ref()[..32]),
            "1cb2fc64c32ce9e7830e38b746000000a32b8c26bdbc61e7e8bfedffa32623fb"
        );
        assert_eq!(hex(&s3_w256_pk), "9da567eeebb1cbb44aaed1980e69dbc6");
        assert_eq!(
            hex(&s3_w256_sig.as_ref()[..32]),
            "c0d0986c98ce788473e3b6f2d8080000457c22788e84611d2bdd83cfcf205fc1"
        );
        assert_eq!(hex(&s3_pk), "3764c8350bbd67939c34f6cc79f4bdd8");
        assert_eq!(
            hex(&s3_sig.as_ref()[..32]),
            "c0d0986c98ce788473e3b6f21f000000c6a85ecc5c6a2b2cc6fa286a2fa467bf"
        );

        assert_ne!(hex(&b3_pk), hex(&s2_pk));
        assert_ne!(hex(&b3_pk), hex(&s3_pk));
        assert_ne!(hex(&s2_pk), hex(&s3_pk));

        // Changing only the secret seed must change the salt prefix for this vector.
        let other_seed = [0x99u8; SEED_LEN];
        let other_sig =
            PreparedKey::<WotsCBlake3W256>::sign_stateless(&other_seed, LABEL, 0, NS, MSG);
        assert_ne!(&b3_sig.as_ref()[..12], &other_sig.as_ref()[..12]);

        // A precomputed table must reproduce the same signature bytes.
        let prep_sig = PreparedKey::<WotsCBlake3W256>::generate(&SEED, LABEL, 0).sign(NS, MSG);
        assert_eq!(b3_sig, prep_sig);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PublicKey<WotsCBlake3W512>> => 64,
            CodecConformance<Signature<WotsCBlake3W512>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W512>> => 64,
            CodecConformance<PublicKey<WotsCBlake3W256>> => 64,
            CodecConformance<Signature<WotsCBlake3W256>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W256>> => 64,
            CodecConformance<PublicKey<WotsCBlake3W16>> => 64,
            CodecConformance<Signature<WotsCBlake3W16>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W16>> => 64,
            CodecConformance<PublicKey<WotsCSha256W256>> => 64,
            CodecConformance<Signature<WotsCSha256W256>> => 64,
            CodecConformance<PublicKey<WotsCSha3W256>> => 64,
            CodecConformance<Signature<WotsCSha3W256>> => 64,
        }
    }
}
