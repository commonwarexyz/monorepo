use crate::simd::{self, ChainJob, MAX_N, Visibility, extract_digits};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedArray, FixedSize, Read, ReadExt, Write,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_cryptography::{Digest, DigestOf, Hasher, Secret, SecretHasher, secret::WipeOnDrop};
use commonware_cryptography_blake3::Hasher as Blake3Hasher;
use commonware_cryptography_keccak::shake256;
use commonware_cryptography_sha2::sha256;
use commonware_formatting::Hex;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
    ops::{Deref, DerefMut},
};
use private::HashSuite as _;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use thiserror::Error;
use zeroize::{DefaultIsZeroes, Zeroize, ZeroizeOnDrop, optimization_barrier};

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

/// Derives the message-specific prefix of a signature salt.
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
    /// The full digest supplies 32-byte tweaks even when chain nodes are shorter.
    type Hasher: SecretHasher<Digest: FixedArray<32> + Zeroize>;
}

/// WOTS+C security and parameter profile.
///
/// Sealed to [W2048], [W1024], [W512], [W256], [W256Balanced], [W16], [W256_192], and [W256_256].
pub trait Parameters:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Node and hash output width in bytes (`16`, `24`, or `32`).
    const N: usize;

    /// Winternitz parameter (`16`, `256`, `512`, `1024`, or `2048`).
    const W: usize;

    /// Number of hash chains (`11`, `12`, `14`, `16`, `24`, or `32`).
    const L: usize;

    /// Fixed target sum `S` of all `L` message digits.
    const TARGET_SUM: u32;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded one-time signature (`(L + 1) * N` bytes).
    type Signature: Array;

    /// Encoded next public key and signature (`(L + 2) * N` bytes).
    type ChainedSignature: Array;
}

/// A full WOTS+C variant combining a [HashFamily] and a [Parameters] profile.
///
/// Sealed to [WotsC].
pub trait Variant:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedVariant
{
    /// Full-width digest for messages, Merkle proofs and salt keys.
    type Digest: Digest + FixedArray<32> + Zeroize;

    /// Hasher selected by the [HashFamily].
    type Hasher: SecretHasher<Digest = Self::Digest>;

    /// Parameter profile ([W2048], [W1024], [W512], [W256], [W256Balanced], [W16], [W256_192],
    /// or [W256_256]).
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
    use super::{ChainJob, DigestOf, HashFamily, Variant};
    use crate::simd::{Grind, MAX_N, Visibility};
    use commonware_cryptography::{Hasher as _, SecretHasher as _, secret::WipeOnDrop};

    pub trait HashSuite: HashFamily {
        /// Hashes concatenated parts into `n <= 32` bytes.
        fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
            let full = Self::Hasher::hash(parts);
            let mut out = [0u8; MAX_N];
            out[..n].copy_from_slice(&full[..n]);
            out
        }

        /// Writes the hash of concatenated parts that hold a secret to `digest`, and clears the
        /// buffers that they go through. BLAKE3 leaves a block and chaining values of an input that is
        /// longer than one chunk.
        fn hash_secret(parts: &[&[u8]], digest: &mut DigestOf<Self::Hasher>) {
            let mut returned = Self::Hasher::hash_secret(parts);
            *digest = *WipeOnDrop::new(&mut returned);
        }

        /// Evaluates the single-salt message digest used during verification.
        fn salt_hash(base_key: &DigestOf<Self::Hasher>, salt: &[u8], n: usize) -> [u8; MAX_N];

        /// Finds the first four-byte counter suffix that satisfies the digit constraints.
        fn grind_salt(input: Grind<'_>) -> (u32, [u8; MAX_N]);

        /// Expands the framed key material into the concatenated starting nodes.
        fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]);

        /// Advances any number of independent chains in place, grouped as the suite sees fit. The
        /// buffers of secret nodes are wiped.
        fn run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility);

        /// Works like [Self::run_chains] for secret nodes and records each of them in a table. Jobs
        /// occupy consecutive columns for each word of a node.
        ///
        /// ```text
        ///   column(step, word) = (step * (n / 4) + word) * total_jobs
        ///   index              = column(step, word) + job
        /// ```
        fn fill_table(jobs: &mut [ChainJob], n: usize, table: &mut [u32], total_jobs: usize);

        /// Advances two groups of 16 chains with 16-byte nodes. Each key has its own table of
        /// `W * 4 * 16` words.
        fn run_two_keys_16(
            jobs_a: &mut [ChainJob; 16],
            jobs_b: &mut [ChainJob; 16],
            tbl_a: &mut [u32],
            tbl_b: &mut [u32],
        ) {
            Self::fill_table(jobs_a, 16, tbl_a, 16);
            Self::fill_table(jobs_b, 16, tbl_b, 16);
        }
    }

    pub trait SealedHash {
        type Suite: HashSuite<Hasher = <Self as HashFamily>::Hasher>
        where
            Self: HashFamily;
    }

    pub trait SealedParams {}

    pub trait SealedVariant {
        type Suite: HashSuite<Hasher = <Self as Variant>::Hasher>
        where
            Self: Variant;
    }
}

/// BLAKE3 with keyed, single-block chain steps and multiple salt candidates per output block.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

impl private::HashSuite for Blake3 {
    fn hash_secret(parts: &[&[u8]], digest: &mut DigestOf<Self::Hasher>) {
        // A digest is the start of the extendable output.
        Self::expand_chain_starts(parts, &mut digest.0);
    }

    fn salt_hash(base_key: &DigestOf<Self::Hasher>, salt: &[u8], n: usize) -> [u8; MAX_N] {
        // The low counter bits select one slot in a 64-byte keyed output block.
        //
        //     Node bytes   Block number   Byte offset
        //     16           ctr >> 2       (ctr & 3) * 16
        //     24 or 32     ctr >> 1       (ctr & 1) * 32
        let ctr = u32::from_le_bytes(salt[n - 4..n].try_into().unwrap());
        let (number, offset) = if n == 16 {
            (ctr >> 2, (ctr & 3) * 16)
        } else {
            (ctr >> 1, (ctr & 1) * 32)
        };

        // Right-align the salt and replace its counter with the block number.
        let mut block = [0; 64];
        block[64 - n..60].copy_from_slice(&salt[..n - 4]);
        block[60..].copy_from_slice(&number.to_le_bytes());
        let mut reader = Blake3Hasher::new_keyed(&base_key.0)
            .update(&block)
            .finalize_xof();
        reader.set_position(u64::from(offset));
        let mut out = [0; MAX_N];
        reader.fill(&mut out[..n]);
        out
    }

    fn grind_salt(input: simd::Grind<'_>) -> (u32, [u8; MAX_N]) {
        commonware_simd::dispatch(simd::Blake3GrindOp(input))
    }

    fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
        let mut hasher = Blake3Hasher::new();
        let mut hasher = WipeOnDrop::new(&mut hasher);
        for part in parts {
            hasher.update(part);
        }
        hasher.snapshot_xof(out);
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
        simd::blake3_run_chains(jobs, n, visibility);
    }

    fn fill_table(jobs: &mut [ChainJob], n: usize, table: &mut [u32], total_jobs: usize) {
        simd::blake3_fill_table(jobs, n, table, total_jobs);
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
    type Hasher = commonware_cryptography_blake3::Blake3;
}

/// SHA-256 with separate compression blocks for the key and the chain step.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256;

impl private::HashSuite for Sha256 {
    fn salt_hash(base_key: &DigestOf<Self::Hasher>, salt: &[u8], n: usize) -> [u8; MAX_N] {
        // The zero-padded key occupies the entire first block.
        Self::hash_n(&[base_key, &[0; 32], &salt[..n]], n)
    }

    fn grind_salt(input: simd::Grind<'_>) -> (u32, [u8; MAX_N]) {
        commonware_simd::dispatch(simd::Sha256GrindOp(input))
    }

    fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
        // All output blocks share the same secret prefix.
        let mut base = sha256::Hasher::new();
        let mut base = WipeOnDrop::new(&mut base);
        for part in parts {
            base.update(part);
        }

        // Append the little-endian block number before hashing each suffix.
        let mut hasher = sha256::Hasher::new();
        let mut hasher = WipeOnDrop::new(&mut hasher);
        for (block, chunk) in out.chunks_mut(32).enumerate() {
            hasher.clone_from(&base);
            hasher.update(&(block as u32).to_le_bytes());
            let mut digest = hasher.snapshot();
            let digest = WipeOnDrop::new(&mut digest);
            chunk.copy_from_slice(&digest[..chunk.len()]);
        }
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
        simd::sha256_run_chains(jobs, n, visibility);
    }

    fn fill_table(jobs: &mut [ChainJob], n: usize, table: &mut [u32], total_jobs: usize) {
        simd::sha256_fill_table(jobs, n, table, total_jobs);
    }
}

impl private::SealedHash for Sha256 {
    type Suite = Self;
}
impl HashFamily for Sha256 {
    type Hasher = commonware_cryptography_sha2::Sha256;
}

/// SHA3-256 with SHAKE256 expansion of the secret chain starts.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha3;

impl private::HashSuite for Sha3 {
    fn salt_hash(base_key: &DigestOf<Self::Hasher>, salt: &[u8], n: usize) -> [u8; MAX_N] {
        Self::hash_n(&[base_key, &salt[..n]], n)
    }

    fn grind_salt(input: simd::Grind<'_>) -> (u32, [u8; MAX_N]) {
        commonware_simd::dispatch(simd::Sha3GrindOp(input))
    }

    fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
        shake256(parts, out);
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
        simd::sha3_run_chains(jobs, n, visibility);
    }

    fn fill_table(jobs: &mut [ChainJob], n: usize, table: &mut [u32], total_jobs: usize) {
        simd::sha3_fill_table(jobs, n, table, total_jobs);
    }
}

impl private::SealedHash for Sha3 {
    type Suite = Self;
}
impl HashFamily for Sha3 {
    type Hasher = commonware_cryptography_keccak::Sha3_256;
}

/// Eleven chains with 16-byte nodes give a 192-byte signature. The low 121 bits encode eleven
/// eleven-bit digits. The top seven bits must be zero. The target sum of 13,300 leaves exactly
/// 9,217 verification steps.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W2048;

impl private::SealedParams for W2048 {}
impl Parameters for W2048 {
    const N: usize = 16;
    const W: usize = 2048;
    const L: usize = 11;
    const TARGET_SUM: u32 = 13_300;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<192>;
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
}

/// Twelve chains with 16-byte nodes give a 208-byte signature. The low 120 bits encode twelve
/// ten-bit digits. The top eight bits must be zero. The target sum of 7,200 leaves exactly 5,076
/// verification steps.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W1024;

impl private::SealedParams for W1024 {}
impl Parameters for W1024 {
    const N: usize = 16;
    const W: usize = 1024;
    const L: usize = 12;
    const TARGET_SUM: u32 = 7_200;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<208>;
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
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
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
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
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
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
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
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
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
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
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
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
    type ChainedSignature = FixedBytes<{ Self::N + Self::Signature::SIZE }>;
}

/// Generic WOTS+C variant parameterized over hash family `H` and profile `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WotsC<H: HashFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: HashFamily, P: Parameters> private::SealedVariant for WotsC<H, P> {
    type Suite = H::Suite;
}

impl<H: HashFamily, P: Parameters> Variant for WotsC<H, P> {
    type Digest = DigestOf<H::Hasher>;
    type Hasher = H::Hasher;
    type Params = P;
    type PublicKey = P::PublicKey;
    type Signature = P::Signature;
    type ChainedSignature = P::ChainedSignature;
}

/// BLAKE3 with the `W2048` profile.
pub type WotsCBlake3W2048 = WotsC<Blake3, W2048>;

/// BLAKE3 with the `W1024` profile.
pub type WotsCBlake3W1024 = WotsC<Blake3, W1024>;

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

/// SHA-256 with the `W2048` profile.
pub type WotsCSha256W2048 = WotsC<Sha256, W2048>;

/// SHA-256 with the `W1024` profile.
pub type WotsCSha256W1024 = WotsC<Sha256, W1024>;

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

/// SHA3-256 with the `W2048` profile.
pub type WotsCSha3W2048 = WotsC<Sha3, W2048>;

/// SHA3-256 with the `W1024` profile.
pub type WotsCSha3W1024 = WotsC<Sha3, W1024>;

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
fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(label: &Label, counter: u64) -> [u8; 32] {
    H::hash(&[DOMAIN_CHAIN_KEY, label, &counter.to_le_bytes()]).into()
}

/// The active bytes of one node per chain, in chain order.
struct NodeBytes([u8; MAX_L * MAX_N]);

impl NodeBytes {
    const ZERO: Self = Self([0; MAX_L * MAX_N]);
}

impl Zeroize for NodeBytes {
    fn zeroize(&mut self) {
        *self = Self::ZERO;
        optimization_barrier(self);
    }
}

/// Sets `jobs` to the `V::L` chains of one key at position zero. Each takes the steps that `steps`
/// returns for its index.
///
/// The starting nodes go through `buffer`. The caller wipes both.
fn start_chains<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    steps: impl Fn(usize) -> u32,
    buffer: &mut NodeBytes,
    jobs: &mut [ChainJob],
) {
    // Every suite expands the same fields in the same order.
    V::Suite::expand_chain_starts(
        &[DOMAIN_CHAIN_START, seed, label, &counter.to_le_bytes()],
        &mut buffer.0[..V::L * V::N],
    );

    // The public tweak is common to all chains. Each chain starts from a separate secret node,
    // which can straddle two digest blocks.
    let key = derive_key_tweak::<V::Hasher>(label, counter);
    let nodes = buffer.0.chunks_exact(V::N);
    for (chain, (job, node)) in jobs[..V::L].iter_mut().zip(nodes).enumerate() {
        job.key = key;
        job.val[..V::N].copy_from_slice(node);
        job.start_pos = chain_tweak(chain, 0);
        job.steps = steps(chain);
    }
}

/// Returns the number of steps from the start of a chain to its tip.
const fn all_steps<V: Variant>(_: usize) -> u32 {
    (V::W - 1) as u32
}

/// The working values for the chains of one key.
struct Chains {
    /// The starting nodes, and then the tips.
    nodes: NodeBytes,
    jobs: [ChainJob; MAX_L],
}

impl Chains {
    const ZERO: Self = Self {
        nodes: NodeBytes::ZERO,
        jobs: [ChainJob::ZERO; MAX_L],
    };
}

impl Zeroize for Chains {
    fn zeroize(&mut self) {
        // The compiler stores the zeros as whole vectors, and the barrier makes it keep the store.
        *self = Self::ZERO;
        optimization_barrier(self);
    }
}

/// A vector of values that hold secret nodes. It has its final size from the start and is wiped on drop.
pub struct Nodes<T: DefaultIsZeroes>(Vec<T>);

impl<T: DefaultIsZeroes> Nodes<T> {
    /// Returns `len` zeros.
    pub fn zero(len: usize) -> Self {
        Self(vec![T::default(); len])
    }

    /// Wipes the values and leaves none.
    fn clear(&mut self) {
        self.0.fill(T::default());
        optimization_barrier(self.0.as_slice());
        self.0.clear();
    }
}

impl<T: DefaultIsZeroes> Default for Nodes<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: DefaultIsZeroes> Deref for Nodes<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: DefaultIsZeroes> DerefMut for Nodes<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: DefaultIsZeroes> Drop for Nodes<T> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<T: DefaultIsZeroes> ZeroizeOnDrop for Nodes<T> {}

/// The table of a [PreparedKey], or no values.
type Table = Nodes<u32>;

/// Encodes `(chain_idx, pos)` into a unique 32-bit step tweak (`chain_idx < 32`, `pos < W <= 2048`).
#[inline(always)]
pub const fn chain_tweak(chain: usize, pos: u32) -> u32 {
    ((chain as u32) << 16) | pos
}

#[inline]
fn hash_message_digest<H: Hasher>(namespace: &[u8], msg: &[u8]) -> H::Digest {
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    H::hash(&[DOMAIN_STANDALONE_MSG, &prefix[..prefix_len], namespace, msg])
}

#[inline]
fn compute_base_key<H: Hasher>(label: &Label, counter: u64, msg_digest: &H::Digest) -> H::Digest {
    H::hash(&[DOMAIN_BASE_KEY, label, &counter.to_le_bytes(), msg_digest])
}

/// Writes the salt key to `key`, which the caller must guard.
#[inline]
fn derive_salt_key<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    key: &mut V::Digest,
) {
    V::Suite::hash_secret(&[DOMAIN_SALT_KEY, seed, label, &counter.to_le_bytes()], key);
}

/// Writes the message-specific salt and returns the chain positions it selects.
///
/// ```text
///   secret-derived prefix  |  first valid counter (LE)
///         N - 4 bytes      |          4 bytes
/// ```
fn grind_salt<V: Variant>(
    salt_key: &V::Digest,
    label: &Label,
    counter: u64,
    msg_digest: &V::Digest,
    salt: &mut [u8],
) -> [u16; MAX_L] {
    // The secret salt key prevents precomputing chain positions for chosen messages.
    let (prefix, suffix) = salt.split_at_mut(V::N - 4);
    let mut full = V::Digest::EMPTY;
    let mut full = WipeOnDrop::new(&mut full);
    let counter_bytes = counter.to_le_bytes();
    V::Suite::hash_secret(
        &[
            DOMAIN_SALT_PREFIX,
            salt_key,
            label,
            &counter_bytes,
            msg_digest,
        ],
        &mut full,
    );
    prefix.copy_from_slice(&full[..prefix.len()]);
    drop(full);

    // Find the first counter that satisfies the digit constraints.
    let base_key = compute_base_key::<V::Hasher>(label, counter, msg_digest);
    let (ctr, digest) = V::Suite::grind_salt(simd::Grind {
        base_key: &base_key.into(),
        salt_prefix: prefix,
        n: V::N,
        w: V::W,
        target_sum: V::TARGET_SUM,
    });
    suffix.copy_from_slice(&ctr.to_le_bytes());

    // Extract digits only for the winning counter.
    let mut digits = [0u16; MAX_L];
    let sum = extract_digits(&digest, V::N, V::W, &mut digits[..V::L]);
    debug_assert_eq!(sum, Some(V::TARGET_SUM));
    digits
}

/// Returns the public key that commits to the nodes of `jobs`, which must be the tips of all
/// chains.
///
/// The tips go through `buffer`, which the caller wipes if they are secret.
#[inline]
fn hash_pk_from_tips<V: Variant>(
    label: &Label,
    counter: u64,
    jobs: &[ChainJob],
    NodeBytes(buffer): &mut NodeBytes,
    visibility: Visibility,
) -> PublicKey<V> {
    let n = V::N;
    let l = V::L;

    // Commit just the active bytes of each tip, in chain order.
    for (node, job) in buffer.chunks_exact_mut(n).zip(&jobs[..l]) {
        node.copy_from_slice(&job.val[..n]);
    }
    let parts: [&[u8]; 4] = [DOMAIN_PK, label, &counter.to_le_bytes(), &buffer[..l * n]];
    let decode = |digest: &[u8]| {
        PublicKey::decode(Copying(&digest[..n]))
            .expect("derived public key must match variant size")
    };
    match visibility {
        Visibility::Public => decode(&V::Suite::hash_n(&parts, n)),
        Visibility::Secret => {
            // A short public key does not release the whole digest.
            let mut digest = V::Digest::EMPTY;
            let mut digest = WipeOnDrop::new(&mut digest);
            V::Suite::hash_secret(&parts, &mut digest);
            decode(&digest)
        }
    }
}

/// One-time WOTS+C public key (`N`-byte commitment to the `L` chain tips).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::PublicKey,
}

impl<V: Variant> PublicKey<V> {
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
        let msg_digest = hash_message_digest::<V::Hasher>(namespace, msg);
        self.recover_public_key_digest(label, counter, &msg_digest)
    }

    pub(crate) fn recover_public_key_digest(
        &self,
        label: Label,
        counter: u64,
        msg_digest: &V::Digest,
    ) -> Option<PublicKey<V>> {
        recover_public_key_from_bytes::<V>(label, counter, msg_digest, self.as_ref())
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

fn recover_public_key_from_bytes<V: Variant>(
    label: Label,
    counter: u64,
    msg_digest: &V::Digest,
    signature: &[u8],
) -> Option<PublicKey<V>> {
    let n = V::N;
    let (salt, nodes) = signature.split_at(n);
    let l = V::L;
    let w = V::W;

    // Check the salt and digit constraints before evaluating the chains.
    let base_key = compute_base_key::<V::Hasher>(&label, counter, msg_digest);
    let digest = V::Suite::salt_hash(&base_key, salt, n);
    let mut digits = [0u16; MAX_L];
    if extract_digits(&digest, n, w, &mut digits[..l]) != Some(V::TARGET_SUM) {
        return None;
    }

    // Continue each supplied node from its public digit to the chain tip.
    let key = derive_key_tweak::<V::Hasher>(&label, counter);
    let mut jobs = [ChainJob::ZERO; MAX_L];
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
    V::Suite::run_chains(&mut jobs[..l], n, Visibility::Public);

    // The candidate key commits to every tip, even for chains with no remaining steps.
    let mut nodes = NodeBytes::ZERO;
    Some(hash_pk_from_tips::<V>(
        &label,
        counter,
        &jobs,
        &mut nodes,
        Visibility::Public,
    ))
}

/// A chained signature authenticates the message and the next public key together.
///
/// ```text
///   next public key  |  salt     |  chain nodes
///       N bytes      |  N bytes  |  L * N bytes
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
        u32::from_le_bytes(
            self.signature()[V::N - 4..V::N]
                .try_into()
                .expect("the salt ends with a four-byte counter"),
        )
    }

    fn signature(&self) -> &[u8] {
        &self.raw.as_ref()[V::N..]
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
/// after finding a valid salt. The key wipes its table and its salt key on drop.
///
/// Use this key for one message only. Signing different messages with the same key can expose
/// enough chain nodes to forge signatures.
pub struct PreparedKey<V: Variant> {
    /// Public randomizer for this chain set.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    label: Label,
    /// Position of this key in its session or tree.
    counter: u64,
    /// Public commitment to all chain tips.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    public_key: PublicKey<V>,
    /// Secret salt derivation key for this counter.
    salt_key: Secret<V::Digest>,
    /// Each row holds one word from the same position in all chains.
    ///
    /// ```text
    ///   row   = position * (V::N / 4) + word
    ///   index = row * V::L + chain
    /// ```
    table: Table,
}

impl<V: Variant> Zeroize for PreparedKey<V> {
    fn zeroize(&mut self) {
        self.salt_key.expose_mut(Zeroize::zeroize);
        self.table.clear();
    }
}

impl<V: Variant> ZeroizeOnDrop for PreparedKey<V> {}

impl<V: Variant> PreparedKey<V> {
    /// Generates a precomputed key table and its `PublicKey<V>` for `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        Self::generate_with_table(seed, label, counter, Table::default())
    }

    /// Returns `table` if it has a place for each word of each chain position, or else a new table.
    fn reuse(table: Table) -> Table {
        let len = V::W * (V::N / 4) * V::L;
        if table.0.len() == len {
            table
        } else {
            Table::zero(len)
        }
    }

    /// Binds a filled table to its public key and derives the salt key for the same counter.
    fn from_table(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        public_key: PublicKey<V>,
        table: Table,
    ) -> Self {
        let mut salt_key = Secret::new(V::Digest::EMPTY);
        salt_key.expose_mut(|key| derive_salt_key::<V>(seed, &label, counter, key));
        Self {
            label,
            counter,
            public_key,
            salt_key,
            table,
        }
    }

    fn generate_with_table(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        table: Table,
    ) -> Self {
        let mut table = Self::reuse(table);
        let mut chains = Chains::ZERO;
        let public_key = Self::fill_table(seed, label, counter, &mut table.0, &mut chains);
        Self::from_table(seed, label, counter, public_key, table)
    }

    /// Writes every chain position to `table` and returns the public key. Wipes `chains` on return
    /// and unwind.
    fn fill_table(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        table: &mut [u32],
        chains: &mut Chains,
    ) -> PublicKey<V> {
        let mut chains = WipeOnDrop::new(chains);
        let Chains { nodes, jobs } = &mut *chains;

        // Record every step, including the initial node at position zero.
        start_chains::<V>(seed, &label, counter, all_steps::<V>, nodes, jobs);
        V::Suite::fill_table(&mut jobs[..V::L], V::N, table, V::L);
        hash_pk_from_tips::<V>(&label, counter, jobs, nodes, Visibility::Secret)
    }

    /// Generates the keys at `counters` in two reusable tables. Each key has 16 chains of 16-byte
    /// nodes.
    fn generate_pair_with_tables(
        seed: &[u8; SEED_LEN],
        label: Label,
        counters: [u64; 2],
        tables: [Table; 2],
    ) -> [Self; 2] {
        let mut tables = tables.map(Self::reuse);
        let [first, second] = &mut tables;
        let public_keys = Self::fill_two_tables(
            seed,
            label,
            counters,
            [&mut first.0, &mut second.0],
            &mut [Chains::ZERO; 2],
        );
        let [c0, c1] = counters;
        let [pk0, pk1] = public_keys;
        let [t0, t1] = tables;
        [
            Self::from_table(seed, label, c0, pk0, t0),
            Self::from_table(seed, label, c1, pk1, t1),
        ]
    }

    /// Works like [Self::fill_table] for two keys with 16 chains of 16-byte nodes each.
    fn fill_two_tables(
        seed: &[u8; SEED_LEN],
        label: Label,
        [c0, c1]: [u64; 2],
        [t0, t1]: [&mut [u32]; 2],
        [first, second]: &mut [Chains; 2],
    ) -> [PublicKey<V>; 2] {
        debug_assert_eq!(V::N, 16);
        debug_assert_eq!(V::L, 16);
        let mut first = WipeOnDrop::new(first);
        let mut second = WipeOnDrop::new(second);
        let (first, second) = (&mut *first, &mut *second);

        // Derive independent chain starts for the two counters.
        for (counter, chains) in [(c0, &mut *first), (c1, &mut *second)] {
            let Chains { nodes, jobs } = chains;
            start_chains::<V>(seed, &label, counter, all_steps::<V>, nodes, jobs);
        }

        // Advance both keys together while preserving separate tables.
        let [jobs0, jobs1] = [&mut first.jobs, &mut second.jobs].map(|jobs| {
            jobs.first_chunk_mut()
                .expect("a key must have at least 16 jobs")
        });
        V::Suite::run_two_keys_16(jobs0, jobs1, t0, t1);

        // Commit the two sets of tips under their respective counters.
        [(c0, first), (c1, second)].map(|(counter, Chains { nodes, jobs })| {
            hash_pk_from_tips::<V>(&label, counter, jobs, nodes, Visibility::Secret)
        })
    }

    /// Computes only the `PublicKey<V>` for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let mut chains = Chains::ZERO;
        Self::public_key_with(seed, label, counter, &mut chains)
    }

    /// Works like [Self::public_key_only] and wipes `chains` on return and unwind.
    fn public_key_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        chains: &mut Chains,
    ) -> PublicKey<V> {
        let mut chains = WipeOnDrop::new(chains);
        let Chains { nodes, jobs } = &mut *chains;

        // Run each chain to its tip without recording intermediate positions.
        start_chains::<V>(seed, &label, counter, all_steps::<V>, nodes, jobs);
        V::Suite::run_chains(&mut jobs[..V::L], V::N, Visibility::Secret);
        hash_pk_from_tips::<V>(&label, counter, jobs, nodes, Visibility::Secret)
    }

    /// Derives public keys for `count` consecutive counters starting at `start_counter`. Chains
    /// from different keys can share a batch.
    pub(crate) fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<PublicKey<V>> {
        let mut nodes = NodeBytes::ZERO;
        Self::public_keys_with(seed, label, start_counter, count, &mut nodes)
    }

    /// Works like [Self::public_keys_batch] and wipes `nodes` on return and unwind.
    fn public_keys_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
        nodes: &mut NodeBytes,
    ) -> Vec<PublicKey<V>> {
        // Keep each counter's chains together so their tips can be recovered in slot order.
        let mut nodes = WipeOnDrop::new(nodes);
        let mut jobs = Nodes::zero(count * V::L);
        for (counter, jobs) in (start_counter..).zip(jobs.0.chunks_exact_mut(V::L)) {
            start_chains::<V>(seed, &label, counter, all_steps::<V>, &mut nodes, jobs);
        }
        V::Suite::run_chains(&mut jobs.0, V::N, Visibility::Secret);

        // Hash the tips of each key with its counter.
        (start_counter..)
            .zip(jobs.0.chunks_exact(V::L))
            .map(|(counter, jobs)| {
                hash_pk_from_tips::<V>(&label, counter, jobs, &mut nodes, Visibility::Secret)
            })
            .collect()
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
        let digest = hash_message_digest::<V::Hasher>(namespace, msg);
        let mut buf = [0u8; (MAX_L + 1) * MAX_N];
        let signature = &mut buf[..V::Signature::SIZE];
        self.write_signature(&digest, signature);
        Signature::decode(Copying(signature))
            .expect("constructed signature must match variant size")
    }

    fn write_signature(&self, msg_digest: &V::Digest, dst: &mut [u8]) {
        // Standalone and chained signatures use the same salt and node layout.
        let n = V::N;
        let (salt, nodes) = dst.split_at_mut(n);
        let digits = self.salt_key.expose(|salt_key| {
            grind_salt::<V>(salt_key, &self.label, self.counter, msg_digest, salt)
        });
        let l = V::L;
        let val_words = n / 4;

        // Gather the selected rows in chain order and serialize each node little-endian.
        for (i, &digit) in digits.iter().enumerate().take(l) {
            let pos = usize::from(digit);
            let off = i * n;
            for word_idx in 0..val_words {
                let word = self.table.0[(pos * val_words + word_idx) * l + i];
                nodes[off + word_idx * 4..off + word_idx * 4 + 4]
                    .copy_from_slice(&word.to_le_bytes());
            }
        }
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
        let msg_digest = hash_message_digest::<V::Hasher>(namespace, msg);
        Self::sign_stateless_digest(seed, label, counter, &msg_digest)
    }

    pub(crate) fn sign_stateless_digest(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        msg_digest: &V::Digest,
    ) -> Signature<V> {
        let mut chains = Chains::ZERO;
        let mut salt_key = V::Digest::EMPTY;
        Self::sign_stateless_with(seed, label, counter, msg_digest, &mut chains, &mut salt_key)
    }

    /// Works like [Self::sign_stateless_digest] and wipes `chains` and `salt_key` on return and
    /// unwind.
    fn sign_stateless_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        msg_digest: &V::Digest,
        chains: &mut Chains,
        salt_key: &mut V::Digest,
    ) -> Signature<V> {
        let mut chains = WipeOnDrop::new(chains);
        let mut salt_key = WipeOnDrop::new(salt_key);
        let Chains { nodes, jobs } = &mut *chains;
        let n = V::N;
        let l = V::L;

        // Use the same salt search as a prepared key.
        let mut sig_bytes = [0u8; (MAX_L + 1) * MAX_N];
        let signature = &mut sig_bytes[..V::Signature::SIZE];
        derive_salt_key::<V>(seed, &label, counter, &mut salt_key);
        let digits = grind_salt::<V>(&salt_key, &label, counter, msg_digest, &mut signature[..n]);

        // Advance each chain only as far as its selected digit.
        let steps = |chain: usize| u32::from(digits[chain]);
        start_chains::<V>(seed, &label, counter, steps, nodes, jobs);
        V::Suite::run_chains(&mut jobs[..l], n, Visibility::Secret);

        // Append the selected nodes in chain order.
        for i in 0..l {
            signature[(i + 1) * n..(i + 2) * n].copy_from_slice(&jobs[i].val[..n]);
        }

        Signature::decode(Copying(signature))
            .expect("constructed signature must match variant size")
    }
}

/// Recovers one candidate key per signature. Only signatures with valid digits enter the shared
/// batch. Rejected signatures retain their positions in the result as `None`.
pub(crate) fn recover_public_keys_batch_digests<V: Variant>(
    items: &[(Label, u64, V::Digest, &Signature<V>)],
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
        let base_key = compute_base_key::<V::Hasher>(label, *counter, msg_digest);
        let digest = V::Suite::salt_hash(&base_key, salt, n);
        let mut digits = [0u16; MAX_L];
        if extract_digits(&digest, n, w, &mut digits[..l]) != Some(V::TARGET_SUM) {
            continue;
        }
        valid_indices.push(idx);
        let key = derive_key_tweak::<V::Hasher>(label, *counter);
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

    V::Suite::run_chains(&mut jobs, n, Visibility::Public);

    // Scatter the recovered keys back into input order. Invalid salts stay empty.
    let mut out = vec![None; items.len()];
    let mut nodes = NodeBytes::ZERO;
    for (&orig_idx, jobs) in valid_indices.iter().zip(jobs.chunks_exact(l)) {
        let (label, counter, _, _) = &items[orig_idx];
        out[orig_idx] = Some(hash_pk_from_tips::<V>(
            label,
            *counter,
            jobs,
            &mut nodes,
            Visibility::Public,
        ));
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
    let prepared: Vec<_> = items
        .iter()
        .map(|item| {
            (
                item.label,
                item.counter,
                hash_message_digest::<V::Hasher>(item.namespace, item.message),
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
) -> V::Digest {
    // Hash the concatenated payload independently of its segmentation, then bind the digest to the
    // namespace and next key.
    let msg_hash = V::Hasher::hash(parts);
    let mut prefix = [0u8; MAX_U64_VARINT_SIZE];
    let prefix_len = {
        let mut cursor: &mut [u8] = &mut prefix;
        UInt(namespace.len() as u64).write(&mut cursor);
        MAX_U64_VARINT_SIZE - cursor.len()
    };
    V::Hasher::hash(&[
        DOMAIN_CHAINED_MSG,
        next_pk.as_ref(),
        &prefix[..prefix_len],
        namespace,
        &msg_hash,
    ])
}

/// Copies a seed to a block that wipes itself.
pub(crate) fn keep_seed(seed: &[u8; SEED_LEN]) -> Secret<[u8; SEED_LEN]> {
    let mut kept = Secret::new([0; SEED_LEN]);
    kept.expose_mut(|kept| kept.copy_from_slice(seed));
    kept
}

/// Signs an ordered sequence of messages. Each signature commits to the next public key.
///
/// The signer derives the salt from the current secret key and the record digest.
/// Knowing the next public key alone does not reveal the salt.
///
/// ```text
///   K[i] verifies (message[i], K[i+1]) -> K[i+1] verifies the next record
/// ```
///
/// [Self::sign] prepares the next key before returning if a counter remains. [Self::sign_deferred]
/// lets the sender transmit a signature before calling [Self::prepare_next] to replenish the cache.
pub struct ChainSigner<V: Variant> {
    seed: Secret<[u8; SEED_LEN]>,
    current: PreparedKey<V>,
    next: Option<PreparedKey<V>>,
    next2: Option<PreparedKey<V>>,
    spare0: Table,
    spare1: Table,
}

impl<V: Variant> ZeroizeOnDrop for ChainSigner<V> {}

impl<V: Variant> ChainSigner<V> {
    /// Prepares keys 0 and 1. Use a fresh secret seed for each chain, including after a restart.
    pub fn new(seed: &[u8; SEED_LEN], label: Label) -> Self {
        // The first signature needs both the current key and the next public key.
        let [current, next] = if V::N == 16 && V::L == 16 {
            let tables = [Table::default(), Table::default()];
            PreparedKey::generate_pair_with_tables(seed, label, [0, 1], tables)
        } else {
            [0, 1].map(|counter| PreparedKey::generate(seed, label, counter))
        };
        Self {
            seed: keep_seed(seed),
            current,
            next: Some(next),
            next2: None,
            spare0: Table::default(),
            spare1: Table::default(),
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
            let tables = [&mut self.spare0, &mut self.spare1].map(core::mem::take);
            let [k1, k2] = self
                .seed
                .expose(|s| PreparedKey::generate_pair_with_tables(s, label, [c1, c2], tables));
            self.next = Some(k1);
            self.next2 = Some(k2);
        } else {
            let table = core::mem::take(&mut self.spare0);
            self.next = Some(
                self.seed
                    .expose(|s| PreparedKey::generate_with_table(s, label, c1, table)),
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

        // Prefix the salted signature with the next key it authenticates.
        let mut buf = [0u8; (MAX_L + 2) * MAX_N];
        let record = &mut buf[..V::ChainedSignature::SIZE];
        record[..V::N].copy_from_slice(next_public_key.as_ref());
        self.current.write_signature(&digest, &mut record[V::N..]);
        let sig = ChainedSignature::decode(Copying(record))
            .expect("constructed chained signature must match variant size");

        // Keep up to two consumed tables for the next refill. A third one is wiped here.
        let used = core::mem::replace(&mut self.current, next).table;
        if self.spare0.0.is_empty() {
            self.spare0 = used;
        } else if self.spare1.0.is_empty() {
            self.spare1 = used;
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

        // Authenticate the next key with the message under the current key.
        let next_public_key = sig.next_public_key();
        let digest = chained_digest_parts::<V>(&next_public_key, namespace, &[msg]);
        let ok =
            recover_public_key_from_bytes::<V>(self.label, self.counter, &digest, sig.signature())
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
    PublicKey<WotsCBlake3W2048>,
    Signature<WotsCBlake3W2048>,
    PublicKey<WotsCBlake3W1024>,
    Signature<WotsCBlake3W1024>,
    PublicKey<WotsCSha256W2048>,
    Signature<WotsCSha256W2048>,
    PublicKey<WotsCSha256W1024>,
    Signature<WotsCSha256W1024>,
    PublicKey<WotsCSha3W2048>,
    Signature<WotsCSha3W2048>,
    PublicKey<WotsCSha3W1024>,
    Signature<WotsCSha3W1024>,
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
    use blake3::Hasher as ReferenceBlake3;
    use commonware_codec::Encode;
    use commonware_formatting::hex;
    use rstest::rstest;
    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    /// Reproducible key material for the cross-profile checks.
    const SEED: [u8; SEED_LEN] = [0x11u8; SEED_LEN];

    /// Public label shared by the test keys.
    const LABEL: Label = [0x22u8; LABEL_LEN];

    /// Namespace for framing the test message.
    const NS: &[u8] = b"wots-c-test";

    /// Input shared by the signing and verification checks.
    const MSG: &[u8] = b"hello post-quantum world";

    #[rstest]
    #[case::w2048(PhantomData::<WotsCBlake3W2048>)]
    #[case::w1024(PhantomData::<WotsCBlake3W1024>)]
    #[case::w512(PhantomData::<WotsCBlake3W512>)]
    #[case::w256(PhantomData::<WotsCBlake3W256>)]
    #[case::w16(PhantomData::<WotsCBlake3W16>)]
    #[case::n24(PhantomData::<WotsCBlake3_192>)]
    #[case::n32(PhantomData::<WotsCBlake3_256>)]
    fn blake3_chain_starts_match_xof<V: Variant>(#[case] _variant: PhantomData<V>) {
        // Read the reference stream one node at a time, including nodes that cross blocks.
        let mut reference = ReferenceBlake3::new();
        reference.update(DOMAIN_CHAIN_START);
        reference.update(&SEED);
        reference.update(&LABEL);
        reference.update(&42u64.to_le_bytes());
        let mut reader = reference.finalize_xof();

        // Each chain takes the next N bytes regardless of the SIMD width.
        let Chains {
            mut nodes,
            mut jobs,
        } = Chains::ZERO;
        start_chains::<V>(&SEED, &LABEL, 42, all_steps::<V>, &mut nodes, &mut jobs);
        for job in &jobs[..V::L] {
            let mut expected = [0; MAX_N];
            reader.fill(&mut expected[..V::N]);
            assert_eq!(job.val, expected);
        }
    }

    #[rstest]
    #[case::blake3_w2048(PhantomData::<WotsCBlake3W2048>, MSG)]
    #[case::blake3_w1024(PhantomData::<WotsCBlake3W1024>, MSG)]
    #[case::sha256_w2048(PhantomData::<WotsCSha256W2048>, MSG)]
    #[case::sha256_w1024(PhantomData::<WotsCSha256W1024>, MSG)]
    #[case::sha3_w2048(PhantomData::<WotsCSha3W2048>, b"sha3-msg-26")]
    #[case::sha3_w1024(PhantomData::<WotsCSha3W1024>, b"sha3-msg-26")]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>, MSG)]
    #[case::sha256_w512(PhantomData::<WotsCSha256W512>, MSG)]
    #[case::sha3_w512(PhantomData::<WotsCSha3W512>, MSG)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>, MSG)]
    #[case::blake3_w256_bal(PhantomData::<WotsCBlake3W256Balanced>, MSG)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>, MSG)]
    #[case::blake3_192(PhantomData::<WotsCBlake3_192>, MSG)]
    #[case::blake3_256(PhantomData::<WotsCBlake3_256>, MSG)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>, MSG)]
    #[case::sha256_w256_bal(PhantomData::<WotsCSha256W256Balanced>, MSG)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>, MSG)]
    #[case::sha256_192(PhantomData::<WotsCSha256_192>, MSG)]
    #[case::sha256_256(PhantomData::<WotsCSha256_256>, MSG)]
    #[case::sha3_w256(PhantomData::<WotsCSha3W256>, MSG)]
    #[case::sha3_w256_bal(PhantomData::<WotsCSha3W256Balanced>, MSG)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>, MSG)]
    #[case::sha3_192(PhantomData::<WotsCSha3_192>, MSG)]
    #[case::sha3_256(PhantomData::<WotsCSha3_256>, MSG)]
    fn sign_verify_and_stateless_equivalence<V: Variant>(
        #[case] _v: PhantomData<V>,
        #[case] msg: &[u8],
    ) {
        // Generating the public key alone must agree with building the entire lookup table.
        let prepared = PreparedKey::<V>::generate(&SEED, LABEL, 7);
        let pk_only = PreparedKey::<V>::public_key_only(&SEED, LABEL, 7);
        assert_eq!(prepared.public_key(), pk_only);

        // The signature must be identical with or without precomputation.
        let sig = prepared.sign(NS, msg);
        let sig_stateless = PreparedKey::<V>::sign_stateless(&SEED, LABEL, 7, NS, msg);
        assert_eq!(sig, sig_stateless);
        assert!(pk_only.verify(LABEL, 7, NS, msg, &sig));

        // The signature binds its namespace, message, counter and label.
        assert!(!pk_only.verify(LABEL, 7, b"other", msg, &sig));
        assert!(!pk_only.verify(LABEL, 7, NS, b"other", &sig));
        assert!(!pk_only.verify(LABEL, 8, NS, msg, &sig));
        assert!(!pk_only.verify([0x33u8; LABEL_LEN], 7, NS, msg, &sig));

        // A modified node can decode but must fail verification.
        let mut raw = sig.encode().to_vec();
        let mid = raw.len() / 2;
        raw[mid] ^= 1;
        let bad = Signature::<V>::decode(Copying(raw.as_slice())).unwrap();
        assert!(!pk_only.verify(LABEL, 7, NS, msg, &bad));
    }

    #[rstest]
    #[case::blake3_w2048(PhantomData::<WotsCBlake3W2048>, None)]
    #[case::blake3_w1024(PhantomData::<WotsCBlake3W1024>, None)]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>, None)]
    #[case::sha256_w512(
        PhantomData::<WotsCSha256W512>,
        Some([4, 59, 2, 136, 111, 187, 16, 7, 19, 175, 12, 11, 246, 39, 43, 12]),
    )]
    #[case::sha3_w512(
        PhantomData::<WotsCSha3W512>,
        Some([44, 147, 7, 55, 105, 28, 39, 28, 31, 23, 4, 10, 15, 5, 27, 85]),
    )]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>, None)]
    #[case::blake3_w256_bal(PhantomData::<WotsCBlake3W256Balanced>, None)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>, None)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>, None)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>, None)]
    fn batch_verify_matches_individual<V: Variant>(
        #[case] _v: PhantomData<V>,
        #[case] suffixes: Option<[u16; 16]>,
    ) {
        // Derive 16 distinct keys, counters, and messages so every lane position is independent.
        // SHA-256 and SHA-3 W512 select deterministic low-counter messages so the batch signs
        // without grinding millions of candidates under CPU emulation.
        let count = 16usize;
        let pks = PreparedKey::<V>::public_keys_batch(&SEED, LABEL, 0, count);
        let mut sigs = Vec::with_capacity(count);
        let mut msgs = Vec::with_capacity(count);
        for (c, pk) in pks.iter().enumerate() {
            let msg = suffixes.map_or_else(
                || format!("msg-{c}").into_bytes(),
                |tags| format!("msg-{c}-{}", tags[c]).into_bytes(),
            );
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

        // Only the two damaged entries may fail, and verdicts must stay in input order.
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
    #[case::blake3_w2048(PhantomData::<WotsCBlake3W2048>)]
    #[case::blake3_w1024(PhantomData::<WotsCBlake3W1024>)]
    #[case::blake3_w512(PhantomData::<WotsCBlake3W512>)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w256_bal(PhantomData::<WotsCBlake3W256Balanced>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>)]
    #[case::sha256_192(PhantomData::<WotsCSha256_192>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    #[case::sha3_256(PhantomData::<WotsCSha3_256>)]
    fn chained_signer_verifier_roundtrip<V: Variant>(#[case] _v: PhantomData<V>) {
        // Anchor the verifier at the first public key before the signer advances.
        let mut signer = ChainSigner::<V>::new(&SEED, LABEL);
        let mut verifier = ChainVerifier::<V>::new(LABEL, signer.public_key());

        for i in 0..5u64 {
            // Derive the next key before choosing a message. The current key supplies the salt.
            let current = signer.public_key();
            let next = PreparedKey::<V>::public_key_only(&SEED, LABEL, i + 1);
            let msg = format!("frame-{i}").into_bytes();
            let digest = chained_digest_parts::<V>(&next, NS, &[&msg]);
            let expected = PreparedKey::<V>::sign_stateless_digest(&SEED, LABEL, i, &digest);

            // Exercise paired and single key refills with both signing modes.
            let sig = if i % 2 == 0 {
                signer.sign(NS, &msg).unwrap()
            } else {
                let sig = signer.sign_deferred(NS, &msg).unwrap();
                assert_eq!(sig.next_public_key(), signer.public_key());
                signer.prepare_next();
                sig
            };
            assert_eq!(signer.counter(), i + 1);
            assert_eq!(signer.public_key(), next);

            // The signature after the next key must match stateless signing byte for byte.
            let n = V::N;
            let raw = sig.encode();
            assert_eq!(raw.len(), (V::L + 2) * n);
            assert_eq!(&raw[..n], next.as_ref());
            assert_eq!(&raw[n..], expected.as_ref());
            assert_eq!(sig.salt_counter().to_le_bytes(), expected[n - 4..n]);

            // Changing the next key, salt prefix, counter or a node must leave the chain intact.
            for offset in [0, n, 2 * n - 1, 2 * n] {
                let mut altered = raw.to_vec();
                altered[offset] ^= 1;
                let altered = ChainedSignature::<V>::decode(Copying(&altered)).unwrap();
                assert!(!verifier.verify(NS, &msg, &altered));
                assert_eq!(verifier.expected_public_key(), &current);
                assert_eq!(verifier.counter(), i);
            }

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

    #[rstest]
    #[case::blake3(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256(PhantomData::<WotsCSha256W16>)]
    #[case::sha3(PhantomData::<WotsCSha3W16>)]
    fn prepared_key_wipes_salt_key<V: Variant>(#[case] _v: PhantomData<V>) {
        let mut key = PreparedKey::<V>::generate(&SEED, LABEL, 7);
        assert!(key.salt_key.expose(|key| *key != V::Digest::EMPTY));
        key.zeroize();
        assert!(key.salt_key.expose(|key| *key == V::Digest::EMPTY));
        assert!(key.table.0.is_empty());
    }

    thread_local! {
        /// Whether [Recorded] took the input of each operation as secret.
        static OPERATIONS: Cell<Vec<bool>> = const { Cell::new(Vec::new()) };
    }

    fn record(secret: bool) {
        let mut operations = OPERATIONS.take();
        operations.push(secret);
        OPERATIONS.set(operations);
    }

    /// [Blake3] with a record of how it runs chains and hashes.
    #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
    struct Recorded;

    impl HashFamily for Recorded {
        type Hasher = <Blake3 as HashFamily>::Hasher;
    }

    impl private::SealedHash for Recorded {
        type Suite = Self;
    }

    impl private::HashSuite for Recorded {
        fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
            record(false);
            Blake3::hash_n(parts, n)
        }

        fn hash_secret(parts: &[&[u8]], digest: &mut DigestOf<Self::Hasher>) {
            record(true);
            Blake3::hash_secret(parts, digest);
        }

        fn salt_hash(base_key: &DigestOf<Self::Hasher>, salt: &[u8], n: usize) -> [u8; MAX_N] {
            Blake3::salt_hash(base_key, salt, n)
        }

        fn grind_salt(input: simd::Grind<'_>) -> (u32, [u8; MAX_N]) {
            Blake3::grind_salt(input)
        }

        fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
            Blake3::expand_chain_starts(parts, out);
        }

        fn run_chains(jobs: &mut [ChainJob], n: usize, visibility: Visibility) {
            record(visibility == Visibility::Secret);
            Blake3::run_chains(jobs, n, visibility);
        }

        fn fill_table(jobs: &mut [ChainJob], n: usize, table: &mut [u32], total_jobs: usize) {
            Blake3::fill_table(jobs, n, table, total_jobs);
        }
    }

    #[test]
    fn only_signers_wipe() {
        type V = WotsC<Recorded, W16>;

        // The chains, and the hash of the tips of each key.
        let public_key = PreparedKey::<V>::public_key_only(&SEED, LABEL, 0);
        assert_eq!(OPERATIONS.take(), [true; 2]);
        PreparedKey::<V>::public_keys_batch(&SEED, LABEL, 0, 2);
        assert_eq!(OPERATIONS.take(), [true; 3]);

        // The salt key, the prefix of the salt and the chains.
        let signature = PreparedKey::<V>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert_eq!(OPERATIONS.take(), [true; 3]);

        // The hash of the tips and the salt key.
        PreparedKey::<V>::generate(&SEED, LABEL, 0);
        assert_eq!(OPERATIONS.take(), [true; 2]);

        // The chains and the hash of the tips.
        assert!(public_key.verify(LABEL, 0, NS, MSG, &signature));
        assert_eq!(OPERATIONS.take(), [false; 2]);
        let item = BatchItem {
            public_key: &public_key,
            label: LABEL,
            counter: 0,
            namespace: NS,
            message: MSG,
            signature: &signature,
        };
        assert_eq!(verify_batch(&[item]), [true]);
        assert_eq!(OPERATIONS.take(), [false; 2]);

        // A chain with 16 nodes of 16 bytes fills two tables together. This hashes the tips of both
        // keys and derives both salt keys.
        let mut signer = ChainSigner::<WotsC<Recorded, W256>>::new(&SEED, LABEL);
        assert_eq!(OPERATIONS.take(), [true; 4]);
        let mut verifier = ChainVerifier::new(LABEL, signer.public_key());

        // The prefix of the salt.
        let signature = signer.sign_deferred(NS, MSG).unwrap();
        assert_eq!(OPERATIONS.take(), [true]);
        assert!(verifier.verify(NS, MSG, &signature));
        assert_eq!(OPERATIONS.take(), [false; 2]);
    }

    /// Every operation wipes its chains on return, and on unwind from a table that is too small.
    #[rstest]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::blake3_256(PhantomData::<WotsCBlake3_256>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>)]
    #[case::sha3_w256(PhantomData::<WotsCSha3W256>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn operations_wipe_their_chains<V: Variant>(#[case] _v: PhantomData<V>) {
        fn assert_wiped(chains: &Chains) {
            assert_eq!(chains.nodes.0, [0; MAX_L * MAX_N]);
            for job in &chains.jobs {
                assert_eq!((job.key, job.val), ([0; 32], [0; MAX_N]));
            }
        }

        let mut chains = Chains::ZERO;
        let public_key = PreparedKey::<V>::public_key_with(&SEED, LABEL, 1, &mut chains);
        assert_wiped(&chains);

        let nodes = &mut chains.nodes;
        let public_keys = PreparedKey::<V>::public_keys_with(&SEED, LABEL, 0, 2, nodes);
        assert!(public_keys[1] == public_key);
        assert_wiped(&chains);

        let digest = hash_message_digest::<V::Hasher>(NS, MSG);
        let mut salt_key = V::Digest::EMPTY;
        derive_salt_key::<V>(&SEED, &LABEL, 1, &mut salt_key);
        assert!(salt_key != V::Digest::EMPTY);
        let keys = (&mut chains, &mut salt_key);
        PreparedKey::<V>::sign_stateless_with(&SEED, LABEL, 1, &digest, keys.0, keys.1);
        assert_wiped(&chains);
        assert!(salt_key == V::Digest::EMPTY);

        let table = &mut vec![0; V::W * (V::N / 4) * V::L][..];
        let filled = PreparedKey::<V>::fill_table(&SEED, LABEL, 1, table, &mut chains);
        assert!(filled == public_key);
        assert_wiped(&chains);

        let result = catch_unwind(AssertUnwindSafe(|| {
            PreparedKey::<V>::fill_table(&SEED, LABEL, 1, &mut table[..1], &mut chains)
        }));
        assert!(result.is_err());
        assert_wiped(&chains);

        if (V::N, V::L) == (16, 16) {
            let mut pair = [Chains::ZERO; 2];
            let other = &mut table.to_vec()[..];
            let keys = [table, other];
            let keys = PreparedKey::<V>::fill_two_tables(&SEED, LABEL, [0, 1], keys, &mut pair);
            assert!(keys[1] == public_key);
            pair.iter().for_each(assert_wiped);

            let keys = [&mut [][..], &mut []];
            let result = catch_unwind(AssertUnwindSafe(|| {
                PreparedKey::<V>::fill_two_tables(&SEED, LABEL, [0, 1], keys, &mut pair)
            }));
            assert!(result.is_err());
            pair.iter().for_each(assert_wiped);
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

        // Pin the public key and the first 32 signature bytes for each parameter set.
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

        // The same seed and label yield distinct public keys for these three suites.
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
            CodecConformance<PublicKey<WotsCBlake3W2048>> => 64,
            CodecConformance<Signature<WotsCBlake3W2048>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W2048>> => 64,
            CodecConformance<PublicKey<WotsCBlake3W1024>> => 64,
            CodecConformance<Signature<WotsCBlake3W1024>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W1024>> => 64,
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
