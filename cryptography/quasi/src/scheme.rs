use crate::{
    QuorumVariant,
    consensus::{self, EpochConfig},
    engine::{ConsensusDomains, MAX_PARAM_BYTES, private as engine_private},
    rs::{self, DIGEST_LEN},
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Error as CodecError, FixedArray, FixedSize, Read, ReadExt as _,
    Write,
};
use commonware_cryptography::{Digest, Hasher, SecretHasher};
use commonware_cryptography_blake3::{Hasher as Blake3Hasher, keyed_hash as blake3_keyed_hash};
use commonware_cryptography_keccak::{Permute as KeccakPermute, WORDS as KECCAK_WORDS, shake256};
use commonware_cryptography_sha2::sha256;
use commonware_cryptography_wots_c::chains::{self, ChainJob, MAX_N};
use commonware_formatting::Hex;
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
    num::NonZeroUsize,
    ops::Deref,
};
use private::HashSuite as _;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Seed length in bytes for deriving QOTS secret chains.
pub const SEED_LEN: usize = 32;

/// Per-key or per-epoch randomizer length in bytes.
pub const LABEL_LEN: usize = 16;

/// Public randomizer that separates keys across signers or epochs.
pub type Label = [u8; LABEL_LEN];

/// Maximum number of codeword symbols per signer (`Q32`).
pub(crate) const MAX_D: usize = 32;

/// Maximum number of hash chains across all supported profiles (`Q32`: 32 data + 2 checksum).
pub(crate) const MAX_L: usize = 34;

/// Derives the public tweak shared by the chains of one one-time key.
const DOMAIN_CHAIN_KEY: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CHAIN_KEY";

/// Expands the secret seed into initial chain nodes.
const DOMAIN_CHAIN_START: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CHAIN_START";

/// Commits the chain tips to a public key.
const DOMAIN_PK: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_PK";

/// Domain-separates sequential proposal-digest stretching steps for Salted Sugar-QUASI.
const DOMAIN_STRETCH: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_STRETCH";

/// Consensus domain separators for Deterministic QUASI epoch trees and light-client proofs.
const QUASI_CONSENSUS_DOMAINS: ConsensusDomains = ConsensusDomains {
    node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_NODE",
    registration: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_REGISTRATION",
    vote: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_VOTE",
    empty_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_EMPTY_ROOT",
    lc_signer_meta: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_SIGNER_META",
    lc_chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_CHUNK_LEAF",
    lc_empty_chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_EMPTY_CHUNK_LEAF",
    lc_chunk_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_CHUNK_NODE",
    lc_super_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_SUPER_NODE",
    lc_super_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_SUPER_ROOT",
};

/// Errors returned by QUASI operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The provided symbol slice length did not match the variant's symbol width `V::D`.
    #[error("expected {expected} symbols, got {actual}")]
    InvalidSymbolCount { expected: usize, actual: usize },
}

/// Hash family powering a QUASI instantiation.
///
/// Sealed to [Blake3], [Sha256] and [Sha3].
pub trait HashFamily:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedHash
{
    /// Full 32-byte digest used for tweaks, commitments and statement prehashes.
    type Hasher: SecretHasher<Digest: FixedArray<32> + Zeroize>;
}

/// QOTS symbol width and chain layout profile.
///
/// Sealed to [Q0], [Q1], [Q2], [Q3], [Q4], [Q6], [Q8], [Q16] and [Q32].
pub trait Parameters:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Chain node and public-key width in bytes (`16`).
    const N: usize;

    /// Number of GF(2^8) Reed-Solomon codeword symbols authenticated per signer (`0..=32`).
    const D: usize;

    /// Number of hash chains (`1`, `2`, `3`, or `D + 2`).
    const L: usize;

    /// Maximum number of positions in any chain (`max_pos + 1`: `2`, `256` or `511`).
    const MAX_CHAIN_LEN: usize;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded QOTS signature (`L * N` bytes, no salt).
    type Signature: Array;
}

/// A full QUASI variant combining a [HashFamily] and a [Parameters] profile.
///
/// Sealed to [Quasi].
pub trait Variant:
    QuorumVariant<
        ConsensusDigest = <Self as Variant>::Digest,
        ConsensusHasher = <Self as Variant>::Hasher,
    > + private::SealedVariant
{
    /// Parameter profile ([Q0] through [Q32]).
    type Params: Parameters;

    /// Full 32-byte digest for tweaks, statements and Merkle upper trees.
    type Digest: Digest + FixedArray<32> + Zeroize;

    /// Hasher selected by the [HashFamily].
    type Hasher: SecretHasher<Digest = Self::Digest>;

    /// Chain node and public-key width in bytes (`16`).
    const N: usize = Self::Params::N;

    /// Number of GF(2^8) codeword symbols per signer.
    const D: usize = Self::Params::D;

    /// Number of hash chains per one-time key.
    const L: usize = Self::Params::L;

    /// Maximum positions per chain (`max_pos + 1`).
    const MAX_CHAIN_LEN: usize = Self::Params::MAX_CHAIN_LEN;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded signature (`L * N` bytes).
    type Signature: Array;

    /// Returns whether a committee of size `participants` satisfies the Deterministic QUASI
    /// `N3f1` soundness condition for this variant.
    #[inline(always)]
    fn supports_committee(participants: u32) -> bool {
        rs::is_sound(participants, Self::D)
    }

    /// Returns the tip position (number of steps from start) of chain `chain < Self::L`.
    #[inline(always)]
    fn max_pos(chain: usize) -> u32 {
        chain_max_pos(Self::D, chain)
    }
}

/// Tip position for chain `chain` under symbol width `d`.
#[inline(always)]
pub(crate) const fn chain_max_pos(d: usize, chain: usize) -> u32 {
    match d {
        0 => 1,
        1 => 255,
        2 => {
            if chain == 2 {
                510
            } else {
                255
            }
        }
        _ => {
            if chain == d + 1 {
                ((255 * d) / 256) as u32
            } else {
                255
            }
        }
    }
}

/// Maps `d` codeword bytes into `L` antichain signing positions `out[0..L]`.
#[inline]
pub(crate) fn encode_positions(d: usize, symbols: &[u8], out: &mut [u16]) {
    debug_assert_eq!(symbols.len(), d);
    match d {
        0 => {
            out[0] = 0;
        }
        1 => {
            let v0 = u16::from(symbols[0]);
            out[0] = v0;
            out[1] = 255 - v0;
        }
        2 => {
            let v0 = u16::from(symbols[0]);
            let v1 = u16::from(symbols[1]);
            out[0] = v0;
            out[1] = v1;
            out[2] = 510 - v0 - v1;
        }
        _ => {
            let mut checksum = 0u32;
            for (i, &v) in symbols.iter().enumerate() {
                out[i] = u16::from(v);
                checksum += 255 - u32::from(v);
            }
            out[d] = (checksum & 0xff) as u16;
            out[d + 1] = (checksum >> 8) as u16;
        }
    }
}

pub(crate) mod private {
    use super::{ChainJob, DIGEST_LEN, HashFamily, Variant};
    use commonware_cryptography::{Hasher as _, SecretHasher as _};
    use commonware_cryptography_wots_c::chains::MAX_N;
    use zeroize::Zeroizing;

    pub trait HashSuite: HashFamily {
        fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
            let full = Self::Hasher::hash(parts);
            let mut out = [0u8; MAX_N];
            out[..n].copy_from_slice(&full[..n]);
            out
        }

        fn hash_secret_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
            let full = Zeroizing::new(Self::Hasher::hash_secret(parts));
            let mut out = [0u8; MAX_N];
            out[..n].copy_from_slice(&full.as_ref()[..n]);
            out
        }

        fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]);

        fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>);

        fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN];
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

/// BLAKE3 with keyed single-block chain steps.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

impl private::HashSuite for Blake3 {
    fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
        let mut h = Zeroizing::new(Blake3Hasher::new());
        for part in parts {
            h.update(part);
        }
        Zeroizing::new(h.finalize_xof()).fill(out);
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
        chains::blake3_run_chains(jobs, n, table);
    }

    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN] {
        if steps <= 1 {
            return *digest;
        }
        let key: [u8; 32] = <Self as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, digest]).into();
        let mut state = *digest;
        let mut block = [0u8; 36];
        for step in 1..steps {
            block[..4].copy_from_slice(&step.to_le_bytes());
            block[4..].copy_from_slice(&state);
            state = *blake3_keyed_hash(&key, &block).as_bytes();
        }
        state
    }
}

impl private::SealedHash for Blake3 {
    type Suite = Self;
}
impl HashFamily for Blake3 {
    type Hasher = commonware_cryptography_blake3::Blake3;
}

/// SHA-256 with separate compression blocks for key midstate and chain steps.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256;

impl private::HashSuite for Sha256 {
    fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
        let mut base = Zeroizing::new(sha256::Hasher::new());
        for part in parts {
            base.update(part);
        }
        for (block, chunk) in out.chunks_mut(32).enumerate() {
            let mut h = base.clone();
            h.update(&(block as u32).to_le_bytes());
            chunk.copy_from_slice(&h.finalize()[..chunk.len()]);
        }
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
        chains::sha256_run_chains(jobs, n, table);
    }

    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN] {
        if steps <= 1 {
            return *digest;
        }
        let key: [u8; 32] = <Self as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, digest]).into();
        dispatch(Sha256StretchOp {
            key,
            digest: *digest,
            steps,
        })
    }
}

impl private::SealedHash for Sha256 {
    type Suite = Self;
}
impl HashFamily for Sha256 {
    type Hasher = commonware_cryptography_sha2::Sha256;
}

/// SHA3-256 with SHAKE256 expansion of secret chain starts.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha3;

impl private::HashSuite for Sha3 {
    fn expand_chain_starts(parts: &[&[u8]], out: &mut [u8]) {
        shake256(parts, out);
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
        chains::sha3_run_chains(jobs, n, table);
    }

    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN] {
        if steps <= 1 {
            return *digest;
        }
        let key: [u8; 32] = <Self as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, digest]).into();
        dispatch(Sha3StretchOp {
            key,
            digest: *digest,
            steps,
        })
    }
}

#[derive(Clone, Copy)]
struct Sha256StretchOp {
    key: [u8; 32],
    digest: [u8; DIGEST_LEN],
    steps: u32,
}

impl Sha256StretchOp {
    #[inline(always)]
    fn run_hw<S: Simd>(
        self,
        simd: S,
        compress: impl Fn(&[[S::U32x4; 2]; 1], [[S::U32x4; 4]; 1]) -> [[S::U32x4; 2]; 1],
    ) -> [u8; DIGEST_LEN] {
        // Compress the 64-byte key block once so each step runs a single compression.
        let iv = [
            simd.u32x4_load(&sha256::IV),
            simd.u32x4_load(&sha256::IV[4..]),
        ];
        let zero = simd.u32x4_load(&[0; 4]);
        let key_block = [
            simd.u32x4_load_be(&self.key),
            simd.u32x4_load_be(&self.key[16..]),
            zero,
            zero,
        ];
        let mid = compress(&[iv], [key_block])[0];

        let mut block = [0u32; 16];
        for (dst, bytes) in block[1..9].iter_mut().zip(self.digest.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*bytes);
        }
        block[9] = 0x8000_0000;
        block[15] = ((64 + 36) * 8) as u32;

        for step in 1..self.steps {
            block[0] = step.swap_bytes();
            let input = [
                simd.u32x4_load(&block[0..]),
                simd.u32x4_load(&block[4..]),
                simd.u32x4_load(&block[8..]),
                simd.u32x4_load(&block[12..]),
            ];
            let [abcd, efgh] = compress(&[mid], [input])[0];
            simd.u32x4_store(abcd, &mut block[1..5]);
            simd.u32x4_store(efgh, &mut block[5..9]);
        }

        let mut out = [0u8; DIGEST_LEN];
        for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&block[1..9]) {
            *dst = word.to_be_bytes();
        }
        out
    }
}

impl<S: Simd> Operation<S> for Sha256StretchOp {
    type Output = [u8; DIGEST_LEN];

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [u8; DIGEST_LEN]
    where
        S: X86V4C,
    {
        simd.zero_upper();
        self.run_hw(
            simd,
            #[inline(always)]
            |m, b| sha256::compress_sha_ni(simd, m, b),
        )
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [u8; DIGEST_LEN]
    where
        S: Neon,
    {
        self.run_hw(
            simd,
            #[inline(always)]
            |m, b| sha256::compress_neon(simd, m, b),
        )
    }

    #[inline(always)]
    fn portable(self, _simd: S) -> [u8; DIGEST_LEN] {
        let mut key_block = [0u32; 16];
        for (dst, bytes) in key_block[..8].iter_mut().zip(self.key.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*bytes);
        }
        let mid = sha256::compress_scalar(sha256::IV, key_block);

        let mut state = [0u32; 8];
        for (dst, bytes) in state.iter_mut().zip(self.digest.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*bytes);
        }
        let mut block = [0u32; 16];
        block[9] = 0x8000_0000;
        block[15] = ((64 + 36) * 8) as u32;

        for step in 1..self.steps {
            block[0] = step.swap_bytes();
            block[1..9].copy_from_slice(&state);
            state = sha256::compress_scalar(mid, block);
        }

        let mut out = [0u8; DIGEST_LEN];
        for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&state) {
            *dst = word.to_be_bytes();
        }
        out
    }
}

#[derive(Clone, Copy)]
struct Sha3StretchOp {
    key: [u8; 32],
    digest: [u8; DIGEST_LEN],
    steps: u32,
}

impl<S: Simd> Operation<S> for Sha3StretchOp {
    type Output = [u8; DIGEST_LEN];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; DIGEST_LEN] {
        let mut k = [0u64; 4];
        for (dst, bytes) in k.iter_mut().zip(self.key.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*bytes);
        }
        let mut s = [0u64; 4];
        for (dst, bytes) in s.iter_mut().zip(self.digest.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*bytes);
        }

        // Each step absorbs key (32 B) || step_le (4 B) || state (32 B) into a 136-byte rate block.
        for step in 1..self.steps {
            let mut a = [0u64; KECCAK_WORDS];
            a[0..4].copy_from_slice(&k);
            a[4] = u64::from(step) | (s[0] << 32);
            a[5] = (s[0] >> 32) | (s[1] << 32);
            a[6] = (s[1] >> 32) | (s[2] << 32);
            a[7] = (s[2] >> 32) | (s[3] << 32);
            a[8] = (s[3] >> 32) | (0x06u64 << 32);
            a[16] = 1u64 << 63;
            simd.execute(KeccakPermute(&mut a));
            s = [a[0], a[1], a[2], a[3]];
        }

        let mut out = [0u8; DIGEST_LEN];
        for (dst, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&s) {
            *dst = word.to_le_bytes();
        }
        out
    }
}

impl private::SealedHash for Sha3 {
    type Suite = Self;
}
impl HashFamily for Sha3 {
    type Hasher = commonware_cryptography_keccak::Sha3_256;
}

macro_rules! define_profile {
    ($doc:literal, $name:ident, $d:expr, $l:expr, $max_len:expr, $sig_bytes:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name;

        impl private::SealedParams for $name {}
        impl Parameters for $name {
            const N: usize = 16;
            const D: usize = $d;
            const L: usize = $l;
            const MAX_CHAIN_LEN: usize = $max_len;
            type PublicKey = FixedBytes<16>;
            type Signature = FixedBytes<$sig_bytes>;
        }
    };
}

define_profile!(
    "Zero-symbol constant-statement preimage mode: 1 chain of 1 step (16-byte signature).",
    Q0,
    0,
    1,
    2,
    16
);
define_profile!(
    "One symbol per signer: 2 complementary chains of max position 255 (32-byte signature, 255 verify steps; sound for n >= 92).",
    Q1,
    1,
    2,
    256,
    32
);
define_profile!(
    "Two symbols per signer: 2 data chains (max 255) + 1 checksum chain (max 510) (48-byte signature, 510 verify steps; sound for n >= 44).",
    Q2,
    2,
    3,
    511,
    48
);
define_profile!(
    "Three symbols per signer: 3 data chains + 2 base-256 checksum chains (80-byte signature; sound for n >= 29).",
    Q3,
    3,
    5,
    256,
    80
);
define_profile!(
    "Four symbols per signer: 4 data chains + 2 base-256 checksum chains (96-byte signature; sound for n >= 20).",
    Q4,
    4,
    6,
    256,
    96
);
define_profile!(
    "Six symbols per signer: 6 data chains + 2 base-256 checksum chains (128-byte signature; sound for n >= 14).",
    Q6,
    6,
    8,
    256,
    128
);
define_profile!(
    "Eight symbols per signer: 8 data chains + 2 base-256 checksum chains (160-byte signature; sound for n >= 8).",
    Q8,
    8,
    10,
    256,
    160
);
define_profile!(
    "Sixteen symbols per signer: 16 data chains + 2 base-256 checksum chains (288-byte signature; sound for n >= 2, including n = 4).",
    Q16,
    16,
    18,
    256,
    288
);
define_profile!(
    "Thirty-two symbols per signer: full 32-byte digest + 2 base-256 checksum chains (544-byte signature; sound for all n >= 1).",
    Q32,
    32,
    34,
    256,
    544
);

/// Pairs a [HashFamily] `H` with a [Parameters] profile `P` into a concrete QUASI [Variant].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Quasi<H: HashFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: HashFamily, P: Parameters> private::SealedVariant for Quasi<H, P> {
    type Suite = H::Suite;
}

impl<H: HashFamily, P: Parameters> engine_private::SealedQuorum for Quasi<H, P> {
    type Engine = Self;
}

impl<H: HashFamily, P: Parameters> QuorumVariant for Quasi<H, P> {
    type ConsensusDigest = <H::Hasher as Hasher>::Digest;
    type ConsensusHasher = H::Hasher;
    type Key = PublicKey<Self>;
    type Sig = Signature<Self>;

    #[inline(always)]
    fn supports_committee_for_slots(participants: u32, _slots: usize) -> bool {
        // Consensus subjects carry variable proposals, so fixed-statement Q0 (D = 0) is rejected.
        P::D >= 1 && rs::is_sound(participants, P::D)
    }
}

impl<H: HashFamily, P: Parameters> Variant for Quasi<H, P> {
    type Params = P;
    type Digest = <H::Hasher as Hasher>::Digest;
    type Hasher = H::Hasher;
    type PublicKey = P::PublicKey;
    type Signature = P::Signature;
}

impl<H: HashFamily, P: Parameters> engine_private::ConsensusEngine for Quasi<H, P> {
    type PreparedSubject = rs::Codeword;

    const NODE_LEN: usize = P::N;
    const DOMAINS: ConsensusDomains = QUASI_CONSENSUS_DOMAINS;
    const VERIFY_WORK_PER_VOTE: usize = match P::D {
        0 => 1,
        1 => 255,
        2 => 510,
        _ => 128 * (P::D + 1),
    };
    const MIN_VERIFY_BATCH: NonZeroUsize = NonZeroUsize::new(16usize.div_ceil(P::L)).unwrap();
    const SUPPORTS_COUNTER_MODE: bool = false;

    #[inline]
    fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
        H::Suite::hash_n(parts, n)
    }

    #[inline]
    fn zero_key() -> Self::Key {
        PublicKey::zero()
    }

    #[inline]
    fn decode_key(bytes: &[u8]) -> Self::Key {
        PublicKey::decode(Copying(bytes)).expect("decoded key must match variant width")
    }

    #[cfg(feature = "arbitrary")]
    fn arbitrary_key(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self::Key> {
        u.arbitrary()
    }

    #[cfg(feature = "arbitrary")]
    fn arbitrary_sig(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self::Sig> {
        u.arbitrary()
    }

    #[inline]
    fn write_parameters<E: EpochConfig>(out: &mut [u8; MAX_PARAM_BYTES]) -> usize {
        let params = const { consensus::parameters::<Self, E>() };
        out[..params.len()].copy_from_slice(&params);
        params.len()
    }

    #[inline]
    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::Key> {
        PreparedKey::<Self>::public_keys_batch(seed, label, start_counter, count)
    }

    #[inline]
    fn single_vote_payload(
        digest: &[u8; DIGEST_LEN],
        participants: u32,
        participant: u32,
    ) -> [u8; DIGEST_LEN] {
        let mut symbols = [0u8; DIGEST_LEN];
        rs::encode_party(
            digest,
            participants,
            participant,
            P::D,
            &mut symbols[..P::D],
        );
        symbols
    }

    #[inline]
    fn prepare_subject(digest: &[u8; DIGEST_LEN], participants: u32) -> Self::PreparedSubject {
        rs::Codeword::encode(digest, participants, P::D)
    }

    #[inline]
    fn vote_payload(subject: &Self::PreparedSubject, participant: u32) -> [u8; DIGEST_LEN] {
        let mut symbols = [0u8; DIGEST_LEN];
        subject.copy_participant(participant, &mut symbols[..P::D]);
        symbols
    }

    #[inline]
    fn sign_stateless_payload(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
    ) -> Self::Sig {
        PreparedKey::<Self>::sign_stateless(seed, label, counter, &payload[..P::D])
            .expect("symbol width matches P::D")
    }

    #[inline]
    fn recover_key_single(
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
        sig: &Self::Sig,
    ) -> Self::Key {
        recover_public_key::<Self>(label, counter, &payload[..P::D], sig)
            .expect("symbol width matches P::D")
    }

    #[inline]
    fn recover_keys_batch(items: &[(Label, u64, [u8; DIGEST_LEN], &Self::Sig)]) -> Vec<Self::Key> {
        recover_public_keys_batch_symbols::<Self>(items)
    }
}

/// BLAKE3 with `Q0` profile (16-byte signature).
pub type QuasiBlake3Q0 = Quasi<Blake3, Q0>;
/// BLAKE3 with `Q1` profile (32-byte signature, `n >= 92`).
pub type QuasiBlake3Q1 = Quasi<Blake3, Q1>;
/// BLAKE3 with `Q2` profile (48-byte signature, `n >= 44`).
pub type QuasiBlake3Q2 = Quasi<Blake3, Q2>;
/// BLAKE3 with `Q3` profile (80-byte signature, `n >= 29`).
pub type QuasiBlake3Q3 = Quasi<Blake3, Q3>;
/// BLAKE3 with `Q4` profile (96-byte signature, `n >= 20`).
pub type QuasiBlake3Q4 = Quasi<Blake3, Q4>;
/// BLAKE3 with `Q6` profile (128-byte signature, `n >= 14`).
pub type QuasiBlake3Q6 = Quasi<Blake3, Q6>;
/// BLAKE3 with `Q8` profile (160-byte signature, `n >= 8`).
pub type QuasiBlake3Q8 = Quasi<Blake3, Q8>;
/// BLAKE3 with `Q16` profile (288-byte signature, `n >= 2`).
pub type QuasiBlake3Q16 = Quasi<Blake3, Q16>;
/// BLAKE3 with `Q32` profile (544-byte signature, `n >= 1`).
pub type QuasiBlake3Q32 = Quasi<Blake3, Q32>;

/// SHA-256 with `Q0` profile (16-byte signature).
pub type QuasiSha256Q0 = Quasi<Sha256, Q0>;
/// SHA-256 with `Q1` profile (32-byte signature, `n >= 92`).
pub type QuasiSha256Q1 = Quasi<Sha256, Q1>;
/// SHA-256 with `Q2` profile (48-byte signature, `n >= 44`).
pub type QuasiSha256Q2 = Quasi<Sha256, Q2>;
/// SHA-256 with `Q3` profile (80-byte signature, `n >= 29`).
pub type QuasiSha256Q3 = Quasi<Sha256, Q3>;
/// SHA-256 with `Q4` profile (96-byte signature, `n >= 20`).
pub type QuasiSha256Q4 = Quasi<Sha256, Q4>;
/// SHA-256 with `Q6` profile (128-byte signature, `n >= 14`).
pub type QuasiSha256Q6 = Quasi<Sha256, Q6>;
/// SHA-256 with `Q8` profile (160-byte signature, `n >= 8`).
pub type QuasiSha256Q8 = Quasi<Sha256, Q8>;
/// SHA-256 with `Q16` profile (288-byte signature, `n >= 2`).
pub type QuasiSha256Q16 = Quasi<Sha256, Q16>;
/// SHA-256 with `Q32` profile (544-byte signature, `n >= 1`).
pub type QuasiSha256Q32 = Quasi<Sha256, Q32>;

/// SHA3-256 with `Q0` profile (16-byte signature).
pub type QuasiSha3Q0 = Quasi<Sha3, Q0>;
/// SHA3-256 with `Q1` profile (32-byte signature, `n >= 92`).
pub type QuasiSha3Q1 = Quasi<Sha3, Q1>;
/// SHA3-256 with `Q2` profile (48-byte signature, `n >= 44`).
pub type QuasiSha3Q2 = Quasi<Sha3, Q2>;
/// SHA3-256 with `Q3` profile (80-byte signature, `n >= 29`).
pub type QuasiSha3Q3 = Quasi<Sha3, Q3>;
/// SHA3-256 with `Q4` profile (96-byte signature, `n >= 20`).
pub type QuasiSha3Q4 = Quasi<Sha3, Q4>;
/// SHA3-256 with `Q6` profile (128-byte signature, `n >= 14`).
pub type QuasiSha3Q6 = Quasi<Sha3, Q6>;
/// SHA3-256 with `Q8` profile (160-byte signature, `n >= 8`).
pub type QuasiSha3Q8 = Quasi<Sha3, Q8>;
/// SHA3-256 with `Q16` profile (288-byte signature, `n >= 2`).
pub type QuasiSha3Q16 = Quasi<Sha3, Q16>;
/// SHA3-256 with `Q32` profile (544-byte signature, `n >= 1`).
pub type QuasiSha3Q32 = Quasi<Sha3, Q32>;

#[inline]
fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(label: &Label, counter: u64) -> [u8; 32] {
    H::hash(&[DOMAIN_CHAIN_KEY, label, &counter.to_le_bytes()]).into()
}

fn derive_chain_starts<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    out: &mut [[u8; MAX_N]; MAX_L],
) {
    let mut buf = Zeroizing::new([0u8; MAX_L * MAX_N]);
    let nodes = &mut buf[..V::L * V::N];
    V::Suite::expand_chain_starts(
        &[DOMAIN_CHAIN_START, seed, label, &counter.to_le_bytes()],
        nodes,
    );
    for (slot, node) in out.iter_mut().zip(nodes.chunks_exact(V::N)) {
        slot[..V::N].copy_from_slice(node);
    }
}

/// Encodes `(chain_idx, pos)` into a unique 32-bit step tweak (`chain_idx < 34`, `pos <= 510`).
#[inline(always)]
const fn chain_tweak(chain: usize, pos: u32) -> u32 {
    ((chain as u32) << 16) | pos
}

#[inline]
fn hash_pk_from_tips<V: Variant>(
    label: &Label,
    counter: u64,
    tips: &[[u8; MAX_N]],
) -> PublicKey<V> {
    let n = V::N;
    let l = V::L;
    let mut flat = [0u8; MAX_L * MAX_N];
    for (i, tip) in tips.iter().enumerate().take(l) {
        flat[i * n..(i + 1) * n].copy_from_slice(&tip[..n]);
    }
    let pk = V::Suite::hash_n(
        &[DOMAIN_PK, label, &counter.to_le_bytes(), &flat[..l * n]],
        n,
    );
    PublicKey::decode(Copying(&pk[..n])).expect("derived public key must match variant width")
}

/// One-time QOTS public key (`N`-byte commitment to the `L` chain tips).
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

    /// Verifies a QOTS signature over `symbols` (length `V::D`) for `(label, counter)`.
    pub fn verify(&self, label: Label, counter: u64, symbols: &[u8], sig: &Signature<V>) -> bool {
        recover_public_key::<V>(label, counter, symbols, sig).is_some_and(|pk| pk == *self)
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

/// One-time QOTS signature (`node_0[N] || ... || node_{L-1}[N]`, no salt).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::Signature,
}

impl<V: Variant> Signature<V> {
    /// Recovers the candidate public key for `(label, counter, symbols)`. Returns `None` if
    /// `symbols.len() != V::D`.
    pub fn recover_public_key(
        &self,
        label: Label,
        counter: u64,
        symbols: &[u8],
    ) -> Option<PublicKey<V>> {
        recover_public_key::<V>(label, counter, symbols, self)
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

/// A one-time QOTS key with all chain positions precomputed. Signing gathers `L` nodes in O(L)
/// with zero hashing and consumes the key so it cannot be reused. Clears its table on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreparedKey<V: Variant> {
    #[zeroize(skip)]
    label: Label,
    #[zeroize(skip)]
    counter: u64,
    #[zeroize(skip)]
    public_key: PublicKey<V>,
    /// Row-major precomputed words: `table[(pos * (V::N / 4) + word) * V::L + chain]`.
    table: Vec<u32>,
}

impl<V: Variant> PreparedKey<V> {
    /// Generates a precomputed key table and its [PublicKey] for `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        let n = V::N;
        let l = V::L;
        let mut table = vec![0u32; V::MAX_CHAIN_LEN * (n / 4) * l];

        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        derive_chain_starts::<V>(seed, &label, counter, &mut starts);

        let mut jobs = [ChainJob::default(); MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: V::max_pos(i),
            };
        }
        starts.zeroize();
        V::Suite::run_chains(&mut jobs[..l], n, Some((&mut table, l)));

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        let public_key = hash_pk_from_tips::<V>(&label, counter, &tips[..l]);
        Self {
            label,
            counter,
            public_key,
            table,
        }
    }

    /// Computes only the [PublicKey] for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let n = V::N;
        let l = V::L;
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        derive_chain_starts::<V>(seed, &label, counter, &mut starts);

        let mut jobs = [ChainJob::default(); MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: V::max_pos(i),
            };
        }
        starts.zeroize();
        V::Suite::run_chains(&mut jobs[..l], n, None);

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        hash_pk_from_tips::<V>(&label, counter, &tips[..l])
    }

    /// Computes `count` consecutive public keys starting at `start_counter`, pooling all
    /// `count * V::L` chains into a single SIMD batch.
    ///
    /// # Panics
    ///
    /// Panics if `start_counter + count - 1` overflows `u64` or `count * V::L` overflows `usize`.
    pub fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<PublicKey<V>> {
        if count == 0 {
            return Vec::new();
        }
        start_counter
            .checked_add((count - 1) as u64)
            .expect("key counter overflow");
        let n = V::N;
        let l = V::L;
        let total_jobs = count.checked_mul(l).expect("batch size overflow");
        let mut jobs = Vec::with_capacity(total_jobs);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        for k in 0..count {
            let counter = start_counter + k as u64;
            let key = derive_key_tweak::<V::Hasher>(&label, counter);
            derive_chain_starts::<V>(seed, &label, counter, &mut starts);
            for (i, &start) in starts.iter().enumerate().take(l) {
                jobs.push(ChainJob {
                    key,
                    val: start,
                    start_pos: chain_tweak(i, 0),
                    steps: V::max_pos(i),
                });
            }
        }
        starts.zeroize();
        V::Suite::run_chains(&mut jobs, n, None);

        let mut out = Vec::with_capacity(count);
        let mut tips = [[0u8; MAX_N]; MAX_L];
        for (k, chunk) in jobs.chunks_exact(l).enumerate() {
            for (i, job) in chunk.iter().enumerate() {
                tips[i] = job.val;
            }
            out.push(hash_pk_from_tips::<V>(
                &label,
                start_counter + k as u64,
                &tips[..l],
            ));
        }
        out
    }

    /// Statelessly signs `symbols` (length `V::D`) for `(seed, label, counter)` by advancing each
    /// chain only to its target signing position.
    pub fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        symbols: &[u8],
    ) -> Result<Signature<V>, Error> {
        if symbols.len() != V::D {
            return Err(Error::InvalidSymbolCount {
                expected: V::D,
                actual: symbols.len(),
            });
        }
        let n = V::N;
        let l = V::L;
        let mut positions = [0u16; MAX_L];
        encode_positions(V::D, symbols, &mut positions[..l]);

        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        derive_chain_starts::<V>(seed, &label, counter, &mut starts);

        let mut jobs = [ChainJob::default(); MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: u32::from(positions[i]),
            };
        }
        starts.zeroize();
        V::Suite::run_chains(&mut jobs[..l], n, None);

        let mut raw = [0u8; MAX_L * MAX_N];
        for i in 0..l {
            raw[i * n..(i + 1) * n].copy_from_slice(&jobs[i].val[..n]);
        }
        for job in &mut jobs[..l] {
            job.val.zeroize();
        }
        let sig = Signature::decode(Copying(&raw[..l * n]))
            .expect("encoded QOTS signature must match variant size");
        raw.zeroize();
        Ok(sig)
    }

    /// Returns the public key committed to by this prepared key.
    pub const fn public_key(&self) -> &PublicKey<V> {
        &self.public_key
    }

    /// Returns the per-epoch label.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the key counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Consumes this one-time key and gathers the signature for `symbols` (length `V::D`) from
    /// the precomputed table with zero hashing.
    pub fn sign(self, symbols: &[u8]) -> Result<Signature<V>, Error> {
        if symbols.len() != V::D {
            return Err(Error::InvalidSymbolCount {
                expected: V::D,
                actual: symbols.len(),
            });
        }
        let n = V::N;
        let l = V::L;
        let words = n / 4;
        let mut positions = [0u16; MAX_L];
        encode_positions(V::D, symbols, &mut positions[..l]);

        let mut raw = [0u8; MAX_L * MAX_N];
        for i in 0..l {
            let pos = usize::from(positions[i]);
            for w in 0..words {
                let word = self.table[(pos * words + w) * l + i];
                raw[i * n + w * 4..i * n + (w + 1) * 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        let sig = Signature::decode(Copying(&raw[..l * n]))
            .expect("encoded QOTS signature must match variant size");
        raw.zeroize();
        Ok(sig)
    }
}

/// One verification entry for [verify_batch].
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a, V: Variant> {
    /// Signer's per-epoch randomizer label.
    pub label: Label,
    /// One-time key counter.
    pub counter: u64,
    /// Target codeword symbols (must have length `V::D`).
    pub symbols: &'a [u8],
    /// Expected one-time public key.
    pub public_key: &'a PublicKey<V>,
    /// Candidate signature.
    pub signature: &'a Signature<V>,
}

/// Recovers the candidate [PublicKey] from a single QOTS signature. Returns `None` if
/// `symbols.len() != V::D`.
pub fn recover_public_key<V: Variant>(
    label: Label,
    counter: u64,
    symbols: &[u8],
    signature: &Signature<V>,
) -> Option<PublicKey<V>> {
    if symbols.len() != V::D {
        return None;
    }
    let n = V::N;
    let l = V::L;
    let mut positions = [0u16; MAX_L];
    encode_positions(V::D, symbols, &mut positions[..l]);

    let key = derive_key_tweak::<V::Hasher>(&label, counter);
    let sig_bytes = signature.as_ref();
    let mut jobs = [ChainJob::default(); MAX_L];
    for i in 0..l {
        let pos = u32::from(positions[i]);
        let mut val = [0u8; MAX_N];
        val[..n].copy_from_slice(&sig_bytes[i * n..(i + 1) * n]);
        jobs[i] = ChainJob {
            key,
            val,
            start_pos: chain_tweak(i, pos),
            steps: V::max_pos(i) - pos,
        };
    }
    V::Suite::run_chains(&mut jobs[..l], n, None);

    let mut tips = [[0u8; MAX_N]; MAX_L];
    for i in 0..l {
        tips[i] = jobs[i].val;
    }
    Some(hash_pk_from_tips::<V>(&label, counter, &tips[..l]))
}

/// Recovers candidate public keys for a batch of QOTS signatures, pooling all chains into one
/// SIMD execution. Entries whose `symbols.len() != V::D` yield `None`.
pub fn recover_public_keys_batch<V: Variant>(
    items: &[(Label, u64, &[u8], &Signature<V>)],
) -> Vec<Option<PublicKey<V>>> {
    let n = V::N;
    let l = V::L;
    let mut jobs = Vec::with_capacity(items.len() * l);
    let mut valid_indices = Vec::with_capacity(items.len());
    let mut positions = [0u16; MAX_L];

    for (idx, &(label, counter, symbols, sig)) in items.iter().enumerate() {
        if symbols.len() != V::D {
            continue;
        }
        encode_positions(V::D, symbols, &mut positions[..l]);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let sig_bytes = sig.as_ref();
        for i in 0..l {
            let pos = u32::from(positions[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&sig_bytes[i * n..(i + 1) * n]);
            jobs.push(ChainJob {
                key,
                val,
                start_pos: chain_tweak(i, pos),
                steps: V::max_pos(i) - pos,
            });
        }
        valid_indices.push(idx);
    }

    V::Suite::run_chains(&mut jobs, n, None);

    let mut out = vec![None; items.len()];
    let mut tips = [[0u8; MAX_N]; MAX_L];
    for (&orig_idx, chunk) in valid_indices.iter().zip(jobs.chunks_exact(l)) {
        let (label, counter, _, _) = items[orig_idx];
        for (i, job) in chunk.iter().enumerate() {
            tips[i] = job.val;
        }
        out[orig_idx] = Some(hash_pk_from_tips::<V>(&label, counter, &tips[..l]));
    }
    out
}

/// Zero-slice-lifetime batch recovery for consensus quorum verification where every item carries
/// fixed-width symbol storage `[u8; MAX_D]` (first `V::D` bytes active).
pub(crate) fn recover_public_keys_batch_symbols<V: Variant>(
    items: &[(Label, u64, [u8; MAX_D], &Signature<V>)],
) -> Vec<PublicKey<V>> {
    let n = V::N;
    let l = V::L;
    let mut jobs = Vec::with_capacity(items.len() * l);
    let mut positions = [0u16; MAX_L];

    for &(label, counter, ref symbols, sig) in items {
        encode_positions(V::D, &symbols[..V::D], &mut positions[..l]);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let sig_bytes = sig.as_ref();
        for i in 0..l {
            let pos = u32::from(positions[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&sig_bytes[i * n..(i + 1) * n]);
            jobs.push(ChainJob {
                key,
                val,
                start_pos: chain_tweak(i, pos),
                steps: V::max_pos(i) - pos,
            });
        }
    }

    V::Suite::run_chains(&mut jobs, n, None);

    let mut out = Vec::with_capacity(items.len());
    let mut tips = [[0u8; MAX_N]; MAX_L];
    for (&(label, counter, _, _), chunk) in items.iter().zip(jobs.chunks_exact(l)) {
        for (i, job) in chunk.iter().enumerate() {
            tips[i] = job.val;
        }
        out.push(hash_pk_from_tips::<V>(&label, counter, &tips[..l]));
    }
    out
}

/// Verifies a batch of QOTS signatures in one pooled SIMD chain execution.
/// Results follow the input order.
pub fn verify_batch<V: Variant>(items: &[BatchItem<'_, V>]) -> Vec<bool> {
    let rec_inputs: Vec<_> = items
        .iter()
        .map(|item| (item.label, item.counter, item.symbols, item.signature))
        .collect();
    let recovered = recover_public_keys_batch::<V>(&rec_inputs);
    items
        .iter()
        .zip(recovered)
        .map(|(item, pk)| pk.is_some_and(|pk| pk == *item.public_key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_simd::check_dispatch;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;

    #[rstest]
    #[case::b3_q0(PhantomData::<QuasiBlake3Q0>, 16usize)]
    #[case::b3_q1(PhantomData::<QuasiBlake3Q1>, 32usize)]
    #[case::b3_q2(PhantomData::<QuasiBlake3Q2>, 48usize)]
    #[case::b3_q3(PhantomData::<QuasiBlake3Q3>, 80usize)]
    #[case::b3_q4(PhantomData::<QuasiBlake3Q4>, 96usize)]
    #[case::b3_q6(PhantomData::<QuasiBlake3Q6>, 128usize)]
    #[case::b3_q8(PhantomData::<QuasiBlake3Q8>, 160usize)]
    #[case::b3_q16(PhantomData::<QuasiBlake3Q16>, 288usize)]
    #[case::b3_q32(PhantomData::<QuasiBlake3Q32>, 544usize)]
    #[case::sha256_q0(PhantomData::<QuasiSha256Q0>, 16usize)]
    #[case::sha256_q1(PhantomData::<QuasiSha256Q1>, 32usize)]
    #[case::sha256_q2(PhantomData::<QuasiSha256Q2>, 48usize)]
    #[case::sha256_q3(PhantomData::<QuasiSha256Q3>, 80usize)]
    #[case::sha256_q16(PhantomData::<QuasiSha256Q16>, 288usize)]
    #[case::sha256_q32(PhantomData::<QuasiSha256Q32>, 544usize)]
    #[case::sha3_q0(PhantomData::<QuasiSha3Q0>, 16usize)]
    #[case::sha3_q1(PhantomData::<QuasiSha3Q1>, 32usize)]
    #[case::sha3_q2(PhantomData::<QuasiSha3Q2>, 48usize)]
    #[case::sha3_q8(PhantomData::<QuasiSha3Q8>, 160usize)]
    #[case::sha3_q32(PhantomData::<QuasiSha3Q32>, 544usize)]
    fn sign_verify_stateless_and_batch_equivalence<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] expected_sig_size: usize,
    ) {
        assert_eq!(PublicKey::<V>::SIZE, 16);
        assert_eq!(Signature::<V>::SIZE, expected_sig_size);

        let mut rng = TestRng::new(4242);
        let mut seed = [0u8; SEED_LEN];
        let mut label = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);

        // Test edge-case symbols: all zeros, all 0xff, and random.
        let mut rand_syms = vec![0u8; V::D];
        rng.fill_bytes(&mut rand_syms);
        let symbol_cases = [vec![0u8; V::D], vec![0xffu8; V::D], rand_syms];

        let batch_pks = PreparedKey::<V>::public_keys_batch(&seed, label, 10, symbol_cases.len());
        let mut sigs = Vec::with_capacity(symbol_cases.len());
        for (idx, syms) in symbol_cases.iter().enumerate() {
            let counter = 10 + idx as u64;
            let prepared = PreparedKey::<V>::generate(&seed, label, counter);
            let pk_only = PreparedKey::<V>::public_key_only(&seed, label, counter);
            assert_eq!(prepared.public_key(), &pk_only);
            assert_eq!(prepared.public_key(), &batch_pks[idx]);
            assert_eq!(prepared.label(), label);
            assert_eq!(prepared.counter(), counter);

            let sig_table = prepared.sign(syms).unwrap();
            let sig_stateless =
                PreparedKey::<V>::sign_stateless(&seed, label, counter, syms).unwrap();
            assert_eq!(sig_table, sig_stateless);
            assert_eq!(sig_table.encode().len(), expected_sig_size);
            assert_eq!(
                Signature::<V>::decode(sig_table.encode()).unwrap(),
                sig_table
            );
            assert!(pk_only.verify(label, counter, syms, &sig_table));

            // Reject wrong counter, wrong label, corrupted node and wrong symbol length.
            assert!(!pk_only.verify(label, counter + 1, syms, &sig_table));
            let mut bad_label = label;
            bad_label[0] ^= 1;
            assert!(!pk_only.verify(bad_label, counter, syms, &sig_table));
            let mut bad_sig_bytes = sig_table.as_ref().to_vec();
            bad_sig_bytes[0] ^= 1;
            let bad_sig = Signature::<V>::decode(Copying(bad_sig_bytes.as_slice())).unwrap();
            assert!(!pk_only.verify(label, counter, syms, &bad_sig));
            let mut wrong_len = syms.clone();
            wrong_len.push(0);
            assert!(!pk_only.verify(label, counter, &wrong_len, &sig_table));
            assert!(PreparedKey::<V>::sign_stateless(&seed, label, counter, &wrong_len).is_err());

            // Mutating any symbol byte must fail verification.
            if V::D > 0 {
                let mut flipped = syms.clone();
                flipped[0] = flipped[0].wrapping_add(1);
                assert!(!pk_only.verify(label, counter, &flipped, &sig_table));
                let mut flipped_dec = syms.clone();
                flipped_dec[V::D - 1] = flipped_dec[V::D - 1].wrapping_sub(1);
                assert!(!pk_only.verify(label, counter, &flipped_dec, &sig_table));
            }
            sigs.push(sig_table);
        }

        // Pooled batch verification must match individual verification.
        let mut bad_sig_bytes = sigs[0].as_ref().to_vec();
        bad_sig_bytes[expected_sig_size - 1] ^= 0x80;
        let bad_sig = Signature::<V>::decode(Copying(bad_sig_bytes.as_slice())).unwrap();
        let mut items: Vec<BatchItem<'_, V>> = symbol_cases
            .iter()
            .enumerate()
            .map(|(i, syms)| BatchItem {
                label,
                counter: 10 + i as u64,
                symbols: syms.as_slice(),
                public_key: &batch_pks[i],
                signature: &sigs[i],
            })
            .collect();
        items.push(BatchItem {
            label,
            counter: 10,
            symbols: &symbol_cases[0],
            public_key: &batch_pks[0],
            signature: &bad_sig,
        });
        assert_eq!(verify_batch(&items), vec![true, true, true, false]);
    }

    #[test]
    fn antichain_property_prevents_advancing_signature_to_any_distinct_symbols() {
        // Verify that for every profile Q1..Q32, no perturbation of symbols can satisfy
        // pos_new[j] >= pos_old[j] across all chains j in 0..L.
        let mut rng = TestRng::new(1337);
        for &(d, l) in &[
            (1usize, 2usize),
            (2, 3),
            (3, 5),
            (4, 6),
            (6, 8),
            (8, 10),
            (16, 18),
            (32, 34),
        ] {
            let mut base = vec![0u8; d];
            let mut pos_a = [0u16; MAX_L];
            let mut pos_b = [0u16; MAX_L];

            for trial in 0..64 {
                match trial {
                    0 => base.fill(0),
                    1 => base.fill(255),
                    2 => {
                        // Trigger checksum carry/borrow around 256 boundary.
                        base.fill(255);
                        base[0] = 0;
                    }
                    _ => rng.fill_bytes(&mut base),
                }
                encode_positions(d, &base, &mut pos_a[..l]);
                for (j, &pos) in pos_a.iter().enumerate().take(l) {
                    assert!(u32::from(pos) <= chain_max_pos(d, j));
                }

                // Test single-byte increments, decrements, boundary flips and random targets.
                let mut candidates = Vec::new();
                for idx in 0..d {
                    let mut inc = base.clone();
                    inc[idx] = inc[idx].wrapping_add(1);
                    candidates.push(inc);
                    let mut dec = base.clone();
                    dec[idx] = dec[idx].wrapping_sub(1);
                    candidates.push(dec);
                }
                let mut rand_other = vec![0u8; d];
                rng.fill_bytes(&mut rand_other);
                if rand_other != base {
                    candidates.push(rand_other);
                }
                for other in candidates {
                    if other == base {
                        continue;
                    }
                    encode_positions(d, &other, &mut pos_b[..l]);
                    let all_ge = (0..l).all(|j| pos_b[j] >= pos_a[j]);
                    assert!(
                        !all_ge,
                        "antichain violated for d={d}: {base:?} -> {other:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn stretch_digest_matches_reference_across_all_backends() {
        let digest = [0x5Au8; DIGEST_LEN];
        let steps = 37u32;

        // SHA-256 reference: absorb 64-byte padded key block, then hash step_le || state.
        let sha256_key: [u8; 32] =
            <Sha256 as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, &digest]).into();
        let mut base = sha256::Hasher::new();
        base.update(&sha256_key);
        base.update(&[0u8; 32]);
        let mut expected_sha256 = digest;
        let mut block = [0u8; 36];
        for step in 1..steps {
            block[..4].copy_from_slice(&step.to_le_bytes());
            block[4..].copy_from_slice(&expected_sha256);
            let mut h = base.clone();
            h.update(&block);
            expected_sha256 = h.finalize();
        }
        let got_sha256 = check_dispatch(Sha256StretchOp {
            key: sha256_key,
            digest,
            steps,
        });
        assert_eq!(got_sha256, expected_sha256);
        assert_eq!(Sha256::stretch_digest(&digest, steps), expected_sha256);
        assert_eq!(Sha256::stretch_digest(&digest, 1), digest);

        // SHA3-256 reference: hash(key || step_le || state).
        let sha3_key: [u8; 32] =
            <Sha3 as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, &digest]).into();
        let mut expected_sha3 = digest;
        for step in 1..steps {
            block[..4].copy_from_slice(&step.to_le_bytes());
            block[4..].copy_from_slice(&expected_sha3);
            expected_sha3 = <Sha3 as HashFamily>::Hasher::hash(&[&sha3_key, &block]).into();
        }
        let got_sha3 = check_dispatch(Sha3StretchOp {
            key: sha3_key,
            digest,
            steps,
        });
        assert_eq!(got_sha3, expected_sha3);
        assert_eq!(Sha3::stretch_digest(&digest, steps), expected_sha3);
        assert_eq!(Sha3::stretch_digest(&digest, 1), digest);
    }

    #[test]
    fn public_keys_batch_counter_bounds() {
        let seed = [0x22u8; SEED_LEN];
        let label = [0x33u8; LABEL_LEN];
        assert!(
            PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX, 0).is_empty()
        );
        assert_eq!(
            PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX, 1),
            vec![PreparedKey::<QuasiBlake3Q1>::public_key_only(
                &seed,
                label,
                u64::MAX
            )]
        );
        assert_eq!(
            PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX - 1, 2),
            vec![
                PreparedKey::<QuasiBlake3Q1>::public_key_only(&seed, label, u64::MAX - 1),
                PreparedKey::<QuasiBlake3Q1>::public_key_only(&seed, label, u64::MAX),
            ]
        );
    }

    #[test]
    #[should_panic(expected = "key counter overflow")]
    fn public_keys_batch_panics_on_counter_overflow() {
        let seed = [0x22u8; SEED_LEN];
        let label = [0x33u8; LABEL_LEN];
        let _ = PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX, 2);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PublicKey<QuasiBlake3Q1>> => 64,
            CodecConformance<Signature<QuasiBlake3Q0>> => 64,
            CodecConformance<Signature<QuasiBlake3Q1>> => 64,
            CodecConformance<Signature<QuasiBlake3Q2>> => 64,
            CodecConformance<Signature<QuasiBlake3Q8>> => 64,
            CodecConformance<Signature<QuasiBlake3Q16>> => 64,
            CodecConformance<Signature<QuasiBlake3Q32>> => 64,
            CodecConformance<Signature<QuasiSha256Q1>> => 64,
            CodecConformance<Signature<QuasiSha3Q1>> => 64,
        }
    }
}
