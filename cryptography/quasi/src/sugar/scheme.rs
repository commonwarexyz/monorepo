//! Salted Sugar-QUASI one-time signatures with counter-free constant-sum unranking,
//! root-committed secret salts and optional shared proposal digest stretching.
//!
//! Each one-time key commits a 16-byte secret salt `s_N` inside its 16-byte public key:
//!
//! ```text
//!   seed, label, counter
//!     |-- DOMAIN_SALT        --> s_N (16 B, secret until signed)
//!     |-- DOMAIN_CHAIN_START --> start_0 .. start_{L-1}
//!                                  |  W - 1 tweaked chain steps each
//!                                  v
//!                                tip_0 .. tip_{L-1}
//!     |-- DOMAIN_PK(label, counter, s_N, tip_0 || ... || tip_{L-1}) --> pk (16 B)
//! ```
//!
//! Signing computes the shared (optionally `K`-stretched) 32-byte statement digest `D`, hashes
//! `(label, counter, D, s_N)` to a `WORD_BITS`-bit integer rank, and bijectively unranks that
//! integer into `L` chain positions whose remaining verification steps sum to `VERIFY_STEPS`.
//! Revealing `Signature = s_N || node_0 || ... || node_{L-1}` carries no malleable counter.

use super::{
    soundness,
    stretch::StretchFamily,
    unrank::{count_sum, cum_sum, unrank_positions},
};
use crate::{
    Blake3, HashFamily, Label, QuorumVariant, SEED_LEN, Sha3, Sha256,
    consensus::EpochConfig,
    engine::{ConsensusDomains, MAX_PARAM_BYTES, private as engine_private},
    rs::DIGEST_LEN,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Error as CodecError, FixedArray, FixedSize, Read, ReadExt as _,
    Write,
};
use commonware_cryptography::{Hasher, SecretHasher};
use commonware_cryptography_wots_c::chains::{self, ChainJob, MAX_N};
use commonware_formatting::Hex;
use commonware_utils::{Array, Span, sequence::FixedBytes};
use core::{
    borrow::Borrow,
    fmt::{self, Debug, Display},
    hash::Hash,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroUsize},
    ops::Deref,
};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum number of hash chains across all supported Salted Sugar-QUASI profiles (`S2W1024`).
const MAX_L: usize = 10;

/// Derives the public tweak shared by the chains of one Salted Sugar-QUASI key.
const DOMAIN_CHAIN_KEY: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CHAIN_KEY";

/// Expands the secret seed into initial chain nodes.
const DOMAIN_CHAIN_START: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CHAIN_START";

/// Derives the 16-byte secret-until-signing salt committed inside the public key.
const DOMAIN_SALT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_SALT";

/// Commits the salt and chain tips to the 16-byte one-time public key.
const DOMAIN_PK: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_PK";

/// Derives each signer's salted word digest from the stretched statement digest and salt.
const DOMAIN_WORD: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_WORD";

/// Consensus domain separators for Salted Sugar-QUASI epoch trees and light-client proofs.
const SUGAR_CONSENSUS_DOMAINS: ConsensusDomains = ConsensusDomains {
    node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_NODE",
    registration: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_REGISTRATION",
    vote: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_VOTE",
    empty_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_EMPTY_ROOT",
    lc_signer_meta: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_SIGNER_META",
    lc_chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_CHUNK_LEAF",
    lc_empty_chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_EMPTY_CHUNK_LEAF",
    lc_chunk_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_CHUNK_NODE",
    lc_super_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_SUPER_NODE",
    lc_super_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_SUPER_ROOT",
};

/// Salted Sugar-QUASI chain, word-width, stretching and overlap parameters.
///
/// Sealed to [S3W1024], [S3W2048], [S3W512Compact], [S3W2048Compact],
/// [S3W512UnstretchedCompact], [S3W1024Unstretched], [S2W1024] and [S2W1024Compact].
pub trait Parameters:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Node, salt and public-key width in bytes (`16`).
    const N: usize;

    /// Number of hash chains per one-time key.
    const L: usize;

    /// Chain radix (positions `0..W`, tip at `W - 1`).
    const W: usize;

    /// Exact constant verification-step sum `sum_i ((W - 1) - x_i)`.
    const VERIFY_STEPS: u32;

    /// Uniform per-signer digest entropy in bits (`2^WORD_BITS <= |C_{VERIFY_STEPS}|`).
    const WORD_BITS: u32;

    /// Sequential proposal-digest stretching steps (`1` for unstretched, `16_384` for stretched).
    const STRETCH_STEPS: u32;

    /// Minimum `N3f1` honest quorum overlap `g = n - 3f` required (`2` or `3`).
    const MIN_OVERLAP: u32;

    /// Target multi-view passive-luck split security margin in bits (`40` or `64`).
    const SPLIT_MARGIN_BITS: u32;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded one-time signature (`salt[N] || node_0[N] || ... || node_{L-1}[N]`, `(L + 1) * N` B).
    type Signature: Array;
}

/// A full Salted Sugar-QUASI variant combining a [StretchFamily] and a [Parameters] profile.
///
/// Sealed to [Sugar].
pub trait Variant: QuorumVariant<Hash: StretchFamily> + private::SealedVariant {
    /// Parameter profile.
    type Params: Parameters;

    /// Chain node, salt and public-key width in bytes (`16`).
    const N: usize = Self::Params::N;

    /// Number of hash chains per one-time key.
    const L: usize = Self::Params::L;

    /// Chain radix (positions `0..W`).
    const W: usize = Self::Params::W;

    /// Exact constant verification-step sum per vote.
    const VERIFY_STEPS: u32 = Self::Params::VERIFY_STEPS;

    /// Uniform per-signer digest bits unranked into the constant-sum slice.
    const WORD_BITS: u32 = Self::Params::WORD_BITS;

    /// Sequential proposal-digest stretching steps.
    const STRETCH_STEPS: u32 = Self::Params::STRETCH_STEPS;

    /// Minimum `N3f1` honest quorum overlap `g = n - 3f`.
    const MIN_OVERLAP: u32 = Self::Params::MIN_OVERLAP;

    /// Target multi-view passive-luck split margin in bits.
    const SPLIT_MARGIN_BITS: u32 = Self::Params::SPLIT_MARGIN_BITS;

    /// Raw public-key array type (`N` bytes).
    type PublicKey: Array;

    /// Raw signature array type (`(L + 1) * N` bytes).
    type Signature: Array;

    /// Returns whether a committee of size `participants` over `views` views satisfies this
    /// profile's Category 1 Salted Sugar-QUASI soundness bounds under `N3f1`.
    #[inline(always)]
    fn supports_committee(participants: NonZeroU32, views: NonZeroUsize) -> bool {
        soundness::is_sound(
            participants,
            views,
            NonZeroU32::new(Self::WORD_BITS).expect("WORD_BITS >= 1"),
            NonZeroU32::new(Self::STRETCH_STEPS).expect("STRETCH_STEPS >= 1"),
            Self::MIN_OVERLAP,
            Self::SPLIT_MARGIN_BITS,
        )
    }
}

pub(crate) mod private {
    pub trait SealedParams {}
    pub trait SealedVariant {}
}

macro_rules! define_sugar_profile {
    (
        $doc:literal,
        $name:ident,
        $l:expr,
        $w:expr,
        $verify_steps:expr,
        $word_bits:expr,
        $stretch_steps:expr,
        $min_overlap:expr,
        $split_margin:expr,
        $sig_bytes:expr
    ) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name;

        const _: () = {
            assert!($l >= 1 && $l <= MAX_L);
            assert!($w >= 2 && $w - 1 <= u16::MAX as usize);
            assert!($sig_bytes == ($l + 1) * 16);
            assert!($word_bits >= 1 && $word_bits < 128);
            assert!($stretch_steps >= 1);
            assert!($min_overlap >= 2);
            let Some(cap) = count_sum($l, $w, $verify_steps) else {
                panic!("constant-sum capacity overflowed u128");
            };
            assert!(cap >= (1u128 << $word_bits));
            assert!(
                cum_sum($l - 1, $verify_steps as i64, $w).is_some(),
                "unranking cumulative intermediate overflowed u128"
            );
        };

        impl private::SealedParams for $name {}
        impl Parameters for $name {
            const N: usize = 16;
            const L: usize = $l;
            const W: usize = $w;
            const VERIFY_STEPS: u32 = $verify_steps;
            const WORD_BITS: u32 = $word_bits;
            const STRETCH_STEPS: u32 = $stretch_steps;
            const MIN_OVERLAP: u32 = $min_overlap;
            const SPLIT_MARGIN_BITS: u32 = $split_margin;
            type PublicKey = FixedBytes<16>;
            type Signature = FixedBytes<$sig_bytes>;
        }
    };
}

define_sugar_profile!(
    "Recommended g >= 3 profile: 8 chains of W=1024, 144-byte signature, 1,731 verify steps, 63-bit words, K=16,384 stretch, flat 2^-64 split margin (sound for n = 3f+3 <= 258 at 32,768 views).",
    S3W1024,
    8,
    1024,
    1731,
    63,
    16_384,
    3,
    64,
    144
);
define_sugar_profile!(
    "Compact flat-2^-64 g >= 3 profile: 7 chains of W=2048, 128-byte signature, 4,478 verify steps, 63-bit words, K=16,384 stretch (sound for n = 3f+3 <= 258 at 32,768 views).",
    S3W2048,
    7,
    2048,
    4478,
    63,
    16_384,
    3,
    64,
    128
);
define_sugar_profile!(
    "Fast-keygen 128-byte g >= 3 profile: 7 chains of W=512, 128-byte signature, 1,704 verify steps, 53-bit words, K=16,384 stretch, 2^-40 split margin (sound for n = 3f+3 <= 258 at 32,768 views).",
    S3W512Compact,
    7,
    512,
    1704,
    53,
    16_384,
    3,
    40,
    128
);
define_sugar_profile!(
    "Minimum-byte g >= 3 profile: 6 chains of W=2048, 112-byte signature, 4,253 verify steps, 53-bit words, K=16,384 stretch, 2^-40 split margin (sound for n = 3f+3 <= 258 at 32,768 views).",
    S3W2048Compact,
    6,
    2048,
    4253,
    53,
    16_384,
    3,
    40,
    112
);
define_sugar_profile!(
    "Unstretched g >= 3 profile: 8 chains of W=512, 144-byte signature, 1,344 verify steps, 60-bit words, K=1 (zero stretching), 2^-40 split margin (sound for n = 3f+3 <= 258 at 32,768 views).",
    S3W512UnstretchedCompact,
    8,
    512,
    1344,
    60,
    1,
    3,
    40,
    144
);
define_sugar_profile!(
    "Unstretched flat-2^-64 g >= 3 profile: 9 chains of W=1024, 160-byte signature, 1,929 verify steps, 72-bit words, K=1 (zero stretching), flat 2^-64 split margin (sound for n = 3f+3 <= 258 at 32,768 views).",
    S3W1024Unstretched,
    9,
    1024,
    1929,
    72,
    1,
    3,
    64,
    160
);
define_sugar_profile!(
    "Unstretched flat-2^-64 g >= 2 profile: 10 chains of W=1024, 176-byte signature, 3,259 verify steps, 86-bit words, K=1 (zero stretching), flat 2^-64 split margin (sound for n = 3f+2 <= 191 or 3f+3 <= 258 at 32,768 views).",
    S2W1024,
    10,
    1024,
    3259,
    86,
    1,
    2,
    64,
    176
);
define_sugar_profile!(
    "Compact stretched g >= 2 profile: 8 chains of W=1024, 144-byte signature, 1,731 verify steps, 63-bit words, K=16,384 stretch, 2^-40 split margin (sound for n = 3f+2 <= 134 or 3f+3 <= 258 at 32,768 views).",
    S2W1024Compact,
    8,
    1024,
    1731,
    63,
    16_384,
    2,
    40,
    144
);

/// Pairs a [StretchFamily] `H` with a Salted Sugar-QUASI [Parameters] profile `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sugar<H: StretchFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: StretchFamily, P: Parameters> private::SealedVariant for Sugar<H, P> {}

impl<H: StretchFamily, P: Parameters> engine_private::SealedQuorum for Sugar<H, P> {
    type Engine = Self;
}

impl<H: StretchFamily, P: Parameters> QuorumVariant for Sugar<H, P> {
    type Hash = H;
    type Digest = <H::Hasher as Hasher>::Digest;
    type Hasher = H::Hasher;
    type Key = PublicKey<Self>;
    type Sig = Signature<Self>;

    #[inline(always)]
    fn supports_committee_for_slots(participants: NonZeroU32, slots: NonZeroUsize) -> bool {
        <Self as Variant>::supports_committee(participants, slots)
    }
}

impl<H: StretchFamily, P: Parameters> Variant for Sugar<H, P> {
    type Params = P;
    type PublicKey = P::PublicKey;
    type Signature = P::Signature;
}

impl<H: StretchFamily, P: Parameters> engine_private::ConsensusEngine for Sugar<H, P> {
    type PreparedSubject = [u8; DIGEST_LEN];

    const NODE_LEN: usize = P::N;
    const DOMAINS: ConsensusDomains = SUGAR_CONSENSUS_DOMAINS;
    const VERIFY_WORK_PER_VOTE: usize = P::VERIFY_STEPS as usize;
    const MIN_VERIFY_BATCH: NonZeroUsize = NonZeroUsize::new(16usize.div_ceil(P::L)).unwrap();

    #[inline]
    fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
        chains::hash_n::<H>(parts, n)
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
        let params = const { parameters::<Self, E>() };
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
        _participants: NonZeroU32,
        _participant: u32,
    ) -> [u8; DIGEST_LEN] {
        stretch_digest::<Self>(digest)
    }

    #[inline]
    fn prepare_subject(
        digest: &[u8; DIGEST_LEN],
        _participants: NonZeroU32,
    ) -> Self::PreparedSubject {
        stretch_digest::<Self>(digest)
    }

    #[inline]
    fn vote_payload(subject: &Self::PreparedSubject, _participant: u32) -> [u8; DIGEST_LEN] {
        *subject
    }

    #[inline]
    fn sign_stateless_payload(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
    ) -> Self::Sig {
        PreparedKey::<Self>::sign_stateless(seed, label, counter, payload)
    }

    #[inline]
    fn recover_key_single(
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
        sig: &Self::Sig,
    ) -> Self::Key {
        recover_public_key::<Self>(label, counter, payload, sig)
    }

    #[inline]
    fn recover_keys_batch(items: &[(Label, u64, [u8; DIGEST_LEN], &Self::Sig)]) -> Vec<Self::Key> {
        recover_public_keys_batch_digests::<Self>(items)
    }
}

/// Encodes the Salted Sugar-QUASI parameters and epoch tree dimensions in canonical little-endian
/// byte order.
pub const fn parameters<V: Variant, E: EpochConfig>() -> [u8; 21] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    assert!(V::W <= u16::MAX as usize);
    assert!(V::VERIFY_STEPS <= u16::MAX as u32);
    assert!(V::WORD_BITS <= u8::MAX as u32);
    assert!(V::MIN_OVERLAP <= u8::MAX as u32);
    assert!(V::SPLIT_MARGIN_BITS <= u8::MAX as u32);
    assert!(E::SLOTS <= u32::MAX as usize);
    assert!(E::NUM_ROOTS <= u32::MAX as usize);
    let w = (V::W as u16).to_le_bytes();
    let v = (V::VERIFY_STEPS as u16).to_le_bytes();
    let k = V::STRETCH_STEPS.to_le_bytes();
    let slots = (E::SLOTS as u32).to_le_bytes();
    let roots = (E::NUM_ROOTS as u32).to_le_bytes();
    [
        V::N as u8,
        V::L as u8,
        w[0],
        w[1],
        v[0],
        v[1],
        V::WORD_BITS as u8,
        V::MIN_OVERLAP as u8,
        V::SPLIT_MARGIN_BITS as u8,
        k[0],
        k[1],
        k[2],
        k[3],
        slots[0],
        slots[1],
        slots[2],
        slots[3],
        roots[0],
        roots[1],
        roots[2],
        roots[3],
    ]
}

/// BLAKE3 with `S3W1024` (144 B sig, flat 2^-64, g >= 3, K = 16,384).
pub type SugarBlake3S3W1024 = Sugar<Blake3, S3W1024>;
/// BLAKE3 with `S3W2048` (128 B sig, flat 2^-64, g >= 3, K = 16,384).
pub type SugarBlake3S3W2048 = Sugar<Blake3, S3W2048>;
/// BLAKE3 with `S3W512Compact` (128 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarBlake3S3W512Compact = Sugar<Blake3, S3W512Compact>;
/// BLAKE3 with `S3W2048Compact` (112 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarBlake3S3W2048Compact = Sugar<Blake3, S3W2048Compact>;
/// BLAKE3 with `S3W512UnstretchedCompact` (144 B sig, 2^-40 split, g >= 3, K = 1).
pub type SugarBlake3S3W512UnstretchedCompact = Sugar<Blake3, S3W512UnstretchedCompact>;
/// BLAKE3 with `S3W1024Unstretched` (160 B sig, flat 2^-64, g >= 3, K = 1).
pub type SugarBlake3S3W1024Unstretched = Sugar<Blake3, S3W1024Unstretched>;
/// BLAKE3 with `S2W1024` (176 B sig, flat 2^-64, g >= 2, K = 1).
pub type SugarBlake3S2W1024 = Sugar<Blake3, S2W1024>;
/// BLAKE3 with `S2W1024Compact` (144 B sig, 2^-40 split, g >= 2, K = 16,384).
pub type SugarBlake3S2W1024Compact = Sugar<Blake3, S2W1024Compact>;

/// SHA-256 with `S3W1024` (144 B sig, flat 2^-64, g >= 3, K = 16,384).
pub type SugarSha256S3W1024 = Sugar<Sha256, S3W1024>;
/// SHA-256 with `S3W2048` (128 B sig, flat 2^-64, g >= 3, K = 16,384).
pub type SugarSha256S3W2048 = Sugar<Sha256, S3W2048>;
/// SHA-256 with `S3W512Compact` (128 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha256S3W512Compact = Sugar<Sha256, S3W512Compact>;
/// SHA-256 with `S3W2048Compact` (112 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha256S3W2048Compact = Sugar<Sha256, S3W2048Compact>;
/// SHA-256 with `S3W512UnstretchedCompact` (144 B sig, 2^-40 split, g >= 3, K = 1).
pub type SugarSha256S3W512UnstretchedCompact = Sugar<Sha256, S3W512UnstretchedCompact>;
/// SHA-256 with `S3W1024Unstretched` (160 B sig, flat 2^-64, g >= 3, K = 1).
pub type SugarSha256S3W1024Unstretched = Sugar<Sha256, S3W1024Unstretched>;
/// SHA-256 with `S2W1024` (176 B sig, flat 2^-64, g >= 2, K = 1).
pub type SugarSha256S2W1024 = Sugar<Sha256, S2W1024>;
/// SHA-256 with `S2W1024Compact` (144 B sig, 2^-40 split, g >= 2, K = 16,384).
pub type SugarSha256S2W1024Compact = Sugar<Sha256, S2W1024Compact>;

/// SHA3-256 with `S3W1024` (144 B sig, flat 2^-64, g >= 3, K = 16,384).
pub type SugarSha3S3W1024 = Sugar<Sha3, S3W1024>;
/// SHA3-256 with `S3W2048` (128 B sig, flat 2^-64, g >= 3, K = 16,384).
pub type SugarSha3S3W2048 = Sugar<Sha3, S3W2048>;
/// SHA3-256 with `S3W512Compact` (128 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha3S3W512Compact = Sugar<Sha3, S3W512Compact>;
/// SHA3-256 with `S3W2048Compact` (112 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha3S3W2048Compact = Sugar<Sha3, S3W2048Compact>;
/// SHA3-256 with `S3W512UnstretchedCompact` (144 B sig, 2^-40 split, g >= 3, K = 1).
pub type SugarSha3S3W512UnstretchedCompact = Sugar<Sha3, S3W512UnstretchedCompact>;
/// SHA3-256 with `S3W1024Unstretched` (160 B sig, flat 2^-64, g >= 3, K = 1).
pub type SugarSha3S3W1024Unstretched = Sugar<Sha3, S3W1024Unstretched>;
/// SHA3-256 with `S2W1024` (176 B sig, flat 2^-64, g >= 2, K = 1).
pub type SugarSha3S2W1024 = Sugar<Sha3, S2W1024>;
/// SHA3-256 with `S2W1024Compact` (144 B sig, 2^-40 split, g >= 2, K = 16,384).
pub type SugarSha3S2W1024Compact = Sugar<Sha3, S2W1024Compact>;

/// Applies `V::STRETCH_STEPS` sequential domain-separated stretching steps to `digest`.
///
/// Returns `*digest` unchanged when `V::STRETCH_STEPS == 1`.
#[inline]
pub fn stretch_digest<V: Variant>(digest: &[u8; DIGEST_LEN]) -> [u8; DIGEST_LEN] {
    V::Hash::stretch_digest(digest, V::STRETCH_STEPS)
}

#[inline]
fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(label: &Label, counter: u64) -> [u8; 32] {
    H::hash(&[DOMAIN_CHAIN_KEY, label, &counter.to_le_bytes()]).into()
}

#[inline]
fn derive_salt<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
) -> Zeroizing<[u8; MAX_N]> {
    let full = Zeroizing::new(V::Hasher::hash_secret(&[
        DOMAIN_SALT,
        seed,
        label,
        &counter.to_le_bytes(),
    ]));
    let mut out = Zeroizing::new([0u8; MAX_N]);
    out[..V::N].copy_from_slice(&full.as_ref()[..V::N]);
    out
}

fn derive_chain_starts<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    out: &mut [[u8; MAX_N]; MAX_L],
) {
    let mut buf = Zeroizing::new([0u8; MAX_L * MAX_N]);
    let nodes = &mut buf[..V::L * V::N];
    chains::expand_chain_starts::<V::Hash>(
        &[DOMAIN_CHAIN_START, seed, label, &counter.to_le_bytes()],
        nodes,
    );
    for (slot, node) in out.iter_mut().zip(nodes.chunks_exact(V::N)) {
        slot[..V::N].copy_from_slice(node);
    }
}

#[inline(always)]
const fn chain_tweak(chain: usize, pos: u32) -> u32 {
    ((chain as u32) << 16) | pos
}

#[inline]
fn hash_secret_n<H: HashFamily>(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
    let full = Zeroizing::new(H::Hasher::hash_secret(parts));
    let mut out = [0u8; MAX_N];
    out[..n].copy_from_slice(&full.as_ref()[..n]);
    out
}

#[inline]
fn hash_pk_from_tips_and_salt<V: Variant>(
    label: &Label,
    counter: u64,
    salt: &[u8],
    tips: &[[u8; MAX_N]],
    secret_salt: bool,
) -> PublicKey<V> {
    let n = V::N;
    let l = V::L;
    let mut flat = [0u8; MAX_L * MAX_N];
    for (i, tip) in tips.iter().enumerate().take(l) {
        flat[i * n..(i + 1) * n].copy_from_slice(&tip[..n]);
    }
    let counter_bytes = counter.to_le_bytes();
    let parts: [&[u8]; 5] = [DOMAIN_PK, label, &counter_bytes, &salt[..n], &flat[..l * n]];
    let pk = if secret_salt {
        hash_secret_n::<V::Hash>(&parts, n)
    } else {
        chains::hash_n::<V::Hash>(&parts, n)
    };
    PublicKey::decode(Copying(&pk[..n])).expect("derived public key must match variant width")
}

/// Derives the uniform `V::WORD_BITS`-bit rank from `(label, counter, stretched_digest, salt)`
/// and unranks it into `V::L` constant-sum signing positions.
#[inline]
fn derive_positions<V: Variant>(
    label: &Label,
    counter: u64,
    stretched_digest: &[u8; DIGEST_LEN],
    salt: &[u8],
    out: &mut [u16],
) {
    let word = V::Hasher::hash(&[
        DOMAIN_WORD,
        label,
        &counter.to_le_bytes(),
        stretched_digest,
        &salt[..V::N],
    ]);
    let raw = u128::from_le_bytes(word.as_ref()[..16].try_into().expect("digest is 32 bytes"));
    let mask = (1u128 << V::WORD_BITS) - 1;
    let rank = raw & mask;
    unrank_positions(
        rank,
        NonZeroUsize::new(V::L).expect("Sugar profile L >= 1"),
        V::W,
        V::VERIFY_STEPS,
        out,
    );
}

/// One-time Salted Sugar-QUASI public key (`N`-byte commitment to the secret salt and `L` tips).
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

    /// Verifies a Salted Sugar-QUASI signature over the stretched 32-byte digest `stretched_digest`
    /// for `(label, counter)`.
    pub fn verify(
        &self,
        label: Label,
        counter: u64,
        stretched_digest: &[u8; DIGEST_LEN],
        sig: &Signature<V>,
    ) -> bool {
        recover_public_key::<V>(label, counter, stretched_digest, sig) == *self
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for PublicKey<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

/// One-time Salted Sugar-QUASI signature (`salt[N] || node_0[N] || ... || node_{L-1}[N]`).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::Signature,
}

impl<V: Variant> Signature<V> {
    /// Recovers the candidate public key for `(label, counter, stretched_digest)`.
    pub fn recover_public_key(
        &self,
        label: Label,
        counter: u64,
        stretched_digest: &[u8; DIGEST_LEN],
    ) -> PublicKey<V> {
        recover_public_key::<V>(label, counter, stretched_digest, self)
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for Signature<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

/// A one-time Salted Sugar-QUASI key with all chain positions precomputed.
///
/// Clears both its secret salt and chain table on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreparedKey<V: Variant> {
    #[zeroize(skip)]
    label: Label,
    #[zeroize(skip)]
    counter: u64,
    #[zeroize(skip)]
    public_key: PublicKey<V>,
    salt: [u8; MAX_N],
    /// Row-major precomputed words: `table[(pos * (V::N / 4) + word) * V::L + chain]`.
    table: Vec<u32>,
}

impl<V: Variant> PreparedKey<V> {
    /// Generates a precomputed key table, secret salt and [PublicKey] for
    /// `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        let n = V::N;
        let l = V::L;
        let max_pos = (V::W - 1) as u32;
        let mut table = vec![0u32; V::W * (n / 4) * l];

        let salt = derive_salt::<V>(seed, &label, counter);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        derive_chain_starts::<V>(seed, &label, counter, &mut starts);

        let mut jobs = [ChainJob::default(); MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: max_pos,
            };
        }
        starts.zeroize();
        chains::run_chains::<V::Hash>(&mut jobs[..l], n, Some((&mut table, l)));

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        let public_key =
            hash_pk_from_tips_and_salt::<V>(&label, counter, &salt[..n], &tips[..l], true);
        let mut owned_salt = [0u8; MAX_N];
        owned_salt[..n].copy_from_slice(&salt[..n]);
        Self {
            label,
            counter,
            public_key,
            salt: owned_salt,
            table,
        }
    }

    /// Computes only the [PublicKey] for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let n = V::N;
        let l = V::L;
        let max_pos = (V::W - 1) as u32;

        let salt = derive_salt::<V>(seed, &label, counter);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let mut starts = [[0u8; MAX_N]; MAX_L];
        derive_chain_starts::<V>(seed, &label, counter, &mut starts);

        let mut jobs = [ChainJob::default(); MAX_L];
        for i in 0..l {
            jobs[i] = ChainJob {
                key,
                val: starts[i],
                start_pos: chain_tweak(i, 0),
                steps: max_pos,
            };
        }
        starts.zeroize();
        chains::run_chains::<V::Hash>(&mut jobs[..l], n, None);

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        hash_pk_from_tips_and_salt::<V>(&label, counter, &salt[..n], &tips[..l], true)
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
        let max_pos = (V::W - 1) as u32;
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
                    steps: max_pos,
                });
            }
        }
        starts.zeroize();
        chains::run_chains::<V::Hash>(&mut jobs, n, None);

        let mut out = Vec::with_capacity(count);
        let mut tips = [[0u8; MAX_N]; MAX_L];
        for (k, chunk) in jobs.chunks_exact(l).enumerate() {
            let counter = start_counter + k as u64;
            let salt = derive_salt::<V>(seed, &label, counter);
            for (i, job) in chunk.iter().enumerate() {
                tips[i] = job.val;
            }
            out.push(hash_pk_from_tips_and_salt::<V>(
                &label,
                counter,
                &salt[..n],
                &tips[..l],
                true,
            ));
        }
        out
    }

    /// Statelessly signs `stretched_digest` for `(seed, label, counter)` by advancing each chain
    /// only to its unranked signing position.
    pub fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        stretched_digest: &[u8; DIGEST_LEN],
    ) -> Signature<V> {
        let n = V::N;
        let l = V::L;
        let salt = derive_salt::<V>(seed, &label, counter);
        let mut positions = [0u16; MAX_L];
        derive_positions::<V>(
            &label,
            counter,
            stretched_digest,
            &salt[..n],
            &mut positions[..l],
        );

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
        chains::run_chains::<V::Hash>(&mut jobs[..l], n, None);

        let mut raw = [0u8; (MAX_L + 1) * MAX_N];
        raw[..n].copy_from_slice(&salt[..n]);
        for i in 0..l {
            raw[(i + 1) * n..(i + 2) * n].copy_from_slice(&jobs[i].val[..n]);
        }
        for job in &mut jobs[..l] {
            job.val.zeroize();
        }
        let sig = Signature::decode(Copying(&raw[..(l + 1) * n]))
            .expect("encoded Sugar-QUASI signature must match variant size");
        raw.zeroize();
        sig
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

    /// Consumes this one-time key and gathers the signature for `stretched_digest` from the
    /// precomputed table with zero chain hashing.
    pub fn sign(self, stretched_digest: &[u8; DIGEST_LEN]) -> Signature<V> {
        let n = V::N;
        let l = V::L;
        let words = n / 4;
        let mut positions = [0u16; MAX_L];
        derive_positions::<V>(
            &self.label,
            self.counter,
            stretched_digest,
            &self.salt[..n],
            &mut positions[..l],
        );

        let mut raw = [0u8; (MAX_L + 1) * MAX_N];
        raw[..n].copy_from_slice(&self.salt[..n]);
        for i in 0..l {
            let pos = usize::from(positions[i]);
            for w in 0..words {
                let word = self.table[(pos * words + w) * l + i];
                let off = (i + 1) * n + w * 4;
                raw[off..off + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        let sig = Signature::decode(Copying(&raw[..(l + 1) * n]))
            .expect("encoded Sugar-QUASI signature must match variant size");
        raw.zeroize();
        sig
    }
}

/// One verification entry for [verify_batch].
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a, V: Variant> {
    /// Signer's per-epoch randomizer label.
    pub label: Label,
    /// One-time key counter.
    pub counter: u64,
    /// Shared stretched 32-byte statement digest.
    pub stretched_digest: &'a [u8; DIGEST_LEN],
    /// Expected one-time public key.
    pub public_key: &'a PublicKey<V>,
    /// Candidate signature.
    pub signature: &'a Signature<V>,
}

/// Recovers the candidate [PublicKey] from a single Salted Sugar-QUASI signature.
pub fn recover_public_key<V: Variant>(
    label: Label,
    counter: u64,
    stretched_digest: &[u8; DIGEST_LEN],
    signature: &Signature<V>,
) -> PublicKey<V> {
    let n = V::N;
    let l = V::L;
    let max_pos = (V::W - 1) as u32;
    let sig_bytes = signature.as_ref();
    let (salt, nodes) = sig_bytes.split_at(n);

    let mut positions = [0u16; MAX_L];
    derive_positions::<V>(&label, counter, stretched_digest, salt, &mut positions[..l]);

    let key = derive_key_tweak::<V::Hasher>(&label, counter);
    let mut jobs = [ChainJob::default(); MAX_L];
    for i in 0..l {
        let pos = u32::from(positions[i]);
        let mut val = [0u8; MAX_N];
        val[..n].copy_from_slice(&nodes[i * n..(i + 1) * n]);
        jobs[i] = ChainJob {
            key,
            val,
            start_pos: chain_tweak(i, pos),
            steps: max_pos - pos,
        };
    }
    chains::run_chains::<V::Hash>(&mut jobs[..l], n, None);

    let mut tips = [[0u8; MAX_N]; MAX_L];
    for i in 0..l {
        tips[i] = jobs[i].val;
    }
    hash_pk_from_tips_and_salt::<V>(&label, counter, salt, &tips[..l], false)
}

fn recover_keys_impl<V: Variant, D: Borrow<[u8; DIGEST_LEN]>>(
    items: &[(Label, u64, D, &Signature<V>)],
) -> Vec<PublicKey<V>> {
    let n = V::N;
    let l = V::L;
    let max_pos = (V::W - 1) as u32;
    let mut jobs = Vec::with_capacity(items.len() * l);
    let mut positions = [0u16; MAX_L];

    for &(label, counter, ref digest, sig) in items {
        let (salt, nodes) = sig.as_ref().split_at(n);
        derive_positions::<V>(&label, counter, digest.borrow(), salt, &mut positions[..l]);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        for i in 0..l {
            let pos = u32::from(positions[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&nodes[i * n..(i + 1) * n]);
            jobs.push(ChainJob {
                key,
                val,
                start_pos: chain_tweak(i, pos),
                steps: max_pos - pos,
            });
        }
    }

    chains::run_chains::<V::Hash>(&mut jobs, n, None);

    let mut out = Vec::with_capacity(items.len());
    let mut tips = [[0u8; MAX_N]; MAX_L];
    for (&(label, counter, _, sig), chunk) in items.iter().zip(jobs.chunks_exact(l)) {
        let salt = &sig.as_ref()[..n];
        for (i, job) in chunk.iter().enumerate() {
            tips[i] = job.val;
        }
        out.push(hash_pk_from_tips_and_salt::<V>(
            &label,
            counter,
            salt,
            &tips[..l],
            false,
        ));
    }
    out
}

/// Recovers candidate public keys for a batch of Salted Sugar-QUASI signatures in one pooled SIMD
/// chain execution.
pub fn recover_public_keys_batch<V: Variant>(
    items: &[(Label, u64, &[u8; DIGEST_LEN], &Signature<V>)],
) -> Vec<PublicKey<V>> {
    recover_keys_impl::<V, _>(items)
}

/// Owned-digest batch recovery used by [crate::consensus].
pub(crate) fn recover_public_keys_batch_digests<V: Variant>(
    items: &[(Label, u64, [u8; DIGEST_LEN], &Signature<V>)],
) -> Vec<PublicKey<V>> {
    recover_keys_impl::<V, _>(items)
}

/// Verifies a batch of Salted Sugar-QUASI signatures in one pooled SIMD chain execution.
pub fn verify_batch<V: Variant>(items: &[BatchItem<'_, V>]) -> Vec<bool> {
    let rec_inputs: Vec<_> = items
        .iter()
        .map(|item| {
            (
                item.label,
                item.counter,
                item.stretched_digest,
                item.signature,
            )
        })
        .collect();
    let recovered = recover_public_keys_batch::<V>(&rec_inputs);
    items
        .iter()
        .zip(recovered)
        .map(|(item, pk)| pk == *item.public_key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LABEL_LEN, TreeLayout};
    use commonware_codec::Encode as _;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;

    #[rstest]
    #[case::b3_s3w1024(PhantomData::<SugarBlake3S3W1024>, 144usize)]
    #[case::b3_s3w2048(PhantomData::<SugarBlake3S3W2048>, 128usize)]
    #[case::b3_s3w512_compact(PhantomData::<SugarBlake3S3W512Compact>, 128usize)]
    #[case::b3_s3w2048_compact(PhantomData::<SugarBlake3S3W2048Compact>, 112usize)]
    #[case::b3_s3w512_k1_compact(PhantomData::<SugarBlake3S3W512UnstretchedCompact>, 144usize)]
    #[case::b3_s3w1024_k1(PhantomData::<SugarBlake3S3W1024Unstretched>, 160usize)]
    #[case::b3_s2w1024(PhantomData::<SugarBlake3S2W1024>, 176usize)]
    #[case::b3_s2w1024_compact(PhantomData::<SugarBlake3S2W1024Compact>, 144usize)]
    #[case::sha256_s3w512_k1_compact(PhantomData::<SugarSha256S3W512UnstretchedCompact>, 144usize)]
    #[case::sha256_s3w1024(PhantomData::<SugarSha256S3W1024>, 144usize)]
    #[case::sha3_s3w512_k1_compact(PhantomData::<SugarSha3S3W512UnstretchedCompact>, 144usize)]
    #[case::sha3_s3w1024(PhantomData::<SugarSha3S3W1024>, 144usize)]
    fn sign_verify_stateless_prepared_and_tamper_rejection<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] expected_sig_size: usize,
    ) {
        assert_eq!(PublicKey::<V>::SIZE, 16);
        assert_eq!(Signature::<V>::SIZE, expected_sig_size);

        let mut rng = TestRng::new(9090);
        let mut seed = [0u8; SEED_LEN];
        let mut label = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);

        let raw_digests = [[0u8; 32], [0xffu8; 32], {
            let mut d = [0u8; 32];
            rng.fill_bytes(&mut d);
            d
        }];
        let stretched: Vec<[u8; 32]> = raw_digests.iter().map(stretch_digest::<V>).collect();
        if V::STRETCH_STEPS == 1 {
            assert_eq!(stretched[0], raw_digests[0]);
        } else {
            assert_ne!(stretched[0], raw_digests[0]);
            assert_ne!(stretched[0], stretched[1]);
        }

        let batch_pks = PreparedKey::<V>::public_keys_batch(&seed, label, 5, stretched.len());
        let mut sigs = Vec::with_capacity(stretched.len());
        for (idx, digest) in stretched.iter().enumerate() {
            let counter = 5 + idx as u64;
            let prepared = PreparedKey::<V>::generate(&seed, label, counter);
            let pk_only = PreparedKey::<V>::public_key_only(&seed, label, counter);
            assert_eq!(prepared.public_key(), &pk_only);
            assert_eq!(prepared.public_key(), &batch_pks[idx]);
            assert_eq!(prepared.label(), label);
            assert_eq!(prepared.counter(), counter);

            let stateless = PreparedKey::<V>::sign_stateless(&seed, label, counter, digest);
            let sig = prepared.sign(digest);
            assert_eq!(sig, stateless);
            assert!(pk_only.verify(label, counter, digest, &sig));
            assert_eq!(sig.recover_public_key(label, counter, digest), pk_only);

            // Roundtrip codec.
            assert_eq!(PublicKey::<V>::decode(pk_only.encode()).unwrap(), pk_only);
            assert_eq!(Signature::<V>::decode(sig.encode()).unwrap(), sig);

            // Tampering with the committed salt byte must fail verification (salt is bound in pk).
            let mut bad_salt = sig.as_ref().to_vec();
            bad_salt[0] ^= 0x01;
            let bad_salt_sig = Signature::<V>::decode(Copying(bad_salt.as_slice())).unwrap();
            assert!(!pk_only.verify(label, counter, digest, &bad_salt_sig));

            // Tampering with any chain node byte must fail verification.
            let mut bad_node = sig.as_ref().to_vec();
            bad_node[V::N] ^= 0x80;
            let bad_node_sig = Signature::<V>::decode(Copying(bad_node.as_slice())).unwrap();
            assert!(!pk_only.verify(label, counter, digest, &bad_node_sig));

            // Verifying against a different digest or counter must fail.
            let mut other_digest = *digest;
            other_digest[0] ^= 0x01;
            assert!(!pk_only.verify(label, counter, &other_digest, &sig));
            assert!(!pk_only.verify(label, counter + 1, digest, &sig));

            sigs.push(sig);
        }

        // Batch verification matches individual checks.
        let mut items: Vec<BatchItem<'_, V>> = (0..stretched.len())
            .map(|idx| BatchItem {
                label,
                counter: 5 + idx as u64,
                stretched_digest: &stretched[idx],
                public_key: &batch_pks[idx],
                signature: &sigs[idx],
            })
            .collect();
        assert_eq!(verify_batch(&items), vec![true; stretched.len()]);

        // Swapping one digest fails only that entry.
        items[1].stretched_digest = &stretched[0];
        assert_eq!(verify_batch(&items), vec![true, false, true]);
    }

    #[test]
    fn stretch_digest_identity_at_k1_and_sensitive_at_k16384() {
        let d1 = [0x42u8; DIGEST_LEN];
        let mut d2 = d1;
        d2[31] ^= 0x01;

        assert_eq!(
            stretch_digest::<SugarBlake3S3W512UnstretchedCompact>(&d1),
            d1
        );
        assert_eq!(
            stretch_digest::<SugarSha256S3W512UnstretchedCompact>(&d1),
            d1
        );
        assert_eq!(stretch_digest::<SugarSha3S3W512UnstretchedCompact>(&d1), d1);

        let b1 = stretch_digest::<SugarBlake3S3W1024>(&d1);
        let b2 = stretch_digest::<SugarBlake3S3W1024>(&d2);
        assert_ne!(b1, d1);
        assert_ne!(b1, b2);
        assert_eq!(b1, stretch_digest::<SugarBlake3S3W1024>(&d1));

        let s1 = stretch_digest::<SugarSha256S3W1024>(&d1);
        assert_ne!(s1, d1);
        assert_ne!(s1, b1);

        let k1 = stretch_digest::<SugarSha3S3W1024>(&d1);
        assert_ne!(k1, d1);
        assert_ne!(k1, b1);
        assert_ne!(k1, s1);
    }

    #[test]
    fn parameters_distinguish_profiles_and_layouts() {
        let a = parameters::<SugarBlake3S3W1024, TreeLayout<64, 0>>();
        let b = parameters::<SugarBlake3S2W1024Compact, TreeLayout<64, 0>>();
        let c = parameters::<SugarBlake3S3W1024, TreeLayout<128, 0>>();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    #[should_panic(expected = "key counter overflow")]
    fn public_keys_batch_panics_on_counter_overflow() {
        let seed = [0x22u8; SEED_LEN];
        let label = [0x33u8; LABEL_LEN];
        let _ = PreparedKey::<SugarBlake3S3W1024>::public_keys_batch(&seed, label, u64::MAX, 2);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PublicKey<SugarBlake3S3W1024>> => 64,
            CodecConformance<Signature<SugarBlake3S3W1024>> => 64,
            CodecConformance<Signature<SugarBlake3S3W512UnstretchedCompact>> => 64,
            CodecConformance<Signature<SugarBlake3S2W1024>> => 64,
        }
    }
}
