//! Keys, signatures and batch operations for Salted Sugar-QUASI.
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
//! Signing takes the shared 32-byte statement digest `D` (stretched when `K > 1`) and hashes
//! `(label, counter, D, s_N)` to a `WORD_BITS`-bit integer rank. It unranks that integer
//! bijectively into `L` chain positions whose remaining verification steps sum to `VERIFY_STEPS`. A
//! signature is `s_N || node_0 || ... || node_{L-1}` and carries no grinding counter.

use super::{
    soundness,
    stretch::StretchFamily,
    unrank::{self, count_max_sum, count_sum},
};
use crate::{
    Blake3, Label, QuorumVariant, SEED_LEN, Sha3, Sha256,
    consensus::EpochConfig,
    engine::{self, Chains, Domains, NodeBytes, impl_array_newtype, private as engine_private},
    rs::DIGEST_LEN,
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{Hasher, Secret, SecretHasher, secret::WipeOnDrop};
use commonware_cryptography_wots_c::{
    chains::{self, Job, MAX_N, Nodes, Visibility, tweak},
    merkle::SuperTreeDomains,
};
use commonware_formatting::Hex;
use commonware_utils::{Array, Span, Widen, sequence::FixedBytes};
use core::{
    borrow::Borrow,
    fmt::{self, Debug, Display, Formatter},
    hash::Hash,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroUsize},
    ops::Deref,
};
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
const CONSENSUS_DOMAINS: Domains = Domains {
    node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_NODE",
    registration: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_REGISTRATION",
    vote: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_VOTE",
    empty_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_EMPTY_ROOT",
    super_tree: SuperTreeDomains {
        signer_meta: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_SIGNER_META",
        chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_CHUNK_LEAF",
        empty_chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_EMPTY_CHUNK_LEAF",
        chunk_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_CHUNK_NODE",
        super_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_SUPER_NODE",
        super_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_CONSENSUS_SUPER_ROOT",
    },
};

/// Salted Sugar-QUASI chain, word-width, stretching and overlap parameters.
///
/// Sealed to [S3W1024], [S3W2048], [S3W512Compact], [S3W2048Compact],
/// [S3W512K1Compact], [S3W1024K1], [S2W1024] and [S2W1024Compact].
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

    /// Multi-view split security margin in bits at `2^64` quantum queries (`40` or `64`).
    const SPLIT_MARGIN_BITS: u32;

    /// Encoded public key (`N` bytes).
    type RawPublicKey: Array;

    /// Encoded signature (`salt[N] || node_0[N] || ... || node_{L-1}[N]`, `(L + 1) * N` bytes).
    type RawSignature: Array;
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

    /// Multi-view split security margin in bits at `2^64` quantum queries.
    const SPLIT_MARGIN_BITS: u32 = Self::Params::SPLIT_MARGIN_BITS;

    /// Raw public-key array type (`N` bytes).
    type RawPublicKey: Array;

    /// Raw signature array type (`(L + 1) * N` bytes).
    type RawSignature: Array;
}

mod private {
    pub trait SealedParams {}
    pub trait SealedVariant {}
}

/// Declares a Salted Sugar-QUASI [Parameters] profile marker type.
macro_rules! define_profile {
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

        // Check at compile time that the space covers every WORD_BITS-bit rank and that unranking
        // cannot overflow.
        const _: () = {
            assert!($l >= 1 && $l <= MAX_L);
            assert!($w >= 2 && $w - 1 <= u16::MAX as usize);
            assert!($sig_bytes == ($l + 1) * 16);
            assert!($word_bits >= 1 && $word_bits < 128);
            assert!($stretch_steps >= 1);
            assert!($min_overlap >= 2);
            let Some(cap) = count_sum($l, $w, $verify_steps) else {
                panic!("constant-sum capacity must fit in u128");
            };
            assert!(cap >= (1u128 << $word_bits));
            assert!(
                count_max_sum($l - 1, $w, $verify_steps as i64).is_some(),
                "unranking cumulative counts must fit in u128"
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
            type RawPublicKey = FixedBytes<16>;
            type RawSignature = FixedBytes<$sig_bytes>;
        }
    };
}

define_profile!(
    "Recommended g >= 3 profile with 8 chains of W = 1024, 63-bit words, K = 16,384 stretching and \
    a 2^-64 split margin. Signatures are 144 bytes and take 1,731 verify steps. Sound for \
    n = 3f + 3 up to at least 258 at 32,768 views.",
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
define_profile!(
    "Long-chain g >= 3 profile with 7 chains of W = 2048, 63-bit words, K = 16,384 stretching and \
    a 2^-64 split margin. Signatures are 128 bytes and take 4,478 verify steps. Sound for \
    n = 3f + 3 up to at least 258 at 32,768 views.",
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
define_profile!(
    "Short-chain g >= 3 profile with 7 chains of W = 512, 53-bit words, K = 16,384 stretching and \
    a 2^-40 split margin. Signatures are 128 bytes and take 1,704 verify steps. Sound for \
    n = 3f + 3 up to at least 258 at 32,768 views.",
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
define_profile!(
    "Smallest-signature g >= 3 profile with 6 chains of W = 2048, 53-bit words, K = 16,384 \
    stretching and a 2^-40 split margin. Signatures are 112 bytes and take 4,253 verify steps. \
    Sound for n = 3f + 3 up to at least 258 at 32,768 views.",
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
define_profile!(
    "Unstretched g >= 3 profile with 8 chains of W = 512, 60-bit words and a 2^-40 split margin. \
    Signatures are 144 bytes and take 1,344 verify steps. Sound for n = 3f + 3 up to at least 258 \
    at 32,768 views.",
    S3W512K1Compact,
    8,
    512,
    1344,
    60,
    1,
    3,
    40,
    144
);
define_profile!(
    "Unstretched g >= 3 profile with 9 chains of W = 1024, 72-bit words and a 2^-64 split margin. \
    Signatures are 160 bytes and take 1,929 verify steps. Sound for n = 3f + 3 up to at least 258 \
    at 32,768 views.",
    S3W1024K1,
    9,
    1024,
    1929,
    72,
    1,
    3,
    64,
    160
);
define_profile!(
    "Unstretched g >= 2 profile with 10 chains of W = 1024, 86-bit words and a 2^-64 split margin. \
    Signatures are 176 bytes and take 3,259 verify steps. Sound for n = 3f + 2 <= 191 or \
    n = 3f + 3 up to at least 258 at 32,768 views.",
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
define_profile!(
    "Stretched g >= 2 profile with 8 chains of W = 1024, 63-bit words, K = 16,384 stretching and a \
    2^-40 split margin. Signatures are 144 bytes and take 1,731 verify steps. Sound for \
    n = 3f + 2 <= 134 or n = 3f + 3 up to at least 258 at 32,768 views.",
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

/// Encodes Salted Sugar-QUASI parameters and epoch tree dimensions in little-endian order.
const fn encode_parameters<V: Variant, E: EpochConfig>() -> [u8; 21] {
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

/// Pairs a [StretchFamily] `H` with a Salted Sugar-QUASI [Parameters] profile `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sugar<H: StretchFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: StretchFamily, P: Parameters> private::SealedVariant for Sugar<H, P> {}

impl<H: StretchFamily, P: Parameters> engine_private::Sealed for Sugar<H, P> {
    type Engine = Self;
}

impl<H: StretchFamily, P: Parameters> QuorumVariant for Sugar<H, P> {
    type Hash = H;
    type Digest = <H::Hasher as Hasher>::Digest;
    type Hasher = H::Hasher;
    type PublicKey = PublicKey<Self>;
    type Signature = Signature<Self>;

    #[inline(always)]
    fn supports_committee(participants: NonZeroU32, slots: NonZeroUsize) -> bool {
        soundness::is_sound(
            participants,
            slots,
            const { NonZeroU32::new(P::WORD_BITS).expect("WORD_BITS must be non-zero") },
            const { NonZeroU32::new(P::STRETCH_STEPS).expect("STRETCH_STEPS must be non-zero") },
            P::MIN_OVERLAP,
            P::SPLIT_MARGIN_BITS,
        )
    }
}

impl<H: StretchFamily, P: Parameters> Variant for Sugar<H, P> {
    type Params = P;
    type RawPublicKey = P::RawPublicKey;
    type RawSignature = P::RawSignature;
}

impl<H: StretchFamily, P: Parameters> engine_private::Engine for Sugar<H, P> {
    type PreparedSubject = [u8; DIGEST_LEN];

    const DOMAINS: Domains = CONSENSUS_DOMAINS;
    const VERIFY_WORK_PER_VOTE: usize = P::VERIFY_STEPS as usize;
    const MIN_VERIFY_BATCH: NonZeroUsize = NonZeroUsize::new(16usize.div_ceil(P::L)).unwrap();

    type Parameters = [u8; 21];

    #[inline]
    fn parameters<E: EpochConfig>() -> [u8; 21] {
        const { encode_parameters::<Self, E>() }
    }

    #[inline]
    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::PublicKey> {
        PreparedKey::<Self>::public_keys_batch(seed, label, start_counter, count)
    }

    #[inline]
    fn single_vote_payload(
        digest: &[u8; DIGEST_LEN],
        _participants: NonZeroU32,
        _participant: u32,
    ) -> [u8; DIGEST_LEN] {
        stretch::<Self>(digest)
    }

    #[inline]
    fn prepare_subject(
        digest: &[u8; DIGEST_LEN],
        _participants: NonZeroU32,
    ) -> Self::PreparedSubject {
        stretch::<Self>(digest)
    }

    #[inline]
    fn vote_payload(subject: &Self::PreparedSubject, _participant: u32) -> [u8; DIGEST_LEN] {
        *subject
    }

    #[inline]
    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
    ) -> Self::Signature {
        PreparedKey::<Self>::sign_stateless(seed, label, counter, payload)
    }

    #[inline]
    fn recover_key(
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
        sig: &Self::Signature,
    ) -> Self::PublicKey {
        recover_public_key::<Self>(label, counter, payload, sig)
    }

    #[inline]
    fn recover_keys_batch(
        items: &[(Label, u64, [u8; DIGEST_LEN], &Self::Signature)],
    ) -> Vec<Self::PublicKey> {
        recover_keys_impl::<Self, _>(items)
    }
}

/// BLAKE3 with `S3W1024` (144 B sig, 2^-64 split, g >= 3, K = 16,384).
pub type SugarBlake3S3W1024 = Sugar<Blake3, S3W1024>;

/// BLAKE3 with `S3W2048` (128 B sig, 2^-64 split, g >= 3, K = 16,384).
pub type SugarBlake3S3W2048 = Sugar<Blake3, S3W2048>;

/// BLAKE3 with `S3W512Compact` (128 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarBlake3S3W512Compact = Sugar<Blake3, S3W512Compact>;

/// BLAKE3 with `S3W2048Compact` (112 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarBlake3S3W2048Compact = Sugar<Blake3, S3W2048Compact>;

/// BLAKE3 with `S3W512K1Compact` (144 B sig, 2^-40 split, g >= 3, K = 1).
pub type SugarBlake3S3W512K1Compact = Sugar<Blake3, S3W512K1Compact>;

/// BLAKE3 with `S3W1024K1` (160 B sig, 2^-64 split, g >= 3, K = 1).
pub type SugarBlake3S3W1024K1 = Sugar<Blake3, S3W1024K1>;

/// BLAKE3 with `S2W1024` (176 B sig, 2^-64 split, g >= 2, K = 1).
pub type SugarBlake3S2W1024 = Sugar<Blake3, S2W1024>;

/// BLAKE3 with `S2W1024Compact` (144 B sig, 2^-40 split, g >= 2, K = 16,384).
pub type SugarBlake3S2W1024Compact = Sugar<Blake3, S2W1024Compact>;

/// SHA-256 with `S3W1024` (144 B sig, 2^-64 split, g >= 3, K = 16,384).
pub type SugarSha256S3W1024 = Sugar<Sha256, S3W1024>;

/// SHA-256 with `S3W2048` (128 B sig, 2^-64 split, g >= 3, K = 16,384).
pub type SugarSha256S3W2048 = Sugar<Sha256, S3W2048>;

/// SHA-256 with `S3W512Compact` (128 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha256S3W512Compact = Sugar<Sha256, S3W512Compact>;

/// SHA-256 with `S3W2048Compact` (112 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha256S3W2048Compact = Sugar<Sha256, S3W2048Compact>;

/// SHA-256 with `S3W512K1Compact` (144 B sig, 2^-40 split, g >= 3, K = 1).
pub type SugarSha256S3W512K1Compact = Sugar<Sha256, S3W512K1Compact>;

/// SHA-256 with `S3W1024K1` (160 B sig, 2^-64 split, g >= 3, K = 1).
pub type SugarSha256S3W1024K1 = Sugar<Sha256, S3W1024K1>;

/// SHA-256 with `S2W1024` (176 B sig, 2^-64 split, g >= 2, K = 1).
pub type SugarSha256S2W1024 = Sugar<Sha256, S2W1024>;

/// SHA-256 with `S2W1024Compact` (144 B sig, 2^-40 split, g >= 2, K = 16,384).
pub type SugarSha256S2W1024Compact = Sugar<Sha256, S2W1024Compact>;

/// SHA3-256 with `S3W1024` (144 B sig, 2^-64 split, g >= 3, K = 16,384).
pub type SugarSha3S3W1024 = Sugar<Sha3, S3W1024>;

/// SHA3-256 with `S3W2048` (128 B sig, 2^-64 split, g >= 3, K = 16,384).
pub type SugarSha3S3W2048 = Sugar<Sha3, S3W2048>;

/// SHA3-256 with `S3W512Compact` (128 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha3S3W512Compact = Sugar<Sha3, S3W512Compact>;

/// SHA3-256 with `S3W2048Compact` (112 B sig, 2^-40 split, g >= 3, K = 16,384).
pub type SugarSha3S3W2048Compact = Sugar<Sha3, S3W2048Compact>;

/// SHA3-256 with `S3W512K1Compact` (144 B sig, 2^-40 split, g >= 3, K = 1).
pub type SugarSha3S3W512K1Compact = Sugar<Sha3, S3W512K1Compact>;

/// SHA3-256 with `S3W1024K1` (160 B sig, 2^-64 split, g >= 3, K = 1).
pub type SugarSha3S3W1024K1 = Sugar<Sha3, S3W1024K1>;

/// SHA3-256 with `S2W1024` (176 B sig, 2^-64 split, g >= 2, K = 1).
pub type SugarSha3S2W1024 = Sugar<Sha3, S2W1024>;

/// SHA3-256 with `S2W1024Compact` (144 B sig, 2^-40 split, g >= 2, K = 16,384).
pub type SugarSha3S2W1024Compact = Sugar<Sha3, S2W1024Compact>;

/// Stretches `digest` with `V::STRETCH_STEPS` sequential hash steps.
///
/// Returns `digest` unchanged when `V::STRETCH_STEPS == 1`.
#[inline]
pub fn stretch<V: Variant>(digest: &[u8; DIGEST_LEN]) -> [u8; DIGEST_LEN] {
    V::Hash::stretch(digest, V::STRETCH_STEPS)
}

/// Derives the per-key tweak for Salted Sugar-QUASI chains.
#[inline]
fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(label: &Label, counter: u64) -> [u8; 32] {
    engine::derive_key_tweak::<H>(DOMAIN_CHAIN_KEY, label, counter)
}

/// The salt of one key, in the first `V::N` bytes.
type Salt = NodeBytes<1>;

/// Writes the salt of one key to `salt`, which the caller guards.
#[inline]
fn derive_salt<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    NodeBytes([salt]): &mut Salt,
) {
    let mut digest = V::Hasher::hash_secret(&[DOMAIN_SALT, seed, label, &counter.to_le_bytes()]);
    let digest = WipeOnDrop::new(&mut digest);
    salt[..V::N].copy_from_slice(&digest[..V::N]);
}

/// Sets `jobs` to the chains of one Salted Sugar-QUASI key at position zero. Each takes the steps
/// that `steps` returns for its index.
///
/// The starting nodes go through `buffer`. The caller wipes both.
#[inline]
fn start_chains<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    steps: impl Fn(usize) -> u32,
    buffer: &mut NodeBytes<MAX_L>,
    jobs: &mut [Job],
) {
    engine::start_chains::<V::Hash, MAX_L>(
        derive_key_tweak::<V::Hasher>(label, counter),
        &[DOMAIN_CHAIN_START, seed, label, &counter.to_le_bytes()],
        V::N,
        steps,
        buffer,
        &mut jobs[..V::L],
    );
}

/// Returns the number of steps from the start of a chain to its tip.
const fn all_steps<V: Variant>(_: usize) -> u32 {
    (V::W - 1) as u32
}

/// Returns the public key that commits to the salt and to the nodes of `jobs`, which must be the
/// tips of all chains.
///
/// The tips go through `buffer`, which the caller wipes if they are secret.
#[inline]
fn hash_pk_from_tips_and_salt<V: Variant>(
    label: &Label,
    counter: u64,
    salt: &[u8],
    jobs: &[Job],
    buffer: &mut NodeBytes<MAX_L>,
    visibility: Visibility,
) -> PublicKey<V> {
    let tips = engine::concat_nodes(&jobs[..V::L], V::N, buffer);
    engine::hash_public_key::<V::Hasher, _>(
        &[
            DOMAIN_PK,
            label,
            &counter.to_le_bytes(),
            &salt[..V::N],
            tips,
        ],
        visibility,
    )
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

    // Keep the low WORD_BITS bits so the rank is uniform over a power of two within the space.
    let raw = u128::from_le_bytes(
        word.as_ref()[..16]
            .try_into()
            .expect("the rank prefix must be 16 bytes"),
    );
    let mask = (1u128 << V::WORD_BITS) - 1;
    let rank = raw & mask;
    unrank::positions(
        rank,
        const { NonZeroUsize::new(V::L).expect("a Sugar profile must have at least one chain") },
        V::W,
        V::VERIFY_STEPS,
        out,
    );
}

/// One-time Salted Sugar-QUASI public key (`N`-byte commitment to the secret salt and `L` tips).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::RawPublicKey,
}

impl<V: Variant> PublicKey<V> {
    /// Verifies a Salted Sugar-QUASI signature over `stretched_digest` for `(label, counter)`.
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

impl_array_newtype!(PublicKey, Variant, RawPublicKey);

/// One-time Salted Sugar-QUASI signature (`salt[N] || node_0[N] || ... || node_{L-1}[N]`).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::RawSignature,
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

impl_array_newtype!(Signature, Variant, RawSignature);

/// A one-time Salted Sugar-QUASI key with all chain positions precomputed.
///
/// Signing copies nodes from the table without chain hashing and consumes the key. The salt and
/// table are wiped on drop.
pub struct PreparedKey<V: Variant> {
    /// Public per-epoch randomizer label bound to this key.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    label: Label,

    /// One-time key counter bound to this key.
    counter: u64,

    /// Public key derived from the salt and chain tips.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    public_key: PublicKey<V>,

    /// Salt revealed by signing.
    salt: Secret<Salt>,

    /// Row-major precomputed words: `table[(pos * (V::N / 4) + word) * V::L + chain]`.
    table: Nodes<u32>,
}

impl<V: Variant> Zeroize for PreparedKey<V> {
    fn zeroize(&mut self) {
        self.salt.expose_mut(Zeroize::zeroize);

        // The old table wipes itself.
        self.table = Nodes::default();
    }
}

impl<V: Variant> ZeroizeOnDrop for PreparedKey<V> {}

impl<V: Variant> PreparedKey<V> {
    /// Derives the secret salt and walks every chain to its tip, optionally recording all
    /// intermediate nodes in `table`.
    ///
    /// Wipes `chains` on return and unwind. The caller guards `salt`.
    fn walk_chains(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        table: Option<&mut [u32]>,
        salt: &mut Salt,
        chains: &mut Chains<MAX_L>,
    ) -> PublicKey<V> {
        let mut chains = WipeOnDrop::new(chains);
        let Chains { nodes, jobs } = &mut *chains;
        derive_salt::<V>(seed, &label, counter, salt);

        // Walk every chain from its secret start to its tip.
        start_chains::<V>(seed, &label, counter, all_steps::<V>, nodes, jobs);
        let active = &mut jobs[..V::L];
        match table {
            Some(table) => chains::fill_table::<V::Hash>(active, V::N, table, V::L),
            None => engine::run_chains::<V::Hash>(active, V::N, Visibility::Secret),
        }

        // Commit the salt and finished chain tips to the one-time public key.
        let NodeBytes([salt]) = salt;
        let visibility = Visibility::Secret;
        hash_pk_from_tips_and_salt::<V>(&label, counter, salt, jobs, nodes, visibility)
    }

    /// Generates a precomputed key table, secret salt and [PublicKey] for
    /// `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        let mut table = Nodes::zero(V::W * (V::N / 4) * V::L);
        let mut salt = Secret::new(Salt::ZERO);
        let mut chains = Chains::ZERO;
        let public_key = salt.expose_mut(|salt| {
            Self::walk_chains(seed, label, counter, Some(&mut table), salt, &mut chains)
        });
        Self {
            label,
            counter,
            public_key,
            salt,
            table,
        }
    }

    /// Computes only the [PublicKey] for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let (mut salt, mut chains) = (Salt::ZERO, Chains::ZERO);
        Self::public_key_with(seed, label, counter, &mut salt, &mut chains)
    }

    /// Works like [Self::public_key_only] and wipes `salt` and `chains` on return and unwind.
    fn public_key_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        salt: &mut Salt,
        chains: &mut Chains<MAX_L>,
    ) -> PublicKey<V> {
        let mut salt = WipeOnDrop::new(salt);
        Self::walk_chains(seed, label, counter, None, &mut salt, chains)
    }

    /// Computes `count` consecutive public keys starting at `start_counter` in one batch.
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
        let (mut salt, mut nodes) = (Salt::ZERO, NodeBytes::ZERO);
        Self::public_keys_with(seed, label, start_counter, count, &mut salt, &mut nodes)
    }

    /// Works like [Self::public_keys_batch] and wipes `salt` and `nodes` on return and unwind.
    fn public_keys_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
        salt: &mut Salt,
        nodes: &mut NodeBytes<MAX_L>,
    ) -> Vec<PublicKey<V>> {
        if count == 0 {
            return Vec::new();
        }
        start_counter
            .checked_add(Widen::widen(count - 1))
            .expect("the last key counter must fit in u64");
        let total_jobs = count
            .checked_mul(V::L)
            .expect("the batch chain count must fit in usize");
        let mut salt = WipeOnDrop::new(salt);
        let mut nodes = WipeOnDrop::new(nodes);
        let mut jobs = Nodes::zero(total_jobs);

        // Queue every chain of every key so all of them share one SIMD batch.
        for (k, jobs) in jobs.chunks_exact_mut(V::L).enumerate() {
            let offset: u64 = Widen::widen(k);
            let counter = start_counter + offset;
            start_chains::<V>(seed, &label, counter, all_steps::<V>, &mut nodes, jobs);
        }
        engine::run_chains::<V::Hash>(&mut jobs, V::N, Visibility::Secret);

        // Commit each key to its salt and its own run of chain tips.
        let mut out = Vec::with_capacity(count);
        for (k, jobs) in jobs.chunks_exact(V::L).enumerate() {
            let offset: u64 = Widen::widen(k);
            let counter = start_counter + offset;
            derive_salt::<V>(seed, &label, counter, &mut salt);
            out.push(hash_pk_from_tips_and_salt::<V>(
                &label,
                counter,
                &salt.0[0],
                jobs,
                &mut nodes,
                Visibility::Secret,
            ));
        }
        out
    }

    /// Signs `stretched_digest` directly from `(seed, label, counter)`.
    ///
    /// Use each `(seed, label, counter)` for only one digest.
    pub fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        stretched_digest: &[u8; DIGEST_LEN],
    ) -> Signature<V> {
        let (mut salt, mut chains) = (Salt::ZERO, Chains::ZERO);
        Self::sign_stateless_with(
            seed,
            label,
            counter,
            stretched_digest,
            &mut salt,
            &mut chains,
        )
    }

    /// Works like [Self::sign_stateless] and wipes `salt` and `chains` on return and unwind.
    fn sign_stateless_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        stretched_digest: &[u8; DIGEST_LEN],
        salt: &mut Salt,
        chains: &mut Chains<MAX_L>,
    ) -> Signature<V> {
        let mut salt = WipeOnDrop::new(salt);
        let mut chains = WipeOnDrop::new(chains);
        let Chains { nodes, jobs } = &mut *chains;
        let n = V::N;

        // The signature carries the salt, so the positions that it selects are public.
        derive_salt::<V>(seed, &label, counter, &mut salt);
        let NodeBytes([salt]) = &*salt;
        let mut positions = [0u16; MAX_L];
        let out = &mut positions[..V::L];
        derive_positions::<V>(&label, counter, stretched_digest, salt, out);

        // Walk each chain from its secret start to its signing position.
        let steps = |chain: usize| u32::from(positions[chain]);
        start_chains::<V>(seed, &label, counter, steps, nodes, jobs);
        let active = &mut jobs[..V::L];
        engine::run_chains::<V::Hash>(active, n, Visibility::Secret);

        // Encode the salt and the revealed nodes.
        let mut raw = [0u8; (MAX_L + 1) * MAX_N];
        let raw = &mut raw[..V::RawSignature::SIZE];
        raw[..n].copy_from_slice(&salt[..n]);
        for (node, job) in raw[n..].chunks_exact_mut(n).zip(active) {
            node.copy_from_slice(&job.val[..n]);
        }
        Signature::decode(Copying(raw))
            .expect("encoded Sugar-QUASI signature must match variant size")
    }

    /// Returns the public key committed to by this prepared key.
    pub fn public_key(&self) -> PublicKey<V> {
        self.public_key.clone()
    }

    /// Returns the per-epoch label.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the key counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Consumes this one-time key and signs `stretched_digest` from the precomputed table.
    pub fn sign(self, stretched_digest: &[u8; DIGEST_LEN]) -> Signature<V> {
        // Map the stretched digest and committed salt to one signing position per chain.
        let n = V::N;
        let l = V::L;
        let words = n / 4;
        let mut raw = [0u8; (MAX_L + 1) * MAX_N];
        self.salt
            .expose(|NodeBytes([salt])| raw[..n].copy_from_slice(&salt[..n]));
        let mut positions = [0u16; MAX_L];
        derive_positions::<V>(
            &self.label,
            self.counter,
            stretched_digest,
            &raw[..n],
            &mut positions[..l],
        );

        // Copy each chain's node at its signing position out of the table.
        for i in 0..l {
            let pos = usize::from(positions[i]);
            for w in 0..words {
                let word = self.table[(pos * words + w) * l + i];
                let off = (i + 1) * n + w * 4;
                raw[off..off + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        Signature::decode(Copying(&raw[..(l + 1) * n]))
            .expect("encoded Sugar-QUASI signature must match variant size")
    }
}

/// One verification entry for [verify_batch].
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a, V: Variant> {
    /// Expected one-time public key.
    pub public_key: &'a PublicKey<V>,
    /// Signer's per-epoch randomizer label.
    pub label: Label,
    /// One-time key counter.
    pub counter: u64,
    /// Shared stretched 32-byte statement digest.
    pub stretched_digest: &'a [u8; DIGEST_LEN],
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
    // Split the revealed salt and chain nodes, then map the digest to chain positions.
    let n = V::N;
    let l = V::L;
    let max_pos = (V::W - 1) as u32;
    let sig_bytes = signature.as_ref();
    let (salt, revealed) = sig_bytes.split_at(n);
    let mut positions = [0u16; MAX_L];
    derive_positions::<V>(&label, counter, stretched_digest, salt, &mut positions[..l]);

    // Finish each chain from its revealed node to its tip.
    let key = derive_key_tweak::<V::Hasher>(&label, counter);
    let mut jobs = [Job::default(); MAX_L];
    for i in 0..l {
        let pos = u32::from(positions[i]);
        let mut val = [0u8; MAX_N];
        val[..n].copy_from_slice(&revealed[i * n..(i + 1) * n]);
        jobs[i] = Job {
            key,
            val,
            start_pos: tweak(i, pos),
            steps: max_pos - pos,
        };
    }
    engine::run_chains::<V::Hash>(&mut jobs[..l], n, Visibility::Public);

    // Commit the salt and recovered chain tips to a candidate public key.
    let mut nodes = NodeBytes::ZERO;
    let visibility = Visibility::Public;
    hash_pk_from_tips_and_salt::<V>(&label, counter, salt, &jobs, &mut nodes, visibility)
}

/// Recovers one candidate key per item in input order.
fn recover_keys_impl<V: Variant, D: Borrow<[u8; DIGEST_LEN]>>(
    items: &[(Label, u64, D, &Signature<V>)],
) -> Vec<PublicKey<V>> {
    let n = V::N;
    let l = V::L;
    let max_pos = (V::W - 1) as u32;
    let mut jobs = Vec::with_capacity(items.len() * l);
    let mut positions = [0u16; MAX_L];

    // Queue the unfinished part of every chain so all signatures share one SIMD batch.
    for &(label, counter, ref digest, sig) in items {
        let (salt, nodes) = sig.as_ref().split_at(n);
        derive_positions::<V>(&label, counter, digest.borrow(), salt, &mut positions[..l]);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        for i in 0..l {
            let pos = u32::from(positions[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&nodes[i * n..(i + 1) * n]);
            jobs.push(Job {
                key,
                val,
                start_pos: tweak(i, pos),
                steps: max_pos - pos,
            });
        }
    }

    engine::run_chains::<V::Hash>(&mut jobs, n, Visibility::Public);

    // Commit each signature's salt and run of recovered tips to a candidate key.
    let mut out = Vec::with_capacity(items.len());
    let mut nodes = NodeBytes::ZERO;
    for (&(label, counter, _, sig), jobs) in items.iter().zip(jobs.chunks_exact(l)) {
        out.push(hash_pk_from_tips_and_salt::<V>(
            &label,
            counter,
            sig.as_ref(),
            jobs,
            &mut nodes,
            Visibility::Public,
        ));
    }
    out
}

/// Recovers candidate public keys for a batch of Salted Sugar-QUASI signatures in input order.
pub fn recover_public_keys_batch<V: Variant>(
    items: &[(Label, u64, &[u8; DIGEST_LEN], &Signature<V>)],
) -> Vec<PublicKey<V>> {
    recover_keys_impl::<V, _>(items)
}

/// Verifies a batch of Salted Sugar-QUASI signatures and returns one verdict per item in input
/// order.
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
    use crate::{LABEL_LEN, TreeLayout, consensus::parameters};
    use commonware_codec::Encode as _;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// Checks that table, stateless and batch paths agree for each variant and that tampering
    /// fails.
    #[rstest]
    // BLAKE3 S3W1024 stretched profile (144-byte signature).
    #[case::b3_s3w1024(PhantomData::<SugarBlake3S3W1024>, 144usize)]
    // BLAKE3 S3W2048 stretched profile (128-byte signature).
    #[case::b3_s3w2048(PhantomData::<SugarBlake3S3W2048>, 128usize)]
    // BLAKE3 S3W512Compact stretched profile (128-byte signature).
    #[case::b3_s3w512_compact(PhantomData::<SugarBlake3S3W512Compact>, 128usize)]
    // BLAKE3 S3W2048Compact stretched profile (112-byte signature).
    #[case::b3_s3w2048_compact(PhantomData::<SugarBlake3S3W2048Compact>, 112usize)]
    // BLAKE3 S3W512K1Compact unstretched profile (144-byte signature).
    #[case::b3_s3w512_k1_compact(PhantomData::<SugarBlake3S3W512K1Compact>, 144usize)]
    // BLAKE3 S3W1024K1 unstretched profile (160-byte signature).
    #[case::b3_s3w1024_k1(PhantomData::<SugarBlake3S3W1024K1>, 160usize)]
    // BLAKE3 S2W1024 g >= 2 unstretched profile (176-byte signature).
    #[case::b3_s2w1024(PhantomData::<SugarBlake3S2W1024>, 176usize)]
    // BLAKE3 S2W1024Compact g >= 2 stretched profile (144-byte signature).
    #[case::b3_s2w1024_compact(PhantomData::<SugarBlake3S2W1024Compact>, 144usize)]
    // SHA-256 S3W512K1Compact unstretched profile (144-byte signature).
    #[case::sha256_s3w512_k1_compact(PhantomData::<SugarSha256S3W512K1Compact>, 144usize)]
    // SHA-256 S3W1024 stretched profile (144-byte signature).
    #[case::sha256_s3w1024(PhantomData::<SugarSha256S3W1024>, 144usize)]
    // SHA3-256 S3W512K1Compact unstretched profile (144-byte signature).
    #[case::sha3_s3w512_k1_compact(PhantomData::<SugarSha3S3W512K1Compact>, 144usize)]
    // SHA3-256 S3W1024 stretched profile (144-byte signature).
    #[case::sha3_s3w1024(PhantomData::<SugarSha3S3W1024>, 144usize)]
    fn sign_verify_equivalence<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] expected_sig_size: usize,
    ) {
        // Check encoded widths and sample deterministic key material.
        assert_eq!(PublicKey::<V>::SIZE, 16);
        assert_eq!(Signature::<V>::SIZE, expected_sig_size);
        let mut rng = TestRng::new(9090);
        let mut seed = [0u8; SEED_LEN];
        let mut label = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);

        // Unstretched variants must keep the digest and stretched variants must change it.
        let raw_digests = [[0u8; 32], [0xffu8; 32], {
            let mut d = [0u8; 32];
            rng.fill_bytes(&mut d);
            d
        }];
        let stretched: Vec<[u8; 32]> = raw_digests.iter().map(stretch::<V>).collect();
        if V::STRETCH_STEPS == 1 {
            assert_eq!(stretched[0], raw_digests[0]);
        } else {
            assert_ne!(stretched[0], raw_digests[0]);
            assert_ne!(stretched[0], stretched[1]);
        }

        // All key generation and signing paths must agree.
        let batch_pks = PreparedKey::<V>::public_keys_batch(&seed, label, 5, stretched.len());
        let mut sigs = Vec::with_capacity(stretched.len());
        for (idx, digest) in stretched.iter().enumerate() {
            let offset: u64 = Widen::widen(idx);
            let counter = 5 + offset;
            let prepared = PreparedKey::<V>::generate(&seed, label, counter);
            let pk_only = PreparedKey::<V>::public_key_only(&seed, label, counter);
            assert_eq!(prepared.public_key(), pk_only);
            assert_eq!(prepared.public_key(), batch_pks[idx]);
            assert_eq!(prepared.label(), label);
            assert_eq!(prepared.counter(), counter);

            let stateless = PreparedKey::<V>::sign_stateless(&seed, label, counter, digest);
            let sig = prepared.sign(digest);
            assert_eq!(sig, stateless);
            assert!(pk_only.verify(label, counter, digest, &sig));
            assert_eq!(sig.recover_public_key(label, counter, digest), pk_only);

            // Keys and signatures must survive a codec roundtrip.
            assert_eq!(PublicKey::<V>::decode(pk_only.encode()).unwrap(), pk_only);
            assert_eq!(Signature::<V>::decode(sig.encode()).unwrap(), sig);

            // The public key commits to the salt, so changing it must fail verification.
            let mut bad_salt = sig.as_ref().to_vec();
            bad_salt[0] ^= 0x01;
            let bad_salt_sig = Signature::<V>::decode(Copying(bad_salt.as_slice())).unwrap();
            assert!(!pk_only.verify(label, counter, digest, &bad_salt_sig));

            // Changing a chain node must fail verification.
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

        // Batch verification must accept every valid item.
        let mut items: Vec<BatchItem<'_, V>> = (0..stretched.len())
            .map(|idx| {
                let offset: u64 = Widen::widen(idx);
                BatchItem {
                    public_key: &batch_pks[idx],
                    label,
                    counter: 5 + offset,
                    stretched_digest: &stretched[idx],
                    signature: &sigs[idx],
                }
            })
            .collect();
        assert_eq!(verify_batch(&items), vec![true; stretched.len()]);

        // A wrong digest must fail only its own item.
        items[1].stretched_digest = &stretched[0];
        assert_eq!(verify_batch(&items), vec![true, false, true]);
    }

    /// Every operation wipes its salt and its chains on return, and its chains on unwind from a
    /// table that is too small. The salt then belongs to the key.
    #[rstest]
    #[case::blake3_stretched(PhantomData::<SugarBlake3S3W512Compact>)]
    #[case::blake3(PhantomData::<SugarBlake3S3W512K1Compact>)]
    #[case::sha256(PhantomData::<SugarSha256S3W512K1Compact>)]
    #[case::sha3(PhantomData::<SugarSha3S3W512K1Compact>)]
    fn operations_wipe_their_salt_and_chains<V: Variant>(#[case] _variant: PhantomData<V>) {
        const SEED: [u8; SEED_LEN] = [0x22; SEED_LEN];
        const LABEL: Label = [0x33; LABEL_LEN];
        const DIGEST: [u8; DIGEST_LEN] = [0x44; DIGEST_LEN];
        type Key<V> = PreparedKey<V>;

        let (mut salt, mut chains) = (Salt::ZERO, Chains::ZERO);
        let public_key = Key::<V>::public_key_with(&SEED, LABEL, 1, &mut salt, &mut chains);
        assert!(salt.is_zero() && chains.is_zero());

        let nodes = &mut chains.nodes;
        let public_keys = Key::<V>::public_keys_with(&SEED, LABEL, 0, 2, &mut salt, nodes);
        assert_eq!(public_keys[1], public_key);
        assert!(salt.is_zero() && chains.is_zero());

        let signature =
            Key::<V>::sign_stateless_with(&SEED, LABEL, 1, &DIGEST, &mut salt, &mut chains);
        assert!(public_key.verify(LABEL, 1, &DIGEST, &signature));
        assert!(salt.is_zero() && chains.is_zero());

        let table = &mut vec![0; V::W * (V::N / 4) * V::L][..];
        let filled = Key::<V>::walk_chains(&SEED, LABEL, 1, Some(table), &mut salt, &mut chains);
        assert_eq!(filled, public_key);
        assert_eq!(salt.0[0][..V::N], signature[..V::N]);
        assert!(chains.is_zero());

        let result = catch_unwind(AssertUnwindSafe(|| {
            Key::<V>::walk_chains(&SEED, LABEL, 1, Some(&mut []), &mut salt, &mut chains)
        }));
        assert!(result.is_err());
        assert!(chains.is_zero());
    }

    #[test]
    fn prepared_key_wipes_its_salt_and_table() {
        let mut key =
            PreparedKey::<SugarBlake3S3W512K1Compact>::generate(&[0x22; 32], [0x33; 16], 0);
        assert!(!key.salt.expose(Salt::is_zero));
        assert!(key.table.iter().any(|&word| word != 0));
        key.zeroize();
        assert!(key.salt.expose(Salt::is_zero));
        assert!(key.table.is_empty());
    }

    /// Checks that one step keeps the digest and that 16,384 steps depend on the digest and hash
    /// family.
    #[test]
    fn stretch_digest_behavior() {
        let d1 = [0x42u8; DIGEST_LEN];
        let mut d2 = d1;
        d2[31] ^= 0x01;

        // K = 1 profiles leave the digest unchanged across every hash family.
        assert_eq!(stretch::<SugarBlake3S3W512K1Compact>(&d1), d1);
        assert_eq!(stretch::<SugarSha256S3W512K1Compact>(&d1), d1);
        assert_eq!(stretch::<SugarSha3S3W512K1Compact>(&d1), d1);

        // Stretched profiles are deterministic, sensitive to input bits, and family-distinct.
        let b1 = stretch::<SugarBlake3S3W1024>(&d1);
        let b2 = stretch::<SugarBlake3S3W1024>(&d2);
        assert_ne!(b1, d1);
        assert_ne!(b1, b2);
        assert_eq!(b1, stretch::<SugarBlake3S3W1024>(&d1));

        let s1 = stretch::<SugarSha256S3W1024>(&d1);
        assert_ne!(s1, d1);
        assert_ne!(s1, b1);

        let k1 = stretch::<SugarSha3S3W1024>(&d1);
        assert_ne!(k1, d1);
        assert_ne!(k1, b1);
        assert_ne!(k1, s1);
    }

    /// Checks that encoded parameters differ between profiles and between tree layouts.
    #[test]
    fn parameters_distinguish_profiles_and_layouts() {
        let a = parameters::<SugarBlake3S3W1024, TreeLayout<64, 0>>();
        let b = parameters::<SugarBlake3S2W1024Compact, TreeLayout<64, 0>>();
        let c = parameters::<SugarBlake3S3W1024, TreeLayout<128, 0>>();
        assert_ne!(a.as_ref(), b.as_ref());
        assert_ne!(a.as_ref(), c.as_ref());
        assert_ne!(b.as_ref(), c.as_ref());
    }

    /// Checks that a batch extending past `u64::MAX` panics.
    #[test]
    #[should_panic(expected = "the last key counter must fit in u64")]
    fn public_keys_batch_panics_on_counter_overflow() {
        let _ = PreparedKey::<SugarBlake3S3W1024>::public_keys_batch(
            &[0x22u8; SEED_LEN],
            [0x33u8; LABEL_LEN],
            u64::MAX,
            2,
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::conformance_tests;

        conformance_tests! {
            CodecConformance<PublicKey<SugarBlake3S3W1024>> => 64,
            CodecConformance<Signature<SugarBlake3S3W1024>> => 64,
            CodecConformance<Signature<SugarBlake3S3W512K1Compact>> => 64,
            CodecConformance<Signature<SugarBlake3S2W1024>> => 64,
        }
    }
}
