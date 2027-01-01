//! Sealed interface between quorum one-time signature variants and [crate::consensus].
//!
//! Every [QuorumVariant] shares one implementation of epoch trees, slot signers, quorum verifiers
//! and light-client proofs. Each scheme family supplies its own domain separators and soundness
//! check.

use crate::{HashFamily, Label, SEED_LEN, consensus::EpochConfig};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_codec::FixedArray;
use commonware_cryptography::{Digest, Hasher, SecretHasher};
use commonware_cryptography_wots_c::{
    chains::{self, MAX_N},
    merkle::SuperTreeDomains,
};
use commonware_utils::Array;
use core::{
    fmt::Debug,
    hash::Hash,
    num::{NonZeroU32, NonZeroUsize},
};
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Derives the public tweak that separates the chains of one one-time key.
#[inline]
pub(crate) fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(
    domain: &[u8],
    label: &Label,
    counter: u64,
) -> [u8; 32] {
    H::hash(&[domain, label, &counter.to_le_bytes()]).into()
}

/// Derives the secret starting nodes of one key's `l` chains of width `n` into `out`.
pub(crate) fn derive_chain_starts<H: HashFamily, const BUF: usize>(
    domain: &[u8],
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    n: usize,
    l: usize,
    out: &mut [[u8; MAX_N]],
) {
    debug_assert!(l <= out.len());
    debug_assert!(l * n <= BUF);
    let mut buf = Zeroizing::new([0u8; BUF]);
    let nodes = &mut buf[..l * n];
    chains::expand_starts::<H>(&[domain, seed, label, &counter.to_le_bytes()], nodes);
    for (slot, node) in out.iter_mut().zip(nodes.chunks_exact(n)) {
        slot[..n].copy_from_slice(node);
    }
}

/// Implements codec, sequence, formatting, and arbitrary forwarding for a newtype
/// `{ raw: V::$raw }` wrapping a fixed-width `Array`.
macro_rules! impl_array_newtype {
    ($ty:ident, $trait:ident, $raw:ident) => {
        impl<V: $trait> Write for $ty<V> {
            fn write(&self, buf: &mut impl BufMut) {
                self.raw.write(buf);
            }
        }

        impl<V: $trait> Read for $ty<V> {
            type Cfg = ();

            fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                let raw = <V::$raw as ReadExt>::read(buf)?;
                Ok(Self { raw })
            }
        }

        impl<V: $trait> FixedSize for $ty<V> {
            /// Encoded byte width matching `V::$raw`.
            const SIZE: usize = <V::$raw as FixedSize>::SIZE;
        }

        impl<V: $trait> Span for $ty<V> {}

        impl<V: $trait> Array for $ty<V> {}

        impl<V: $trait> AsRef<[u8]> for $ty<V> {
            fn as_ref(&self) -> &[u8] {
                self.raw.as_ref()
            }
        }

        impl<V: $trait> Deref for $ty<V> {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                self.raw.as_ref()
            }
        }

        impl<V: $trait> Debug for $ty<V> {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                write!(f, "{}", Hex(&self.raw))
            }
        }

        impl<V: $trait> Display for $ty<V> {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                write!(f, "{}", Hex(&self.raw))
            }
        }

        #[cfg(feature = "arbitrary")]
        impl<V: $trait> Arbitrary<'_> for $ty<V> {
            fn arbitrary(u: &mut Unstructured<'_>) -> ArbitraryResult<Self> {
                let mut buf = vec![0u8; <V::$raw as FixedSize>::SIZE];
                u.fill_buffer(&mut buf)?;
                Ok(<Self as DecodeExt<()>>::decode(Copying(buf.as_slice()))
                    .expect("a full-length byte buffer must decode"))
            }
        }
    };
}
pub(crate) use impl_array_newtype;

/// Domain-separation strings used by [crate::consensus] for one quorum scheme family.
#[derive(Clone, Copy)]
pub struct Domains {
    pub(crate) node: &'static [u8],
    pub(crate) registration: &'static [u8],
    pub(crate) vote: &'static [u8],
    pub(crate) empty_root: &'static [u8],
    pub(crate) super_tree: SuperTreeDomains,
}

pub(crate) mod private {
    use super::{
        Debug, Domains, EpochConfig, Label, NonZeroU32, NonZeroUsize, QuorumVariant, SEED_LEN, Vec,
    };
    use crate::rs::DIGEST_LEN;

    /// Internal engine bridging a [QuorumVariant] into [crate::consensus].
    pub trait Engine: QuorumVariant {
        /// Per-subject precomputed state shared across every signer in a batch or certificate.
        type PreparedSubject: Send + Sync;

        /// Globally unique domain separators for this scheme family.
        const DOMAINS: Domains;

        /// Estimated chain-step work per vote for parallel batch partitioning.
        const VERIFY_WORK_PER_VOTE: usize;

        /// Minimum votes per parallel batch, so profiles with few chains still fill wide SIMD
        /// lanes.
        const MIN_VERIFY_BATCH: NonZeroUsize;

        /// Fixed-width canonical parameter encoding for this variant.
        type Parameters: AsRef<[u8]> + Copy + Debug + Eq;

        /// Encodes canonical parameter bytes for `(Self, E)` in little-endian order.
        fn parameters<E: EpochConfig>() -> Self::Parameters;

        /// Computes `count` consecutive one-time public keys starting at `start_counter`.
        fn public_keys_batch(
            seed: &[u8; SEED_LEN],
            label: Label,
            start_counter: u64,
            count: usize,
        ) -> Vec<Self::PublicKey>;

        /// Computes one signer's 32-byte payload without preparing the whole committee.
        fn single_vote_payload(
            digest: &[u8; DIGEST_LEN],
            participants: NonZeroU32,
            participant: u32,
        ) -> [u8; DIGEST_LEN];

        /// Prepares shared per-subject state once for a batch or certificate.
        fn prepare_subject(
            digest: &[u8; DIGEST_LEN],
            participants: NonZeroU32,
        ) -> Self::PreparedSubject;

        /// Extracts one participant's 32-byte payload from prepared subject state.
        fn vote_payload(subject: &Self::PreparedSubject, participant: u32) -> [u8; DIGEST_LEN];

        /// Statelessly signs one vote payload for `(seed, label, counter)`.
        fn sign_stateless(
            seed: &[u8; SEED_LEN],
            label: Label,
            counter: u64,
            payload: &[u8; DIGEST_LEN],
        ) -> Self::Signature;

        /// Recovers one candidate public key from a single vote payload and signature.
        fn recover_key(
            label: Label,
            counter: u64,
            payload: &[u8; DIGEST_LEN],
            sig: &Self::Signature,
        ) -> Self::PublicKey;

        /// Recovers candidate public keys for a batch of votes in input order.
        fn recover_keys_batch(
            items: &[(Label, u64, [u8; DIGEST_LEN], &Self::Signature)],
        ) -> Vec<Self::PublicKey>;
    }

    /// Seals [QuorumVariant] and names the engine that implements it.
    pub trait Sealed {
        /// Concrete consensus engine for this variant.
        type Engine: Engine<
                Digest = <Self as QuorumVariant>::Digest,
                Hasher = <Self as QuorumVariant>::Hasher,
                PublicKey = <Self as QuorumVariant>::PublicKey,
                Signature = <Self as QuorumVariant>::Signature,
            >
        where
            Self: QuorumVariant;
    }
}

/// Sealed trait implemented by quorum one-time signature variants for use in [crate::consensus].
pub trait QuorumVariant:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::Sealed
{
    /// Hash family powering this variant ([crate::Blake3], [crate::Sha256] or [crate::Sha3]).
    type Hash: HashFamily<Hasher = Self::Hasher>;

    /// Full 32-byte digest for statements, tweaks and Merkle upper trees.
    type Digest: Digest + FixedArray<32> + Zeroize;

    /// Hasher selected by the [HashFamily].
    type Hasher: SecretHasher<Digest = Self::Digest>;

    /// One-time public key stored at epoch tree leaves and subtree roots (`N` bytes).
    type PublicKey: Array;

    /// One-time signature carried inside [crate::consensus::VoteSignature].
    type Signature: Array;

    /// Returns whether a committee of size `participants` over `slots` epoch slots satisfies
    /// this variant's `N3f1` soundness condition.
    fn supports_committee(participants: NonZeroU32, slots: NonZeroUsize) -> bool;
}
