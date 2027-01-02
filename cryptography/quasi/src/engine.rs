//! Sealed interface between quorum one-time signature variants and [crate::consensus].
//!
//! Every [QuorumVariant] shares one implementation of epoch trees, slot signers, quorum verifiers
//! and light-client proofs. Each scheme family supplies its own domain separators and soundness
//! check.

use crate::{HashFamily, Label, SEED_LEN, consensus::EpochConfig};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_codec::{Copying, DecodeExt as _, FixedArray};
use commonware_cryptography::{Digest, Hasher, SecretHasher, secret::WipeOnDrop};
use commonware_cryptography_wots_c::{
    chains::{self, Job, MAX_N, Visibility, tweak},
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
use zeroize::{Zeroize, optimization_barrier};

/// Derives the public tweak that separates the chains of one one-time key.
#[inline]
pub(crate) fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(
    domain: &[u8],
    label: &Label,
    counter: u64,
) -> [u8; 32] {
    H::hash(&[domain, label, &counter.to_le_bytes()]).into()
}

/// A place for one node from each of up to `L` chains.
pub(crate) struct NodeBytes<const L: usize>(pub(crate) [[u8; MAX_N]; L]);

impl<const L: usize> NodeBytes<L> {
    pub(crate) const ZERO: Self = Self([[0; MAX_N]; L]);
}

impl<const L: usize> Zeroize for NodeBytes<L> {
    fn zeroize(&mut self) {
        // The compiler stores the zeros as whole vectors, and the barrier makes it keep the store.
        *self = Self::ZERO;
        optimization_barrier(self);
    }
}

/// The working values for the chains of one key.
pub(crate) struct Chains<const L: usize> {
    /// The starting nodes, and then the tips.
    pub(crate) nodes: NodeBytes<L>,
    pub(crate) jobs: [Job; L],
}

impl<const L: usize> Chains<L> {
    pub(crate) const ZERO: Self = Self {
        nodes: NodeBytes::ZERO,
        jobs: [Job::ZERO; L],
    };
}

impl<const L: usize> Zeroize for Chains<L> {
    fn zeroize(&mut self) {
        *self = Self::ZERO;
        optimization_barrier(self);
    }
}

/// Sets `jobs` to the chains of one key at position zero, with nodes of `n` bytes. Each takes the
/// steps that `steps` returns for its index.
///
/// The starting nodes are expanded from `secret` and go through `buffer`. The caller wipes `buffer`
/// and `jobs`.
pub(crate) fn start_chains<H: HashFamily, const L: usize>(
    key: [u8; 32],
    secret: &[&[u8]],
    n: usize,
    steps: impl Fn(usize) -> u32,
    NodeBytes(buffer): &mut NodeBytes<L>,
    jobs: &mut [Job],
) {
    let nodes = &mut buffer.as_flattened_mut()[..jobs.len() * n];
    chains::expand_starts::<H>(secret, nodes);
    for (chain, (job, node)) in jobs.iter_mut().zip(nodes.chunks_exact(n)).enumerate() {
        job.key = key;
        job.val[..n].copy_from_slice(node);
        job.start_pos = tweak(chain, 0);
        job.steps = steps(chain);
    }
}

/// Advances `jobs` with [chains::run]. Every chain of this crate that fills no table goes through
/// here.
#[inline]
pub(crate) fn run_chains<H: HashFamily>(jobs: &mut [Job], n: usize, visibility: Visibility) {
    #[cfg(test)]
    tests::record(visibility);
    chains::run::<H>(jobs, n, visibility);
}

/// Writes the nodes of `jobs`, of `n` bytes each, to `buffer` one after the other and returns them.
#[inline]
pub(crate) fn concat_nodes<'a, const L: usize>(
    jobs: &[Job],
    n: usize,
    NodeBytes(buffer): &'a mut NodeBytes<L>,
) -> &'a [u8] {
    let nodes = &mut buffer.as_flattened_mut()[..jobs.len() * n];
    for (node, job) in nodes.chunks_exact_mut(n).zip(jobs) {
        node.copy_from_slice(&job.val[..n]);
    }
    nodes
}

/// Returns the public key that commits to `parts`. It is the start of their digest.
#[inline]
pub(crate) fn hash_public_key<H: SecretHasher<Digest: Zeroize>, K: Array>(
    parts: &[&[u8]],
    visibility: Visibility,
) -> K {
    #[cfg(test)]
    tests::record(visibility);
    let decode = |digest: &H::Digest| {
        K::decode(Copying(&digest[..K::SIZE])).expect("a digest must be wider than a public key")
    };
    match visibility {
        Visibility::Public => decode(&H::hash(parts)),
        Visibility::Secret => {
            // A short public key does not release the whole digest.
            let mut digest = H::hash_secret(parts);
            decode(&WipeOnDrop::new(&mut digest))
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{QuasiBlake3Q1, SugarBlake3S3W512K1Compact, sugar};
    use std::cell::Cell;

    impl<const L: usize> NodeBytes<L> {
        pub(crate) fn is_zero(&self) -> bool {
            self.0 == [[0; MAX_N]; L]
        }
    }

    impl<const L: usize> Chains<L> {
        pub(crate) fn is_zero(&self) -> bool {
            self.nodes.is_zero()
                && self.jobs.iter().all(|job| {
                    (job.key, job.val, job.start_pos, job.steps) == ([0; 32], [0; MAX_N], 0, 0)
                })
        }
    }

    thread_local! {
        /// The visibility of each run of chains and each hash of tips.
        static OPERATIONS: Cell<Vec<Visibility>> = const { Cell::new(Vec::new()) };
    }

    pub(super) fn record(visibility: Visibility) {
        let mut operations = OPERATIONS.take();
        operations.push(visibility);
        OPERATIONS.set(operations);
    }

    /// Checks that the signer runs its chains and hashes its tips as secret, and that recovery from
    /// a signature runs both as public.
    fn check<V: private::Engine>() {
        let (seed, label, payload) = ([1; SEED_LEN], [2; 16], [3; 32]);
        let (secret, public) = (Visibility::Secret, Visibility::Public);

        // The chains of the batch, and the tips of each key.
        let keys = V::public_keys_batch(&seed, label, 0, 2);
        assert_eq!(OPERATIONS.take(), [secret; 3]);

        // The chains. Their last nodes are the signature.
        let signature = V::sign_stateless(&seed, label, 1, &payload);
        assert_eq!(OPERATIONS.take(), [secret]);

        // The chains and the tips.
        assert_eq!(V::recover_key(label, 1, &payload, &signature), keys[1]);
        assert_eq!(OPERATIONS.take(), [public; 2]);
        let items = [(label, 1, payload, &signature); 2];
        let recovered = V::recover_keys_batch(&items);
        assert_eq!(recovered, [keys[1].clone(), keys[1].clone()]);
        assert_eq!(OPERATIONS.take(), [public; 3]);
    }

    #[test]
    fn only_signers_wipe() {
        check::<QuasiBlake3Q1>();
        check::<SugarBlake3S3W512K1Compact>();

        // One key on its own, and one with a table. A table is always secret.
        let secret = Visibility::Secret;
        let (seed, label) = ([1; SEED_LEN], [2; 16]);
        crate::PreparedKey::<QuasiBlake3Q1>::public_key_only(&seed, label, 0);
        assert_eq!(OPERATIONS.take(), [secret; 2]);
        sugar::PreparedKey::<SugarBlake3S3W512K1Compact>::public_key_only(&seed, label, 0);
        assert_eq!(OPERATIONS.take(), [secret; 2]);
        crate::PreparedKey::<QuasiBlake3Q1>::generate(&seed, label, 0);
        assert_eq!(OPERATIONS.take(), [secret]);
        sugar::PreparedKey::<SugarBlake3S3W512K1Compact>::generate(&seed, label, 0);
        assert_eq!(OPERATIONS.take(), [secret]);
    }
}
