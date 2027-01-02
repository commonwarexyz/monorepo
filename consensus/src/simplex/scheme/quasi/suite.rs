//! Suite traits and internal `Notarize` engine bindings for Simplex QUASI.

use super::Error;
use crate::simplex::{
    scheme::{Namespace, fallback::stateless::Part},
    types::Subject,
};
use commonware_codec::{EncodeSize, FixedArray, FixedSize, Read, Write};
use commonware_cryptography::{
    Digest, PublicKey, SecretHasher,
    certificate::{Attestation, Attester as _, Signers, Verifier as _},
};
use commonware_cryptography_quasi::{
    Variant as QuasiVariant,
    consensus::{self as quasi_consensus, EpochCommitment, EpochConfig},
    impl_certificate_quasi,
    sugar::Variant as SugarVariant,
};
#[cfg(feature = "mocks")]
use commonware_cryptography_wots_c::{Label, SEED_LEN};
use commonware_cryptography_wots_c::{
    Variant as WotsVariant, consensus as wots_consensus, impl_certificate_wots_c,
};
use commonware_parallel::Strategy;
use commonware_utils::{Participant, ordered::Map};
use core::{fmt::Debug, hash::Hash, marker::PhantomData, num::NonZeroU32};
use private::Engine as _;
use rand_core::CryptoRng;

/// Resolves the private `Notarize` engine for suite `S`.
pub(super) type EngineOf<S> = <S as private::Sealed>::Engine;

/// Simplex certificate verifier bindings for Deterministic QUASI and Salted Sugar-QUASI.
#[allow(dead_code)]
pub(super) mod cert {
    use super::{Namespace, Part, Subject, impl_certificate_quasi};

    impl_certificate_quasi!(Subject<'a, D>, Namespace, Part);
}

/// Simplex certificate verifier bindings for WOTS+C.
#[allow(dead_code)]
pub(super) mod wots {
    use super::{Namespace, Part, Subject, impl_certificate_wots_c};

    impl_certificate_wots_c!(Subject<'a, D>, Namespace, Part);
    impl_certificate_wots_c!(
        aligned AlignedLightVerifier,
        Subject<'a, D>,
        Namespace,
        Part
    );
}

/// Sealed traits bridging suite variants to their `Notarize` engines.
pub(super) mod private {
    use super::{
        CryptoRng, Debug, Digest, EpochCommitment, Map, NonZeroU32, Participant, PublicKey,
        Signers, Strategy, Subject, Suite,
    };
    #[cfg(feature = "mocks")]
    use super::{Label, SEED_LEN};

    /// Seals [Suite] and selects its internal `Notarize` engine.
    pub trait Sealed: Sized {
        /// Internal `Notarize` operations for this suite.
        type Engine: Engine<Self>
        where
            Self: Suite;
    }

    /// Operations of a `Notarize` engine over its vote, certificate, and tree.
    ///
    /// Verification methods accept any non-empty signer set. The enclosing scheme enforces the
    /// `N3f1` quorum across one-time and fallback signers.
    pub trait Engine<S: Suite>: Suite {
        /// Fixed-width discriminator separating WOTS+C and Salted Sugar-QUASI.
        const TAG: u8;

        /// Stateful slot-assigned `Notarize` signer.
        type SlotSigner<P: PublicKey>: Send + Sync;

        /// Committee `Notarize` verifier.
        type Verifier<P: PublicKey>: Clone + Send + Sync;

        /// Aligned chunk-major epoch super-tree for light proofs.
        type SuperTree<P: PublicKey>: Clone + Debug + Send + Sync;

        /// Light-client verifier for aligned `Notarize` certificates.
        type LightVerifier<P: PublicKey>: Clone + Debug + Send + Sync;

        /// Returns the engine's canonical encoded parameters.
        fn parameters() -> impl AsRef<[u8]>;

        /// Returns whether the engine is sound for `participants`.
        fn supports_committee(participants: NonZeroU32) -> bool;

        /// Returns the slot index encoded in `vote`.
        fn vote_slot(vote: &S::NotarizeVote) -> u32;

        /// Returns the signer bitmap and vote slice carried by `certificate`.
        fn certificate_parts(
            certificate: &S::NotarizeCertificate,
        ) -> (&Signers, &[S::NotarizeVote]);

        /// Builds a certificate from matching non-empty `signers` and `votes`.
        fn new_certificate(signers: Signers, votes: Vec<S::NotarizeVote>)
        -> S::NotarizeCertificate;

        /// Opens a committee verifier from the derived namespace and roots.
        fn new_verifier<P: PublicKey>(
            ns: &[u8],
            roots: Map<P, Option<S::NotarizeRoots>>,
        ) -> Option<Self::Verifier<P>>;

        /// Returns whether `signer` registered `Notarize` epoch roots.
        fn has_roots<P: PublicKey>(verifier: &Self::Verifier<P>, signer: Participant) -> bool;

        /// Opens a full local tree and checks that it belongs to `expected`.
        fn new_slot_signer<P: PublicKey>(
            verifier: &Self::Verifier<P>,
            tree: S::NotarizeTree,
            expected: Participant,
        ) -> Option<Self::SlotSigner<P>>;

        /// Marks `slot` spent during journal replay.
        fn mark_spent<P: PublicKey>(signer: &mut Self::SlotSigner<P>, slot: u32) -> bool;

        /// Signs `subject` at `slot` if unspent.
        fn sign<P: PublicKey, D: Digest>(
            signer: &mut Self::SlotSigner<P>,
            slot: u32,
            subject: Subject<'_, D>,
        ) -> Option<S::NotarizeVote>;

        /// Batch-verifies `Notarize` votes for `subject`.
        fn verify_attestations<P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            subject: Subject<'_, D>,
            batch: Vec<(Participant, S::NotarizeVote)>,
            strategy: &impl Strategy,
        ) -> (Vec<(Participant, S::NotarizeVote)>, Vec<Participant>);

        /// Batch-verifies full `Notarize` certificates.
        fn verify_certificates<'a, P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            batch: &[(Subject<'a, D>, &'a S::NotarizeCertificate)],
            strategy: &impl Strategy,
        ) -> Vec<bool>;

        /// Returns the maximum encoded size of a full `Notarize` certificate.
        fn max_certificate_size<P: PublicKey>(participants: u32) -> usize;

        /// Builds the aligned epoch super-tree directly from registered roots.
        fn build_super_tree<P: PublicKey>(
            roots: &Map<P, Option<S::NotarizeRoots>>,
            strategy: &impl Strategy,
        ) -> Option<Self::SuperTree<P>>;

        /// Builds the aligned epoch super-tree over a verifier's registered roots.
        fn super_tree<P: PublicKey>(
            verifier: &Self::Verifier<P>,
            strategy: &impl Strategy,
        ) -> Option<Self::SuperTree<P>>;

        /// Returns the commitment of `tree`.
        fn super_tree_commitment<P: PublicKey>(
            tree: &Self::SuperTree<P>,
        ) -> EpochCommitment<S::Digest>;

        /// Attaches an aligned super-tree proof to `certificate`.
        fn prove_certificate<P: PublicKey>(
            tree: &Self::SuperTree<P>,
            certificate: S::NotarizeCertificate,
        ) -> Option<S::NotarizeLightCertificate<P>>;

        /// Opens a light verifier from the derived namespace and commitment.
        fn new_light_verifier<P: PublicKey>(
            ns: &[u8],
            commitment: EpochCommitment<S::Digest>,
        ) -> Option<Self::LightVerifier<P>>;

        /// Returns the inner consensus certificate of a light certificate.
        fn inner_certificate<P: PublicKey>(
            certificate: &S::NotarizeLightCertificate<P>,
        ) -> &S::NotarizeCertificate;

        /// Batch-verifies light `Notarize` certificates.
        fn verify_light_certificates<'a, P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::LightVerifier<P>,
            rng: &mut R,
            batch: &[(Subject<'a, D>, &'a S::NotarizeLightCertificate<P>)],
            strategy: &impl Strategy,
        ) -> Vec<bool>;

        /// Returns the maximum encoded size of a light `Notarize` certificate.
        fn max_light_certificate_size<P: PublicKey>(participants: u32) -> usize;

        /// Builds a full mock tree and its roots from `seed` and `label`.
        #[cfg(feature = "mocks")]
        fn mock_tree(seed: [u8; SEED_LEN], label: Label) -> (S::NotarizeTree, S::NotarizeRoots);
    }
}

/// One-time signature suite for a Simplex QUASI epoch.
///
/// Implemented for [Wots] and [Sugar]. Both one-time roles share one hasher and 32-byte digest.
pub trait Suite:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::Sealed
{
    /// Shared 32-byte digest across both one-time roles and [super::Checkpoint].
    type Digest: Digest + FixedArray<32>;

    /// Shared hasher deriving epoch namespaces, commitments, and super-trees.
    type Hasher: SecretHasher<Digest = Self::Digest>;

    /// Epoch tree layout for `Notarize` keys (1 slot per view).
    type NotarizeLayout: EpochConfig;

    /// Published per-validator `Notarize` epoch roots.
    type NotarizeRoots: Clone
        + Debug
        + Hash
        + Ord
        + Write
        + Read<Cfg = ()>
        + FixedSize
        + Send
        + Sync
        + 'static;

    /// Local per-validator `Notarize` signing tree.
    type NotarizeTree: Send + Sync + 'static;

    /// One-time `Notarize` vote signature.
    type NotarizeVote: Clone
        + Debug
        + Eq
        + Hash
        + Write
        + Read<Cfg = ()>
        + FixedSize
        + Send
        + Sync
        + 'static;

    /// Full `Notarize` consensus certificate.
    type NotarizeCertificate: Clone
        + Debug
        + Eq
        + Hash
        + Write
        + Read<Cfg = usize>
        + EncodeSize
        + Send
        + Sync
        + 'static;

    /// Light-client `Notarize` certificate (consensus certificate and proof).
    type NotarizeLightCertificate<P: PublicKey>: Clone
        + Debug
        + Eq
        + Hash
        + Write
        + Read<Cfg = usize>
        + EncodeSize
        + Send
        + Sync
        + 'static;

    /// Deterministic QUASI variant for `Finalize` and `Nullify`.
    type Decision: QuasiVariant<Digest = Self::Digest, Hasher = Self::Hasher>;

    /// Deterministic QUASI epoch layout (2 slots per view).
    type DecisionLayout: EpochConfig;

    /// Checks that this suite is sound for a committee of `participants`.
    fn validate(participants: NonZeroU32) -> Result<(), Error> {
        const {
            assert!(
                Self::DecisionLayout::SLOTS >= 2,
                "decision layout must have at least two slots"
            );
        }
        if !EngineOf::<Self>::supports_committee(participants) {
            return Err(Error::UnsupportedNotarizeCommittee {
                participants: participants.get(),
                slots: Self::NotarizeLayout::SLOTS,
            });
        }
        if !quasi_consensus::supports_committee::<Self::Decision, Self::DecisionLayout>(
            participants,
        ) {
            return Err(Error::UnsupportedDecisionCommittee {
                participants: participants.get(),
                slots: Self::DecisionLayout::SLOTS,
            });
        }
        Ok(())
    }
}

/// Implements the forwarding engine methods shared by [Wots] and [Sugar].
macro_rules! impl_engine {
    () => {
        fn vote_slot(vote: &Self::NotarizeVote) -> u32 {
            vote.slot
        }

        fn certificate_parts(
            certificate: &Self::NotarizeCertificate,
        ) -> (&Signers, &[Self::NotarizeVote]) {
            (certificate.signers(), certificate.signatures())
        }

        fn new_certificate(
            signers: Signers,
            votes: Vec<Self::NotarizeVote>,
        ) -> Self::NotarizeCertificate {
            <Self::NotarizeCertificate>::new(signers, votes)
        }

        fn has_roots<P: PublicKey>(verifier: &Self::Verifier<P>, signer: Participant) -> bool {
            verifier.has_roots(signer)
        }

        fn new_slot_signer<P: PublicKey>(
            verifier: &Self::Verifier<P>,
            tree: Self::NotarizeTree,
            expected: Participant,
        ) -> Option<Self::SlotSigner<P>> {
            if tree.max_slots() != Self::NotarizeLayout::SLOTS {
                return None;
            }
            let signer = verifier.slot_signer(tree)?;
            (signer.index() == expected).then_some(signer)
        }

        fn mark_spent<P: PublicKey>(signer: &mut Self::SlotSigner<P>, slot: u32) -> bool {
            signer.mark_spent(slot)
        }

        fn sign<P: PublicKey, D: Digest>(
            signer: &mut Self::SlotSigner<P>,
            slot: u32,
            subject: Subject<'_, D>,
        ) -> Option<Self::NotarizeVote> {
            signer.sign(slot, subject)
        }

        fn verify_attestations<P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            subject: Subject<'_, D>,
            batch: Vec<(Participant, Self::NotarizeVote)>,
            strategy: &impl Strategy,
        ) -> (Vec<(Participant, Self::NotarizeVote)>, Vec<Participant>) {
            let input = batch.into_iter().map(|(signer, vote)| Attestation {
                signer,
                signature: vote.into(),
            });
            let res = verifier.verify_attestations(rng, subject, input, strategy);
            let ok = res
                .verified
                .into_iter()
                .map(|att| {
                    let vote = att.signature.get().expect("verified vote must decode");
                    (att.signer, vote.clone())
                })
                .collect();
            (ok, res.invalid)
        }

        fn verify_certificates<'a, P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            batch: &[(Subject<'a, D>, &'a Self::NotarizeCertificate)],
            strategy: &impl Strategy,
        ) -> Vec<bool> {
            verifier.verify_certificates(rng, batch, strategy)
        }

        fn max_certificate_size<P: PublicKey>(participants: u32) -> usize {
            <Self::Verifier<P>>::max_certificate_size(participants)
        }

        fn super_tree_commitment<P: PublicKey>(
            tree: &Self::SuperTree<P>,
        ) -> EpochCommitment<Self::Digest> {
            tree.commitment()
        }

        fn prove_certificate<P: PublicKey>(
            tree: &Self::SuperTree<P>,
            certificate: Self::NotarizeCertificate,
        ) -> Option<Self::NotarizeLightCertificate<P>> {
            tree.prove_certificate(certificate)
        }

        fn inner_certificate<P: PublicKey>(
            certificate: &Self::NotarizeLightCertificate<P>,
        ) -> &Self::NotarizeCertificate {
            &certificate.certificate
        }

        fn verify_light_certificates<'a, P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::LightVerifier<P>,
            rng: &mut R,
            batch: &[(Subject<'a, D>, &'a Self::NotarizeLightCertificate<P>)],
            strategy: &impl Strategy,
        ) -> Vec<bool> {
            verifier.verify_certificates(rng, batch, strategy)
        }

        fn max_light_certificate_size<P: PublicKey>(participants: u32) -> usize {
            <Self::LightVerifier<P>>::max_certificate_size(participants)
        }

        #[cfg(feature = "mocks")]
        fn mock_tree(
            seed: [u8; SEED_LEN],
            label: Label,
        ) -> (Self::NotarizeTree, Self::NotarizeRoots) {
            let tree = <Self::NotarizeTree>::build(&seed, label);
            let roots = tree.roots();
            (tree, roots)
        }
    };
}

/// Suite pairing WOTS+C `Notarize` with Deterministic QUASI `Finalize`/`Nullify`.
///
/// Works for any Deterministic QUASI-sound `N3f1` committee, including `n = 3f + 1`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Wots<V: WotsVariant, EN: EpochConfig, Q: QuasiVariant, EQ: EpochConfig>(
    PhantomData<(V, EN, Q, EQ)>,
);

impl<V, EN, Q, EQ> private::Sealed for Wots<V, EN, Q, EQ>
where
    V: WotsVariant,
    EN: EpochConfig,
    Q: QuasiVariant<Digest = V::Digest, Hasher = V::Hasher>,
    EQ: EpochConfig,
{
    type Engine = Self;
}

impl<V, EN, Q, EQ> Suite for Wots<V, EN, Q, EQ>
where
    V: WotsVariant,
    EN: EpochConfig,
    Q: QuasiVariant<Digest = V::Digest, Hasher = V::Hasher>,
    EQ: EpochConfig,
{
    type Digest = V::Digest;
    type Hasher = V::Hasher;
    type NotarizeLayout = EN;
    type NotarizeRoots = wots_consensus::EpochRoots<V, EN>;
    type NotarizeTree = wots_consensus::EpochTree<V, EN>;
    type NotarizeVote = wots_consensus::VoteSignature<V, EN>;
    type NotarizeCertificate = wots_consensus::Certificate<V, EN>;
    type NotarizeLightCertificate<P: PublicKey> =
        wots_consensus::aligned::LightCertificate<P, V, EN>;
    type Decision = Q;
    type DecisionLayout = EQ;
}

impl<V, EN, Q, EQ> private::Engine<Self> for Wots<V, EN, Q, EQ>
where
    V: WotsVariant,
    EN: EpochConfig,
    Q: QuasiVariant<Digest = V::Digest, Hasher = V::Hasher>,
    EQ: EpochConfig,
{
    const TAG: u8 = 0;

    type SlotSigner<P: PublicKey> = wots_consensus::SlotSigner<P, V, EN, Namespace>;
    type Verifier<P: PublicKey> = wots::Scheme<P, V, EN>;
    type SuperTree<P: PublicKey> = wots_consensus::aligned::EpochSuperTree<P, V, EN>;
    type LightVerifier<P: PublicKey> = wots::AlignedLightVerifier<P, V, EN>;

    fn parameters() -> impl AsRef<[u8]> {
        wots_consensus::parameters::<V, EN>()
    }

    fn supports_committee(_participants: NonZeroU32) -> bool {
        true
    }

    fn new_verifier<P: PublicKey>(
        ns: &[u8],
        roots: Map<P, Option<Self::NotarizeRoots>>,
    ) -> Option<Self::Verifier<P>> {
        wots::Scheme::verifier(ns, roots)
    }

    fn build_super_tree<P: PublicKey>(
        roots: &Map<P, Option<Self::NotarizeRoots>>,
        strategy: &impl Strategy,
    ) -> Option<Self::SuperTree<P>> {
        wots_consensus::aligned::EpochSuperTree::build(roots, strategy)
    }

    fn super_tree<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        strategy: &impl Strategy,
    ) -> Option<Self::SuperTree<P>> {
        verifier.aligned_epoch_super_tree(strategy)
    }

    fn new_light_verifier<P: PublicKey>(
        ns: &[u8],
        commitment: EpochCommitment<Self::Digest>,
    ) -> Option<Self::LightVerifier<P>> {
        Some(wots::AlignedLightVerifier::new(ns, commitment))
    }

    impl_engine!();
}

/// Suite pairing Salted Sugar-QUASI `Notarize` with Deterministic QUASI `Finalize`/`Nullify`.
///
/// Requires committees with `g = n - 3f >= g_min` for the chosen Sugar profile.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sugar<V: SugarVariant, EN: EpochConfig, Q: QuasiVariant, EQ: EpochConfig>(
    PhantomData<(V, EN, Q, EQ)>,
);

impl<V, EN, Q, EQ> private::Sealed for Sugar<V, EN, Q, EQ>
where
    V: SugarVariant,
    EN: EpochConfig,
    Q: QuasiVariant<Digest = V::Digest, Hasher = V::Hasher>,
    EQ: EpochConfig,
{
    type Engine = Self;
}

impl<V, EN, Q, EQ> Suite for Sugar<V, EN, Q, EQ>
where
    V: SugarVariant,
    EN: EpochConfig,
    Q: QuasiVariant<Digest = V::Digest, Hasher = V::Hasher>,
    EQ: EpochConfig,
{
    type Digest = V::Digest;
    type Hasher = V::Hasher;
    type NotarizeLayout = EN;
    type NotarizeRoots = quasi_consensus::EpochRoots<V, EN>;
    type NotarizeTree = quasi_consensus::EpochTree<V, EN>;
    type NotarizeVote = quasi_consensus::VoteSignature<V, EN>;
    type NotarizeCertificate = quasi_consensus::Certificate<V, EN>;
    type NotarizeLightCertificate<P: PublicKey> = quasi_consensus::LightCertificate<P, V, EN>;
    type Decision = Q;
    type DecisionLayout = EQ;
}

impl<V, EN, Q, EQ> private::Engine<Self> for Sugar<V, EN, Q, EQ>
where
    V: SugarVariant,
    EN: EpochConfig,
    Q: QuasiVariant<Digest = V::Digest, Hasher = V::Hasher>,
    EQ: EpochConfig,
{
    const TAG: u8 = 1;

    type SlotSigner<P: PublicKey> = quasi_consensus::SlotSigner<P, V, EN, Namespace>;
    type Verifier<P: PublicKey> = cert::QuorumVerifier<P, V, EN>;
    type SuperTree<P: PublicKey> = quasi_consensus::EpochSuperTree<P, V, EN>;
    type LightVerifier<P: PublicKey> = cert::LightVerifier<P, V, EN>;

    fn parameters() -> impl AsRef<[u8]> {
        quasi_consensus::parameters::<V, EN>()
    }

    fn supports_committee(participants: NonZeroU32) -> bool {
        quasi_consensus::supports_committee::<V, EN>(participants)
    }

    fn new_verifier<P: PublicKey>(
        ns: &[u8],
        roots: Map<P, Option<Self::NotarizeRoots>>,
    ) -> Option<Self::Verifier<P>> {
        cert::QuorumVerifier::new(ns, roots)
    }

    fn build_super_tree<P: PublicKey>(
        roots: &Map<P, Option<Self::NotarizeRoots>>,
        strategy: &impl Strategy,
    ) -> Option<Self::SuperTree<P>> {
        quasi_consensus::EpochSuperTree::build(roots, strategy)
    }

    fn super_tree<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        strategy: &impl Strategy,
    ) -> Option<Self::SuperTree<P>> {
        verifier.epoch_super_tree(strategy)
    }

    fn new_light_verifier<P: PublicKey>(
        ns: &[u8],
        commitment: EpochCommitment<Self::Digest>,
    ) -> Option<Self::LightVerifier<P>> {
        cert::LightVerifier::new(ns, commitment)
    }

    impl_engine!();
}
