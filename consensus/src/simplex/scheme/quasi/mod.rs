//! Post-quantum Simplex signing suites pairing view-assigned one-time keys with a stateless
//! fallback key.
//!
//! Each validator registers a mandatory stateless fallback key `K` (for example, SLH-DSA) and
//! optional one-time epoch roots for `Notarize` and for `Finalize`/`Nullify`. Within each tree's
//! slot capacity, votes use the assigned one-time key. Later views, and validators without that
//! role's tree, use `K`.
//!
//! # Choosing a Suite
//!
//! ```text
//! suite       Notarize            Finalize / Nullify   fallback  committee rule
//! ----------  ------------------  -------------------  --------  ------------------------------
//! Wots        WOTS+C              Deterministic QUASI  K         Det-QUASI-sound N3f1
//! Sugar       Salted Sugar-QUASI  Deterministic QUASI  K         Det-QUASI-sound and g >= g_min
//! ```
//!
//! Both suites require the committee to pass Deterministic QUASI soundness for `Finalize` and
//! `Nullify`.
//!
//! - Use [Wots] when committees can have `n = 3f + 1` (for example `n = 4, 64, 100`) or when
//!   `Notarize` must keep full 128-bit unforgeability per signer.
//! - Use [Sugar] for smaller `Notarize` certificates when every committee satisfies the
//!   profile's `g_min`. `S2*` profiles require `g = n - 3f >= 2` (`n = 3f + 2` or `3f + 3`) and
//!   `S3*` profiles require `g = 3` (`n = 3f + 3`, such as `n = 96`).
//!
//! Committees that can reach `n = 3f + 1` must quantize committee sizes to use [Sugar], or
//! switch those epochs to [Wots] with `impl_certificate_indexed!`. Call [Suite::validate]
//! before provisioning epoch keys.
//!
//! # Signing Schedule
//!
//! Let `EN` be the `Notarize` tree layout (1 slot per view) and `EQ` be the Deterministic QUASI
//! layout (2 slots per view, so `EQ::SLOTS >= 2` is needed to cover view 1).
//!
//! ```text
//! views             vote            signer path                            certificates
//! ----------------  --------------  -------------------------------------  ----------------------------------
//! 1..=EN::SLOTS     Notarize(v, B)  WOTS+C / Sugar slot v - 1, else K      Notarize, Fallback, HybridNotarize
//! 1..=EQ::SLOTS/2   Finalize(v, B)  Det-QUASI slot 2*(v - 1), else K       Decision, Fallback, HybridDecision
//! 1..=EQ::SLOTS/2   Nullify(v)      Det-QUASI slot 2*(v - 1) + 1, else K   Decision, Fallback, HybridDecision
//! past role window  any vote        stateless fallback K                   Fallback
//! ```
//!
//! Any validator may omit either one-time root set at epoch start, or restart with `None` for a
//! tree it lost. Unregistered positions hash to empty chunk leaves so both super-roots and the
//! 100-byte [Checkpoint] remain defined for any `0..=n` registration subset.
//!
//! Within a role's window, a signer holding that role's full tree signs only from the tree.
//! Signing a spent slot, or the partner of a spent `Finalize`/`Nullify` pair, returns `None`
//! instead of falling back. Never share epoch tree seeds or roots across roles or epochs.
//!
//! Simplex syncs each signed vote before publication. On restart, open a fresh signer with the
//! same trees and replay the journal. If a one-time tree is lost, open a signer with `None` for
//! that tree. Direct callers must also persist and replay vote decisions because fallback signing
//! is stateless.
//!
//! # Certificate Assembly and Shrinking
//!
//! Let `q = N3f1::quorum(n) = n - f` with `f = (n - 1) / 3`. Assembly takes exactly `q` distinct
//! votes, preferring one-time votes over fallback votes. Shrinking applies the same rule to a
//! verified certificate carrying fallback or surplus votes using matching local votes.
//!
//! ```text
//! valid one-time votes, at most q = n - f
//!   |-- q votes --> pure Notarize / Decision (light proof omits fallback::Proof roster)
//!   +-- fewer ----> all valid one-time votes + fewest fallback votes to reach q
//! ```
//!
//! # Namespaces
//!
//! ```text
//! ROSTER   + ordered (identity, fallback key) pairs -> roster digest
//! NOTARIZE + epoch context -> WOTS+C or Salted Sugar-QUASI namespace
//! DECISION + epoch context -> Deterministic QUASI namespace
//! FALLBACK + epoch context -> stateless fallback namespace
//!
//! epoch context = epoch | engine tag | Notarize params | Decision params | roster digest | app ns
//! ```
//!
//! Use a fresh tree and voter partition each epoch. The application namespace must identify the
//! network, hash family, and fallback suite. Both one-time and fallback suites must be secure
//! because verifiers accept fallback votes at any view.
//!
//! # Attributability
//!
//! Both [Wots] and [Sugar] use Deterministic QUASI for `Finalize` and `Nullify`, where
//! an individual share opens too few codeword coordinates to authenticate a statement outside a
//! quorum. Because `Attester::is_attributable` is scheme-wide, it returns `false` for both suites.
//! [AttributableReporter] therefore drops per-vote activity and fault proofs and forwards
//! certificates.
//!
//! [AttributableReporter]: crate::simplex::scheme::reporter::AttributableReporter

mod light;
#[cfg(feature = "mocks")]
mod mocks;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

use crate::{
    Roundable,
    simplex::{
        scheme::{
            Namespace,
            fallback::{
                self,
                stateless::{Part, Scheme as Fallback},
            },
        },
        types::Subject,
    },
    types::Epoch,
};
use commonware_codec::{EncodeSize, FixedArray, FixedSize, Read, Write};
use commonware_cryptography::{
    Digest, Hasher, PublicKey, SecretHasher, Signer,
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
use commonware_utils::{
    Participant, Widen,
    ordered::{BiMap, Map},
};
use core::{fmt::Debug, hash::Hash, marker::PhantomData, num::NonZeroU32};
pub use light::{Checkpoint, FullCertificate, LightCertificate, LightVerifier, Prover};
#[cfg(feature = "mocks")]
pub use mocks::fixture;
use private::Engine as _;
pub use proof::{Certificate, Proof};
use proof::{CertificateParts, OneTime};
use rand_core::CryptoRng;
pub use scheme::Scheme;

/// Resolves the private `Notarize` engine for suite `S`.
type EngineOf<S> = <S as private::Sealed>::Engine;

/// Commits to the ordered pairs of validator identities and fallback keys.
const ROSTER_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_ROSTER";

/// Derives the namespace for `Notarize` votes signed by one-time keys.
const NOTARIZE_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_NOTARIZE";

/// Derives the namespace for `Finalize` and `Nullify` votes signed by QUASI keys.
const DECISION_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_DECISION";

/// Derives the namespace for votes signed by stateless fallback keys.
const FALLBACK_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_FALLBACK";

/// Commits to the ordered `(identity, fallback key)` pairs for a Simplex QUASI epoch.
pub fn roster_commitment<S: Suite>(roster: &BiMap<impl PublicKey, impl PublicKey>) -> S::Digest {
    fallback::roster_commitment::<S::Hasher>(ROSTER_DOMAIN, roster)
}

/// Simplex certificate verifier bindings for Deterministic QUASI and Salted Sugar-QUASI.
#[allow(dead_code)]
mod cert {
    use super::{Namespace, Part, Subject, impl_certificate_quasi};

    impl_certificate_quasi!(Subject<'a, D>, Namespace, Part);
}

/// Simplex certificate verifier bindings for WOTS+C.
#[allow(dead_code)]
mod wots {
    use super::{Namespace, Part, Subject, impl_certificate_wots_c};

    impl_certificate_wots_c!(Subject<'a, D>, Namespace, Part);
    impl_certificate_wots_c!(
        aligned AlignedLightVerifier,
        Subject<'a, D>,
        Namespace,
        Part
    );
}

/// Errors returned when configuring a Simplex QUASI [Scheme] or [LightVerifier].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// The committee is empty or exceeds `u32::MAX` participants.
    #[error("committee size must be between 1 and u32::MAX")]
    InvalidCommitteeSize,
    /// The committee size fails the `Notarize` soundness check.
    #[error("committee of size {participants} is not sound for Notarize over {slots} slots")]
    UnsupportedNotarizeCommittee {
        /// Number of validators in the committee.
        participants: u32,
        /// Number of `Notarize` slots configured by the suite layout.
        slots: usize,
    },
    /// The committee size fails the Deterministic QUASI soundness check.
    #[error(
        "committee of size {participants} is not sound for Deterministic QUASI over {slots} slots"
    )]
    UnsupportedDecisionCommittee {
        /// Number of validators in the committee.
        participants: u32,
        /// Number of decision slots configured by the suite layout.
        slots: usize,
    },
    /// Two validators registered identical epoch roots or fallback public keys.
    ///
    /// Applications must resolve colliding registrations deterministically
    /// before constructing a committee (for example, by clearing a later
    /// registrant's duplicate one-time roots or excluding a duplicate fallback
    /// registrant).
    #[error("duplicate epoch roots or fallback key across validators")]
    DuplicateRegistration,
    /// Local signing keys do not match one registered participant or full tree.
    #[error("local signing keys do not match one registered participant or full tree")]
    InvalidKeys,
}

/// Sealed traits bridging suite variants to their `Notarize` engines.
mod private {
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
    /// Verification methods accept any non-empty signer set. The enclosing
    /// scheme enforces the `N3f1` quorum across one-time and fallback signers.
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
/// Implemented for [Wots] and [Sugar]. Both one-time roles share one
/// hasher and 32-byte digest.
pub trait Suite:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::Sealed
{
    /// Shared 32-byte digest across both one-time roles and [Checkpoint].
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
                "decision layout requires at least two slots"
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
            let tree = <Self::NotarizeTree>::build(seed, label);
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

/// Suite pairing Salted Sugar-QUASI `Notarize` with Deterministic QUASI
/// `Finalize`/`Nullify`.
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

/// One validator's registration for an epoch of suite `S`.
///
/// A one-time role is `None` if its roots were omitted from the epoch snapshot.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Registration<S: Suite, F: PublicKey> {
    /// Optional `Notarize` epoch roots.
    pub notarize: Option<S::NotarizeRoots>,
    /// Optional Deterministic QUASI `Finalize`/`Nullify` epoch roots.
    pub decision: Option<quasi_consensus::EpochRoots<S::Decision, S::DecisionLayout>>,
    /// Mandatory stateless fallback public key.
    pub fallback: F,
}

/// Per-role root maps and fallback roster split from validated epoch registrations.
pub(super) struct SplitRegistrations<P: PublicKey, S: Suite, F: PublicKey> {
    pub committee_size: NonZeroU32,
    pub registered_notarize: usize,
    pub registered_decision: usize,
    pub notarize_roots: Map<P, Option<S::NotarizeRoots>>,
    pub decision_roots: Map<P, Option<quasi_consensus::EpochRoots<S::Decision, S::DecisionLayout>>>,
    pub fallback_keys: BiMap<P, F>,
}

/// Validates committee soundness and splits registrations into per-role maps without re-sorting.
pub(super) fn split_registrations<P: PublicKey, S: Suite, F: PublicKey>(
    participants: Map<P, Registration<S, F>>,
) -> Result<SplitRegistrations<P, S, F>, Error> {
    // Validate the committee size and suite soundness before splitting registrations.
    let n_u32 = u32::try_from(participants.len()).map_err(|_| Error::InvalidCommitteeSize)?;
    let committee_size = NonZeroU32::new(n_u32).ok_or(Error::InvalidCommitteeSize)?;
    S::validate(committee_size)?;

    // Split the ordered registrations into per-role maps without re-sorting keys.
    let keys = participants.keys().clone();
    let mut registered_notarize = 0usize;
    let mut registered_decision = 0usize;
    let mut notarize_vals = Vec::with_capacity(keys.len());
    let mut decision_vals = Vec::with_capacity(keys.len());
    let mut fallback_vals = Vec::with_capacity(keys.len());
    for (_, reg) in participants {
        registered_notarize += usize::from(reg.notarize.is_some());
        registered_decision += usize::from(reg.decision.is_some());
        notarize_vals.push(reg.notarize);
        decision_vals.push(reg.decision);
        fallback_vals.push(reg.fallback);
    }
    let notarize_roots =
        Map::from_parts(keys.clone(), notarize_vals).expect("values must match key count");
    let decision_roots =
        Map::from_parts(keys.clone(), decision_vals).expect("values must match key count");
    let fallback_map = Map::from_parts(keys, fallback_vals).expect("values must match key count");
    let fallback_keys = BiMap::try_from(fallback_map).map_err(|_| Error::DuplicateRegistration)?;
    Ok(SplitRegistrations {
        committee_size,
        registered_notarize,
        registered_decision,
        notarize_roots,
        decision_roots,
        fallback_keys,
    })
}

/// One validator's local signing keys for an epoch of suite `S`.
///
/// Pass full trees that match the participant's registered roots, or `None` for
/// any role whose roots were omitted or whose local state was lost.
pub struct Keys<S: Suite, K: Signer> {
    /// Optional full `Notarize` epoch tree.
    pub notarize: Option<S::NotarizeTree>,
    /// Optional full Deterministic QUASI epoch tree.
    pub decision: Option<quasi_consensus::EpochTree<S::Decision, S::DecisionLayout>>,
    /// Mandatory stateless fallback signer.
    pub fallback: K,
}

/// Role and slot that sign a subject.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    /// `Notarize` at slot `view - 1` (`1 <= view <= NotarizeLayout::SLOTS`).
    Notarize(u32),
    /// `Finalize` at slot `2 * (view - 1)` or `Nullify` at the next slot
    /// (`1 <= view <= DecisionLayout::SLOTS / 2`).
    Decision(u32),
    /// Stateless fallback past the role's one-time layout capacity.
    Fallback,
}

impl Route {
    /// Routes `subject`, or returns `None` for another epoch or view 0.
    fn new<S: Suite, D: Digest>(epoch: Epoch, subject: Subject<'_, D>) -> Option<Self> {
        let round = subject.round();
        if round.epoch() != epoch {
            return None;
        }
        let index = round.view().get().checked_sub(1)?;
        let Ok(slot) = u32::try_from(index) else {
            return Some(Self::Fallback);
        };
        let slot_usize: usize = Widen::widen(slot);
        Some(match subject {
            Subject::Notarize { .. } if slot_usize < S::NotarizeLayout::SLOTS => {
                Self::Notarize(slot)
            }
            Subject::Finalize { .. } if slot_usize < S::DecisionLayout::SLOTS / 2 => {
                Self::Decision(2 * slot)
            }
            Subject::Nullify { .. } if slot_usize < S::DecisionLayout::SLOTS / 2 => {
                Self::Decision(2 * slot + 1)
            }
            _ => Self::Fallback,
        })
    }

    /// Checks that a certificate matches this route and slot, and that its
    /// present signer bitmaps are non-empty, disjoint, and form an `N3f1` quorum.
    fn accepts_certificate<'a, S: Suite, N, D, F>(
        self,
        participants: NonZeroU32,
        certificate: &'a Certificate<N, D, F>,
        notarize_certificate: impl FnOnce(&'a N) -> &'a S::NotarizeCertificate,
        decision_certificate: impl FnOnce(
            &'a D,
        ) -> &'a quasi_consensus::Certificate<
            S::Decision,
            S::DecisionLayout,
        >,
        fallback_signers: impl FnOnce(&'a F) -> &'a Signers,
    ) -> Option<CertificateParts<&'a N, &'a D, &'a F>> {
        let (one_time, fb) = certificate.parts();
        let primary_signers = match (self, one_time) {
            (Self::Notarize(slot), Some(OneTime::Notarize(n))) => {
                let (signers, sigs) = EngineOf::<S>::certificate_parts(notarize_certificate(n));
                if !sigs.iter().all(|s| EngineOf::<S>::vote_slot(s) == slot) {
                    return None;
                }
                Some(signers)
            }
            (Self::Decision(slot), Some(OneTime::Decision(d))) => {
                let inner = decision_certificate(d);
                if !inner.signatures().iter().all(|s| s.slot == slot) {
                    return None;
                }
                Some(inner.signers())
            }
            (_, None) => None,
            _ => return None,
        };
        fallback::has_quorum(participants, primary_signers, fb.map(fallback_signers))
            .then_some((one_time, fb))
    }
}

/// Derived per-role namespaces for one epoch and committee roster.
struct Namespaces<D> {
    notarize: D,
    decision: D,
    fallback: D,
}

/// Derives the `Notarize`, Deterministic QUASI, and fallback namespaces.
fn namespaces<S: Suite>(base: &[u8], epoch: Epoch, roster: &S::Digest) -> Namespaces<S::Digest> {
    let notarize_params = EngineOf::<S>::parameters();
    let decision_params = quasi_consensus::parameters::<S::Decision, S::DecisionLayout>();
    let epoch_bytes = epoch.get().to_be_bytes();
    let engine_tag = [EngineOf::<S>::TAG];

    // Only the application namespace has variable length, so it comes last.
    let derive = |domain: &[u8]| {
        S::Hasher::hash(&[
            domain,
            &epoch_bytes,
            &engine_tag,
            notarize_params.as_ref(),
            decision_params.as_ref(),
            roster.as_ref(),
            base,
        ])
    };
    Namespaces {
        notarize: derive(NOTARIZE_DOMAIN),
        decision: derive(DECISION_DOMAIN),
        fallback: derive(FALLBACK_DOMAIN),
    }
}
