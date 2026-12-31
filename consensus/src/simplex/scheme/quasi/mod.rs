//! Three-tier post-quantum Simplex scheme pairing aligned Tier-1 notarizations, Deterministic
//! QUASI finalizations/nullifications, Counter WOTS+C overflow, and stateless fallback.
//!
//! # Choosing a Suite
//!
//! ```text
//!   suite          Tier-1 Notarize    fin/null     overflow        committee rule
//!   -------------  -----------------  -----------  --------------  -------------------------
//!   WotsSuite      aligned WOTS+C     Det-QUASI    counter -> K    any Q-sound N3f1 committee
//!   SugarSuite     aligned Sugar      Det-QUASI    counter -> K    g = n - 3f >= g_min (2|3)
//! ```
//!
//! - Use [WotsSuite] when committees can have `n = 3f + 1` (for example `n = 4, 64, 100`) or when
//!   full 128-bit single-signer unforgeability on `Notarize` is preferred.
//! - Use [SugarSuite] when committees satisfy `g = n - 3f >= g_min` (`n = 3f + 3` such as `n = 96`
//!   for `S3*`, or `n = 3f + 2` for `S2*`) to shrink `Notarize` certificates further. Dynamic
//!   validator sets that can churn onto `n = 3f + 1` must either quantize committee sizes or switch
//!   epochs to [WotsSuite] with `impl_certificate_indexed!`.
//! - Call [check_config] before provisioning epoch keys to verify committee soundness and layout
//!   capacity.
//!
//! # Three-Tier Schedule and Optional Registrations
//!
//! Configure `horizon: ViewHorizon` (for example `k` stable-leader terms of length `T` via
//! [ViewHorizon::terms]). Let `H1 = horizon.get()`. Each validator registers mandatory fallback key
//! `F` plus optional Tier-1 and Counter WOTS+C roots:
//!
//! ```text
//!   view range   role               preferred signer path                 verifier accepts
//!   -----------  -----------------  ------------------------------------  ------------------------
//!   1 ..= H1     Notarize(v, B)     Tier-1 slot v-1 -> Counter -> K       Notarize, Overflow, Hybrid
//!   1 ..= H1     Finalize(v, B)     Det-QUASI slot 2*(v-1) -> C -> K      Quasi, Overflow, Hybrid
//!   1 ..= H1     Nullify(v)         Det-QUASI slot 2*(v-1)+1 -> C -> K    Quasi, Overflow, Hybrid
//!   view > H1    any vote           Counter WOTS+C -> stateless K         Overflow (Counter and/or K)
//! ```
//!
//! - **Optional roots and lost state**: Any subset of validators (`0 ..= n`) may omit Tier-1 or
//!   Counter roots at epoch start, or restart with `None` for a lost tree mid-epoch. Unregistered
//!   positions hash to empty leaves in the epoch super-trees, keeping the 136-byte [Checkpoint]
//!   fixed-size.
//! - **Zero-delay tier-priority assembly and shrinking**: Let `q = N3f1::quorum(n) = n - f`
//!   (where `f = (n - 1) / 3`). Assembly builds an exact `q`-signer quorum immediately without
//!   waiting, ordering tiers by preference: Tier-1, then Counter WOTS+C, then stateless fallback.
//!   Locally assembled and batcher-delivered inbound certificates carrying lower-priority or
//!   surplus votes shrink using matching local votes without waiting (dropping fallback signatures
//!   and light-client rosters whenever preferred votes replace them). Resolver repair delivers
//!   verified certificates directly to the voter without shrinking:
//!
//! ```text
//!   tier priority order (preferred -> fallback, exact q = n - f):
//!     Tier-1 (Notarize / Det-QUASI)  >  Counter WOTS+C  >  stateless fallback (K)
//!
//!   Overflow (Counter + K) or Hybrid (Tier-1 + Overflow)
//!     |
//!     +-- merge verified local Tier-1 / Counter votes (free)
//!     +-- verify pending Tier-1 if Tier-1 < q, then pending Counter if Tier-1 + Counter < q
//!     |   (never verify pending fallback votes, return bad pending signers to block)
//!     |
//!     v
//!   Tier-1 >= q?              -> pure Notarize / Quasi (0 Counter proof, 0 FallbackProof roster)
//!   Tier-1 + Counter >= q?    -> Hybrid / Overflow without FallbackProof roster
//!   else                      -> all valid Tier-1 + Counter + minimum K to reach q
//! ```
//! - **Tier-1 slot exclusion & Counter retirement**: Once a validator holding a Tier-1 tree spends
//!   a slot (or either half of a `Finalize`/`Nullify` pair), it returns `None` rather than falling
//!   back to Counter or `K` on that slot. While a local Counter tree is held, its highest spent
//!   slot pins that journal section for recovery until epoch end. Restarting with
//!   `keys.counter = None` drops that pin and permanently retires the Counter tree for the epoch
//!   unless the highest spent slot is recovered independently.
//!
//! Never share epoch tree seeds or roots across tiers or epochs.
//!
//! # Attributability
//!
//! Because Tier-1 Deterministic QUASI (and Salted Sugar-QUASI) authenticates quorum-level
//! statements, `Attester::is_attributable()` returns `false`. [AttributableReporter] therefore
//! drops per-vote activity and fault proofs for the whole scheme while forwarding
//! consensus-verified certificates without re-verifying them.
//!
//! [AttributableReporter]: crate::simplex::scheme::reporter::AttributableReporter

mod light;
#[cfg(feature = "mocks")]
mod mocks;
mod proof;
mod scheme;
#[cfg(test)]
mod tests;

pub use crate::simplex::scheme::wots_c::fallback::FallbackProof;
use crate::{
    simplex::{
        scheme::{
            Namespace,
            wots_c::fallback::stateless::{Part, Scheme as Fallback},
        },
        types::Subject,
    },
    types::{Epoch, TermLength},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{
    Digest, Hasher, PublicKey, SecretHasher, Signer,
    certificate::{AssemblyError, Attestation, Attester as _, Signers, Verifier as _},
};
use commonware_cryptography_quasi::{
    HashFamily, QuorumVariant as _, Variant as QuasiVariant,
    consensus::{self as quasi_consensus, AlignedEpochCommitment, EpochConfig},
    sugar::{self, Variant as SugarVariant},
};
use commonware_cryptography_wots_c::{Variant as WotsVariant, consensus as wots_consensus};
use commonware_parallel::Strategy;
use commonware_utils::{
    Participant,
    iter::NonEmpty,
    ordered::{BiMap, Map},
};
use core::{
    fmt::Debug,
    hash::Hash,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroUsize},
};
pub use light::{Checkpoint, LightVerifier, Prover};
#[cfg(feature = "mocks")]
pub use mocks::{fixture, fixture_with_registrations};
use private::NotarizeEngine as _;
pub use proof::{Certificate, Proof};
use rand_core::CryptoRng;
pub use scheme::Scheme;

pub(crate) mod quorum {
    use super::{Namespace, Subject};

    commonware_cryptography_quasi::impl_certificate_quasi!(Subject<'a, D>, Namespace);
}

pub(crate) mod counter {
    use super::{Namespace, Part, Subject};

    commonware_cryptography_wots_c::impl_certificate_wots_c!(Subject<'a, D>, Namespace, Part);
}

pub(crate) mod aligned_wots {
    use super::{Namespace, Part, Subject};

    commonware_cryptography_wots_c::impl_certificate_wots_c!(Subject<'a, D>, Namespace, Part);
    commonware_cryptography_wots_c::impl_certificate_wots_c!(
        aligned AlignedLightVerifier,
        Subject<'a, D>,
        Namespace,
        Part
    );
}

/// Configuration errors returned when constructing a three-tier Simplex QUASI [Scheme] or
/// [LightVerifier].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// The committee is empty or exceeds `u32::MAX` participants.
    #[error("committee size must be between 1 and u32::MAX")]
    InvalidCommitteeSize,
    /// The configured [ViewHorizon] does not fit inside the Tier-1/Tier-2 epoch layouts.
    #[error("horizon does not fit in configured epoch tree layouts")]
    IncompatibleHorizon,
    /// The committee size fails the Tier-1 Notarize soundness check.
    #[error("committee of size {participants} is not sound for Tier-1 Notarize over {slots} slots")]
    UnsupportedNotarizeCommittee { participants: u32, slots: usize },
    /// The committee size fails the Tier-1 Deterministic QUASI soundness check.
    #[error("committee of size {participants} is not sound for Tier-1 QUASI over {slots} slots")]
    UnsupportedQuasiCommittee { participants: u32, slots: usize },
    /// Two validators registered identical epoch roots or fallback public keys.
    ///
    /// Applications must resolve colliding registrations deterministically before constructing a
    /// committee (for example, by setting the later registrant's colliding tier to `None`).
    #[error("duplicate epoch roots or fallback key across validators")]
    DuplicateRegistration,
    /// Local signing keys do not match one registered participant or lack required slot capacity.
    #[error("local signing keys do not match one registered participant or required capacity")]
    InvalidLocalKeys,
}

/// Number of aligned Tier-1 views covered by one-time keys before transitioning to Counter WOTS+C
/// overflow.
///
/// With stable leaders of length `T`, construct `k` aligned terms via [ViewHorizon::terms] so up
/// to `k - 1` leader stalls remain in Tier 1 while further stalls degrade cleanly to Counter WOTS+C
/// without wasting keys on skipped views.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ViewHorizon(NonZeroU32);

impl ViewHorizon {
    /// Creates an aligned horizon covering views `1 ..= views`.
    pub const fn new(views: NonZeroU32) -> Self {
        Self(views)
    }

    /// Creates an aligned horizon spanning the full slot capacity of `E`.
    pub const fn full<E: EpochConfig>() -> Option<Self> {
        if E::SLOTS > u32::MAX as usize {
            return None;
        }
        match NonZeroU32::new(E::SLOTS as u32) {
            Some(views) => Some(Self(views)),
            None => None,
        }
    }

    /// Creates an aligned horizon covering `terms` stable-leader terms of `term_length` views
    /// each (`k * T`), returning `None` on 32-bit overflow.
    pub const fn terms(term_length: TermLength, terms: NonZeroU32) -> Option<Self> {
        let Some(total) = term_length.get().checked_mul(terms.get() as u64) else {
            return None;
        };
        if total > u32::MAX as u64 {
            return None;
        }
        match NonZeroU32::new(total as u32) {
            Some(views) => Some(Self(views)),
            None => None,
        }
    }

    /// Number of aligned Tier-1 views (`H1`).
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Minimum number of active subtrees in `EN` needed to cover `1 ..= H1` notarizations.
    pub const fn notarize_active_roots<EN: EpochConfig>(self) -> Option<NonZeroUsize> {
        let slots = self.0.get() as usize;
        if slots > EN::SLOTS {
            return None;
        }
        let per_root = EN::SLOTS / EN::NUM_ROOTS;
        NonZeroUsize::new(slots.div_ceil(per_root))
    }

    /// Minimum number of active subtrees in `EQ` needed to cover `2 * H1` finalize/nullify slots.
    pub const fn quasi_active_roots<EQ: EpochConfig>(self) -> Option<NonZeroUsize> {
        let Some(slots) = (self.0.get() as usize).checked_mul(2) else {
            return None;
        };
        if slots > EQ::SLOTS {
            return None;
        }
        let per_root = EQ::SLOTS / EQ::NUM_ROOTS;
        NonZeroUsize::new(slots.div_ceil(per_root))
    }

    /// Checks whether `horizon` fits in `EN` (1 slot/view), `EQ` (2 slots/view), and `EC`
    /// (at least 2 counter slots).
    pub const fn layouts_compatible<EN: EpochConfig, EQ: EpochConfig, EC: EpochConfig>(
        self,
    ) -> bool {
        let h1 = self.0.get() as u64;
        let Some(q_needed) = h1.checked_mul(2) else {
            return false;
        };
        h1 <= EN::SLOTS as u64 && q_needed <= EQ::SLOTS as u64 && EC::SLOTS >= 2
    }
}

impl Write for ViewHorizon {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.get().write(buf);
    }
}

impl Read for ViewHorizon {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = u32::read(buf)?;
        let nz = NonZeroU32::new(raw).ok_or(CodecError::Invalid(
            "simplex::scheme::quasi::ViewHorizon",
            "zero",
        ))?;
        Ok(Self(nz))
    }
}

impl FixedSize for ViewHorizon {
    const SIZE: usize = u32::SIZE;
}

const MAX_NOTARIZE_PARAMS: usize = 24;

pub(crate) mod private {
    use super::*;

    pub trait NotarizeEngine<N: Notarizer>: Notarizer {
        const ROSTER_DOMAIN: &'static [u8];
        const NOTARIZE_DOMAIN: &'static [u8];
        const QUASI_DOMAIN: &'static [u8];
        const COUNTER_DOMAIN: &'static [u8];
        const FALLBACK_DOMAIN: &'static [u8];

        type SlotSigner<P: PublicKey>: Send + Sync;
        type Verifier<P: PublicKey>: Clone + Send + Sync;
        type SuperTree<P: PublicKey>: Send + Sync;
        type LightVerifier<P: PublicKey>: Clone + Debug + Send + Sync;

        fn write_params(out: &mut [u8; MAX_NOTARIZE_PARAMS]) -> usize;
        fn supports_committee(participants: NonZeroU32) -> bool;
        fn tree_max_slots(tree: &N::Tree) -> usize;
        fn vote_slot(vote: &N::Vote) -> u32;
        fn cert_slots_match(cert: &N::Cert, expected_slot: u32) -> bool;
        fn cert_signers(cert: &N::Cert) -> &Signers;
        fn cert_len(cert: &N::Cert) -> usize;
        fn cert_entries(cert: &N::Cert) -> Vec<(Participant, N::Vote)>;

        fn new_verifier_optional<P: PublicKey>(
            ns: &[u8],
            roots: Map<P, Option<N::Roots>>,
        ) -> Option<Self::Verifier<P>>;

        fn has_roots<P: PublicKey>(verifier: &Self::Verifier<P>, signer: Participant) -> bool;

        fn new_slot_signer<P: PublicKey>(
            verifier: &Self::Verifier<P>,
            tree: N::Tree,
        ) -> Option<Self::SlotSigner<P>>;

        fn slot_signer_index<P: PublicKey>(signer: &Self::SlotSigner<P>) -> Participant;
        fn slot_signer_mark_spent<P: PublicKey>(
            signer: &mut Self::SlotSigner<P>,
            slot: u32,
        ) -> bool;
        fn slot_signer_sign<P: PublicKey, D: Digest>(
            signer: &mut Self::SlotSigner<P>,
            slot: u32,
            subject: Subject<'_, D>,
        ) -> Option<N::Vote>;

        fn verify_attestation<P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            subject: Subject<'_, D>,
            signer: Participant,
            vote: N::Vote,
            strategy: &impl Strategy,
        ) -> bool;

        fn verify_attestations<P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            subject: Subject<'_, D>,
            batch: Vec<(Participant, N::Vote)>,
            strategy: &impl Strategy,
        ) -> (Vec<(Participant, N::Vote)>, Vec<Participant>);

        fn assemble_partial<P: PublicKey>(
            verifier: &Self::Verifier<P>,
            votes: Vec<(Participant, N::Vote)>,
            strategy: &impl Strategy,
        ) -> Result<N::Cert, AssemblyError>;

        fn verify_certificates_partial<'a, P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::Verifier<P>,
            rng: &mut R,
            batch: &[(Subject<'a, D>, &'a N::Cert)],
            strategy: &impl Strategy,
        ) -> Vec<bool>;

        fn max_certificate_size<P: PublicKey>(participants: u32) -> usize;

        fn aligned_super_tree<P: PublicKey>(
            verifier: &Self::Verifier<P>,
            strategy: &impl Strategy,
        ) -> Option<Self::SuperTree<P>>;

        fn super_tree_commitment<P: PublicKey>(
            tree: &Self::SuperTree<P>,
        ) -> AlignedEpochCommitment<N::Digest>;

        fn prove_certificate<P: PublicKey>(
            tree: &Self::SuperTree<P>,
            cert: N::Cert,
        ) -> Option<N::LightCert<P>>;

        fn new_light_verifier<P: PublicKey>(
            ns: &[u8],
            commitment: AlignedEpochCommitment<N::Digest>,
        ) -> Option<Self::LightVerifier<P>>;

        fn light_cert_slots_match<P: PublicKey>(cert: &N::LightCert<P>, expected_slot: u32)
        -> bool;

        fn light_cert_signers<P: PublicKey>(cert: &N::LightCert<P>) -> &Signers;

        fn verify_light_certificates_partial<'a, P: PublicKey, R: CryptoRng, D: Digest>(
            verifier: &Self::LightVerifier<P>,
            rng: &mut R,
            batch: &[(Subject<'a, D>, &'a N::LightCert<P>)],
            strategy: &impl Strategy,
        ) -> Vec<bool>;

        fn max_light_certificate_size<P: PublicKey>(participants: u32) -> usize;

        #[cfg(feature = "mocks")]
        fn build_mock_tree(
            seed: [u8; commonware_cryptography_wots_c::SEED_LEN],
            label: commonware_cryptography_wots_c::Label,
            active_roots: NonZeroUsize,
            strategy: &impl Strategy,
        ) -> (N::Tree, N::Roots);
    }

    pub trait SealedNotarizer: Sized {
        type Engine: NotarizeEngine<Self>
        where
            Self: Notarizer;
    }
}

/// Sealed Tier-1 `Notarize` engine for a three-tier Simplex QUASI [Suite].
///
/// Implemented for [WotsNotarize] and [SugarNotarize].
pub trait Notarizer:
    Copy + Debug + Default + Eq + Hash + Ord + Send + Sync + 'static + private::SealedNotarizer
{
    /// Shared 32-byte digest across the suite.
    type Digest: Digest + FixedArray<32>;
    /// Hasher deriving epoch namespaces, commitments and super-trees.
    type Hasher: SecretHasher<Digest = Self::Digest>;
    /// Epoch tree layout for Tier-1 `Notarize` keys (1 slot per view).
    type Layout: EpochConfig;
    /// Published per-validator epoch roots.
    type Roots: Clone
        + Debug
        + Eq
        + Hash
        + Ord
        + Write
        + Read<Cfg = ()>
        + FixedSize
        + Send
        + Sync
        + 'static;
    /// Local per-validator signing tree.
    type Tree: Send + Sync + 'static;
    /// One-time vote signature.
    type Vote: Clone
        + Debug
        + Eq
        + Hash
        + Write
        + Read<Cfg = ()>
        + FixedSize
        + Send
        + Sync
        + 'static;
    /// Full consensus certificate.
    type Cert: Clone
        + Debug
        + Eq
        + Hash
        + Write
        + Read<Cfg = usize>
        + EncodeSize
        + Send
        + Sync
        + 'static;
    /// Light-client certificate (consensus certificate + aligned proof).
    type LightCert<P: PublicKey>: Clone
        + Debug
        + Eq
        + Hash
        + Write
        + Read<Cfg = usize>
        + EncodeSize
        + Send
        + Sync
        + 'static;
}

/// Tier-1 aligned WOTS+C `Notarize` engine (supports all `N3f1` committee sizes, including
/// `n = 3f + 1`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WotsNotarize<V: WotsVariant, EW: EpochConfig>(PhantomData<(V, EW)>);

impl<V: WotsVariant, EW: EpochConfig> private::SealedNotarizer for WotsNotarize<V, EW> {
    type Engine = Self;
}

impl<V: WotsVariant, EW: EpochConfig> Notarizer for WotsNotarize<V, EW> {
    type Digest = V::Digest;
    type Hasher = V::Hasher;
    type Layout = EW;
    type Roots = wots_consensus::EpochRoots<V, EW>;
    type Tree = wots_consensus::EpochTree<V, EW>;
    type Vote = wots_consensus::VoteSignature<V, EW>;
    type Cert = wots_consensus::Certificate<V, EW>;
    type LightCert<P: PublicKey> = wots_consensus::AlignedLightCertificate<P, V, EW>;
}

impl<V: WotsVariant, EW: EpochConfig> private::NotarizeEngine<Self> for WotsNotarize<V, EW> {
    const ROSTER_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_ROSTER";
    const NOTARIZE_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_WOTS";
    const QUASI_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_QUASI";
    const COUNTER_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_COUNTER";
    const FALLBACK_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_WOTS_C_QUASI_FALLBACK";

    type SlotSigner<P: PublicKey> = wots_consensus::SlotSigner<P, V, EW, Namespace>;
    type Verifier<P: PublicKey> = aligned_wots::Scheme<P, V, EW>;
    type SuperTree<P: PublicKey> = wots_consensus::AlignedEpochSuperTree<P, V, EW>;
    type LightVerifier<P: PublicKey> = aligned_wots::AlignedLightVerifier<P, V, EW>;

    fn write_params(out: &mut [u8; MAX_NOTARIZE_PARAMS]) -> usize {
        let p = wots_consensus::parameters::<V, EW>();
        out[..p.len()].copy_from_slice(&p);
        p.len()
    }

    fn supports_committee(_participants: NonZeroU32) -> bool {
        true
    }

    fn tree_max_slots(tree: &Self::Tree) -> usize {
        tree.max_slots()
    }

    fn vote_slot(vote: &Self::Vote) -> u32 {
        vote.slot
    }

    fn cert_slots_match(cert: &Self::Cert, expected_slot: u32) -> bool {
        cert.signatures().iter().all(|s| s.slot == expected_slot)
    }

    fn cert_signers(cert: &Self::Cert) -> &Signers {
        cert.signers()
    }

    fn cert_len(cert: &Self::Cert) -> usize {
        cert.signatures().len()
    }

    fn cert_entries(cert: &Self::Cert) -> Vec<(Participant, Self::Vote)> {
        cert.signers()
            .iter()
            .zip(cert.signatures().iter().cloned())
            .collect()
    }

    fn new_verifier_optional<P: PublicKey>(
        ns: &[u8],
        roots: Map<P, Option<Self::Roots>>,
    ) -> Option<Self::Verifier<P>> {
        aligned_wots::Scheme::verifier_optional(ns, roots)
    }

    fn has_roots<P: PublicKey>(verifier: &Self::Verifier<P>, signer: Participant) -> bool {
        verifier.has_roots(signer)
    }

    fn new_slot_signer<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        tree: Self::Tree,
    ) -> Option<Self::SlotSigner<P>> {
        verifier.slot_signer(tree)
    }

    fn slot_signer_index<P: PublicKey>(signer: &Self::SlotSigner<P>) -> Participant {
        signer.index()
    }

    fn slot_signer_mark_spent<P: PublicKey>(signer: &mut Self::SlotSigner<P>, slot: u32) -> bool {
        signer.mark_spent(slot)
    }

    fn slot_signer_sign<P: PublicKey, D: Digest>(
        signer: &mut Self::SlotSigner<P>,
        slot: u32,
        subject: Subject<'_, D>,
    ) -> Option<Self::Vote> {
        signer.sign(slot, subject)
    }

    fn verify_attestation<P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::Verifier<P>,
        rng: &mut R,
        subject: Subject<'_, D>,
        signer: Participant,
        vote: Self::Vote,
        strategy: &impl Strategy,
    ) -> bool {
        verifier.verify_attestation(
            rng,
            subject,
            &Attestation {
                signer,
                signature: vote.into(),
            },
            strategy,
        )
    }

    fn verify_attestations<P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::Verifier<P>,
        rng: &mut R,
        subject: Subject<'_, D>,
        batch: Vec<(Participant, Self::Vote)>,
        strategy: &impl Strategy,
    ) -> (Vec<(Participant, Self::Vote)>, Vec<Participant>) {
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

    fn assemble_partial<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        votes: Vec<(Participant, Self::Vote)>,
        strategy: &impl Strategy,
    ) -> Result<Self::Cert, AssemblyError> {
        let atts = NonEmpty::try_new(votes.into_iter().map(|(signer, vote)| Attestation {
            signer,
            signature: vote.into(),
        }))
        .ok_or(AssemblyError::InsufficientAttestations(1, 0))?;
        verifier.assemble(atts, strategy)
    }

    fn verify_certificates_partial<'a, P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::Verifier<P>,
        rng: &mut R,
        batch: &[(Subject<'a, D>, &'a Self::Cert)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        verifier.verify_certificates(rng, batch, strategy)
    }

    fn max_certificate_size<P: PublicKey>(participants: u32) -> usize {
        aligned_wots::Scheme::<P, V, EW>::max_certificate_size(participants)
    }

    fn aligned_super_tree<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        strategy: &impl Strategy,
    ) -> Option<Self::SuperTree<P>> {
        verifier.aligned_epoch_super_tree(strategy)
    }

    fn super_tree_commitment<P: PublicKey>(
        tree: &Self::SuperTree<P>,
    ) -> AlignedEpochCommitment<Self::Digest> {
        tree.commitment()
    }

    fn prove_certificate<P: PublicKey>(
        tree: &Self::SuperTree<P>,
        cert: Self::Cert,
    ) -> Option<Self::LightCert<P>> {
        tree.prove_certificate(cert)
    }

    fn new_light_verifier<P: PublicKey>(
        ns: &[u8],
        commitment: AlignedEpochCommitment<Self::Digest>,
    ) -> Option<Self::LightVerifier<P>> {
        Some(aligned_wots::AlignedLightVerifier::new(ns, commitment))
    }

    fn light_cert_slots_match<P: PublicKey>(cert: &Self::LightCert<P>, expected_slot: u32) -> bool {
        cert.certificate
            .signatures()
            .iter()
            .all(|s| s.slot == expected_slot)
    }

    fn light_cert_signers<P: PublicKey>(cert: &Self::LightCert<P>) -> &Signers {
        cert.certificate.signers()
    }

    fn verify_light_certificates_partial<'a, P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::LightVerifier<P>,
        rng: &mut R,
        batch: &[(Subject<'a, D>, &'a Self::LightCert<P>)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        verifier.verify_certificates(rng, batch, strategy)
    }

    fn max_light_certificate_size<P: PublicKey>(participants: u32) -> usize {
        aligned_wots::AlignedLightVerifier::<P, V, EW>::max_certificate_size(participants)
    }

    #[cfg(feature = "mocks")]
    fn build_mock_tree(
        seed: [u8; commonware_cryptography_wots_c::SEED_LEN],
        label: commonware_cryptography_wots_c::Label,
        active_roots: NonZeroUsize,
        strategy: &impl Strategy,
    ) -> (Self::Tree, Self::Roots) {
        let tree =
            wots_consensus::EpochTree::<V, EW>::build_prefix(seed, label, active_roots, strategy);
        let roots = tree.roots();
        (tree, roots)
    }
}

/// Tier-1 aligned Salted Sugar-QUASI `Notarize` engine (supports `g = n - 3f >= g_min`
/// committees).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SugarNotarize<S: SugarVariant, ES: EpochConfig>(PhantomData<(S, ES)>);

impl<S: SugarVariant, ES: EpochConfig> private::SealedNotarizer for SugarNotarize<S, ES> {
    type Engine = Self;
}

impl<S: SugarVariant, ES: EpochConfig> Notarizer for SugarNotarize<S, ES> {
    type Digest = S::Digest;
    type Hasher = S::Hasher;
    type Layout = ES;
    type Roots = quasi_consensus::EpochRoots<S, ES>;
    type Tree = quasi_consensus::EpochTree<S, ES>;
    type Vote = quasi_consensus::VoteSignature<S, ES>;
    type Cert = quasi_consensus::Certificate<S, ES>;
    type LightCert<P: PublicKey> = quasi_consensus::AlignedLightCertificate<P, S, ES>;
}

impl<S: SugarVariant, ES: EpochConfig> private::NotarizeEngine<Self> for SugarNotarize<S, ES> {
    const ROSTER_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_ROSTER";
    const NOTARIZE_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_SUGAR";
    const QUASI_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_QUASI";
    const COUNTER_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_COUNTER";
    const FALLBACK_DOMAIN: &'static [u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_FALLBACK";

    type SlotSigner<P: PublicKey> = quasi_consensus::SlotSigner<P, S, ES, Namespace>;
    type Verifier<P: PublicKey> = quorum::QuorumVerifier<P, S, ES>;
    type SuperTree<P: PublicKey> = quasi_consensus::AlignedEpochSuperTree<P, S, ES>;
    type LightVerifier<P: PublicKey> = quorum::AlignedLightVerifier<P, S, ES>;

    fn write_params(out: &mut [u8; MAX_NOTARIZE_PARAMS]) -> usize {
        let p = sugar::parameters::<S, ES>();
        out[..p.len()].copy_from_slice(&p);
        p.len()
    }

    fn supports_committee(participants: NonZeroU32) -> bool {
        let slots = NonZeroUsize::new(ES::SLOTS).expect("SLOTS is non-zero");
        S::supports_committee_for_slots(participants, slots)
    }

    fn tree_max_slots(tree: &Self::Tree) -> usize {
        tree.max_slots()
    }

    fn vote_slot(vote: &Self::Vote) -> u32 {
        vote.slot
    }

    fn cert_slots_match(cert: &Self::Cert, expected_slot: u32) -> bool {
        cert.signatures().iter().all(|s| s.slot == expected_slot)
    }

    fn cert_signers(cert: &Self::Cert) -> &Signers {
        cert.signers()
    }

    fn cert_len(cert: &Self::Cert) -> usize {
        cert.signatures().len()
    }

    fn cert_entries(cert: &Self::Cert) -> Vec<(Participant, Self::Vote)> {
        cert.signers()
            .iter()
            .zip(cert.signatures().iter().cloned())
            .collect()
    }

    fn new_verifier_optional<P: PublicKey>(
        ns: &[u8],
        roots: Map<P, Option<Self::Roots>>,
    ) -> Option<Self::Verifier<P>> {
        quorum::QuorumVerifier::new_optional(ns, roots)
    }

    fn has_roots<P: PublicKey>(verifier: &Self::Verifier<P>, signer: Participant) -> bool {
        verifier.has_roots(signer)
    }

    fn new_slot_signer<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        tree: Self::Tree,
    ) -> Option<Self::SlotSigner<P>> {
        verifier.slot_signer(tree)
    }

    fn slot_signer_index<P: PublicKey>(signer: &Self::SlotSigner<P>) -> Participant {
        signer.index()
    }

    fn slot_signer_mark_spent<P: PublicKey>(signer: &mut Self::SlotSigner<P>, slot: u32) -> bool {
        signer.mark_spent(slot)
    }

    fn slot_signer_sign<P: PublicKey, D: Digest>(
        signer: &mut Self::SlotSigner<P>,
        slot: u32,
        subject: Subject<'_, D>,
    ) -> Option<Self::Vote> {
        signer.sign(slot, subject)
    }

    fn verify_attestation<P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::Verifier<P>,
        rng: &mut R,
        subject: Subject<'_, D>,
        signer: Participant,
        vote: Self::Vote,
        strategy: &impl Strategy,
    ) -> bool {
        verifier.verify_attestation(
            rng,
            subject,
            &Attestation {
                signer,
                signature: vote.into(),
            },
            strategy,
        )
    }

    fn verify_attestations<P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::Verifier<P>,
        rng: &mut R,
        subject: Subject<'_, D>,
        batch: Vec<(Participant, Self::Vote)>,
        strategy: &impl Strategy,
    ) -> (Vec<(Participant, Self::Vote)>, Vec<Participant>) {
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

    fn assemble_partial<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        votes: Vec<(Participant, Self::Vote)>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Cert, AssemblyError> {
        let atts = NonEmpty::try_new(votes.into_iter().map(|(signer, vote)| Attestation {
            signer,
            signature: vote.into(),
        }))
        .ok_or(AssemblyError::InsufficientAttestations(1, 0))?;
        verifier.assemble_with::<Part, _>(atts)
    }

    fn verify_certificates_partial<'a, P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::Verifier<P>,
        _rng: &mut R,
        batch: &[(Subject<'a, D>, &'a Self::Cert)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        verifier.verify_certificates_with::<Part, _>(batch, strategy)
    }

    fn max_certificate_size<P: PublicKey>(participants: u32) -> usize {
        quorum::QuorumVerifier::<P, S, ES>::max_certificate_size(participants)
    }

    fn aligned_super_tree<P: PublicKey>(
        verifier: &Self::Verifier<P>,
        strategy: &impl Strategy,
    ) -> Option<Self::SuperTree<P>> {
        verifier.aligned_epoch_super_tree(strategy)
    }

    fn super_tree_commitment<P: PublicKey>(
        tree: &Self::SuperTree<P>,
    ) -> AlignedEpochCommitment<Self::Digest> {
        tree.commitment()
    }

    fn prove_certificate<P: PublicKey>(
        tree: &Self::SuperTree<P>,
        cert: Self::Cert,
    ) -> Option<Self::LightCert<P>> {
        tree.prove_certificate(cert)
    }

    fn new_light_verifier<P: PublicKey>(
        ns: &[u8],
        commitment: AlignedEpochCommitment<Self::Digest>,
    ) -> Option<Self::LightVerifier<P>> {
        quorum::AlignedLightVerifier::new(ns, commitment)
    }

    fn light_cert_slots_match<P: PublicKey>(cert: &Self::LightCert<P>, expected_slot: u32) -> bool {
        cert.certificate
            .signatures()
            .iter()
            .all(|s| s.slot == expected_slot)
    }

    fn light_cert_signers<P: PublicKey>(cert: &Self::LightCert<P>) -> &Signers {
        cert.certificate.signers()
    }

    fn verify_light_certificates_partial<'a, P: PublicKey, R: CryptoRng, D: Digest>(
        verifier: &Self::LightVerifier<P>,
        _rng: &mut R,
        batch: &[(Subject<'a, D>, &'a Self::LightCert<P>)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        verifier.verify_certificates_with::<Part, _>(batch, strategy)
    }

    fn max_light_certificate_size<P: PublicKey>(participants: u32) -> usize {
        quorum::AlignedLightVerifier::<P, S, ES>::max_certificate_size(participants)
    }

    #[cfg(feature = "mocks")]
    fn build_mock_tree(
        seed: [u8; commonware_cryptography_wots_c::SEED_LEN],
        label: commonware_cryptography_wots_c::Label,
        active_roots: NonZeroUsize,
        strategy: &impl Strategy,
    ) -> (Self::Tree, Self::Roots) {
        let tree =
            quasi_consensus::EpochTree::<S, ES>::build_prefix(seed, label, active_roots, strategy);
        let roots = tree.roots();
        (tree, roots)
    }
}

/// Complete one-time suite configuration for a three-tier Simplex QUASI epoch.
///
/// Enforces that Tier-1 `Notarize`, Tier-1 `Finalize`/`Nullify` (Deterministic QUASI), and Tier-2
/// Counter WOTS+C share one [HashFamily] and 32-byte digest.
pub trait Suite: Copy + Debug + Default + Eq + Hash + Ord + Send + Sync + 'static {
    /// Shared hash family across all one-time tiers.
    type Hash: HashFamily<Hasher = Self::Hasher>;
    /// Shared 32-byte digest across all one-time tiers and [Checkpoint].
    type Digest: Digest + FixedArray<32>;
    /// Shared hasher deriving epoch namespaces, commitments and super-trees.
    type Hasher: SecretHasher<Digest = Self::Digest>;
    /// Tier-1 `Notarize` engine ([WotsNotarize] or [SugarNotarize]).
    type Notarize: Notarizer<Digest = Self::Digest, Hasher = Self::Hasher>;
    /// Tier-1 Deterministic QUASI variant for `Finalize` and `Nullify`.
    type Quasi: QuasiVariant<Hash = Self::Hash, Digest = Self::Digest, Hasher = Self::Hasher>;
    /// Tier-1 Deterministic QUASI epoch layout (2 slots per view).
    type QuasiLayout: EpochConfig;
    /// Tier-2 Counter WOTS+C variant.
    type Counter: WotsVariant<Digest = Self::Digest, Hasher = Self::Hasher>;
    /// Tier-2 Counter WOTS+C epoch layout.
    type CounterLayout: EpochConfig;
}

/// Concrete three-tier suite parameterized by Tier-1 `Notarize`, Tier-1 Deterministic QUASI, and
/// Tier-2 Counter WOTS+C over one shared hash family.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TieredSuite<N, Q, EQ, W, EC>(PhantomData<(N, Q, EQ, W, EC)>);

impl<N, Q, EQ, W, EC> Suite for TieredSuite<N, Q, EQ, W, EC>
where
    Q: QuasiVariant,
    EQ: EpochConfig,
    N: Notarizer<Digest = Q::Digest, Hasher = Q::Hasher>,
    W: WotsVariant<Digest = Q::Digest, Hasher = Q::Hasher>,
    EC: EpochConfig,
{
    type Hash = Q::Hash;
    type Digest = Q::Digest;
    type Hasher = Q::Hasher;
    type Notarize = N;
    type Quasi = Q;
    type QuasiLayout = EQ;
    type Counter = W;
    type CounterLayout = EC;
}

/// Three-tier suite using aligned WOTS+C for Tier-1 `Notarize` (all `N3f1` committees).
pub type WotsSuite<V, EW, Q, EQ, W, EC> = TieredSuite<WotsNotarize<V, EW>, Q, EQ, W, EC>;

/// Three-tier suite using aligned Salted Sugar-QUASI for Tier-1 `Notarize` (`g = n - 3f >= g_min`
/// committees).
pub type SugarSuite<S, ES, Q, EQ, W, EC> = TieredSuite<SugarNotarize<S, ES>, Q, EQ, W, EC>;

/// Per-validator epoch registrations bundled across all three tiers of suite `S`.
///
/// Any one-time tier may be omitted (`None`) if its roots were not registered in time for the
/// epoch snapshot. The stateless fallback public key is always required.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Registration<S: Suite, F: PublicKey> {
    /// Optional Tier-1 `Notarize` epoch roots.
    pub notarize: Option<<S::Notarize as Notarizer>::Roots>,
    /// Optional Tier-1 Deterministic QUASI `Finalize`/`Nullify` epoch roots.
    pub quasi: Option<quasi_consensus::EpochRoots<S::Quasi, S::QuasiLayout>>,
    /// Optional Tier-2 Counter WOTS+C epoch roots.
    pub counter: Option<wots_consensus::EpochRoots<S::Counter, S::CounterLayout>>,
    /// Mandatory Tier-3 stateless fallback public key.
    pub fallback: F,
}

/// Local validator signing keys bundled across all three tiers of suite `S`.
///
/// Any one-time tree may be `None` when its roots were not registered or local state was lost,
/// causing the signer to degrade to the next available tier (`Tier-1 -> Counter -> Fallback`).
pub struct Keys<S: Suite, K: Signer> {
    /// Optional Tier-1 `Notarize` epoch tree (covering at least `horizon` slots when present).
    pub notarize: Option<<S::Notarize as Notarizer>::Tree>,
    /// Optional Tier-1 Deterministic QUASI epoch tree (covering at least `2 * horizon` slots).
    pub quasi: Option<quasi_consensus::EpochTree<S::Quasi, S::QuasiLayout>>,
    /// Optional Tier-2 Counter WOTS+C epoch tree (full tree covering `CounterLayout::SLOTS`).
    ///
    /// Once a validator restarts with `counter: None` in an epoch, its journal stops pinning spent
    /// counter slots. Do not re-supply the same tree later in that epoch unless the highest spent
    /// slot is recovered independently.
    pub counter: Option<wots_consensus::EpochTree<S::Counter, S::CounterLayout>>,
    /// Mandatory Tier-3 stateless fallback signer.
    pub fallback: K,
}

/// Validates committee size and [ViewHorizon] compatibility for suite `S` before provisioning
/// epoch keys.
pub fn check_config<S: Suite>(participants: NonZeroU32, horizon: ViewHorizon) -> Result<(), Error> {
    if !horizon
        .layouts_compatible::<<S::Notarize as Notarizer>::Layout, S::QuasiLayout, S::CounterLayout>(
        )
    {
        return Err(Error::IncompatibleHorizon);
    }
    if !<S::Notarize as private::SealedNotarizer>::Engine::supports_committee(participants) {
        return Err(Error::UnsupportedNotarizeCommittee {
            participants: participants.get(),
            slots: <S::Notarize as Notarizer>::Layout::SLOTS,
        });
    }
    let quasi_slots = NonZeroUsize::new(S::QuasiLayout::SLOTS).expect("SLOTS is non-zero");
    if !S::Quasi::supports_committee_for_slots(participants, quasi_slots) {
        return Err(Error::UnsupportedQuasiCommittee {
            participants: participants.get(),
            slots: S::QuasiLayout::SLOTS,
        });
    }
    Ok(())
}

/// Per-subject routing decision across Tier 1 and overflow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Route {
    /// Tier 1 (`1 <= view <= H1`): `Notarize` at assigned slot `view - 1` (plus optional overflow).
    Notarize(u32),
    /// Tier 1 (`1 <= view <= H1`): `Finalize` (`2*(v-1)`) or `Nullify` (`2*(v-1)+1`) (plus overflow).
    Quasi(u32),
    /// Overflow (`view > H1`): Counter WOTS+C and/or stateless fallback.
    Overflow,
}

impl Route {
    pub(crate) fn new<D: Digest>(
        epoch: Epoch,
        horizon: ViewHorizon,
        subject: Subject<'_, D>,
    ) -> Option<Self> {
        let round = match subject {
            Subject::Notarize { proposal } | Subject::Finalize { proposal } => proposal.round,
            Subject::Nullify { round } => round,
        };
        if round.epoch() != epoch {
            return None;
        }
        let view = round.view().get();
        let index = view.checked_sub(1)?;
        let h1 = u64::from(horizon.get());
        if index < h1 {
            return Some(match subject {
                Subject::Notarize { .. } => Self::Notarize(index as u32),
                Subject::Finalize { .. } => Self::Quasi(2 * index as u32),
                Subject::Nullify { .. } => Self::Quasi(2 * index as u32 + 1),
            });
        }
        Some(Self::Overflow)
    }
}

pub(crate) fn roster_commitment<S: Suite>(
    roster: &BiMap<impl PublicKey, impl PublicKey>,
) -> S::Digest {
    let domain = <S::Notarize as private::SealedNotarizer>::Engine::ROSTER_DOMAIN;
    S::Hasher::hash(&[domain, &roster.encode()])
}

pub(crate) fn namespaces<S: Suite>(
    base: &[u8],
    epoch: Epoch,
    horizon: ViewHorizon,
    roster: &S::Digest,
) -> (S::Digest, S::Digest, S::Digest, S::Digest) {
    let mut notarize_params = [0u8; MAX_NOTARIZE_PARAMS];
    let np_len =
        <S::Notarize as private::SealedNotarizer>::Engine::write_params(&mut notarize_params);
    let quasi_params = quasi_consensus::parameters::<S::Quasi, S::QuasiLayout>();
    let counter_params = wots_consensus::parameters::<S::Counter, S::CounterLayout>();
    let epoch_bytes = epoch.get().to_be_bytes();
    let horizon_bytes = horizon.get().to_be_bytes();

    // Only the application namespace has variable length, so it comes last.
    let derive = |domain: &[u8]| {
        S::Hasher::hash(&[
            domain,
            &epoch_bytes,
            &horizon_bytes,
            &notarize_params[..np_len],
            &quasi_params,
            &counter_params,
            roster.as_ref(),
            base,
        ])
    };
    (
        derive(<S::Notarize as private::SealedNotarizer>::Engine::NOTARIZE_DOMAIN),
        derive(<S::Notarize as private::SealedNotarizer>::Engine::QUASI_DOMAIN),
        derive(<S::Notarize as private::SealedNotarizer>::Engine::COUNTER_DOMAIN),
        derive(<S::Notarize as private::SealedNotarizer>::Engine::FALLBACK_DOMAIN),
    )
}
