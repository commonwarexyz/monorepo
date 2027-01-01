//! Epoch registration splitting, subject routing, and role namespace derivation.

use super::{
    Certificate, DECISION_DOMAIN, Error, FALLBACK_DOMAIN, NOTARIZE_DOMAIN, Suite,
    proof::{CertificateParts, OneTime},
    suite::{EngineOf, private::Engine as _},
};
use crate::{
    Roundable,
    simplex::{scheme::fallback, types::Subject},
    types::Epoch,
};
use commonware_cryptography::{Digest, Hasher, PublicKey, Signer, certificate::Signers};
use commonware_cryptography_quasi::consensus::{self as quasi_consensus, EpochConfig as _};
use commonware_utils::{
    Widen,
    ordered::{BiMap, Map},
};
use core::num::NonZeroU32;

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

/// One validator's local signing keys for an epoch of suite `S`.
///
/// Pass full trees that match the participant's registered roots, or `None` for any role whose
/// roots were omitted or whose local state was lost.
pub struct Keys<S: Suite, K: Signer> {
    /// Optional full `Notarize` epoch tree.
    pub notarize: Option<S::NotarizeTree>,
    /// Optional full Deterministic QUASI epoch tree.
    pub decision: Option<quasi_consensus::EpochTree<S::Decision, S::DecisionLayout>>,
    /// Mandatory stateless fallback signer.
    pub fallback: K,
}

/// Deterministic QUASI decision epoch roots for suite `S`.
type DecisionRoots<S> =
    quasi_consensus::EpochRoots<<S as Suite>::Decision, <S as Suite>::DecisionLayout>;

/// Per-role root maps and fallback roster split from validated epoch registrations.
pub(super) struct SplitRegistrations<P: PublicKey, S: Suite, F: PublicKey> {
    /// Validated committee size.
    pub(super) committee_size: NonZeroU32,
    /// Number of validators that registered `Notarize` roots.
    pub(super) registered_notarize: usize,
    /// Number of validators that registered Deterministic QUASI decision roots.
    pub(super) registered_decision: usize,
    /// Ordered `Notarize` root registrations.
    pub(super) notarize_roots: Map<P, Option<S::NotarizeRoots>>,
    /// Ordered Deterministic QUASI decision root registrations.
    pub(super) decision_roots: Map<P, Option<DecisionRoots<S>>>,
    /// Bijective mapping from validator identities to stateless fallback public keys.
    pub(super) fallback_keys: BiMap<P, F>,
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

/// Role and slot that sign a subject.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Route {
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
    pub(super) fn new<S: Suite, D: Digest>(epoch: Epoch, subject: Subject<'_, D>) -> Option<Self> {
        let round = subject.round();
        if round.epoch() != epoch {
            return None;
        }

        // View 0 has no slot. An index past u32 is past every layout.
        let index = round.view().get().checked_sub(1)?;
        let Ok(slot) = u32::try_from(index) else {
            return Some(Self::Fallback);
        };

        // Compare before doubling so the decision slot cannot overflow.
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

    /// Checks that a certificate matches this route and slot, and that its present signer bitmaps
    /// are non-empty, disjoint, and form an `N3f1` quorum.
    pub(super) fn accepts_certificate<'a, S: Suite, N, D, F>(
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
        // The one-time part must match the route and every vote must carry its slot. A
        // certificate without a one-time part is valid on any route.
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

        // Check that present signer bitmaps are non-empty, disjoint, and reach quorum.
        fallback::has_quorum(participants, primary_signers, fb.map(fallback_signers))
            .then_some((one_time, fb))
    }
}

/// Derived per-role namespaces for one epoch and committee roster.
pub(super) struct Namespaces<D> {
    /// Derived namespace for one-time `Notarize` votes.
    pub(super) notarize: D,
    /// Derived namespace for Deterministic QUASI `Finalize` and `Nullify` votes.
    pub(super) decision: D,
    /// Derived namespace for stateless fallback votes.
    pub(super) fallback: D,
}

/// Derives the `Notarize`, Deterministic QUASI, and fallback namespaces.
pub(super) fn namespaces<S: Suite>(
    base: &[u8],
    epoch: Epoch,
    roster: &S::Digest,
) -> Namespaces<S::Digest> {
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
