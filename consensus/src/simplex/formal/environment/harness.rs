//! The driver supplies facts collected by the voter before attempting a
//! reservation. In production, the round obtains these facts from its
//! proposal slot, its stored notarization, and the application's
//! certification verdict. In particular, the production slot supplies the
//! proposal for both eligibility and signing in the same synchronous call.
//!
//! Requests represent a single local signer and a single (epoch, view).
//! The caller handles current-view/lookahead admission, parent binding,
//! same-term coverage, and journal replay separately. A reservation may
//! be consumed without a signature if this instance has no signing key.
//!
//! `ThreeFPlusOne` and `FixedEpochs` adapt production's quorum and epoch arithmetic
//! to the lawful traits of `impl_spec`.

use crate::{
    fixed_epoch,
    impl_spec::{LawfulEpocher, LawfulFaults},
    signing::Signing,
    slot_core::Slot,
    threshold::{max_faults_3f1, quorum_size},
};

#[derive(Clone, Copy)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Request {
    Notarize {
        verified: bool,
    },
    Nullify,
    Finalize {
        unequivocated: bool,
        notarization: bool,
        certified: bool,
    },
}

/// Drives the proposal slot once its parent binding and application verdict
/// are established. The caller has already matched the authenticated subject.
pub(crate) fn notarize_verified(signing: &mut Signing<(), ()>, local: bool) -> bool {
    let mut slot = Slot::new();
    if local {
        if let Err(()) = slot.try_record_verified(()) {
            return false;
        }
    } else {
        slot.update_vote(&());
        if !slot.mark_verified() {
            return false;
        }
    }
    slot.notarize_candidate(signing).is_some()
}

/// Reads the projection of the local timeout index onto one known vote.
pub(crate) fn blocking_timeout(
    term_start: u64,
    view: u64,
    finalized: u64,
    recorded: Option<u64>,
) -> Option<u64> {
    crate::finality::blocking_nullify(term_start, view, finalized, |start, end| match recorded {
        Some(vote) if start <= vote && vote < end => Some(vote),
        _ => None,
    })
}

/// The `3f + 1` fault model. Its methods call `max_faults_3f1` and `quorum_size`,
/// the same functions that production's `N3f1` calls after converting its argument.
pub struct ThreeFPlusOne;

impl LawfulFaults for ThreeFPlusOne {
    fn max_faults(n: u32) -> u32 {
        max_faults_3f1(n)
    }

    fn quorum(n: u32) -> u32 {
        quorum_size(n, max_faults_3f1(n))
    }
}

/// The fixed epoch strategy of the given length. Its lookups call `fixed_epoch::containing`
/// and `fixed_epoch::bounds`, the same functions that production's `FixedEpocher` calls.
/// Production rejects a length below two at construction; such a strategy supports no height.
pub struct FixedEpochs {
    pub length: u64,
}

impl LawfulEpocher for FixedEpochs {
    fn containing(&self, height: u64) -> Option<(u64, u64, u64)> {
        if self.length <= 1 {
            return None;
        }
        fixed_epoch::containing(self.length, height)
    }

    fn bounds(&self, epoch: u64) -> Option<(u64, u64)> {
        if self.length <= 1 {
            return None;
        }
        fixed_epoch::bounds(self.length, epoch)
    }
}
