//! Exit selection and first forwarding of view certificates.

use super::{
    certificate::CertificateScan,
    claims::{Claim, ClaimKind},
    state::{ParkedExit, ViewState},
};
use crate::{
    Viewable as _,
    multimmit::{
        machine::verification::Observation,
        scheme::Scheme,
        types::{Artifact, LeaderBlock},
    },
    types::View,
};
use commonware_cryptography::Digest;
use std::{collections::BTreeSet, sync::Arc};

/// The certificate kind that exits a view.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ExitKind {
    /// A V-QC resolves before a nullification observed in the same cohort.
    Vqc,
    Nullification,
}

/// The resolution order of candidate exits: by input cohort, then by kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ExitKey {
    cohort: u64,
    kind: ExitKind,
}

impl ExitKey {
    /// Returns the key of a V-QC observed in `cohort`.
    pub(super) const fn vqc(cohort: u64) -> Self {
        Self {
            cohort,
            kind: ExitKind::Vqc,
        }
    }

    /// Returns the key of a nullification observed in `cohort`.
    pub(super) const fn nullification(cohort: u64) -> Self {
        Self {
            cohort,
            kind: ExitKind::Nullification,
        }
    }
}

/// The earliest unforwarded V-QC and nullification of one view, with their observations.
#[derive(Clone)]
pub(super) struct ForwardCandidates<S: Scheme, D: Digest> {
    pub(super) vqc: Option<(Observation, Arc<Artifact<S, D>>)>,
    pub(super) nullification: Option<(Observation, Arc<Artifact<S, D>>)>,
}

/// Inserts `view` into `set` when `member` holds and removes it otherwise.
pub(super) fn set_member(set: &mut BTreeSet<View>, view: View, member: bool) {
    if member {
        set.insert(view);
    } else {
        set.remove(&view);
    }
}

impl<S: Scheme, D: Digest> ViewState<S, D> {
    /// Returns the leader this validator votes for before it leaves through `exit`: the one a V-QC
    /// designates, if the validator can still vote in that view and the leader [follows the adopted
    /// predecessor](Self::follows_adopted).
    pub(crate) fn rescue<'a>(&self, exit: &'a Artifact<S, D>) -> Option<&'a LeaderBlock<S, D>> {
        let Artifact::Vqc(certificate) = exit else {
            return None;
        };
        (self.undecided(certificate.view()) && self.follows_adopted(certificate.leader()))
            .then(|| certificate.leader())
    }

    /// Returns the next certificate to forward: the earliest unforwarded V-QC or nullification of
    /// the lowest view that can forward one, by cohort.
    ///
    /// Only `current`, the views this node left through an exit of their own, and the `target` view
    /// qualify. A certificate of any other later view moves nobody yet, and one of a skipped view
    /// only repairs this node's own evidence, so both stay records.
    ///
    /// A view's certificate scan runs here, once per change of the view, and only for views up
    /// to the first that can forward each kind.
    pub(crate) fn next_forward(
        &mut self,
        current: View,
        target: Option<View>,
    ) -> Option<Arc<Artifact<S, D>>> {
        let views = |forwardable: &BTreeSet<View>| {
            let target = target.filter(|view| *view > current && forwardable.contains(view));
            forwardable
                .range(..=current)
                .copied()
                .filter(|view| {
                    *view == current
                        || self.vqc_forwarded(*view)
                        || self.nullification_forwarded(*view)
                })
                .chain(target)
                .collect::<Vec<_>>()
        };
        let vqc_views = views(&self.forwardable_vqcs);
        let nullification_views = views(&self.forwardable_nullifications);
        let vqc = vqc_views
            .into_iter()
            .find_map(|view| self.scanned_candidates(view).vqc.clone());
        let nullification = nullification_views
            .into_iter()
            .find_map(|view| self.scanned_candidates(view).nullification.clone());
        debug_assert!(self.forward_scans.iter().all(|(view, scanned)| {
            let fresh = self.forward_candidates(*view);
            fresh.vqc.map(|(observation, _)| observation)
                == scanned.vqc.as_ref().map(|(observation, _)| *observation)
                && fresh.nullification.map(|(observation, _)| observation)
                    == scanned
                        .nullification
                        .as_ref()
                        .map(|(observation, _)| *observation)
        }));

        // `min_by_key` keeps the first minimum, so a V-QC wins a cohort tie.
        [vqc, nullification]
            .into_iter()
            .flatten()
            .min_by_key(|(observation, _)| observation.cohort())
            .map(|(_, artifact)| artifact)
    }

    /// Returns whether this node holds an exit for `view`, forwarded or not.
    pub(crate) fn holds_exit(&self, view: View) -> bool {
        self.vqc_forwarded(view)
            || self.nullification_forwarded(view)
            || self.held_exit(view, false, false).is_some()
    }

    /// Returns the furthest verified exit of a view after the current one. It tells the node that
    /// the committee left its view behind, and the node may leave through it.
    pub(crate) fn later_exit(&self) -> Option<&Arc<Artifact<S, D>>> {
        let parked = self.parked_exit.as_ref().map(|exit| &exit.artifact);
        let held = self
            .views
            .range(self.current.next()..)
            .rev()
            .find_map(|(_, entry)| {
                let vqc = entry.vqc.records.first();
                let nullification = entry.nullification.records.as_ref();
                vqc.map(|(_, record)| record.value.arc())
                    .or_else(|| nullification.map(|(_, record)| record.value.arc()))
            });
        parked
            .into_iter()
            .chain(held)
            .max_by_key(|exit| exit.view())
            .filter(|exit| exit.view() > Some(self.current))
    }

    /// Returns whether `view` is further ahead than the parked exit.
    pub(crate) fn beyond_parked(&self, view: View) -> bool {
        self.parked_exit
            .as_ref()
            .is_none_or(|parked| parked.artifact.view() < Some(view))
    }

    /// Parks the verified `exit` unless the parked one is as far ahead.
    pub(crate) fn park(&mut self, exit: ParkedExit<S, D>) {
        if exit
            .artifact
            .view()
            .is_some_and(|view| self.beyond_parked(view))
        {
            self.parked_exit = Some(exit);
        }
    }

    /// Takes the parked exit once the node reached its view.
    pub(crate) fn take_parked(&mut self) -> Option<ParkedExit<S, D>> {
        self.parked_exit
            .take_if(|parked| parked.artifact.view() <= Some(self.current))
    }

    /// Returns the forwarding candidates of `view`, scanning it if it changed since its last scan.
    fn scanned_candidates(&mut self, view: View) -> &ForwardCandidates<S, D> {
        if !self.forward_scans.contains_key(&view) {
            let candidates = self.forward_candidates(view);
            self.forward_scans.insert(view, candidates);
        }
        &self.forward_scans[&view]
    }

    /// Returns the forwarding candidates of `view` that no earlier unresolved exit holds back,
    /// without the certificate scan that decides whether a local assembly holds them back.
    pub(super) fn unblocked_candidates(&self, view: View) -> ForwardCandidates<S, D> {
        let mut vqc = (!self.vqc_forwarded(view))
            .then(|| {
                let (_, record) = self.entry(view)?.vqc.records.first()?;
                Some((record.observation, Arc::clone(record.value.arc())))
            })
            .flatten();
        let mut nullification = (!self.nullification_forwarded(view))
            .then(|| {
                let (_, record) = self.entry(view)?.nullification.records.as_ref()?;
                Some((record.observation, Arc::clone(record.value.arc())))
            })
            .flatten();

        let wait_for_vqc = !self.vqc_forwarded(view);
        let wait_for_nullification = !self.nullification_forwarded(view);
        vqc = vqc.filter(|(observation, _)| {
            self.unresolved_exit(view, true, wait_for_nullification)
                .is_none_or(|unresolved| unresolved > ExitKey::vqc(observation.cohort()))
        });
        nullification = nullification.filter(|(observation, _)| {
            self.unresolved_exit(view, wait_for_vqc, true)
                .is_none_or(|unresolved| unresolved > ExitKey::nullification(observation.cohort()))
        });
        ForwardCandidates { vqc, nullification }
    }

    /// Returns the forwarding candidates of `view` that neither an earlier unresolved exit nor an
    /// earlier local assembly holds back.
    pub(super) fn forward_candidates(&self, view: View) -> ForwardCandidates<S, D> {
        let ForwardCandidates {
            mut vqc,
            mut nullification,
        } = self.unblocked_candidates(view);
        if vqc.is_none() && nullification.is_none() {
            return ForwardCandidates { vqc, nullification };
        }
        let wait_for_vqc = !self.vqc_forwarded(view);
        let wait_for_nullification = !self.nullification_forwarded(view);
        let scan = self.complete_certificate_scan(view);
        vqc = vqc.filter(|(observation, _)| {
            !self.local_exit_blocks(
                &scan,
                ExitKey::vqc(observation.cohort()),
                true,
                wait_for_nullification,
            )
        });
        nullification = nullification.filter(|(observation, _)| {
            !self.local_exit_blocks(
                &scan,
                ExitKey::nullification(observation.cohort()),
                wait_for_vqc,
                true,
            )
        });
        ForwardCandidates { vqc, nullification }
    }

    /// Returns whether a certificate this node can still assemble from `scan`, with no aggregation
    /// job pending, would exit the view no later than `candidate`.
    fn local_exit_blocks(
        &self,
        scan: &CertificateScan<S, D>,
        candidate: ExitKey,
        wait_for_vqc: bool,
        wait_for_nullification: bool,
    ) -> bool {
        if wait_for_vqc
            && self.pending_observation(scan.view, ExitKind::Vqc).is_none()
            && scan.best_vqc.as_ref().is_some_and(|local| {
                self.entry(scan.view)
                    .and_then(|entry| entry.vqc.assembled.get(&local.candidate.transcript.target))
                    .is_none_or(|messages| *messages != local.candidate.transcript.messages)
                    && ExitKey::vqc(local.candidate.observation.cohort()) <= candidate
            })
        {
            return true;
        }
        wait_for_nullification
            && !self
                .entry(scan.view)
                .is_some_and(|entry| entry.nullification.assembled)
            && self
                .pending_observation(scan.view, ExitKind::Nullification)
                .is_none()
            && scan.nullification.as_ref().is_some_and(|local| {
                ExitKey::nullification(local.observation.cohort()) <= candidate
            })
    }

    /// Returns the earliest exit this node holds for `view` and has not forwarded.
    pub(super) fn held_exit(
        &self,
        view: View,
        vqc_forwarded: bool,
        nullification_forwarded: bool,
    ) -> Option<ExitKey> {
        let vqc = (!vqc_forwarded)
            .then(|| {
                self.entry(view)
                    .and_then(|entry| entry.vqc.records.first())
                    .map(|(_, record)| ExitKey::vqc(record.observation.cohort()))
            })
            .flatten();
        let nullification = (!nullification_forwarded)
            .then(|| {
                self.entry(view)
                    .and_then(|entry| entry.nullification.records.as_ref())
                    .map(|(_, record)| ExitKey::nullification(record.observation.cohort()))
            })
            .flatten();
        vqc.into_iter().chain(nullification).min()
    }

    /// Returns the earliest exit for `view` that pending claims or jobs could still produce,
    /// counting V-QC sources only when `wait_for_vqc` and nullification sources only when
    /// `wait_for_nullification`.
    pub(super) fn unresolved_exit(
        &self,
        view: View,
        wait_for_vqc: bool,
        wait_for_nullification: bool,
    ) -> Option<ExitKey> {
        let vqc = wait_for_vqc
            .then(|| {
                [
                    self.claims.first_cohort(Claim::new(view, ClaimKind::Vqc)),
                    self.claims
                        .first_cohort(Claim::new(view, ClaimKind::Proposal)),
                    self.claims.first_message_cohort(view),
                    self.pending_observation(view, ExitKind::Vqc)
                        .map(Observation::cohort),
                ]
                .into_iter()
                .flatten()
                .min()
                .map(ExitKey::vqc)
            })
            .flatten();
        let nullification = wait_for_nullification
            .then(|| {
                [
                    self.claims
                        .first_cohort(Claim::new(view, ClaimKind::Nullification)),
                    self.claims.first_nullify_cohort(view),
                    self.pending_observation(view, ExitKind::Nullification)
                        .map(Observation::cohort),
                ]
                .into_iter()
                .flatten()
                .min()
                .map(ExitKey::nullification)
            })
            .flatten();
        vqc.into_iter().chain(nullification).min()
    }
}
