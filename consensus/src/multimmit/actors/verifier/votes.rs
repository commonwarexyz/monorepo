//! A bounded cache of verified votes for certificate transcript discharge.

use crate::{
    multimmit::{
        machine::{VerificationCompletion, VerifyJob},
        scheme::Scheme,
        types::Artifact,
    },
    types::{Round, View},
};
use commonware_cryptography::Digest;
use commonware_runtime::telemetry::metrics::Histogram;
use std::{collections::BTreeMap, sync::Arc};

/// Votes and novotes this verifier verified, by view, for certificate transcript discharge.
///
/// The machine attaches the votes it has already accepted when it admits a certificate. In large
/// committees, most of the view's votes are still queued for verification at that moment. Jobs
/// consult this cache as they start, by which time this verifier has usually verified those votes.
pub(super) struct VerifiedVotes<S: Scheme, D: Digest> {
    views: BTreeMap<View, Vec<Arc<Artifact<S, D>>>>,
    max_view: View,
    per_view: usize,
}

impl<S: Scheme, D: Digest> VerifiedVotes<S, D> {
    /// Views kept behind the newest verified vote.
    ///
    /// A certificate job for a view usually starts within a few views of that view's votes, and
    /// each retained view holds at most two messages per participant.
    const RETAINED_VIEWS: u64 = 16;

    pub(super) const fn new(participants: usize) -> Self {
        Self {
            views: BTreeMap::new(),
            max_view: View::zero(),
            // One vote and one novote per participant bound a view's distinct messages.
            per_view: participants.saturating_mul(2),
        }
    }

    /// Caches one verified vote or novote of `view`.
    pub(super) fn record(&mut self, view: View, artifact: &Arc<Artifact<S, D>>) {
        if view > self.max_view {
            self.max_view = view;
        }
        let cutoff = View::new(self.max_view.get().saturating_sub(Self::RETAINED_VIEWS));
        if view < cutoff {
            return;
        }
        let messages = self.views.entry(view).or_default();
        if messages.len() < self.per_view
            && !messages
                .iter()
                .any(|existing| Arc::ptr_eq(existing, artifact))
        {
            messages.push(Arc::clone(artifact));
        }
        // Splitting only when a view falls out keeps the common case to one key comparison.
        if self
            .views
            .first_key_value()
            .is_some_and(|(&first, _)| first < cutoff)
        {
            self.views = self.views.split_off(&cutoff);
        }
    }

    /// Caches every valid vote and novote of a completed job and observes in `lag` how many views
    /// each trails the job's round.
    pub(super) fn record_job(
        &mut self,
        job: &VerifyJob<S, D>,
        completion: &VerificationCompletion<S, D>,
        round: Round,
        lag: &Histogram,
    ) {
        for (item, verdict) in job.items().iter().zip(completion.verdicts()) {
            let artifact = item.artifact();
            if !verdict.valid() || !matches!(artifact, Artifact::Vote(_) | Artifact::NoVote(_)) {
                continue;
            }
            let Some(view) = artifact.view() else {
                continue;
            };
            self.record(view, item.shared_artifact());
            lag.observe(round.view().get().saturating_sub(view.get()) as f64);
        }
    }

    /// Returns the cached messages of `view`.
    pub(super) fn known(&self, view: View) -> Vec<Arc<Artifact<S, D>>> {
        self.views.get(&view).cloned().unwrap_or_default()
    }
}
