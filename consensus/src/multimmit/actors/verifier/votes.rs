//! A bounded cache of verified votes for certificate transcript discharge.

use crate::{
    multimmit::{
        machine::{VerificationCompletion, VerifyJob},
        scheme::Scheme,
        types::Artifact,
    },
    types::{Attributable as _, Round, View},
};
use commonware_cryptography::Digest;
use commonware_runtime::telemetry::metrics::Histogram;
use std::{collections::BTreeMap, sync::Arc};

/// One view's verified vote and novote of each participant: slot `2 * participant` holds the vote
/// and the next one the novote.
type ViewMessages<S, D> = Vec<Option<Arc<Artifact<S, D>>>>;

/// Votes and novotes this verifier verified, by view, for certificate transcript discharge.
///
/// The machine attaches the votes it has already accepted when it admits a certificate. In large
/// committees, most of the view's votes are still queued for verification at that moment. Jobs
/// consult this cache as they start, by which time this verifier has usually verified those votes.
pub(super) struct VerifiedVotes<S: Scheme, D: Digest> {
    views: BTreeMap<View, ViewMessages<S, D>>,
    local_view: View,
    participants: usize,
}

impl<S: Scheme, D: Digest> VerifiedVotes<S, D> {
    /// Views kept behind the latest local verification round.
    ///
    /// A certificate job for a view usually starts within a few views of that view's votes.
    const RETAINED_VIEWS: u64 = 16;

    pub(super) const fn new(participants: usize) -> Self {
        Self {
            views: BTreeMap::new(),
            local_view: View::zero(),
            participants,
        }
    }

    /// Move the retention window only on local progress. An authenticated
    /// peer can vote ahead of us, and jobs can complete out of order.
    pub(super) fn advance(&mut self, local_view: View) {
        if local_view <= self.local_view {
            return;
        }
        self.local_view = local_view;
        let cutoff = View::new(local_view.get().saturating_sub(Self::RETAINED_VIEWS));
        // Splitting only when a view falls out keeps the common case to one key comparison.
        if self
            .views
            .first_key_value()
            .is_some_and(|(&first, _)| first < cutoff)
        {
            self.views = self.views.split_off(&cutoff);
        }
    }

    /// Cache the first verified vote and novote of each signer within the local retention window.
    ///
    /// A signer can encode one message in many ways, so later copies must not take another
    /// signer's place.
    pub(super) fn record(&mut self, artifact: &Arc<Artifact<S, D>>) {
        let (signer, novote) = match artifact.as_ref() {
            Artifact::Vote(vote) => (vote.signer(), 0),
            Artifact::NoVote(vote) => (vote.signer(), 1),
            _ => return,
        };
        let Some(view) = artifact.view().filter(|view| {
            *view <= self.local_view && self.local_view.get() - view.get() <= Self::RETAINED_VIEWS
        }) else {
            return;
        };
        let messages = self
            .views
            .entry(view)
            .or_insert_with(|| vec![None; self.participants.saturating_mul(2)]);
        if let Some(slot) = messages.get_mut(2 * usize::from(signer) + novote) {
            slot.get_or_insert_with(|| Arc::clone(artifact));
        }
    }

    /// Caches valid votes and novotes within the local window. Records how
    /// many views each valid message trails the job's round.
    pub(super) fn record_job(
        &mut self,
        job: &VerifyJob<S, D>,
        completion: &VerificationCompletion<S, D>,
        round: Round,
        lag: &Histogram,
    ) {
        self.advance(round.view());
        for (item, verdict) in job.items().iter().zip(completion.verdicts()) {
            let artifact = item.artifact();
            if !verdict.valid() || !matches!(artifact, Artifact::Vote(_) | Artifact::NoVote(_)) {
                continue;
            }
            let Some(view) = artifact.view() else {
                continue;
            };
            self.record(item.shared_artifact());
            lag.observe(round.view().get().saturating_sub(view.get()) as f64);
        }
    }

    /// Returns the cached messages of `view`.
    pub(super) fn known(&self, view: View) -> Vec<Arc<Artifact<S, D>>> {
        self.views
            .get(&view)
            .into_iter()
            .flatten()
            .flatten()
            .cloned()
            .collect()
    }
}
