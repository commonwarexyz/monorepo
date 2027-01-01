//! Bounded view-proof and DA-certificate requests and completions.
//!
//! The machine requests view proofs to leave a view, check a skipped view, or learn whether
//! a peer holds a newer L-QC. It keeps at most one request per view and cancels it when the
//! proof arrives by any route or the need for it ends.
//!
//! On a chain with zero proposal depth and no vote extensions, advancing the tip requires a DA
//! certificate. If the tip stays ahead of the local certified height for a view, the machine
//! asks peers for a newer certificate. This recovers a missed broadcast even after peers stop
//! forwarding the certificate. At most one request is outstanding per chain.

use super::{
    capability::Capabilities,
    job::{Generation, IdSequence, Issued, SequenceId},
};
use crate::{
    multimmit::{
        scheme::Scheme,
        types::{ArtifactId, ChainId, DaCertificate, ViewProof},
    },
    types::{Height, View},
};
use commonware_cryptography::Digest;
use core::mem::{replace, take};
use std::collections::BTreeMap;

/// An answer correlated to the request it was fetched for.
#[derive(Clone, Debug)]
pub(crate) struct Completion<J, V> {
    job: J,
    value: V,
}

impl<J: Copy, V> Completion<J, V> {
    /// Creates a completion for one machine-issued request.
    pub(crate) const fn new(job: J, value: V) -> Self {
        Self { job, value }
    }

    /// Returns the request this completes.
    pub(crate) const fn job(&self) -> J {
        self.job
    }

    /// Returns the decoded answer.
    pub(crate) const fn value(&self) -> &V {
        &self.value
    }

    /// Returns the decoded answer, consuming the completion.
    pub(crate) fn into_value(self) -> V {
        self.value
    }
}

/// A completion of one view-proof request.
pub(crate) type ResolutionCompletion<S, D> = Completion<ResolutionJob, ViewProof<S, D>>;

/// A completion of one DA-certificate request.
pub(crate) type CertificateCompletion<S, D> = Completion<CertificateJob, DaCertificate<S, D>>;

/// Why the machine refused an answer. The request stays open for another peer's answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The answer fails a check that every correct peer makes before it serves one.
    Invalid,
    /// The answer may be sound, but this node cannot use it.
    Unusable,
}

/// Identifies one volatile resolution request within a process generation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ResolutionId(u64);

impl ResolutionId {
    /// Returns the generation-local sequence.
    pub(crate) const fn get(self) -> u64 {
        self.0
    }
}

impl SequenceId for ResolutionId {
    fn at(sequence: u64) -> Self {
        Self(sequence)
    }
}

/// Why the machine needs a view proof. A covering L-QC satisfies every request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ViewRequirement {
    /// Any proof that covers the view.
    Exit,
    /// A nullification or covering L-QC. A V-QC does not satisfy it.
    Nullification,
    /// Ask a peer for its floor using the ordinary exit query. A peer whose floor is no higher
    /// returns an exact exit, which ends this view's probe without earning the peer credit.
    FloorProbe,
}

impl ViewRequirement {
    /// Returns whether `proof` satisfies this requirement for `view`.
    pub(crate) fn accepts<S: Scheme, D: Digest>(self, view: View, proof: &ViewProof<S, D>) -> bool {
        proof.covers(view) && !(self == Self::Nullification && matches!(proof, ViewProof::Vqc(_)))
    }
}

/// A bounded, deduplicated want for a view proof: a V-QC, nullification, or covering L-QC for
/// one view.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ResolutionJob {
    pub(crate) requirement: ViewRequirement,
    issued: Issued<ResolutionId>,
    view: View,
}

impl ResolutionJob {
    #[cfg(test)]
    pub(crate) const fn new(issued: Issued<ResolutionId>, view: View) -> Self {
        Self {
            issued,
            view,
            requirement: ViewRequirement::Exit,
        }
    }

    /// Creates a job at `sequence` issued by `generation`.
    #[cfg(test)]
    pub(crate) const fn issue(sequence: u64, generation: Generation, view: View) -> Self {
        Self::new(Issued::new(ResolutionId(sequence), generation), view)
    }

    /// Returns the request's identity and issuing generation.
    pub(crate) const fn issued(self) -> Issued<ResolutionId> {
        self.issued
    }

    /// Returns the view to resolve.
    pub(crate) const fn view(self) -> View {
        self.view
    }
}

/// A bounded want for a DA certificate on one chain above a height.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CertificateJob {
    issued: Issued<ResolutionId>,
    chain: ChainId,
    after: Height,
}

impl CertificateJob {
    /// Creates a job. Production jobs are issued only by [`ResolutionState::request_certificate`].
    pub(crate) const fn new(issued: Issued<ResolutionId>, chain: ChainId, after: Height) -> Self {
        Self {
            issued,
            chain,
            after,
        }
    }

    /// Creates a job at `sequence` issued by `generation`.
    #[cfg(test)]
    pub(crate) const fn issue(
        sequence: u64,
        generation: Generation,
        chain: ChainId,
        after: Height,
    ) -> Self {
        Self::new(
            Issued::new(ResolutionId(sequence), generation),
            chain,
            after,
        )
    }

    /// Returns the request's identity and issuing generation.
    pub(crate) const fn issued(self) -> Issued<ResolutionId> {
        self.issued
    }

    /// Returns the chain whose certificate is requested.
    pub(crate) const fn chain(self) -> ChainId {
        self.chain
    }

    /// Returns the height the certificate must be above.
    pub(crate) const fn after(self) -> Height {
        self.after
    }
}

/// Where one request stands.
#[derive(Clone, Debug)]
enum Status<V, D: Digest> {
    /// Waiting for a peer to answer.
    InFlight,
    /// The answer is being verified.
    Verifying(ArtifactId<D>),
    /// The answer waits for local admission capacity.
    Held(V),
}

/// The open requests of one kind, at most one per key.
///
/// A request and its fetch stay open until the machine no longer needs an answer. A refused
/// answer puts the request back in flight, so a faulty peer cannot end it.
pub(crate) struct Requests<K, J, V, D: Digest>(BTreeMap<K, (J, Status<V, D>)>);

impl<K: Copy + Ord, J: Copy + PartialEq, V, D: Digest> Requests<K, J, V, D> {
    /// Returns the open request for `key`.
    pub(crate) fn job(&self, key: K) -> Option<J> {
        self.0.get(&key).map(|(job, _)| *job)
    }

    /// Returns the keys with an open request.
    pub(crate) fn keys(&self) -> impl Iterator<Item = K> + '_ {
        self.0.keys().copied()
    }

    /// Returns the number of open requests.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether `job` is the open request for `key` and waits for an answer.
    pub(crate) fn awaits(&self, key: K, job: J) -> bool {
        self.0
            .get(&key)
            .is_some_and(|(open, status)| *open == job && matches!(status, Status::InFlight))
    }

    /// Marks the request for `key` as waiting on verification of the returned `artifact`.
    pub(crate) fn verify(&mut self, key: K, artifact: ArtifactId<D>) {
        if let Some((_, status)) = self.0.get_mut(&key) {
            *status = Status::Verifying(artifact);
        }
    }

    /// Keeps the answer for `key` until local admission has room for it.
    pub(crate) fn hold(&mut self, key: K, value: V) {
        if let Some((_, status)) = self.0.get_mut(&key) {
            *status = Status::Held(value);
        }
    }

    /// Takes the held answers to admit again, marking their requests in flight.
    pub(crate) fn take_held(&mut self) -> Vec<(K, V)> {
        self.0
            .iter_mut()
            .filter_map(
                |(key, (_, status))| match replace(status, Status::InFlight) {
                    Status::Held(value) => Some((*key, value)),
                    other => {
                        *status = other;
                        None
                    }
                },
            )
            .collect()
    }

    /// Returns the keys whose answer is `artifact`.
    pub(crate) fn answered_by(&self, artifact: ArtifactId<D>) -> Vec<K> {
        self.0
            .iter()
            .filter(|(_, (_, status))| matches!(status, Status::Verifying(id) if *id == artifact))
            .map(|(key, _)| *key)
            .collect()
    }

    /// Puts the request for `key` back in flight and returns it.
    pub(crate) fn reopen(&mut self, key: K) -> Option<J> {
        let (job, status) = self.0.get_mut(&key)?;
        *status = Status::InFlight;
        Some(*job)
    }

    /// Removes and returns the request for `key`.
    pub(crate) fn close(&mut self, key: K) -> Option<J> {
        self.0.remove(&key).map(|(job, _)| job)
    }
}

/// A view-proof request the machine could not issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ResolutionError {
    /// The generation-local request identifier overflowed.
    #[error("resolution identifier exhausted")]
    IdentifierExhausted,
}

/// Outstanding view-proof and DA-certificate requests.
pub(crate) struct ResolutionState<S: Scheme, D: Digest> {
    /// View-proof requests, at most one per view.
    pub(super) views: Requests<View, ResolutionJob, ViewProof<S, D>, D>,
    /// DA-certificate requests, at most one per chain.
    pub(super) certificates: Requests<ChainId, CertificateJob, DaCertificate<S, D>, D>,
    /// The view in which each chain was first seen placed above every certificate this node
    /// holds. A request waits one view, so a certificate already arriving with the placing leader
    /// block is not fetched again.
    pub(super) lagging: BTreeMap<ChainId, View>,
    /// The highest DA certificate per chain carried by an authenticated proof (a V-QC or L-QC
    /// embeds its leader block), waiting to be admitted and verified like any certificate.
    pub(super) carried: BTreeMap<ChainId, DaCertificate<S, D>>,
    /// The identifier sequence shared by view-proof and DA-certificate requests.
    ids: IdSequence<ResolutionId>,
    /// Resolver capabilities waiting to be emitted.
    pub(super) capabilities: Capabilities<S, D>,
    /// The current view at the last finality-floor recovery probe.
    pub(super) floor_probe_view: View,
}

impl<S: Scheme, D: Digest> ResolutionState<S, D> {
    /// Creates state with no outstanding requests.
    pub(super) const fn new() -> Self {
        Self {
            views: Requests(BTreeMap::new()),
            certificates: Requests(BTreeMap::new()),
            lagging: BTreeMap::new(),
            carried: BTreeMap::new(),
            ids: IdSequence::new(),
            capabilities: Capabilities::new(),
            floor_probe_view: View::zero(),
        }
    }

    /// Issues a job for `view`, unless one is outstanding or `limit` requests already are.
    pub(crate) fn request(
        &mut self,
        generation: Generation,
        view: View,
        requirement: ViewRequirement,
        limit: usize,
    ) -> Result<Option<ResolutionJob>, ResolutionError> {
        if self.views.0.contains_key(&view) || self.views.len() >= limit {
            return Ok(None);
        }
        let job = ResolutionJob {
            issued: self.issue(generation)?,
            view,
            requirement,
        };
        self.views.0.insert(view, (job, Status::InFlight));
        Ok(Some(job))
    }

    pub(super) fn requirement(&self, view: View) -> Option<ViewRequirement> {
        self.views.job(view).map(|job| job.requirement)
    }

    /// Issues the DA-certificate request for `chain` above `after`, unless one is outstanding.
    pub(crate) fn request_certificate(
        &mut self,
        generation: Generation,
        chain: ChainId,
        after: Height,
    ) -> Result<Option<CertificateJob>, ResolutionError> {
        if self.certificates.0.contains_key(&chain) {
            return Ok(None);
        }
        let job = CertificateJob::new(self.issue(generation)?, chain, after);
        self.certificates.0.insert(chain, (job, Status::InFlight));
        Ok(Some(job))
    }

    fn issue(&mut self, generation: Generation) -> Result<Issued<ResolutionId>, ResolutionError> {
        let id = self
            .ids
            .issue()
            .ok_or(ResolutionError::IdentifierExhausted)?;
        Ok(Issued::new(id, generation))
    }

    /// Takes the resolver capabilities issued since the last call.
    pub(crate) fn take_capabilities(&mut self) -> Capabilities<S, D> {
        take(&mut self.capabilities)
    }
}
