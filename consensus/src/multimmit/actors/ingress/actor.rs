//! The ingress task: receive and decode plane traffic, buffer it in fair lanes, and forward it.
//!
//! One task serves the three network planes, the voter's returned observation credits, and the
//! verifier it hosts. Each wake handles one verifier event, one credit return, or a run of ready
//! decodes, and then forwards buffered cohorts while observation credit remains.

use super::{
    Config, IngressLimits, Mailbox,
    lanes::{Cohort, DropReason, Group, LaneId, Lanes},
    mailbox::Message,
    metrics::Metrics as ActorMetrics,
    receiver::{Evidence, IngressOutcome, IngressReceiver, InvalidIngress},
};
use crate::{
    multimmit::{
        actors::{
            metrics::Traffic,
            util::Tether,
            verifier::{self, Verifier},
            voter::{Completions, Observations, Observed},
        },
        scheme::Scheme,
        types::{CodecConfig, EncodedBounds},
        wire::{EnvelopeConfig, Plane},
    },
    types::Epoch,
};
use commonware_actor::{Feedback, Unreliable, mailbox};
use commonware_cryptography::{Digest, Hasher};
use commonware_macros::{select, select_loop};
use commonware_p2p::Receiver;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell, telemetry::metrics::HistogramExt as _,
};
use commonware_utils::{Array, ordered::Set};
use rand_core::CryptoRng;
use std::{marker::PhantomData, num::NonZeroUsize, ops::ControlFlow, sync::Arc};
use tracing::{debug, debug_span, error};

/// Why the ingress actor stopped before shutdown.
#[derive(Debug, thiserror::Error)]
pub(super) enum Fatal {
    #[error("ingress worker panicked")]
    WorkerPanicked,
    #[error("received more observation credits than artifacts in flight")]
    ExcessCredits,
    #[error("voter observation path failed")]
    ObservationPath,
    #[error(transparent)]
    Verifier(#[from] verifier::Fatal),
}

/// One completed decode and the plane whose frame produced it.
pub(super) struct Arrival<P, S: Scheme, D: Digest> {
    pub(super) plane: Plane,
    pub(super) outcome: IngressOutcome<P, S, D>,
}

/// Decodes peer traffic on three planes and forwards fair bounded cohorts to the voter.
pub(crate) struct Actor<E, H, P, S, T, C>
where
    E: Clock + Metrics + Spawner,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    T: Strategy,
    C: Strategy,
{
    context: ContextCell<E>,
    epoch: Epoch,
    participants: Arc<Set<P>>,
    pub(super) strategy: T,
    pub(super) critical_strategy: C,
    codec: CodecConfig,
    bounds: EncodedBounds,
    limits: IngressLimits,
    tether: Tether,
    mailbox: mailbox::Receiver<Message>,
    pub(super) metrics: ActorMetrics,
    /// Set when the scheme resolves signing evidence from its peers.
    pub(crate) evidence: Option<Evidence<P, S, H::Digest>>,
    _types: PhantomData<(H, P, S)>,
}

impl<E, H, P, S, T, C> Actor<E, H, P, S, T, C>
where
    E: Clock + Metrics + Spawner,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    T: Strategy,
    C: Strategy,
{
    /// Creates the ingress actor and its control mailbox.
    pub(crate) fn new(context: E, config: Config<P, T, C>) -> (Self, Mailbox) {
        let metrics = ActorMetrics::new(&context);
        metrics.configure(config.limits, config.codec);
        let (sender, receiver) = mailbox::new(context.child("credits"), config.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                epoch: config.epoch,
                participants: config.participants,
                strategy: config.strategy,
                critical_strategy: config.critical_strategy,
                codec: config.codec,
                bounds: config.bounds,
                limits: config.limits,
                tether: config.tether,
                mailbox: receiver,
                metrics,
                evidence: None,
                _types: PhantomData,
            },
            Mailbox::new(sender),
        )
    }

    /// Starts the actor over already-registered fixed-epoch plane receivers, serving `verifier`
    /// on the same task.
    ///
    /// The loop serves the verifier's job messages and finished jobs before credits and network
    /// traffic, so a verification job the voter issues waits for at most the ingress turn already
    /// in progress. The task stops when either side stops.
    pub(crate) fn start(
        mut self,
        verifier: Verifier<E, H, S, T, C>,
        completions: Completions<S, H::Digest>,
        observations: Observations<P, S, H::Digest>,
        data: impl Receiver<Name = P>,
        consensus: impl Receiver<Name = P>,
        certificates: impl Receiver<Name = P>,
    ) -> Handle<()>
    where
        E: CryptoRng,
    {
        let tether = self.tether.clone();
        spawn_cell!(
            self.context,
            tether.hold(self.run(
                verifier,
                completions,
                observations,
                data,
                consensus,
                certificates
            ))
        )
    }

    async fn run(
        mut self,
        mut verifier: Verifier<E, H, S, T, C>,
        completions: Completions<S, H::Digest>,
        observations: Observations<P, S, H::Digest>,
        data: impl Receiver<Name = P>,
        consensus: impl Receiver<Name = P>,
        certificates: impl Receiver<Name = P>,
    ) where
        E: CryptoRng,
    {
        let mut ingress = self.ingress(data, consensus, certificates, observations.credits());
        match self
            .serve(&mut ingress, &mut verifier, &completions, &observations)
            .await
        {
            Ok(()) => {}
            Err(Fatal::Verifier(verifier::Fatal::VoterClosed)) => {
                debug!("voter stopped, stopping ingress and verifier");
            }
            Err(Fatal::Verifier(verifier::Fatal::WorkerPanicked(span))) => {
                span.in_scope(|| error!("verification worker panicked"));
            }
            Err(fatal) => error!(%fatal, "ingress stopped"),
        }
    }

    async fn serve<DR, CR, RR>(
        &mut self,
        ingress: &mut Ingress<E, H, P, S, T, C, DR, CR, RR>,
        verifier: &mut Verifier<E, H, S, T, C>,
        completions: &Completions<S, H::Digest>,
        observations: &Observations<P, S, H::Digest>,
    ) -> Result<(), Fatal>
    where
        E: CryptoRng,
        DR: Receiver<Name = P>,
        CR: Receiver<Name = P>,
        RR: Receiver<Name = P>,
    {
        // One turn buffers at most a data cohort's worth of completions before the actor serves
        // its mailbox and the verifier again.
        let budget = self.limits.cohort_items.get();
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping ingress");
            },
            Some(event) = verifier.next() else break => verifier.handle(event, completions)?,
            Some(message) = self.mailbox.recv() else break => {
                match message {
                    Message::Consumed(artifacts) => ingress.consume(artifacts)?,
                }
            },
            Some(first) = ingress.recv() else break => {
                ingress.drain_ready(first, budget, &self.metrics)?;
                self.metrics.buffered_items.record_peak(ingress.lanes.items());
                self.metrics.buffered_bytes.record_peak(ingress.lanes.bytes());
                self.metrics.peaks(ingress.lanes.lane_peak, ingress.lanes.peer_peak);
            },
            on_end => {
                // Forward buffered artifacts while observation credit remains. Cohorts draw on
                // newly ready traffic and on any backlog kept while every credit was in flight.
                ingress.flush(self.context.as_ref(), observations, &self.metrics)?;
                self.metrics.buffered_items.observe(ingress.lanes.items());
                self.metrics.buffered_bytes.observe(ingress.lanes.bytes());
                self.metrics.inflight_items.observe(ingress.inflight, ingress.capacity);
            },
        }
        Ok(())
    }

    /// Builds the running state over the three plane receivers, with `credits` for the voter's
    /// observation queue.
    pub(super) fn ingress<DR, CR, RR>(
        &self,
        data: DR,
        consensus: CR,
        certificates: RR,
        credits: NonZeroUsize,
    ) -> Ingress<E, H, P, S, T, C, DR, CR, RR>
    where
        DR: Receiver<Name = P>,
        CR: Receiver<Name = P>,
        RR: Receiver<Name = P>,
    {
        Ingress {
            data: self.receiver(data, Plane::Data, self.strategy.clone()),
            consensus: self.receiver(consensus, Plane::Consensus, self.critical_strategy.clone()),
            certificates: self.receiver(
                certificates,
                Plane::Certificate,
                self.critical_strategy.clone(),
            ),
            lanes: Lanes::new(self.codec, self.limits),
            participants: Arc::clone(&self.participants),
            next: Plane::Consensus,
            inflight: 0,
            capacity: credits.get(),
            cohort_items: self.limits.cohort_items.get(),
            critical_jobs: crate::multimmit::critical_threads(self.codec.participants()).get() - 1,
        }
    }

    /// Builds the bounded receiver of one plane.
    pub(super) fn receiver<R: Receiver<Name = P>, St: Strategy>(
        &self,
        receiver: R,
        plane: Plane,
        strategy: St,
    ) -> IngressReceiver<E, R, H, S, St> {
        let context = self
            .context
            .child("ingress")
            .with_attribute("plane", plane.as_str());
        let max_frame_bytes = match plane {
            Plane::Data => self.bounds.max_data_frame_bytes(),
            Plane::Consensus => self.bounds.max_consensus_frame_bytes(),
            Plane::Certificate => self.bounds.max_certificate_frame_bytes(),
        };
        let cohort = match plane {
            Plane::Data => self.limits.cohort_items,
            Plane::Consensus | Plane::Certificate => self.limits.view_cohort_items,
        };

        // Each in-flight decode reserves a maximum-sized frame, so the jobs in flight fit the lane
        // whatever the actual frame sizes.
        let capacity = cohort
            .get()
            .min(self.limits.lane_items.get())
            .min((self.limits.lane_bytes.get() / max_frame_bytes).max(1));
        IngressReceiver::new(
            context,
            receiver,
            plane,
            EnvelopeConfig {
                max_frame_bytes,
                epoch: self.epoch,
                payload: self.codec,
            },
            self.tether.clone(),
            strategy,
            capacity,
        )
        .with_evidence(self.evidence.clone())
    }
}

/// The running ingress state: plane receivers, fair lanes, and observation credits.
pub(super) struct Ingress<E, H, P, S, T, C, DR, CR, RR>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    DR: Receiver<Name = P>,
    CR: Receiver<Name = P>,
    RR: Receiver<Name = P>,
{
    /// Data-plane receiver, decoding on the bulk strategy.
    pub(super) data: IngressReceiver<E, DR, H, S, T>,
    /// Consensus-plane receiver, decoding on the critical strategy.
    pub(super) consensus: IngressReceiver<E, CR, H, S, C>,
    /// Certificate-plane receiver, decoding on the critical strategy.
    pub(super) certificates: IngressReceiver<E, RR, H, S, C>,
    /// Decoded groups awaiting forwarding.
    pub(super) lanes: Lanes<P, S, H::Digest>,
    /// The identity-key committee, for the data-availability-vote sender check.
    pub(super) participants: Arc<Set<P>>,
    /// The plane scanned first for the next ready completion.
    pub(super) next: Plane,
    /// Artifacts forwarded to the voter and not yet consumed.
    pub(super) inflight: usize,
    /// Artifacts that may await the voter.
    pub(super) capacity: usize,
    /// Target artifacts in one data-plane cohort.
    pub(super) cohort_items: usize,
    /// Decode jobs the consensus and certificate planes may run at once.
    ///
    /// One worker of the protocol-sized critical pool stays free for local work.
    critical_jobs: usize,
}

impl<E, H, P, S, T, C, DR, CR, RR> Ingress<E, H, P, S, T, C, DR, CR, RR>
where
    E: Clock,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    T: Strategy,
    C: Strategy,
    DR: Receiver<Name = P>,
    CR: Receiver<Name = P>,
    RR: Receiver<Name = P>,
{
    /// Receives one completed decode, scanning planes in rotation order from `next`.
    ///
    /// `select!` is biased toward earlier arms, so each block lists the planes in
    /// [`Plane::rotation`] order from its starting plane. The receivers have different types, so
    /// each of the three orders is written out.
    pub(super) async fn recv(&mut self) -> Option<Arrival<P, S, H::Digest>> {
        loop {
            // The consensus and certificate planes share the critical pool's job budget.
            let credit =
                self.consensus.jobs.len() + self.certificates.jobs.len() < self.critical_jobs;
            let (plane, step) = match self.next {
                Plane::Consensus => {
                    select! {
                        step = self.consensus.advance(credit) => (Plane::Consensus, step),
                        step = self.certificates.advance(credit) => (Plane::Certificate, step),
                        step = self.data.advance(true) => (Plane::Data, step),
                    }
                }
                Plane::Certificate => {
                    select! {
                        step = self.certificates.advance(credit) => (Plane::Certificate, step),
                        step = self.data.advance(true) => (Plane::Data, step),
                        step = self.consensus.advance(credit) => (Plane::Consensus, step),
                    }
                }
                Plane::Data => {
                    select! {
                        step = self.data.advance(true) => (Plane::Data, step),
                        step = self.consensus.advance(credit) => (Plane::Consensus, step),
                        step = self.certificates.advance(credit) => (Plane::Certificate, step),
                    }
                }
            };
            if let ControlFlow::Break(result) = step {
                return result.map(|outcome| Arrival { plane, outcome });
            }
        }
    }

    /// Returns a completion that is already ready, scanning planes in rotation order from `next`.
    fn try_ready(&mut self) -> Option<Arrival<P, S, H::Digest>> {
        self.next.rotation().into_iter().find_map(|plane| {
            let outcome = match plane {
                Plane::Data => self.data.try_completed(),
                Plane::Consensus => self.consensus.try_completed(),
                Plane::Certificate => self.certificates.try_completed(),
            }?;
            Some(Arrival { plane, outcome })
        })
    }

    /// Buffers `first` and up to `budget - 1` further completions that are already ready,
    /// rotating planes after each.
    pub(super) fn drain_ready(
        &mut self,
        first: Arrival<P, S, H::Digest>,
        budget: usize,
        metrics: &ActorMetrics,
    ) -> Result<(), Fatal> {
        let mut ready = Some(first);
        for _ in 0..budget {
            let Some(Arrival { plane, outcome }) = ready.take().or_else(|| self.try_ready()) else {
                break;
            };
            self.next = plane.next();
            match outcome {
                IngressOutcome::Panicked => return Err(Fatal::WorkerPanicked),
                IngressOutcome::Invalid {
                    reason: InvalidIngress::Decode,
                } => {}
                IngressOutcome::Invalid {
                    reason: InvalidIngress::ProposalParent,
                } => {
                    metrics.decoded.get_or_create(&Traffic::from(plane)).inc();
                }
                IngressOutcome::Ready {
                    peer,
                    lane,
                    mut group,
                } => {
                    let repair = group.repair.take();
                    if repair.is_none() {
                        metrics.decoded.get_or_create(&Traffic::from(plane)).inc();
                    }
                    debug_assert_eq!(lane.plane(), plane, "a plane must fill only its own lanes");
                    if group
                        .da_vote_signers()
                        .any(|signer| self.participants.get(usize::from(signer)) != Some(&peer))
                    {
                        // Honest data-availability votes are sent only by their own signer, so a
                        // vote relayed by any other peer is faulty traffic. Dropping it keeps a
                        // misattributed share out of the producer's recovery pool and out of the
                        // machine's per-signer vote slot.
                        debug!(
                            ?lane,
                            "dropped a data-availability vote not sent by its signer"
                        );
                        metrics.dropped_misattributed.inc();
                        continue;
                    }
                    let Some(repair) = repair else {
                        self.buffer(lane, peer, group, metrics);
                        continue;
                    };
                    let member = self.participants.position(&peer).is_some();
                    match plane {
                        Plane::Data => self.data.park(peer, member, lane, group, repair),
                        Plane::Consensus => self.consensus.park(peer, member, lane, group, repair),
                        Plane::Certificate => {
                            self.certificates.park(peer, member, lane, group, repair);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Buffers one identified group whole, or drops it whole and counts the drop by cause.
    fn buffer(
        &mut self,
        lane: LaneId,
        peer: P,
        group: Group<S, H::Digest>,
        metrics: &ActorMetrics,
    ) {
        let items = group.len() as u64;
        match self.lanes.push_group(lane, peer, group) {
            Ok(()) => {}
            Err(DropReason::Lane) => {
                debug!(items, ?lane, "artifact group dropped by a full lane");
                metrics.dropped_lane.inc_by(items);
            }
            Err(DropReason::Peer) => {
                debug!(
                    items,
                    ?lane,
                    "artifact group dropped by a peer item or byte budget"
                );
                metrics.dropped_peer.inc_by(items);
            }
        }
    }

    /// Returns observation credits after the voter consumes `artifacts` artifacts.
    pub(super) fn consume(&mut self, artifacts: usize) -> Result<(), Fatal> {
        self.inflight = self
            .inflight
            .checked_sub(artifacts)
            .ok_or(Fatal::ExcessCredits)?;
        Ok(())
    }

    /// Forwards buffered cohorts while the voter has observation credit.
    ///
    /// Each cohort holds one plane's artifacts, and planes take turns, so one flush can forward
    /// several cohorts before credit runs out. A proposal and its parent stay together, so the last
    /// cohort can exceed the credit by one artifact.
    pub(super) fn flush(
        &mut self,
        clock: &impl Clock,
        voter: &Observations<P, S, H::Digest>,
        metrics: &ActorMetrics,
    ) -> Result<(), Fatal> {
        while self.inflight < self.capacity {
            let budget = self.cohort_items.min(self.capacity - self.inflight);
            let Some(Cohort { plane, selected }) = self.lanes.flush(budget) else {
                break;
            };
            let items = selected.len();
            let span = debug_span!("multimmit.batcher.observe", items);
            let now = clock.current();

            // Admission recorded each artifact's encoded length, so the cohort carries its total
            // and the voter can weigh it without re-encoding a decoded certificate.
            let mut bytes = 0usize;
            let artifacts = selected
                .into_iter()
                .map(|selected| {
                    bytes = bytes.saturating_add(selected.bytes);
                    metrics
                        .ingress_dwell
                        .observe_between(selected.received_at, now);
                    (selected.peer, selected.artifact)
                })
                .collect();
            match voter.observed(Observed {
                artifacts,
                bytes,
                plane,
                span,
                forwarded_at: now,
            }) {
                Unreliable::Rejected => {
                    metrics.dropped_voter_cohorts.inc();
                    return Err(Fatal::ObservationPath);
                }
                Unreliable::Outcome(Feedback::Closed | Feedback::Backoff) => {
                    return Err(Fatal::ObservationPath);
                }
                Unreliable::Outcome(Feedback::Ok) => {
                    self.inflight += items;
                    metrics.forwarded.inc_by(items as u64);
                }
            }
        }
        Ok(())
    }
}
