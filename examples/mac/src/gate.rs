//! Simplex-facing wrapper (`Gated`) around marshal's erasure-coded
//! [`commonware_consensus::marshal::coding::Marshaled`].
//!
//! ```text
//!               Simplex engine
//!                     |
//!    propose/verify   |  Relay::broadcast         Reporter::report
//!    prepare/certify  |  (Plan::Propose/Forward)  (verified certificates)
//!                     v
//!                   Gated  ---> column_sender (post-vote Final/Full and Forward Full)
//!                     |    ---> MacVoteGate (block + R + column + Checker -> Reports)
//!                     |    ---> NotarizationCache (insert / prune below finalized)
//!                     |    ---> SessionMailbox (rising verified views)
//!                     v
//!            marshal coding Marshaled
//! ```
//!
//! `Marshaled::verify` resolves once this validator's assigned shard passes Merkle verification,
//! before the full block is reconstructed. [`MacVoteGate`] holds Simplex's `verify` response
//! until the full block reconstructs locally, public block invariants pass, the leader's
//! column arrives, [`TagChecker::check_block`] finishes durably, and the resulting report is
//! recorded in [`crate::scheme::Reports`]. `certify` forwards directly to `Marshaled`, which
//! runs column-independent [`crate::application::Application`] verification so withheld columns
//! never block certification.
//!
//! `Gated::broadcast` requests shard dispersal first and defers proposal-time column
//! transmission (`Plan::Propose`) until `Gated::report` observes this validator's own
//! `Activity::Notarize` (handed to the batcher by `publish_vote`), so shards and the leader's
//! vote normally leave ahead of `Final` or cold `Full` columns. `Plan::Forward` resends `Full`
//! columns immediately to silent voters.

#[cfg(test)]
use crate::column::ColumnDelivery;
use crate::{
    application::{
        BUILT_CACHE_CAPACITY, BlockDigests, BuiltColumns, LeaderReports, NotarizationCache,
        TagChecker, check_column_and_record_report, verify_public_block,
    },
    column::{ColumnSender, Columns, ReceivedColumn},
    session::server::Mailbox as SessionMailbox,
    types::{BlockCommitment, CodedBlock, ConsensusScheme, MarshalVariant, ValidatorKey},
};
use commonware_actor::Feedback;
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, Relay, Reporter, Viewable as _,
    marshal::core::{CommitmentFallback, Mailbox as MarshalMailbox},
    simplex::{
        Plan,
        types::{Activity, Context as SimplexContext},
    },
    types::{Attributable as _, Epoch, Round, View},
};
use commonware_macros::select;
use commonware_p2p::Recipients;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::{
    Participant,
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
    sync::Mutex,
};
use rand_core::CryptoRng;
#[cfg(test)]
use std::time::SystemTime;
use std::{
    collections::VecDeque,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

type ViewHook = Arc<dyn Fn(View) + Send + Sync>;
#[cfg(test)]
type VerifyObserver = Arc<dyn Fn(VerifyObservation) + Send + Sync>;

/// Input that finished last before follower column verification started.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifyWait {
    /// Full block reconstruction finished after the column was already complete.
    Block,
    /// The column completed after the full block had already reconstructed.
    Column,
}

/// Timing observation recorded when [`MacVoteGate`] finishes checking a follower column.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifyObservation {
    /// Consensus round of the verified block.
    pub round: Round,
    /// Arrival timestamps of the early prefix (if used) and completing column message.
    pub column: ColumnDelivery,
    /// Whether verification waited on full block reconstruction or column completion.
    pub waited_on: VerifyWait,
}

/// Hook enforcing MAC report recording before Simplex signs a `Notarize` vote.
pub trait VoteGate: Clone + Send + Sync + 'static {
    /// Promotes the leader's staged report once `inner` resolves with the coding commitment.
    fn gate_propose(
        &self,
        round: Round,
        inner: oneshot::Receiver<BlockCommitment>,
    ) -> oneshot::Receiver<BlockCommitment>;

    /// Promotes the leader's staged report if `inner` yields a candidate commitment.
    fn gate_prepare(
        &self,
        round: Round,
        inner: oneshot::Receiver<Handoff<BlockCommitment>>,
    ) -> oneshot::Receiver<Handoff<BlockCommitment>>;

    /// Gates follower verification until shard validity, full block reconstruction, public
    /// checks, column check, and report recording all complete.
    fn gate_verify(
        &self,
        context: SimplexContext<BlockCommitment, ValidatorKey>,
        commitment: BlockCommitment,
        inner: oneshot::Receiver<bool>,
    ) -> oneshot::Receiver<bool>;
}

/// Subscribes to reconstructed candidate and parent blocks by coding commitment.
pub trait BlockSubscriber: Clone + Send + Sync + 'static {
    /// Subscribes for the block committed by `commitment`.
    fn subscribe_by_commitment(
        &self,
        commitment: BlockCommitment,
        fallback: CommitmentFallback,
    ) -> oneshot::Receiver<Arc<CodedBlock>>;
}

impl BlockSubscriber for MarshalMailbox<ConsensusScheme, MarshalVariant> {
    fn subscribe_by_commitment(
        &self,
        commitment: BlockCommitment,
        fallback: CommitmentFallback,
    ) -> oneshot::Receiver<Arc<CodedBlock>> {
        Self::subscribe_by_commitment(self, commitment, fallback)
    }
}

/// Configuration for [`MacVoteGate`].
#[derive(Clone)]
pub struct VoteGateConfig<
    C: TagChecker,
    M: BlockSubscriber = MarshalMailbox<ConsensusScheme, MarshalVariant>,
> {
    /// Ordered committee public keys.
    pub participants: Set<ValidatorKey>,
    /// Report-carrying Simplex signing scheme.
    pub scheme: ConsensusScheme,
    /// Consensus engine epoch used to validate embedded parent notarizations `R`.
    pub engine_epoch: Epoch,
    /// Maximum transactions allowed in one block.
    pub max_transactions: usize,
    /// Configured MAC tag length in bits (`1..=256`).
    pub tag_bits: u32,
    /// Marshal mailbox for subscribing to reconstructed candidate blocks and parents.
    pub marshal: M,
    /// Incoming per-validator column subscription table.
    pub columns: Columns,
    /// Durable MAC tag checker.
    pub checker: C,
    /// Staged leader reports populated by [`crate::application::Application`].
    pub leader_reports: LeaderReports,
    /// Shared cache of per-block transaction digests populated when a follower column check starts.
    pub block_digests: BlockDigests,
}

/// Production [`VoteGate`] enforcing the vote-waits-for-report protocol invariant on top of
/// marshal's erasure-coded [`commonware_consensus::marshal::coding::Marshaled`].
pub struct MacVoteGate<
    E,
    C: TagChecker,
    S: Strategy = Sequential,
    M: BlockSubscriber = MarshalMailbox<ConsensusScheme, MarshalVariant>,
> {
    context: Arc<E>,
    participants: Set<ValidatorKey>,
    scheme: ConsensusScheme,
    engine_epoch: Epoch,
    max_transactions: usize,
    tag_bits: u32,
    marshal: M,
    columns: Columns,
    checker: C,
    leader_reports: LeaderReports,
    block_digests: BlockDigests,
    #[cfg(test)]
    verify_observer: Option<VerifyObserver>,
    strategy: S,
}

impl<E, C: TagChecker, S: Strategy, M: BlockSubscriber> Clone for MacVoteGate<E, C, S, M> {
    fn clone(&self) -> Self {
        Self {
            context: Arc::clone(&self.context),
            participants: self.participants.clone(),
            scheme: self.scheme.clone(),
            engine_epoch: self.engine_epoch,
            max_transactions: self.max_transactions,
            tag_bits: self.tag_bits,
            marshal: self.marshal.clone(),
            columns: self.columns.clone(),
            checker: self.checker.clone(),
            leader_reports: self.leader_reports.clone(),
            block_digests: self.block_digests.clone(),
            #[cfg(test)]
            verify_observer: self.verify_observer.clone(),
            strategy: self.strategy.clone(),
        }
    }
}

impl<E, C, M> MacVoteGate<E, C, Sequential, M>
where
    E: Clock + Spawner + CryptoRng,
    C: TagChecker,
    M: BlockSubscriber,
{
    /// Creates a new vote gate with [`Sequential`] execution.
    pub fn new(context: E, config: VoteGateConfig<C, M>) -> Self {
        Self {
            context: Arc::new(context),
            participants: config.participants,
            scheme: config.scheme,
            engine_epoch: config.engine_epoch,
            max_transactions: config.max_transactions,
            tag_bits: config.tag_bits,
            marshal: config.marshal,
            columns: config.columns,
            checker: config.checker,
            leader_reports: config.leader_reports,
            block_digests: config.block_digests,
            #[cfg(test)]
            verify_observer: None,
            strategy: Sequential,
        }
    }
}

impl<E, C, S, M> MacVoteGate<E, C, S, M>
where
    E: Clock + Spawner + CryptoRng,
    C: TagChecker,
    S: Strategy,
    M: BlockSubscriber,
{
    /// Attaches an observer called whenever follower column verification records a report.
    #[cfg(test)]
    pub(crate) fn with_verify_observer(
        mut self,
        observer: impl Fn(VerifyObservation) + Send + Sync + 'static,
    ) -> Self {
        self.verify_observer = Some(Arc::new(observer));
        self
    }

    /// Replaces the parallel execution strategy used for notarization and column verification.
    pub fn with_strategy<S2: Strategy>(self, strategy: S2) -> MacVoteGate<E, C, S2, M> {
        MacVoteGate {
            context: self.context,
            participants: self.participants,
            scheme: self.scheme,
            engine_epoch: self.engine_epoch,
            max_transactions: self.max_transactions,
            tag_bits: self.tag_bits,
            marshal: self.marshal,
            columns: self.columns,
            checker: self.checker,
            leader_reports: self.leader_reports,
            block_digests: self.block_digests,
            #[cfg(test)]
            verify_observer: self.verify_observer,
            strategy,
        }
    }

    fn promote_leader_report(&self, round: Round, commitment: BlockCommitment) {
        if let Some(report) = self.leader_reports.get(round, &commitment.block()) {
            let _ = self
                .scheme
                .reports()
                .insert(round, commitment.as_ref(), report);
        }
    }
}

async fn recv_opt<T>(
    rx: &mut Option<oneshot::Receiver<T>>,
) -> Result<T, oneshot::error::RecvError> {
    match rx {
        Some(r) => {
            let res = r.await;
            *rx = None;
            res
        }
        None => std::future::pending().await,
    }
}

impl<E, C, S, M> VoteGate for MacVoteGate<E, C, S, M>
where
    E: Clock + Spawner + CryptoRng,
    C: TagChecker,
    S: Strategy,
    M: BlockSubscriber,
{
    fn gate_propose(
        &self,
        round: Round,
        inner: oneshot::Receiver<BlockCommitment>,
    ) -> oneshot::Receiver<BlockCommitment> {
        let (mut tx, rx) = oneshot::channel();
        let this = self.clone();
        self.context
            .child("propose_gate")
            .spawn(move |_| async move {
                select! {
                    _ = tx.closed() => {},
                    res = inner => {
                        if let Ok(commitment) = res {
                            this.promote_leader_report(round, commitment);
                            tx.send_lossy(commitment);
                        }
                    }
                }
            });
        rx
    }

    fn gate_prepare(
        &self,
        _round: Round,
        inner: oneshot::Receiver<Handoff<BlockCommitment>>,
    ) -> oneshot::Receiver<Handoff<BlockCommitment>> {
        // Application::prepare pre-builds a local prefix and answers Wait, and consensus epochs
        // are unbounded so marshal never re-proposes a boundary block with Handoff::Stage.
        inner
    }

    fn gate_verify(
        &self,
        consensus_context: SimplexContext<BlockCommitment, ValidatorKey>,
        commitment: BlockCommitment,
        inner: oneshot::Receiver<bool>,
    ) -> oneshot::Receiver<bool> {
        // Subscribe synchronously before spawning so incoming blocks and columns cannot race
        // with task startup.
        let block_rx = self
            .marshal
            .subscribe_by_commitment(commitment, CommitmentFallback::Wait);
        let parent_fallback = if consensus_context.parent.0 == View::zero() {
            CommitmentFallback::Wait
        } else {
            CommitmentFallback::FetchByRound {
                round: Round::new(consensus_context.round.epoch(), consensus_context.parent.0),
            }
        };
        let parent_rx = self
            .marshal
            .subscribe_by_commitment(consensus_context.parent.1, parent_fallback);
        let col_rx = self
            .columns
            .subscribe(consensus_context.leader.clone(), commitment.block());

        let (mut tx, rx) = oneshot::channel();
        let participants = self.participants.clone();
        let scheme = self.scheme.clone();
        let engine_epoch = self.engine_epoch;
        let max_transactions = self.max_transactions;
        let tag_bits = self.tag_bits;
        let checker = self.checker.clone();
        let block_digests = self.block_digests.clone();
        #[cfg(test)]
        let verify_observer = self.verify_observer.clone();
        let strategy = self.strategy.clone();

        self.context
            .child("verify_gate")
            .spawn(move |mut rng| async move {
                let mut inner_rx = Some(inner);
                let mut block_rx = Some(block_rx);
                let mut parent_rx = Some(parent_rx);
                let mut col_rx = Some(col_rx);

                let mut inner_ok = false;
                let mut block: Option<Arc<CodedBlock>> = None;
                #[cfg(test)]
                let mut block_ready_at: Option<SystemTime> = None;
                let mut parent: Option<Arc<CodedBlock>> = None;
                let mut received: Option<ReceivedColumn> = None;
                let mut proposer: Option<Participant> = None;

                loop {
                    if proposer.is_none()
                        && let (Some(b), Some(p)) = (&block, &parent)
                    {
                        match verify_public_block(
                            &mut rng,
                            &scheme,
                            &participants,
                            engine_epoch,
                            max_transactions,
                            &consensus_context,
                            &b.inner_digested(),
                            &p.inner_digested(),
                            &strategy,
                        ) {
                            Some(prop) => proposer = Some(prop),
                            None => {
                                tx.send_lossy(false);
                                return;
                            }
                        }
                    }

                    if inner_ok
                        && let (Some(prop), Some(b), Some(col)) = (proposer, &block, &received)
                    {
                        let check_fut = check_column_and_record_report(
                            &scheme,
                            &checker,
                            tag_bits,
                            consensus_context.round,
                            commitment,
                            prop,
                            b.inner(),
                            &col.tags,
                            &block_digests,
                            &strategy,
                        );
                        let recorded = select! {
                            _ = tx.closed() => return,
                            ok = check_fut => ok,
                        };
                        if recorded {
                            #[cfg(test)]
                            if let Some(observer) = &verify_observer {
                                let waited_on = if block_ready_at
                                    .is_some_and(|at| col.delivery.completed_at() > at)
                                {
                                    VerifyWait::Column
                                } else {
                                    VerifyWait::Block
                                };
                                observer(VerifyObservation {
                                    round: consensus_context.round,
                                    column: col.delivery,
                                    waited_on,
                                });
                            }
                            tx.send_lossy(true);
                        } else {
                            tx.closed().await;
                        }
                        return;
                    }

                    select! {
                        _ = tx.closed() => return,
                        res = recv_opt(&mut inner_rx) => match res {
                            Ok(true) => inner_ok = true,
                            Ok(false) => {
                                tx.send_lossy(false);
                                return;
                            }
                            Err(_) => return,
                        },
                        res = recv_opt(&mut block_rx) => match res {
                            Ok(b) => {
                                block = Some(b);
                                #[cfg(test)]
                                {
                                    block_ready_at = Some(rng.current());
                                }
                            }
                            Err(_) => {
                                tx.closed().await;
                                return;
                            }
                        },
                        res = recv_opt(&mut parent_rx) => match res {
                            Ok(p) => parent = Some(p),
                            Err(_) => {
                                tx.closed().await;
                                return;
                            }
                        },
                        res = recv_opt(&mut col_rx) => match res {
                            Ok(c) => received = Some(c),
                            Err(_) => {
                                tx.closed().await;
                                return;
                            }
                        },
                    }
                }
            });
        rx
    }
}

/// Wrapper sitting between Simplex and marshal `Marshaled`.
#[derive(Clone)]
pub struct Gated<I, S: ColumnSender, G: VoteGate> {
    inner: I,
    me: ValidatorKey,
    my_index: Participant,
    built: BuiltColumns,
    notarizations: NotarizationCache,
    column_sender: S,
    vote_gate: G,
    pending_propose: Arc<Mutex<VecDeque<(Round, BlockCommitment)>>>,
    highest_view: Arc<AtomicU64>,
    on_view: Option<ViewHook>,
}

impl<I, S: ColumnSender, G: VoteGate> Gated<I, S, G> {
    /// Wraps `inner` with vote gating, column relay, and notarization cache hooks.
    pub fn new(
        inner: I,
        me: ValidatorKey,
        my_index: Participant,
        built: BuiltColumns,
        notarizations: NotarizationCache,
        column_sender: S,
        vote_gate: G,
    ) -> Self {
        Self {
            inner,
            me,
            my_index,
            built,
            notarizations,
            column_sender,
            vote_gate,
            pending_propose: Arc::new(Mutex::new(VecDeque::new())),
            highest_view: Arc::new(AtomicU64::new(0)),
            on_view: None,
        }
    }

    /// Attaches the session server mailbox so rising consensus views are pushed to subscribed
    /// user sessions.
    pub fn with_sessions(mut self, sessions: SessionMailbox) -> Self {
        self.on_view = Some(Arc::new(move |view| sessions.view_changed(view)));
        self
    }

    #[cfg(test)]
    fn with_view_recorder(mut self, views: Arc<Mutex<Vec<View>>>) -> Self {
        self.on_view = Some(Arc::new(move |view| views.lock().push(view)));
        self
    }

    fn observe_view(&self, view: View) {
        let raw = view.get();
        let prev = self.highest_view.fetch_max(raw, Ordering::AcqRel);
        if raw > prev
            && let Some(on_view) = &self.on_view
        {
            on_view(view);
        }
    }
}

impl<I, S, G> Automaton for Gated<I, S, G>
where
    I: Automaton<Digest = BlockCommitment, Context = SimplexContext<BlockCommitment, ValidatorKey>>,
    S: ColumnSender,
    G: VoteGate,
{
    type Digest = BlockCommitment;
    type Context = SimplexContext<BlockCommitment, ValidatorKey>;

    #[allow(clippy::async_yields_async)]
    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        self.observe_view(context.round.view());
        let round = context.round;
        let vote_gate = self.vote_gate.clone();
        let inner = self.inner.propose(context);
        async move {
            let rx = inner.await;
            vote_gate.gate_propose(round, rx)
        }
    }

    #[allow(clippy::async_yields_async)]
    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.observe_view(context.round.view());
        let vote_gate = self.vote_gate.clone();
        let ctx = context.clone();
        let inner = self.inner.verify(context, payload);
        async move {
            let rx = inner.await;
            vote_gate.gate_verify(ctx, payload, rx)
        }
    }
}

impl<I, S, G> CertifiableAutomaton for Gated<I, S, G>
where
    I: CertifiableAutomaton<
            Digest = BlockCommitment,
            Context = SimplexContext<BlockCommitment, ValidatorKey>,
        >,
    S: ColumnSender,
    G: VoteGate,
{
    #[allow(clippy::async_yields_async)]
    fn prepare(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
        // Speculative handoff prepares for view v + 1 before view v has a quorum, so do not
        // advance the pushed view here.
        let round = context.round;
        let vote_gate = self.vote_gate.clone();
        let inner = self.inner.prepare(context);
        async move {
            let rx = inner.await;
            vote_gate.gate_prepare(round, rx)
        }
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.observe_view(round.view());
        self.inner.certify(round, payload)
    }
}

impl<I, S, G> Relay for Gated<I, S, G>
where
    I: Relay<Digest = BlockCommitment, PublicKey = ValidatorKey, Plan = Plan<ValidatorKey>>,
    S: ColumnSender,
    G: VoteGate,
{
    type Digest = BlockCommitment;
    type PublicKey = ValidatorKey;
    type Plan = Plan<ValidatorKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        enum ColumnAction {
            StagePropose(Round),
            Forward(Box<Recipients<ValidatorKey>>),
            None,
        }
        let action = match &plan {
            Plan::Propose { round } => ColumnAction::StagePropose(*round),
            Plan::Forward { recipients, .. } => ColumnAction::Forward(Box::new(recipients.clone())),
            Plan::Prepare { .. } => ColumnAction::None,
        };
        // Request erasure-coded shard broadcast first. For Plan::Propose, defer the column send
        // until our own Activity::Notarize is reported from the batcher so the shard and leader
        // vote normally leave ahead of the proposal's Final or cold Full column.
        let feedback = self.inner.broadcast(payload, plan);
        match action {
            ColumnAction::StagePropose(round) => {
                let mut pending = self.pending_propose.lock();
                while pending.len() >= BUILT_CACHE_CAPACITY {
                    pending.pop_front();
                }
                pending.push_back((round, payload));
            }
            ColumnAction::Forward(recipients) => {
                let block_digest = payload.block();
                if let Some(encoded) =
                    self.built
                        .forward_columns(&block_digest, &recipients, &self.me)
                {
                    let filter = matches!(*recipients, Recipients::One(_) | Recipients::Some(_))
                        .then_some(recipients.as_ref());
                    self.column_sender
                        .send_encoded_columns(&encoded, &self.me, filter, false);
                }
            }
            ColumnAction::None => {}
        }
        feedback
    }
}

impl<I, S, G> Reporter for Gated<I, S, G>
where
    I: Reporter<Activity = Activity<ConsensusScheme, BlockCommitment>>,
    S: ColumnSender,
    G: VoteGate,
{
    type Activity = Activity<ConsensusScheme, BlockCommitment>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if activity.verified() {
            self.observe_view(activity.view());
        }
        match &activity {
            // Flush only on this validator's own Notarize vote so an unverified peer vote
            // reported by the batcher cannot trigger column sends before our own vote.
            Activity::Notarize(notarize) if notarize.signer() == self.my_index => {
                let key = (notarize.proposal.round, notarize.proposal.payload);
                let staged = {
                    let mut pending = self.pending_propose.lock();
                    pending
                        .iter()
                        .position(|entry| *entry == key)
                        .map(|pos| pending.remove(pos))
                        .is_some()
                };
                if staged
                    && let Some((encoded, priority)) =
                        self.built.take_propose(&notarize.proposal.payload.block())
                {
                    self.column_sender
                        .send_encoded_columns(&encoded, &self.me, None, priority);
                }
            }
            Activity::Notarization(notarization) | Activity::Certification(notarization) => {
                self.notarizations.insert(notarization.clone());
            }
            Activity::Finalization(finalization) => {
                self.notarizations
                    .prune_below(finalization.proposal.round.view());
            }
            _ => {}
        }
        self.inner.report(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{report::Report, scheme::fixture, tag::Tags, types::Column};
    use commonware_consensus::{
        marshal::coding::types::coding_config_for_participants,
        simplex::types::{Finalization, Notarization, Proposal, Subject},
        types::{Epoch, View},
    };
    use commonware_cryptography::{
        Digest as _, certificate::Scheme as _, sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, sync::Mutex, test_rng};
    use std::sync::Arc;

    fn test_commitment(block: Sha256Digest) -> BlockCommitment {
        let cfg = coding_config_for_participants(6);
        BlockCommitment::from((block, Sha256Digest::EMPTY, Sha256Digest::EMPTY, cfg))
    }

    #[derive(Clone, Default)]
    struct PassThroughGate;

    impl VoteGate for PassThroughGate {
        fn gate_propose(
            &self,
            _round: Round,
            inner: oneshot::Receiver<BlockCommitment>,
        ) -> oneshot::Receiver<BlockCommitment> {
            inner
        }

        fn gate_prepare(
            &self,
            _round: Round,
            inner: oneshot::Receiver<Handoff<BlockCommitment>>,
        ) -> oneshot::Receiver<Handoff<BlockCommitment>> {
            inner
        }

        fn gate_verify(
            &self,
            _context: SimplexContext<BlockCommitment, ValidatorKey>,
            _commitment: BlockCommitment,
            inner: oneshot::Receiver<bool>,
        ) -> oneshot::Receiver<bool> {
            inner
        }
    }

    #[derive(Clone, Default)]
    struct MockInner {
        broadcasts: Arc<Mutex<Vec<BlockCommitment>>>,
        reports: Arc<Mutex<usize>>,
        proposes: Arc<Mutex<usize>>,
        verifies: Arc<Mutex<usize>>,
        prepares: Arc<Mutex<usize>>,
        certifies: Arc<Mutex<usize>>,
    }

    impl Automaton for MockInner {
        type Digest = BlockCommitment;
        type Context = SimplexContext<BlockCommitment, ValidatorKey>;

        async fn propose(&mut self, _context: Self::Context) -> oneshot::Receiver<Self::Digest> {
            *self.proposes.lock() += 1;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(test_commitment(Sha256Digest::from([42u8; 32])));
            rx
        }

        async fn verify(
            &mut self,
            _context: Self::Context,
            _payload: Self::Digest,
        ) -> oneshot::Receiver<bool> {
            *self.verifies.lock() += 1;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(false);
            rx
        }
    }

    impl CertifiableAutomaton for MockInner {
        async fn prepare(
            &mut self,
            _context: Self::Context,
        ) -> oneshot::Receiver<Handoff<Self::Digest>> {
            *self.prepares.lock() += 1;
            let (tx, rx) = oneshot::channel();
            let _ = tx.send(Handoff::Wait);
            rx
        }

        async fn certify(
            &mut self,
            _round: Round,
            _payload: Self::Digest,
        ) -> oneshot::Receiver<bool> {
            *self.certifies.lock() += 1;
            let (tx, rx) = oneshot::channel();
            // Return false so falling back to the trait default (true) fails the test.
            let _ = tx.send(false);
            rx
        }
    }

    impl Relay for MockInner {
        type Digest = BlockCommitment;
        type PublicKey = ValidatorKey;
        type Plan = Plan<ValidatorKey>;

        fn broadcast(&mut self, payload: Self::Digest, _plan: Self::Plan) -> Feedback {
            self.broadcasts.lock().push(payload);
            Feedback::Ok
        }
    }

    impl Reporter for MockInner {
        type Activity = Activity<ConsensusScheme, BlockCommitment>;

        fn report(&mut self, _activity: Self::Activity) -> Feedback {
            *self.reports.lock() += 1;
            Feedback::Ok
        }
    }

    type SentColumnBatch = (Vec<ValidatorKey>, bool);

    #[derive(Clone, Default)]
    struct RecordingSender {
        sent: Arc<Mutex<Vec<SentColumnBatch>>>,
    }

    impl ColumnSender for RecordingSender {
        fn send_encoded_columns(
            &self,
            items: &[(ValidatorKey, commonware_runtime::IoBuf)],
            me: &ValidatorKey,
            filter: Option<&Recipients<ValidatorKey>>,
            priority: bool,
        ) {
            let recipients = items
                .iter()
                .filter(|(peer, _)| {
                    if peer == me {
                        return false;
                    }
                    match filter {
                        None | Some(Recipients::All) => true,
                        Some(Recipients::One(target)) => peer == target,
                        Some(Recipients::Some(list)) => list.contains(peer),
                    }
                })
                .map(|(peer, _)| peer.clone())
                .collect();
            self.sent.lock().push((recipients, priority));
        }
    }

    fn make_notarization(
        fix: &crate::scheme::Fixture,
        view: u64,
        commitment: BlockCommitment,
    ) -> Notarization<ConsensusScheme, BlockCommitment> {
        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(view.saturating_sub(1)),
            payload: commitment,
        };
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let mut votes = Vec::new();
        for s in &fix.schemes {
            s.reports()
                .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
            votes.push(s.sign(subject).unwrap());
        }
        let certificate = fix
            .verifier
            .assemble(non_empty![@votes], &Sequential)
            .unwrap();
        Notarization {
            proposal,
            certificate,
        }
    }

    fn make_finalization(
        fix: &crate::scheme::Fixture,
        view: u64,
        commitment: BlockCommitment,
    ) -> Finalization<ConsensusScheme, BlockCommitment> {
        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(view.saturating_sub(1)),
            payload: commitment,
        };
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let mut votes = Vec::new();
        for s in &fix.schemes {
            votes.push(s.sign(subject).unwrap());
        }
        let certificate = fix
            .verifier
            .assemble(non_empty![@votes], &Sequential)
            .unwrap();
        Finalization {
            proposal,
            certificate,
        }
    }

    #[test]
    fn gated_relay_filters_recipients_and_reporter_manages_cache() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_TEST", 6);
        let me = fix.participants[0].clone();
        let digest = Sha256Digest::from([7u8; 32]);
        let commitment = test_commitment(digest);
        let round = Round::new(Epoch::zero(), View::new(2));

        let built = BuiltColumns::new();
        let cols: Vec<_> = fix
            .participants
            .iter()
            .map(|p| {
                (
                    p.clone(),
                    Column {
                        block: digest,
                        tags: Tags::new(64),
                    },
                )
            })
            .collect();
        built.insert(digest, cols);

        let inner = MockInner::default();
        let sender = RecordingSender::default();
        let cache = NotarizationCache::new();
        let mut gated = Gated::new(
            inner.clone(),
            me.clone(),
            Participant::new(0),
            built.clone(),
            cache.clone(),
            sender.clone(),
            PassThroughGate,
        );

        // Plan::Propose defers columns until own Activity::Notarize so shard and vote leave first.
        assert_eq!(
            gated.broadcast(commitment, Plan::Propose { round }),
            Feedback::Ok
        );
        assert!(
            sender.sent.lock().is_empty(),
            "Plan::Propose must not write columns ahead of shard and leader Notarize vote"
        );

        // Another validator's Notarize vote for the same proposal must NOT flush our column.
        let prop = Proposal {
            round,
            parent: View::new(1),
            payload: commitment,
        };
        fix.schemes[1]
            .reports()
            .insert(round, commitment.as_ref(), Report::empty());
        let peer_vote =
            commonware_consensus::simplex::types::Notarize::sign(&fix.schemes[1], prop.clone())
                .unwrap();
        assert_eq!(gated.report(Activity::Notarize(peer_vote)), Feedback::Ok);
        assert!(
            sender.sent.lock().is_empty(),
            "peer Notarize vote must never flush the leader's staged proposal column"
        );

        // Own Notarize for a round that is not staged (even for the same built block digest)
        // must NOT flush the staged proposal.
        let wrong_round = Round::new(Epoch::zero(), View::new(99));
        let wrong_round_prop = Proposal {
            round: wrong_round,
            parent: View::new(1),
            payload: commitment,
        };
        fix.schemes[0]
            .reports()
            .insert(wrong_round, commitment.as_ref(), Report::empty());
        let wrong_round_vote =
            commonware_consensus::simplex::types::Notarize::sign(&fix.schemes[0], wrong_round_prop)
                .unwrap();
        assert_eq!(
            gated.report(Activity::Notarize(wrong_round_vote)),
            Feedback::Ok
        );
        assert!(
            sender.sent.lock().is_empty(),
            "own Notarize for an unstaged (round, commitment) key must not flush"
        );

        // Reporting this validator's own Notarize vote flushes the cold Full at low priority.
        fix.schemes[0]
            .reports()
            .insert(round, commitment.as_ref(), Report::empty());
        let leader_vote =
            commonware_consensus::simplex::types::Notarize::sign(&fix.schemes[0], prop).unwrap();
        assert_eq!(gated.report(Activity::Notarize(leader_vote)), Feedback::Ok);

        // Split prepared proposal flushes high-priority Final on own Activity::Notarize.
        let split_digest = Sha256Digest::from([8u8; 32]);
        let split_commit = test_commitment(split_digest);
        let split_round = Round::new(Epoch::zero(), View::new(3));
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let split_frames: Vec<_> = fix
            .participants
            .iter()
            .skip(1)
            .map(|p| (p.clone(), commonware_runtime::IoBuf::from(vec![2u8; 8])))
            .collect();
        built.insert_split(
            split_digest,
            64,
            0,
            participants,
            0,
            vec![Tags::new(64); 6],
            None,
            Arc::new(split_frames),
            true,
        );
        // Own Notarize for split_commit before broadcast stages it must NOT flush.
        let unstaged_split_prop = Proposal {
            round: split_round,
            parent: View::new(2),
            payload: split_commit,
        };
        fix.schemes[0]
            .reports()
            .insert(split_round, split_commit.as_ref(), Report::empty());
        let unstaged_split_vote = commonware_consensus::simplex::types::Notarize::sign(
            &fix.schemes[0],
            unstaged_split_prop,
        )
        .unwrap();
        assert_eq!(
            gated.report(Activity::Notarize(unstaged_split_vote)),
            Feedback::Ok
        );
        assert_eq!(
            sender.sent.lock().len(),
            1,
            "own Notarize for a built but unstaged block must not flush"
        );
        assert_eq!(
            gated.broadcast(split_commit, Plan::Propose { round: split_round }),
            Feedback::Ok
        );
        assert_eq!(sender.sent.lock().len(), 1);
        let split_prop = Proposal {
            round: split_round,
            parent: View::new(2),
            payload: split_commit,
        };
        fix.schemes[0]
            .reports()
            .insert(split_round, split_commit.as_ref(), Report::empty());
        let split_vote =
            commonware_consensus::simplex::types::Notarize::sign(&fix.schemes[0], split_prop)
                .unwrap();
        assert_eq!(gated.report(Activity::Notarize(split_vote)), Feedback::Ok);

        // Plan::Forward sends immediately at low priority only to requested non-self recipients.
        assert_eq!(
            gated.broadcast(
                commitment,
                Plan::Forward {
                    round,
                    recipients: Recipients::Some(vec![
                        me.clone(),
                        fix.participants[2].clone(),
                        fix.participants[4].clone()
                    ]),
                },
            ),
            Feedback::Ok,
        );
        assert_eq!(
            gated.broadcast(
                commitment,
                Plan::Forward {
                    round,
                    recipients: Recipients::One(fix.participants[3].clone()),
                },
            ),
            Feedback::Ok,
        );
        // Plan::Prepare sends no columns but still forwards to inner.
        assert_eq!(
            gated.broadcast(commitment, Plan::Prepare { round }),
            Feedback::Ok
        );

        let sent = sender.sent.lock().clone();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[0].0.len(), 5);
        assert!(!sent[0].0.contains(&me));
        assert!(!sent[0].1, "cold Full column must use low priority");
        assert_eq!(sent[1].0.len(), 5);
        assert!(!sent[1].0.contains(&me));
        assert!(sent[1].1, "empty-tail Final must use high priority");
        assert_eq!(
            sent[2],
            (
                vec![fix.participants[2].clone(), fix.participants[4].clone()],
                false
            )
        );
        assert_eq!(sent[3], (vec![fix.participants[3].clone()], false));
        assert_eq!(inner.broadcasts.lock().len(), 5);

        // Reporter caches Notarization and Certification, then prunes strictly below Finalization view.
        let c1 = test_commitment(Sha256Digest::from([1u8; 32]));
        let c2 = test_commitment(Sha256Digest::from([2u8; 32]));
        let n1 = make_notarization(&fix, 1, c1);
        let n2 = make_notarization(&fix, 2, c2);
        let f2 = make_finalization(&fix, 2, c2);

        assert_eq!(gated.report(Activity::Notarization(n1)), Feedback::Ok);
        assert_eq!(
            gated.report(Activity::Certification(n2.clone())),
            Feedback::Ok
        );
        assert_eq!(gated.report(Activity::Finalization(f2)), Feedback::Ok);
        assert_eq!(*inner.reports.lock(), 8);

        // Observing a higher verified view must NOT drop a staged proposal before own Notarize.
        let late_round = Round::new(Epoch::zero(), View::new(2));
        assert_eq!(
            gated.broadcast(commitment, Plan::Propose { round: late_round }),
            Feedback::Ok
        );
        let n5 = make_notarization(&fix, 5, c2);
        assert_eq!(gated.report(Activity::Notarization(n5)), Feedback::Ok);
        let late_prop = Proposal {
            round: late_round,
            parent: View::new(1),
            payload: commitment,
        };
        let late_vote =
            commonware_consensus::simplex::types::Notarize::sign(&fix.schemes[0], late_prop)
                .unwrap();
        assert_eq!(gated.report(Activity::Notarize(late_vote)), Feedback::Ok);
        assert_eq!(
            sender.sent.lock().len(),
            5,
            "own Notarize must still flush staged proposal after a higher view is observed"
        );

        // pending_propose stays strictly bounded by BUILT_CACHE_CAPACITY (FIFO eviction).
        for i in 0..(BUILT_CACHE_CAPACITY + 4) {
            let r = Round::new(Epoch::zero(), View::new(10 + i as u64));
            let c = test_commitment(Sha256Digest::from([100 + i as u8; 32]));
            assert_eq!(gated.broadcast(c, Plan::Propose { round: r }), Feedback::Ok);
            assert!(gated.pending_propose.lock().len() <= BUILT_CACHE_CAPACITY);
        }
        assert_eq!(gated.pending_propose.lock().len(), BUILT_CACHE_CAPACITY);

        // View 2 survives pruning, view 1 is evicted.
        assert_eq!(cache.get_or_wait(View::new(2), c2).try_recv().unwrap(), n2);
        assert!(cache.get_or_wait(View::new(1), c1).try_recv().is_err());

        // Automaton and CertifiableAutomaton methods forward to inner (certify must not use default).
        let ctx = SimplexContext {
            round,
            leader: me,
            parent: (View::new(1), c1),
        };
        futures::executor::block_on(async {
            assert_eq!(
                gated.propose(ctx.clone()).await.await.unwrap(),
                test_commitment(Sha256Digest::from([42u8; 32]))
            );
            assert!(!gated.verify(ctx.clone(), commitment).await.await.unwrap());
            assert!(matches!(
                gated.prepare(ctx).await.await.unwrap(),
                Handoff::Wait
            ));
            assert!(!gated.certify(round, commitment).await.await.unwrap());
        });
        assert_eq!(*inner.proposes.lock(), 1);
        assert_eq!(*inner.verifies.lock(), 1);
        assert_eq!(*inner.prepares.lock(), 1);
        assert_eq!(*inner.certifies.lock(), 1);
    }

    #[test]
    fn gated_view_stream_ignores_unverified_votes_and_tracks_contexts_and_certs() {
        use commonware_consensus::simplex::types::{Finalize, Notarize, Nullification, Nullify};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_VIEW_TEST", 6);
        let me = fix.participants[0].clone();
        let inner = MockInner::default();
        let sender = RecordingSender::default();
        let cache = NotarizationCache::new();
        let pushed = Arc::new(Mutex::new(Vec::new()));
        let mut gated = Gated::new(
            inner,
            me.clone(),
            Participant::new(0),
            BuiltColumns::new(),
            cache,
            sender,
            PassThroughGate,
        )
        .with_view_recorder(Arc::clone(&pushed));

        let c = test_commitment(Sha256Digest::from([9u8; 32]));
        let make_proposal = |v: u64| Proposal {
            round: Round::new(Epoch::zero(), View::new(v)),
            parent: View::new(v.saturating_sub(1)),
            payload: c,
        };

        // Unverified vote activities for higher views must not move the view or push anything.
        let prop10 = make_proposal(10);
        fix.schemes[1]
            .reports()
            .insert(prop10.round, prop10.payload.as_ref(), Report::empty());
        let vote_notarize = Notarize::sign(&fix.schemes[1], prop10).unwrap();
        let vote_nullify = Nullify::sign::<BlockCommitment>(
            &fix.schemes[1],
            Round::new(Epoch::zero(), View::new(11)),
        )
        .unwrap();
        let vote_finalize = Finalize::sign(&fix.schemes[1], make_proposal(12)).unwrap();
        assert_eq!(
            gated.report(Activity::Notarize(vote_notarize)),
            Feedback::Ok
        );
        assert_eq!(gated.report(Activity::Nullify(vote_nullify)), Feedback::Ok);
        assert_eq!(
            gated.report(Activity::Finalize(vote_finalize)),
            Feedback::Ok
        );
        assert!(
            pushed.lock().is_empty(),
            "unverified votes must not push views, got {:?}",
            *pushed.lock()
        );

        // Verified certificates advance the view and push.
        let n2 = make_notarization(&fix, 2, c);
        let c3 = make_notarization(&fix, 3, c);
        let null4 = {
            let r4 = Round::new(Epoch::zero(), View::new(4));
            let votes: Vec<_> = fix
                .schemes
                .iter()
                .map(|s| Nullify::sign::<BlockCommitment>(s, r4).unwrap())
                .collect();
            Nullification::from_owned_nullifies(&fix.verifier, non_empty![@votes], &Sequential)
                .unwrap()
        };
        let f5 = make_finalization(&fix, 5, c);
        assert_eq!(gated.report(Activity::Notarization(n2)), Feedback::Ok);
        assert_eq!(gated.report(Activity::Certification(c3)), Feedback::Ok);
        assert_eq!(gated.report(Activity::Nullification(null4)), Feedback::Ok);
        assert_eq!(gated.report(Activity::Finalization(f5)), Feedback::Ok);

        // Equal or lower views never push.
        assert_eq!(
            gated.report(Activity::Notarization(make_notarization(&fix, 3, c))),
            Feedback::Ok
        );
        assert_eq!(
            gated.report(Activity::Finalization(make_finalization(&fix, 5, c))),
            Feedback::Ok
        );

        // Entered/certified contexts (propose, verify, certify) advance the view and push.
        // Lower views and speculative prepare calls for a higher view push nothing.
        let make_ctx = |v: u64| SimplexContext {
            round: Round::new(Epoch::zero(), View::new(v)),
            leader: me.clone(),
            parent: (View::new(v.saturating_sub(1)), c),
        };
        futures::executor::block_on(async {
            let _ = gated.propose(make_ctx(5)).await.await;
            let _ = gated.propose(make_ctx(6)).await.await;
            let _ = gated.verify(make_ctx(4), c).await.await;
            let _ = gated.verify(make_ctx(7), c).await.await;
            let _ = gated.prepare(make_ctx(7)).await.await;
            let _ = gated.prepare(make_ctx(8)).await.await;
            let _ = gated
                .certify(Round::new(Epoch::zero(), View::new(6)), c)
                .await
                .await;
            let _ = gated
                .certify(Round::new(Epoch::zero(), View::new(9)), c)
                .await
                .await;
        });

        // A later unverified vote above the current view still pushes nothing.
        let prop20 = make_proposal(20);
        fix.schemes[1]
            .reports()
            .insert(prop20.round, prop20.payload.as_ref(), Report::empty());
        let vote_late = Notarize::sign(&fix.schemes[1], prop20).unwrap();
        assert_eq!(gated.report(Activity::Notarize(vote_late)), Feedback::Ok);

        assert_eq!(
            *pushed.lock(),
            vec![
                View::new(2),
                View::new(3),
                View::new(4),
                View::new(5),
                View::new(6),
                View::new(7),
                View::new(9),
            ]
        );
    }

    #[derive(Clone, Default)]
    struct MockMarshal {
        waiters: Arc<
            Mutex<std::collections::HashMap<BlockCommitment, oneshot::Sender<Arc<CodedBlock>>>>,
        >,
    }

    impl MockMarshal {
        fn resolve(&self, commitment: BlockCommitment, block: Arc<CodedBlock>) {
            let tx = self
                .waiters
                .lock()
                .remove(&commitment)
                .expect("subscriber must be registered before resolve");
            tx.send_lossy(block);
        }
    }

    impl BlockSubscriber for MockMarshal {
        fn subscribe_by_commitment(
            &self,
            commitment: BlockCommitment,
            _fallback: CommitmentFallback,
        ) -> oneshot::Receiver<Arc<CodedBlock>> {
            let (tx, rx) = oneshot::channel();
            self.waiters.lock().insert(commitment, tx);
            rx
        }
    }

    #[derive(Clone)]
    struct GatedChecker {
        verdicts: Vec<bool>,
        gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
        stopped: bool,
    }

    impl TagChecker for GatedChecker {
        fn check_block(
            &self,
            _proposer: Participant,
            entries: Vec<crate::checker::CheckEntry>,
        ) -> impl Future<Output = Result<Vec<bool>, crate::checker::Stopped>> + Send {
            let stopped = self.stopped;
            let verdicts = if self.verdicts.is_empty() {
                vec![true; entries.len()]
            } else {
                self.verdicts.clone()
            };
            let gate_rx = self.gate.lock().take();
            async move {
                if let Some(rx) = gate_rx {
                    let _ = rx.await;
                }
                if stopped {
                    Err(crate::checker::Stopped)
                } else {
                    Ok(verdicts)
                }
            }
        }
    }

    async fn encode_test_block(block: crate::types::Block) -> Arc<CodedBlock> {
        let cfg = coding_config_for_participants(6);
        let digested = commonware_cryptography::Digested::compute(block, &Sequential).await;
        Arc::new(CodedBlock::encode(digested, cfg, &Sequential).await)
    }

    #[test]
    fn mac_vote_gate_verify_waits_for_all_inputs_in_every_order() {
        use crate::{
            tag::Tag,
            types::{Account, Block, Transaction},
        };
        use commonware_consensus::types::Height;
        use commonware_cryptography::Committable as _;
        use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
        use std::time::Duration;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_DIRECT_ORD", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);

        deterministic::Runner::seeded(301).start(move |context| async move {
            let genesis =
                encode_test_block(Block::genesis(coding_config_for_participants(6))).await;
            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 10,
            };
            let tx1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 20,
            };

            // Order 1: block -> parent -> column -> inner_ok (checker immediate).
            // Because checker is immediate, skipping the inner_ok guard resolves verify_rx early.
            let marshal = MockMarshal::default();
            let columns = Columns::new();
            let checker = GatedChecker {
                verdicts: vec![true, false],
                gate: Arc::new(Mutex::new(None)),
                stopped: false,
            };
            let gate = MacVoteGate::new(
                context.child("gate1"),
                VoteGateConfig {
                    participants: participants.clone(),
                    scheme: fix.schemes[1].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal.clone(),
                    columns: columns.clone(),
                    checker,
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );

            let r1 = Round::new(Epoch::zero(), View::new(1));
            let ctx1 = SimplexContext {
                round: r1,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), genesis.commitment()),
            };
            let b1 = encode_test_block(Block::new(
                ctx1.clone(),
                Height::new(1),
                None,
                vec![tx0, tx1],
            ))
            .await;
            let c1 = b1.commitment();
            let (inner_tx, inner_rx) = oneshot::channel();
            let mut verify_rx = gate.gate_verify(ctx1.clone(), c1, inner_rx);

            marshal.resolve(c1, Arc::clone(&b1));
            context.sleep(Duration::from_millis(5)).await;
            assert!(
                verify_rx.try_recv().is_err(),
                "must wait for parent, column, inner"
            );

            marshal.resolve(genesis.commitment(), Arc::clone(&genesis));
            context.sleep(Duration::from_millis(5)).await;
            assert!(verify_rx.try_recv().is_err(), "must wait for column, inner");

            let col_tags = Tags::from_tags(64, std::iter::repeat_n(Tag::zero(), 2));
            columns.deliver(fix.participants[0].clone(), c1.block(), col_tags.clone());
            context.sleep(Duration::from_millis(5)).await;
            assert!(
                verify_rx.try_recv().is_err(),
                "must NOT resolve before inner_ok (own shard verified)"
            );

            inner_tx.send_lossy(true);
            assert!(verify_rx.await.unwrap());
            assert_eq!(
                fix.schemes[1].reports().get(r1, c1.as_ref()),
                Some(Report::new(&[true, false]))
            );

            // Order 2: inner_ok -> block -> parent -> column -> checker gate last.
            let marshal3 = MockMarshal::default();
            let columns3 = Columns::new();
            let (chk_tx, chk_rx) = oneshot::channel();
            let gate3 = MacVoteGate::new(
                context.child("gate3"),
                VoteGateConfig {
                    participants: participants.clone(),
                    scheme: fix.schemes[3].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal3.clone(),
                    columns: columns3.clone(),
                    checker: GatedChecker {
                        verdicts: vec![false, true],
                        gate: Arc::new(Mutex::new(Some(chk_rx))),
                        stopped: false,
                    },
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );
            let (inner_tx3, inner_rx3) = oneshot::channel();
            let mut verify_rx3 = gate3.gate_verify(ctx1, c1, inner_rx3);
            inner_tx3.send_lossy(true);
            marshal3.resolve(c1, Arc::clone(&b1));
            marshal3.resolve(genesis.commitment(), Arc::clone(&genesis));
            columns3.deliver(fix.participants[0].clone(), c1.block(), col_tags.clone());
            context.sleep(Duration::from_millis(5)).await;
            assert!(
                verify_rx3.try_recv().is_err(),
                "must NOT resolve before checker finishes"
            );
            chk_tx.send_lossy(());
            assert!(verify_rx3.await.unwrap());
            assert_eq!(
                fix.schemes[3].reports().get(r1, c1.as_ref()),
                Some(Report::new(&[false, true]))
            );

            // Order 3: inner_ok -> column -> block -> parent (checker immediate).
            let marshal2 = MockMarshal::default();
            let columns2 = Columns::new();
            let gate2 = MacVoteGate::new(
                context.child("gate2"),
                VoteGateConfig {
                    participants,
                    scheme: fix.schemes[2].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal2.clone(),
                    columns: columns2.clone(),
                    checker: GatedChecker {
                        verdicts: vec![true, true],
                        gate: Arc::new(Mutex::new(None)),
                        stopped: false,
                    },
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );
            let ctx1_b = SimplexContext {
                round: r1,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), genesis.commitment()),
            };
            let (inner_tx2, inner_rx2) = oneshot::channel();
            let mut verify_rx2 = gate2.gate_verify(ctx1_b, c1, inner_rx2);

            inner_tx2.send_lossy(true);
            context.sleep(Duration::from_millis(5)).await;
            assert!(verify_rx2.try_recv().is_err());

            columns2.deliver(fix.participants[0].clone(), c1.block(), col_tags);
            context.sleep(Duration::from_millis(5)).await;
            assert!(verify_rx2.try_recv().is_err());

            marshal2.resolve(c1, Arc::clone(&b1));
            context.sleep(Duration::from_millis(5)).await;
            assert!(verify_rx2.try_recv().is_err(), "must wait for parent");

            marshal2.resolve(genesis.commitment(), Arc::clone(&genesis));
            assert!(verify_rx2.await.unwrap());
            assert_eq!(
                fix.schemes[2].reports().get(r1, c1.as_ref()),
                Some(Report::new(&[true, true]))
            );
        });
    }

    #[test]
    fn mac_vote_gate_verify_rejects_invalid_public_block_and_false_inner() {
        use crate::{
            tag::Tag,
            types::{Account, Block, Transaction},
        };
        use commonware_consensus::types::Height;
        use commonware_cryptography::Committable as _;
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_REJECT", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);

        deterministic::Runner::seeded(302).start(move |context| async move {
            let genesis =
                encode_test_block(Block::genesis(coding_config_for_participants(6))).await;
            let make_gate = |name: &'static str, max_tx: usize| {
                let marshal = MockMarshal::default();
                let columns = Columns::new();
                let gate = MacVoteGate::new(
                    context.child(name),
                    VoteGateConfig {
                        participants: participants.clone(),
                        scheme: fix.schemes[1].clone(),
                        engine_epoch: Epoch::zero(),
                        max_transactions: max_tx,
                        tag_bits: 64,
                        marshal: marshal.clone(),
                        columns: columns.clone(),
                        checker: GatedChecker {
                            verdicts: Vec::new(),
                            gate: Arc::new(Mutex::new(None)),
                            stopped: false,
                        },
                        leader_reports: LeaderReports::new(),
                        block_digests: BlockDigests::new(),
                    },
                );
                (gate, marshal, columns)
            };

            let r1 = Round::new(Epoch::zero(), View::new(1));
            let ctx1 = SimplexContext {
                round: r1,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), genesis.commitment()),
            };
            let good_b1 =
                encode_test_block(Block::new(ctx1.clone(), Height::new(1), None, Vec::new())).await;

            // 1. inner returns false -> gate returns false immediately.
            let (gate, _m, _c) = make_gate("inner_false", 16);
            let (itx, irx) = oneshot::channel();
            let vrx = gate.gate_verify(ctx1.clone(), good_b1.commitment(), irx);
            itx.send_lossy(false);
            assert!(!vrx.await.unwrap());

            // 2. Wrong height (parent.height + 2) -> gate returns false.
            let bad_height =
                encode_test_block(Block::new(ctx1.clone(), Height::new(2), None, Vec::new())).await;
            let (gate, marshal, columns) = make_gate("bad_height", 16);
            let (itx, irx) = oneshot::channel();
            let vrx = gate.gate_verify(ctx1.clone(), bad_height.commitment(), irx);
            itx.send_lossy(true);
            columns.deliver(
                fix.participants[0].clone(),
                bad_height.commitment().block(),
                Tags::new(64),
            );
            marshal.resolve(bad_height.commitment(), Arc::clone(&bad_height));
            marshal.resolve(genesis.commitment(), Arc::clone(&genesis));
            assert!(!vrx.await.unwrap());

            // 3. Missing embedded notarization R on non-genesis parent view -> gate returns false.
            let r2 = Round::new(Epoch::zero(), View::new(2));
            let ctx2 = SimplexContext {
                round: r2,
                leader: fix.participants[1].clone(),
                parent: (View::new(1), good_b1.commitment()),
            };
            let missing_r =
                encode_test_block(Block::new(ctx2.clone(), Height::new(2), None, Vec::new())).await;
            let (gate, marshal, columns) = make_gate("missing_r", 16);
            let (itx, irx) = oneshot::channel();
            let vrx = gate.gate_verify(ctx2, missing_r.commitment(), irx);
            itx.send_lossy(true);
            columns.deliver(
                fix.participants[1].clone(),
                missing_r.commitment().block(),
                Tags::new(64),
            );
            marshal.resolve(missing_r.commitment(), Arc::clone(&missing_r));
            marshal.resolve(good_b1.commitment(), Arc::clone(&good_b1));
            assert!(!vrx.await.unwrap());

            // 4. Over-limit block (2 txs with max_transactions = 1) -> gate returns false.
            let txs = vec![
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 0,
                    to: bob,
                    amount: 1,
                },
                Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 1,
                    to: bob,
                    amount: 2,
                },
            ];
            let over_limit =
                encode_test_block(Block::new(ctx1.clone(), Height::new(1), None, txs)).await;
            let (gate, marshal, columns) = make_gate("over_limit", 1);
            let (itx, irx) = oneshot::channel();
            let vrx = gate.gate_verify(ctx1, over_limit.commitment(), irx);
            itx.send_lossy(true);
            columns.deliver(
                fix.participants[0].clone(),
                over_limit.commitment().block(),
                Tags::from_tags(64, std::iter::repeat_n(Tag::zero(), 2)),
            );
            marshal.resolve(over_limit.commitment(), Arc::clone(&over_limit));
            marshal.resolve(genesis.commitment(), Arc::clone(&genesis));
            assert!(!vrx.await.unwrap());
        });
    }

    #[test]
    fn mac_vote_gate_verify_stays_pending_on_bad_column_len_or_stopped_checker() {
        use crate::{
            tag::Tag,
            types::{Account, Block, Transaction},
        };
        use commonware_consensus::types::Height;
        use commonware_cryptography::Committable as _;
        use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
        use std::time::Duration;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_PEND", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);

        deterministic::Runner::seeded(303).start(move |context| async move {
            let genesis =
                encode_test_block(Block::genesis(coding_config_for_participants(6))).await;
            let r1 = Round::new(Epoch::zero(), View::new(1));
            let ctx1 = SimplexContext {
                round: r1,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), genesis.commitment()),
            };
            let b1 = encode_test_block(Block::new(
                ctx1.clone(),
                Height::new(1),
                None,
                vec![Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 0,
                    to: bob,
                    amount: 5,
                }],
            ))
            .await;
            let c1 = b1.commitment();

            // 1. Wrong column length (0 tags for 1-tx block): gate must park (neither true nor false).
            let marshal = MockMarshal::default();
            let columns = Columns::new();
            let gate = MacVoteGate::new(
                context.child("bad_col_len"),
                VoteGateConfig {
                    participants: participants.clone(),
                    scheme: fix.schemes[1].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal.clone(),
                    columns: columns.clone(),
                    checker: GatedChecker {
                        verdicts: vec![true],
                        gate: Arc::new(Mutex::new(None)),
                        stopped: false,
                    },
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );
            let (itx, irx) = oneshot::channel();
            let mut vrx = gate.gate_verify(ctx1.clone(), c1, irx);
            itx.send_lossy(true);
            marshal.resolve(c1, Arc::clone(&b1));
            marshal.resolve(genesis.commitment(), Arc::clone(&genesis));
            columns.deliver(fix.participants[0].clone(), c1.block(), Tags::new(64));
            context.sleep(Duration::from_millis(20)).await;
            assert!(
                matches!(vrx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                "wrong column length must stay pending (not true, not false)"
            );
            drop(vrx);

            // 2. Stopped checker: gate must park (neither true nor false).
            let marshal2 = MockMarshal::default();
            let columns2 = Columns::new();
            let gate2 = MacVoteGate::new(
                context.child("stopped_chk"),
                VoteGateConfig {
                    participants,
                    scheme: fix.schemes[2].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal2.clone(),
                    columns: columns2.clone(),
                    checker: GatedChecker {
                        verdicts: Vec::new(),
                        gate: Arc::new(Mutex::new(None)),
                        stopped: true,
                    },
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );
            let (itx2, irx2) = oneshot::channel();
            let mut vrx2 = gate2.gate_verify(ctx1, c1, irx2);
            itx2.send_lossy(true);
            marshal2.resolve(c1, Arc::clone(&b1));
            marshal2.resolve(genesis.commitment(), Arc::clone(&genesis));
            columns2.deliver(
                fix.participants[0].clone(),
                c1.block(),
                Tags::from_tags(64, std::iter::repeat_n(Tag::zero(), 1)),
            );
            context.sleep(Duration::from_millis(20)).await;
            assert!(
                matches!(vrx2.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                "stopped checker must stay pending (not true, not false)"
            );
            drop(vrx2);
        });
    }

    #[test]
    fn mac_vote_gate_propose_promotes_exact_staged_verdicts() {
        use commonware_cryptography::certificate::Scheme as _;
        use commonware_runtime::{Runner as _, Supervisor as _, deterministic};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_PROP", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let digest = Sha256Digest::from([11u8; 32]);
        let commitment = test_commitment(digest);
        let round = Round::new(Epoch::zero(), View::new(3));
        let staged = Report::new(&[true, false, true]);

        deterministic::Runner::seeded(304).start(move |context| async move {
            let leader_reports = LeaderReports::new();
            leader_reports.insert(round, digest, staged.clone());
            let gate = MacVoteGate::new(
                context.child("propose_gate_test"),
                VoteGateConfig {
                    participants,
                    scheme: fix.schemes[0].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: MockMarshal::default(),
                    columns: Columns::new(),
                    checker: GatedChecker {
                        verdicts: Vec::new(),
                        gate: Arc::new(Mutex::new(None)),
                        stopped: false,
                    },
                    leader_reports,
                    block_digests: BlockDigests::new(),
                },
            );
            let (inner_tx, inner_rx) = oneshot::channel();
            let out_rx = gate.gate_propose(round, inner_rx);
            inner_tx.send_lossy(commitment);
            assert_eq!(out_rx.await.unwrap(), commitment);

            // Leader's signed Notarize vote must carry the exact staged report (with the false
            // verdict), not an all-yes Report::empty().
            let proposal = Proposal {
                round,
                parent: View::new(2),
                payload: commitment,
            };
            let vote = fix.schemes[0]
                .sign(Subject::Notarize {
                    proposal: &proposal,
                })
                .expect("leader must sign once gate_propose promotes staged report");
            let report = &vote
                .signature
                .get()
                .expect("signed vote decodes cleanly")
                .report;
            assert_eq!(*report, staged);
            assert_ne!(*report, Report::empty());
        });
    }

    #[test]
    fn vote_gate_early_column_reports_match_full_and_rejects_mismatched_binding() {
        use crate::{
            checker::{Checker, Config as CheckerConfig},
            tag::{Binding, Tag},
            types::{
                Account, Block, ColumnFinal, ColumnMessage, EarlyColumn, EarlyId, Transaction,
            },
        };
        use commonware_consensus::types::Height;
        use commonware_cryptography::{Committable as _, Digestible as _};
        use commonware_runtime::{
            Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
        };
        use commonware_utils::{NZU16, NZUsize};
        use std::time::Duration;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_GATE_EARLY", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([11u8; 32]);
        let bob = Account::from_bytes([12u8; 32]);

        deterministic::Runner::seeded(305).start(move |context| async move {
            let genesis =
                encode_test_block(Block::genesis(coding_config_for_participants(6))).await;
            let (checker, checker_mb) = Checker::init(
                context.child("checker"),
                CheckerConfig {
                    partition_prefix: "gate_early_chk".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _chk_h = checker.start();

            let key_a = checker_mb.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 10,
            };
            let tx1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 20,
            };
            let d0 = tx0.digest();
            // RoundRobin elects participants[1] for view 1.
            let r1 = Round::new(Epoch::zero(), View::new(1));
            let leader1 = fix.participants[1].clone();
            let tag0_good = key_a.tag(
                Binding::Proposer,
                Epoch::zero(),
                Participant::new(1),
                &d0,
                64,
            );
            let tag1_bad = Tag::zero();
            let ctx1 = SimplexContext {
                round: r1,
                leader: leader1.clone(),
                parent: (View::zero(), genesis.commitment()),
            };
            let b1 = encode_test_block(Block::new(
                ctx1.clone(),
                Height::new(1),
                None,
                vec![tx0, tx1],
            ))
            .await;
            let c1 = b1.commitment();

            // Baseline Full column report on scheme[2].
            let mut full_tags = Tags::new(64);
            full_tags.push(&tag0_good);
            full_tags.push(&tag1_bad);
            let marshal_full = MockMarshal::default();
            let columns_full = Columns::with_max_transactions(16);
            let gate_full = MacVoteGate::new(
                context.child("gate_full"),
                VoteGateConfig {
                    participants: participants.clone(),
                    scheme: fix.schemes[2].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal_full.clone(),
                    columns: columns_full.clone(),
                    checker: checker_mb.clone(),
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );
            let (itx, irx) = oneshot::channel();
            let vrx = gate_full.gate_verify(ctx1.clone(), c1, irx);
            itx.send_lossy(true);
            columns_full.deliver_at(
                leader1.clone(),
                c1.block(),
                full_tags.clone(),
                context.current(),
            );
            marshal_full.resolve(c1, Arc::clone(&b1));
            marshal_full.resolve(genesis.commitment(), Arc::clone(&genesis));
            assert!(vrx.await.unwrap());
            let expected_report = fix.schemes[2].reports().get(r1, c1.as_ref()).unwrap();
            assert_eq!(expected_report, Report::new(&[true, false]));

            // Case 1: Early (2 tags) + Final (empty tail) arrive before block -> VerifyWait::Block.
            let marshal_e1 = MockMarshal::default();
            let columns_e1 = Columns::with_max_transactions(16);
            let obs_e1 = Arc::new(Mutex::new(Vec::new()));
            let obs_e1_c = Arc::clone(&obs_e1);
            let gate_e1 = MacVoteGate::new(
                context.child("gate_e1"),
                VoteGateConfig {
                    participants: participants.clone(),
                    scheme: fix.schemes[3].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal_e1.clone(),
                    columns: columns_e1.clone(),
                    checker: checker_mb.clone(),
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            )
            .with_verify_observer(move |o| obs_e1_c.lock().push(o));
            let id_e1: EarlyId = [0x11; 16];
            columns_e1.deliver_message_at(
                leader1.clone(),
                ColumnMessage::Early(EarlyColumn {
                    id: id_e1,
                    tags: full_tags.clone(),
                }),
                context.current(),
            );
            columns_e1.deliver_message_at(
                leader1.clone(),
                ColumnMessage::Final(ColumnFinal {
                    block: c1.block(),
                    early_id: id_e1,
                    tail_tags: Tags::new(64),
                }),
                context.current(),
            );
            context.sleep(Duration::from_millis(5)).await;
            let (itx, irx) = oneshot::channel();
            let vrx = gate_e1.gate_verify(ctx1.clone(), c1, irx);
            itx.send_lossy(true);
            marshal_e1.resolve(c1, Arc::clone(&b1));
            marshal_e1.resolve(genesis.commitment(), Arc::clone(&genesis));
            assert!(vrx.await.unwrap());
            assert_eq!(
                fix.schemes[3].reports().get(r1, c1.as_ref()),
                Some(expected_report.clone())
            );
            let o1 = obs_e1.lock().clone();
            assert_eq!(o1.len(), 1);
            assert!(o1[0].column.early_arrived_at.is_some());
            assert_eq!(o1[0].waited_on, VerifyWait::Block);

            // Case 2: Early (1 tag) + Final (1 tail) complete after block -> VerifyWait::Column.
            let mut prefix1 = Tags::new(64);
            prefix1.push(&tag0_good);
            let mut tail1 = Tags::new(64);
            tail1.push(&tag1_bad);
            let marshal_e2 = MockMarshal::default();
            let columns_e2 = Columns::with_max_transactions(16);
            let obs_e2 = Arc::new(Mutex::new(Vec::new()));
            let obs_e2_c = Arc::clone(&obs_e2);
            let gate_e2 = MacVoteGate::new(
                context.child("gate_e2"),
                VoteGateConfig {
                    participants: participants.clone(),
                    scheme: fix.schemes[4].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: marshal_e2.clone(),
                    columns: columns_e2.clone(),
                    checker: checker_mb.clone(),
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            )
            .with_verify_observer(move |o| obs_e2_c.lock().push(o));
            let id_e2: EarlyId = [0x22; 16];
            columns_e2.deliver_message_at(
                leader1.clone(),
                ColumnMessage::Early(EarlyColumn {
                    id: id_e2,
                    tags: prefix1.clone(),
                }),
                context.current(),
            );
            let (itx, irx) = oneshot::channel();
            let vrx = gate_e2.gate_verify(ctx1.clone(), c1, irx);
            itx.send_lossy(true);
            marshal_e2.resolve(c1, Arc::clone(&b1));
            marshal_e2.resolve(genesis.commitment(), Arc::clone(&genesis));
            context.sleep(Duration::from_millis(5)).await;
            columns_e2.deliver_message_at(
                leader1.clone(),
                ColumnMessage::Final(ColumnFinal {
                    block: c1.block(),
                    early_id: id_e2,
                    tail_tags: tail1,
                }),
                context.current(),
            );
            assert!(vrx.await.unwrap());
            assert_eq!(
                fix.schemes[4].reports().get(r1, c1.as_ref()),
                Some(expected_report)
            );
            let o2 = obs_e2.lock().clone();
            assert_eq!(o2.len(), 1);
            assert!(o2[0].column.early_arrived_at.is_some());
            assert_eq!(o2[0].waited_on, VerifyWait::Column);

            // Case 3: Wrong early_id, Early from another sender, and assembled tag counts
            // longer or shorter than the block must stay pending and never record a report.
            let id_good: EarlyId = [0x33; 16];
            let id_wrong: EarlyId = [0xee; 16];
            let bad_cases = [
                (
                    "bad_id",
                    leader1.clone(),
                    id_good,
                    full_tags.clone(),
                    id_wrong,
                    Tags::new(64),
                ),
                (
                    "wrong_sender_early",
                    fix.participants[2].clone(),
                    id_good,
                    full_tags.clone(),
                    id_good,
                    Tags::new(64),
                ),
                (
                    "assembled_more_than_block",
                    leader1.clone(),
                    id_good,
                    full_tags.clone(),
                    id_good,
                    Tags::from_tags(64, std::iter::once(tag1_bad)),
                ),
                (
                    "assembled_fewer_than_block",
                    leader1.clone(),
                    id_good,
                    prefix1.clone(),
                    id_good,
                    Tags::new(64),
                ),
            ];
            for (label, early_sender, early_id, early_tags, final_id, tail) in bad_cases {
                let m = MockMarshal::default();
                let cols = Columns::with_max_transactions(16);
                let gate_bad = MacVoteGate::new(
                    context.child(label),
                    VoteGateConfig {
                        participants: participants.clone(),
                        scheme: fix.schemes[5].clone(),
                        engine_epoch: Epoch::zero(),
                        max_transactions: 16,
                        tag_bits: 64,
                        marshal: m.clone(),
                        columns: cols.clone(),
                        checker: checker_mb.clone(),
                        leader_reports: LeaderReports::new(),
                        block_digests: BlockDigests::new(),
                    },
                );
                cols.deliver_message_at(
                    early_sender,
                    ColumnMessage::Early(EarlyColumn {
                        id: early_id,
                        tags: early_tags,
                    }),
                    context.current(),
                );
                cols.deliver_message_at(
                    leader1.clone(),
                    ColumnMessage::Final(ColumnFinal {
                        block: c1.block(),
                        early_id: final_id,
                        tail_tags: tail,
                    }),
                    context.current(),
                );
                let (itx, irx) = oneshot::channel();
                let mut vrx = gate_bad.gate_verify(ctx1.clone(), c1, irx);
                itx.send_lossy(true);
                m.resolve(c1, Arc::clone(&b1));
                m.resolve(genesis.commitment(), Arc::clone(&genesis));
                context.sleep(Duration::from_millis(10)).await;
                assert!(
                    matches!(vrx.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                    "case {label}: vote gate must never vote on unbound or wrong-len column"
                );
                assert!(
                    fix.schemes[5].reports().get(r1, c1.as_ref()).is_none(),
                    "case {label}: unbound or wrong-len column must never record a report"
                );
                drop(vrx);
            }

            // Case 4: An Early carrying equal-length mismatched tags under the named id checks
            // every tag under the validator's own key and records all-no verdicts, never yes.
            let id_wrong_tags: EarlyId = [0x44; 16];
            let wrong_tags = Tags::from_tags(64, [tag1_bad, tag1_bad].into_iter());
            let m_wrong = MockMarshal::default();
            let cols_wrong = Columns::with_max_transactions(16);
            let gate_wrong = MacVoteGate::new(
                context.child("wrong_tags_same_len"),
                VoteGateConfig {
                    participants,
                    scheme: fix.schemes[5].clone(),
                    engine_epoch: Epoch::zero(),
                    max_transactions: 16,
                    tag_bits: 64,
                    marshal: m_wrong.clone(),
                    columns: cols_wrong.clone(),
                    checker: checker_mb,
                    leader_reports: LeaderReports::new(),
                    block_digests: BlockDigests::new(),
                },
            );
            cols_wrong.deliver_message_at(
                leader1.clone(),
                ColumnMessage::Early(EarlyColumn {
                    id: id_wrong_tags,
                    tags: wrong_tags,
                }),
                context.current(),
            );
            cols_wrong.deliver_message_at(
                leader1,
                ColumnMessage::Final(ColumnFinal {
                    block: c1.block(),
                    early_id: id_wrong_tags,
                    tail_tags: Tags::new(64),
                }),
                context.current(),
            );
            let (itx, irx) = oneshot::channel();
            let vrx = gate_wrong.gate_verify(ctx1, c1, irx);
            itx.send_lossy(true);
            m_wrong.resolve(c1, b1);
            m_wrong.resolve(genesis.commitment(), genesis);
            assert!(vrx.await.unwrap());
            assert_eq!(
                fix.schemes[5].reports().get(r1, c1.as_ref()),
                Some(Report::new(&[false, false])),
                "mismatched tags under a matching EarlyId must produce all-no verdicts"
            );
        });
    }
}
