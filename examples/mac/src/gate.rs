//! Simplex-facing wrapper (`Gated`) around marshal's erasure-coded
//! [`commonware_consensus::marshal::coding::Marshaled`].
//!
//! ```text
//!               Simplex engine
//!                     |
//!    propose/verify   |  Relay::broadcast         Reporter::report
//!    prepare/certify  |  (Plan::Propose/Forward)  (verified certificates)
//!                     v
//!                   Gated  ---> column_sender (per-validator columns)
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

use crate::{
    application::{
        BuiltColumns, LeaderReports, NotarizationCache, TagChecker, check_column_and_record_report,
        verify_public_block,
    },
    column::{ColumnSender, Columns},
    session::server::Mailbox as SessionMailbox,
    tag::Tags,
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
    types::{Epoch, Round, View},
};
use commonware_macros::select;
use commonware_p2p::Recipients;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::Spawner;
use commonware_utils::{
    Participant,
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
};
use rand_core::CryptoRng;
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

type ViewHook = Arc<dyn Fn(View) + Send + Sync>;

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

/// Configuration for [`MacVoteGate`].
#[derive(Clone)]
pub struct VoteGateConfig<C: TagChecker> {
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
    pub marshal: MarshalMailbox<ConsensusScheme, MarshalVariant>,
    /// Incoming per-validator column subscription table.
    pub columns: Columns,
    /// Durable MAC tag checker.
    pub checker: C,
    /// Staged leader reports populated by [`crate::application::Application`].
    pub leader_reports: LeaderReports,
}

/// Production [`VoteGate`] enforcing the vote-waits-for-report protocol invariant on top of
/// marshal's erasure-coded [`commonware_consensus::marshal::coding::Marshaled`].
pub struct MacVoteGate<E, C: TagChecker, S: Strategy = Sequential> {
    context: Arc<E>,
    participants: Set<ValidatorKey>,
    scheme: ConsensusScheme,
    engine_epoch: Epoch,
    max_transactions: usize,
    tag_bits: u32,
    marshal: MarshalMailbox<ConsensusScheme, MarshalVariant>,
    columns: Columns,
    checker: C,
    leader_reports: LeaderReports,
    strategy: S,
}

impl<E, C: TagChecker, S: Strategy> Clone for MacVoteGate<E, C, S> {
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
            strategy: self.strategy.clone(),
        }
    }
}

impl<E, C> MacVoteGate<E, C, Sequential>
where
    E: Spawner + CryptoRng,
    C: TagChecker,
{
    /// Creates a new vote gate with [`Sequential`] execution.
    pub fn new(context: E, config: VoteGateConfig<C>) -> Self {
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
            strategy: Sequential,
        }
    }
}

impl<E, C, S> MacVoteGate<E, C, S>
where
    E: Spawner + CryptoRng,
    C: TagChecker,
    S: Strategy,
{
    /// Replaces the parallel execution strategy used for notarization and column verification.
    pub fn with_strategy<S2: Strategy>(self, strategy: S2) -> MacVoteGate<E, C, S2> {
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

impl<E, C, S> VoteGate for MacVoteGate<E, C, S>
where
    E: Spawner + CryptoRng,
    C: TagChecker,
    S: Strategy,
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
        round: Round,
        inner: oneshot::Receiver<Handoff<BlockCommitment>>,
    ) -> oneshot::Receiver<Handoff<BlockCommitment>> {
        let (mut tx, rx) = oneshot::channel();
        let this = self.clone();
        self.context
            .child("prepare_gate")
            .spawn(move |_| async move {
                select! {
                    _ = tx.closed() => {},
                    res = inner => {
                        if let Ok(handoff) = res {
                            if let Handoff::Vote(commitment) | Handoff::Stage(commitment) = handoff {
                                this.promote_leader_report(round, commitment);
                            }
                            tx.send_lossy(handoff);
                        }
                    }
                }
            });
        rx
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
        let col_rx = self.columns.subscribe(
            consensus_context.leader.clone(),
            consensus_context.round,
            commitment.block(),
        );

        let (mut tx, rx) = oneshot::channel();
        let participants = self.participants.clone();
        let scheme = self.scheme.clone();
        let engine_epoch = self.engine_epoch;
        let max_transactions = self.max_transactions;
        let tag_bits = self.tag_bits;
        let checker = self.checker.clone();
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
                let mut parent: Option<Arc<CodedBlock>> = None;
                let mut tags: Option<Tags> = None;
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

                    if inner_ok && let (Some(prop), Some(b), Some(t)) = (proposer, &block, &tags) {
                        let check_fut = check_column_and_record_report(
                            &scheme,
                            &checker,
                            tag_bits,
                            consensus_context.round,
                            commitment,
                            prop,
                            b.inner(),
                            t,
                            &strategy,
                        );
                        let recorded = select! {
                            _ = tx.closed() => return,
                            ok = check_fut => ok,
                        };
                        if recorded {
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
                            Ok(b) => block = Some(b),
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
                            Ok(t) => tags = Some(t),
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
    built: BuiltColumns,
    notarizations: NotarizationCache,
    column_sender: S,
    vote_gate: G,
    highest_view: Arc<AtomicU64>,
    on_view: Option<ViewHook>,
}

impl<I, S: ColumnSender, G: VoteGate> Gated<I, S, G> {
    /// Wraps `inner` with vote gating, column relay, and notarization cache hooks.
    pub fn new(
        inner: I,
        me: ValidatorKey,
        built: BuiltColumns,
        notarizations: NotarizationCache,
        column_sender: S,
        vote_gate: G,
    ) -> Self {
        Self {
            inner,
            me,
            built,
            notarizations,
            column_sender,
            vote_gate,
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
    fn with_view_recorder(mut self, views: Arc<commonware_utils::sync::Mutex<Vec<View>>>) -> Self {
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
        let block_digest = payload.block();
        let targets = match &plan {
            Plan::Propose { .. } => Some(Recipients::All),
            Plan::Forward { recipients, .. } => Some(recipients.clone()),
            Plan::Prepare { .. } => None,
        };
        // Broadcast erasure-coded shards first so reconstruction starts immediately while
        // per-validator tag columns go out behind them.
        let feedback = self.inner.broadcast(payload, plan);
        if let Some(recipients) = targets {
            let wants = |peer: &ValidatorKey| {
                if peer == &self.me {
                    return false;
                }
                match &recipients {
                    Recipients::All => true,
                    Recipients::One(target) => peer == target,
                    Recipients::Some(list) => list.contains(peer),
                }
            };
            let filter = matches!(recipients, Recipients::One(_) | Recipients::Some(_))
                .then_some(&recipients);
            let sent_encoded = self
                .built
                .get_encoded(&block_digest)
                .is_some_and(|encoded| {
                    self.column_sender
                        .send_encoded_columns(&encoded, &self.me, filter)
                });
            if !sent_encoded && let Some(columns) = self.built.get(&block_digest) {
                let filtered: Vec<_> = columns
                    .into_iter()
                    .filter(|(peer, _)| wants(peer))
                    .collect();
                self.column_sender.send_columns(filtered);
            }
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

    #[derive(Clone, Default)]
    struct RecordingSender {
        sent: Arc<Mutex<Vec<Vec<ValidatorKey>>>>,
    }

    impl ColumnSender for RecordingSender {
        fn send_columns(&self, items: Vec<(ValidatorKey, Column)>) {
            self.sent
                .lock()
                .push(items.into_iter().map(|(k, _)| k).collect());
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
                        round,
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
            built,
            cache.clone(),
            sender.clone(),
            PassThroughGate,
        );

        // Plan::Propose sends to every other participant, never to self.
        assert_eq!(
            gated.broadcast(commitment, Plan::Propose { round }),
            Feedback::Ok
        );
        // Plan::Forward sends only to requested non-self recipients.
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
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0].len(), 5);
        assert!(!sent[0].contains(&me));
        assert_eq!(
            sent[1],
            vec![fix.participants[2].clone(), fix.participants[4].clone()]
        );
        assert_eq!(sent[2], vec![fix.participants[3].clone()]);
        assert_eq!(inner.broadcasts.lock().len(), 4);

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
        assert_eq!(*inner.reports.lock(), 3);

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
}
