//! End-to-end ordering tests on Simplex + erasure-coded marshal + simulated p2p.

use crate::{
    CONSENSUS_NAMESPACE,
    application::{
        Application, BlockDigests, BuiltColumns, Config as AppConfig, LeaderReports,
        NotarizationCache, TagChecker,
    },
    checker::{CheckEntry, Checker, Config as CheckerConfig, Mailbox as CheckerMailbox, Stopped},
    column::{ColumnSender, Columns, NetworkSender, ReceiverActor as ColumnReceiver},
    gate::{Gated, MacVoteGate, VerifyObservation, VoteGateConfig},
    pool::{InsertResult, SharedPool},
    report::{self, Report},
    scheme::{Fixture, Reports, fixture},
    tag::{Binding, Tag, Tags},
    types::{
        Account, Block, BlockCfg, BlockCommitment, CodedBlock, ColumnMessage, ConsensusScheme,
        EarlyId, MarshalVariant, StoredCodedBlock, Submission, Transaction, ValidatorKey,
    },
};
use commonware_actor::{Feedback, Unreliable};
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, Heightable as _, Relay, Reporter,
    marshal::{
        self, Update,
        coding::{Marshaled, MarshaledConfig, shards, types::coding_config_for_participants},
        core::{Actor as MarshalActor, Mailbox as MarshalMailbox},
        resolver::p2p as marshal_resolver,
    },
    simplex::{
        self, Engine, Plan, SkipBudget,
        config::{self, ForwardPolicy, SkipPolicy},
        elector::RoundRobin,
        types::{Activity, Context as SimplexContext},
    },
    types::{Attributable as _, Epoch, FixedEpocher, Height, Round, ViewDelta},
};
use commonware_cryptography::{
    Committable as _, Digested, Digestible as _, Sha256, certificate::ConstantProvider,
    sha256::Digest as Sha256Digest,
};
use commonware_p2p::{
    CheckedSender, LimitedSender, Message as P2pMessage, Receiver as P2pReceiver, Recipients,
    Sender as P2pSender,
    simulated::{Config as NetConfig, Link, Network, Oracle},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, IoBufs, Quota, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{archive::prunable, translator::TwoCap};
use commonware_utils::{
    Acknowledgement as _, NZDuration, NZU16, NZU32, NZU64, NZUsize, Participant,
    channel::{fallible::OneshotExt as _, mpsc, oneshot},
    ordered::{BiMap, Set},
    probability,
    sync::Mutex,
    test_rng,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::{Duration, SystemTime},
};

const N: u32 = 6;
const TAG_BITS: u32 = 64;
const MAX_TXS: usize = 16;
const ENGINE_EPOCH: Epoch = Epoch::zero();

// ML-DSA-65 public keys (1952 bytes) embedded in consensus contexts produce large unoptimized
// async frames in debug builds. Run end-to-end deterministic tests on an 8 MiB stack.
fn run_with_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn ordering test thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

#[derive(Clone)]
enum TestChecker {
    Honest(CheckerMailbox),
    Fixed(bool),
}

impl TagChecker for TestChecker {
    fn check_block(
        &self,
        proposer: Participant,
        entries: Vec<CheckEntry>,
    ) -> impl Future<Output = Result<Vec<bool>, Stopped>> + Send {
        let this = self.clone();
        async move {
            match this {
                Self::Honest(mb) => mb.check_block(proposer, entries).await,
                Self::Fixed(verdict) => Ok(vec![verdict; entries.len()]),
            }
        }
    }
}

#[derive(Clone)]
struct FilterColumnSender<S: P2pSender<PublicKey = ValidatorKey>> {
    inner: NetworkSender<S>,
    withhold: Arc<HashSet<ValidatorKey>>,
    drop_early_for: Arc<HashSet<ValidatorKey>>,
    drop_first_for: Arc<HashSet<ValidatorKey>>,
    dropped_once: Arc<Mutex<HashSet<(ValidatorKey, Sha256Digest)>>>,
    forwarded: Arc<Mutex<Vec<(ValidatorKey, Sha256Digest)>>>,
    sent_early_ids: Arc<Mutex<Vec<EarlyId>>>,
    sent_finals: Arc<Mutex<Vec<(Sha256Digest, EarlyId)>>>,
    sent_fulls: Arc<Mutex<Vec<Sha256Digest>>>,
}

impl<S: P2pSender<PublicKey = ValidatorKey>> ColumnSender for FilterColumnSender<S> {
    fn send_encoded_columns(
        &self,
        items: &[(ValidatorKey, commonware_runtime::IoBuf)],
        me: &ValidatorKey,
        filter: Option<&Recipients<ValidatorKey>>,
        priority: bool,
    ) {
        use commonware_codec::{Copying, Decode as _};

        let mut allowed = Vec::new();
        for (peer, buf) in items {
            if peer == me {
                continue;
            }
            if let Some(recipients) = filter {
                let keep = match recipients {
                    Recipients::All => true,
                    Recipients::One(target) => peer == target,
                    Recipients::Some(list) => list.contains(peer),
                };
                if !keep {
                    continue;
                }
            }
            if self.withhold.contains(peer) {
                continue;
            }
            let need_early = self.drop_early_for.contains(peer);
            let need_first = self.drop_first_for.contains(peer);
            if need_early || need_first {
                let msg = ColumnMessage::decode_cfg(Copying(buf.as_ref()), &(TAG_BITS, MAX_TXS))
                    .expect("encoded column message decodes cleanly");
                if need_early && matches!(msg, ColumnMessage::Early(_)) {
                    continue;
                }
                if need_first {
                    match msg {
                        ColumnMessage::Early(_) => continue,
                        ColumnMessage::Final(final_msg) => {
                            if self
                                .dropped_once
                                .lock()
                                .insert((peer.clone(), final_msg.block))
                            {
                                continue;
                            }
                        }
                        ColumnMessage::Full(col) => {
                            if self.dropped_once.lock().insert((peer.clone(), col.block)) {
                                continue;
                            }
                            self.forwarded.lock().push((peer.clone(), col.block));
                        }
                    }
                }
            }
            allowed.push((peer.clone(), buf.clone()));
        }
        if let Some((_, first_buf)) = allowed.first() {
            match ColumnMessage::decode_cfg(Copying(first_buf.as_ref()), &(TAG_BITS, MAX_TXS))
                .expect("encoded column message decodes cleanly")
            {
                ColumnMessage::Early(e) => self.sent_early_ids.lock().push(e.id),
                ColumnMessage::Final(f) => self.sent_finals.lock().push((f.block, f.early_id)),
                ColumnMessage::Full(c) => self.sent_fulls.lock().push(c.block),
            }
        }
        self.inner
            .send_encoded_columns(&allowed, me, None, priority);
    }
}

#[derive(Clone)]
struct TestLedger {
    me: ValidatorKey,
    pool: SharedPool,
    blocks: Arc<Mutex<BTreeMap<Height, Digested<Block>>>>,
}

impl TestLedger {
    fn new(me: ValidatorKey, pool: SharedPool) -> Self {
        Self {
            me,
            pool,
            blocks: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn max_height(&self) -> u64 {
        self.blocks.lock().keys().next_back().map_or(0, |h| h.get())
    }

    fn snapshot(&self) -> BTreeMap<Height, Digested<Block>> {
        self.blocks.lock().clone()
    }
}

impl Reporter for TestLedger {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, ack) = activity else {
            return Feedback::Ok;
        };
        let height = block.height();
        let mut prune_digests = Vec::new();
        if let (Some(prev_h), Some(r)) = (height.previous(), block.inner().notarization())
            && let Some(parent) = self.blocks.lock().get(&prev_h).cloned()
        {
            let statuses = report::status(
                r.certificate.reports(),
                N,
                parent.inner().transactions().len(),
            );
            for (tx, ok) in parent.inner().transactions().iter().zip(statuses) {
                if ok {
                    prune_digests.push(tx.digest());
                }
            }
        }
        if block.inner().consensus_context().leader == self.me {
            prune_digests.extend(block.inner().transactions().iter().map(|t| t.digest()));
        }
        self.pool.on_executed(height, prune_digests);
        self.blocks.lock().insert(height, block);
        ack.acknowledge();
        Feedback::Ok
    }
}
#[derive(Default)]
struct NodeEvents {
    inner_verified: Vec<(Round, BlockCommitment, SystemTime)>,
    prepares: Vec<SimplexContext<BlockCommitment, ValidatorKey>>,
    notarizes: Vec<(Round, BlockCommitment, SystemTime, Report)>,
    finalizes: Vec<(Round, BlockCommitment)>,
    nullifications: Vec<Round>,
    verify_observations: Vec<VerifyObservation>,
}

#[derive(Clone, Default)]
enum ShardFault {
    #[default]
    None,
    DelayInboundExcept {
        allow: ValidatorKey,
        delay: Duration,
    },
    OnlySendTo(ValidatorKey),
    /// Disperses shards with valid Merkle proofs for an undecodable blob whose commitment does
    /// not decode to a valid block.
    InvalidBlob,
}

#[derive(Clone)]
struct FaultyShardSender<S> {
    inner: S,
    fault: ShardFault,
}

struct FaultyCheckedSender<'a, C> {
    inner: Option<C>,
    corrupt: bool,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a, C> CheckedSender for FaultyCheckedSender<'a, C>
where
    C: CheckedSender<PublicKey = ValidatorKey>,
{
    type PublicKey = ValidatorKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.inner
            .as_ref()
            .map_or_else(Vec::new, |c| c.recipients())
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let Some(inner) = self.inner else {
            return Unreliable::Outcome(Feedback::Ok);
        };
        if !self.corrupt {
            return inner.send(message, priority);
        }
        let mut bytes = message.into().coalesce().as_ref().to_vec();
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xff;
        }
        inner.send(bytes, priority)
    }
}

impl<S> LimitedSender for FaultyShardSender<S>
where
    S: LimitedSender<PublicKey = ValidatorKey>,
{
    type PublicKey = ValidatorKey;
    type Checked<'a>
        = FaultyCheckedSender<'a, S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let (filtered, corrupt) = match &self.fault {
            ShardFault::OnlySendTo(target) => {
                let keep = match recipients {
                    Recipients::All => Some(Recipients::One(target.clone())),
                    Recipients::One(p) if &p == target => Some(Recipients::One(p)),
                    Recipients::Some(list) if list.contains(target) => {
                        Some(Recipients::One(target.clone()))
                    }
                    _ => None,
                };
                (keep, false)
            }
            ShardFault::InvalidBlob => (Some(recipients), false),
            _ => (Some(recipients), false),
        };
        match filtered {
            Some(r) => Ok(FaultyCheckedSender {
                inner: Some(self.inner.check(r)?),
                corrupt,
                _marker: std::marker::PhantomData,
            }),
            None => Ok(FaultyCheckedSender {
                inner: None,
                corrupt: false,
                _marker: std::marker::PhantomData,
            }),
        }
    }
}

#[derive(Debug)]
struct DelayingShardReceiver {
    rx: mpsc::UnboundedReceiver<P2pMessage<ValidatorKey>>,
    capacity: NonZeroUsize,
}

impl P2pReceiver for DelayingShardReceiver {
    type Error = commonware_p2p::simulated::Error;
    type PublicKey = ValidatorKey;

    async fn recv(&mut self) -> Result<P2pMessage<Self::PublicKey>, Self::Error> {
        self.rx
            .recv()
            .await
            .ok_or(commonware_p2p::simulated::Error::NetworkClosed)
    }

    fn capacity(&self) -> NonZeroUsize {
        self.capacity
    }
}

#[derive(Clone)]
struct ObservedInner<I> {
    inner: I,
    context: Arc<deterministic::Context>,
    events: Arc<Mutex<NodeEvents>>,
    stall_propose: Arc<Mutex<Option<oneshot::Sender<oneshot::Sender<BlockCommitment>>>>>,
}

impl<I> Automaton for ObservedInner<I>
where
    I: Automaton<Digest = BlockCommitment, Context = SimplexContext<BlockCommitment, ValidatorKey>>,
{
    type Digest = BlockCommitment;
    type Context = SimplexContext<BlockCommitment, ValidatorKey>;

    #[allow(clippy::async_yields_async)]
    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        let stall = self.stall_propose.lock().take();
        async move {
            if let Some(tx) = stall {
                let (hold_tx, never_rx) = oneshot::channel();
                tx.send_lossy(hold_tx);
                return never_rx;
            }
            self.inner.propose(context).await
        }
    }

    #[allow(clippy::async_yields_async)]
    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        let round = context.round;
        let events = Arc::clone(&self.events);
        let clock = self.context.clone();
        let inner_fut = self.inner.verify(context, payload);
        async move {
            let inner_rx = inner_fut.await;
            let (tx, rx) = oneshot::channel();
            clock
                .child("obs_inner_verify")
                .spawn(move |clk| async move {
                    if let Ok(ok) = inner_rx.await {
                        if ok {
                            events
                                .lock()
                                .inner_verified
                                .push((round, payload, clk.current()));
                        }
                        tx.send_lossy(ok);
                    }
                });
            rx
        }
    }
}

impl<I> CertifiableAutomaton for ObservedInner<I>
where
    I: CertifiableAutomaton<
            Digest = BlockCommitment,
            Context = SimplexContext<BlockCommitment, ValidatorKey>,
        >,
{
    fn prepare(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
        self.events.lock().prepares.push(context.clone());
        self.inner.prepare(context)
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.inner.certify(round, payload)
    }
}

impl<I> Relay for ObservedInner<I>
where
    I: Relay<Digest = BlockCommitment, PublicKey = ValidatorKey, Plan = Plan<ValidatorKey>>,
{
    type Digest = BlockCommitment;
    type PublicKey = ValidatorKey;
    type Plan = Plan<ValidatorKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        self.inner.broadcast(payload, plan)
    }
}

impl<I> Reporter for ObservedInner<I>
where
    I: Reporter<Activity = Activity<ConsensusScheme, BlockCommitment>>,
{
    type Activity = Activity<ConsensusScheme, BlockCommitment>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.inner.report(activity)
    }
}

type WireShard = commonware_consensus::marshal::coding::types::Shard<
    Block,
    commonware_coding::ReedSolomon<Sha256>,
    Sha256,
>;

#[derive(Clone)]
struct InvalidBlobInjector<S> {
    participants: Set<ValidatorKey>,
    my_key: ValidatorKey,
    coding_config: commonware_coding::Config,
    reports: Reports,
    shard_tx: Arc<Mutex<S>>,
    pending: Arc<Mutex<HashMap<BlockCommitment, Vec<WireShard>>>>,
}

#[derive(Clone)]
struct ObservedGated<G, S = ()> {
    inner: G,
    my_index: Participant,
    clock: Arc<deterministic::Context>,
    events: Arc<Mutex<NodeEvents>>,
    invalid_blob: Option<InvalidBlobInjector<S>>,
}

impl<G, S> Automaton for ObservedGated<G, S>
where
    G: Automaton<Digest = BlockCommitment, Context = SimplexContext<BlockCommitment, ValidatorKey>>,
    S: LimitedSender<PublicKey = ValidatorKey>,
{
    type Digest = BlockCommitment;
    type Context = SimplexContext<BlockCommitment, ValidatorKey>;

    #[allow(clippy::async_yields_async)]
    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        let invalid = self.invalid_blob.clone();
        let inner_fut = self.inner.propose(context.clone());
        async move {
            if let Some(inj) = invalid {
                use commonware_coding::Scheme as _;
                use commonware_cryptography::Hasher as _;
                // Encode an invalid blob that cannot decode as a Block while carrying valid
                // Reed-Solomon Merkle proofs for commitment.root().
                let mut garbage = vec![0xffu8; 64];
                garbage[0..8].copy_from_slice(&context.round.view().get().to_be_bytes());
                let (root, raw_shards) = commonware_coding::ReedSolomon::<Sha256>::encode(
                    &inj.coding_config,
                    &garbage[..],
                    &Sequential,
                )
                .expect("RS encode of garbage blob succeeds");
                let fake_block_digest = Sha256::hash(&[&garbage]);
                let commitment = BlockCommitment::from((
                    fake_block_digest,
                    root,
                    commonware_consensus::marshal::coding::types::hash_context::<Sha256, _>(
                        &context,
                    ),
                    inj.coding_config,
                ));
                let wire_shards: Vec<WireShard> = raw_shards
                    .into_iter()
                    .enumerate()
                    .map(|(idx, s)| WireShard::new(commitment, idx as u16, s))
                    .collect();
                inj.pending.lock().insert(commitment, wire_shards);
                inj.reports
                    .insert(context.round, commitment.as_ref(), Report::empty());
                let (tx, rx) = oneshot::channel();
                tx.send_lossy(commitment);
                return rx;
            }
            inner_fut.await
        }
    }

    #[allow(clippy::async_yields_async)]
    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.inner.verify(context, payload)
    }
}

impl<G, S> CertifiableAutomaton for ObservedGated<G, S>
where
    G: CertifiableAutomaton<
            Digest = BlockCommitment,
            Context = SimplexContext<BlockCommitment, ValidatorKey>,
        >,
    S: LimitedSender<PublicKey = ValidatorKey>,
{
    fn prepare(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
        // ObservedInner records each prepare once after Gated forwards it to Marshaled.
        self.inner.prepare(context)
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        self.inner.certify(round, payload)
    }
}

impl<G, S> Relay for ObservedGated<G, S>
where
    G: Relay<Digest = BlockCommitment, PublicKey = ValidatorKey, Plan = Plan<ValidatorKey>>,
    S: LimitedSender<PublicKey = ValidatorKey>,
{
    type Digest = BlockCommitment;
    type PublicKey = ValidatorKey;
    type Plan = Plan<ValidatorKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        if let Some(ref inj) = self.invalid_blob
            && matches!(plan, Plan::Propose { .. })
            && let Some(shards) = inj.pending.lock().remove(&payload)
        {
            use commonware_codec::Encode as _;
            let mut tx = inj.shard_tx.lock();
            for (peer, shard) in inj.participants.iter().zip(shards) {
                if peer == &inj.my_key {
                    continue;
                }
                if let Ok(checked) = tx.check(Recipients::One(peer.clone())) {
                    let _ = checked.send(shard.encode(), true);
                }
            }
            return Feedback::Ok;
        }
        self.inner.broadcast(payload, plan)
    }
}

impl<G, S> Reporter for ObservedGated<G, S>
where
    G: Reporter<Activity = Activity<ConsensusScheme, BlockCommitment>>,
    S: LimitedSender<PublicKey = ValidatorKey>,
{
    type Activity = Activity<ConsensusScheme, BlockCommitment>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match &activity {
            Activity::Notarize(vote) if vote.signer() == self.my_index => {
                let round = vote.proposal.round;
                let payload = vote.proposal.payload;
                self.events.lock().notarizes.push((
                    round,
                    payload,
                    self.clock.current(),
                    vote.attestation
                        .signature
                        .get()
                        .expect("vote decodes cleanly")
                        .report
                        .clone(),
                ));
            }
            Activity::Finalize(vote) if vote.signer() == self.my_index => {
                self.events
                    .lock()
                    .finalizes
                    .push((vote.proposal.round, vote.proposal.payload));
            }
            Activity::Nullification(null) => {
                self.events.lock().nullifications.push(null.round);
            }
            _ => {}
        }
        self.inner.report(activity)
    }
}

struct NodeHandle {
    checker: CheckerMailbox,
    marshal: MarshalMailbox<ConsensusScheme, MarshalVariant>,
    app: Application<TestChecker>,
    pool: SharedPool,
    ledger: TestLedger,
    columns: Columns,
    forwarded: Arc<Mutex<Vec<(ValidatorKey, Sha256Digest)>>>,
    sent_early_ids: Arc<Mutex<Vec<EarlyId>>>,
    sent_finals: Arc<Mutex<Vec<(Sha256Digest, EarlyId)>>>,
    sent_fulls: Arc<Mutex<Vec<Sha256Digest>>>,
    stall_propose: Arc<Mutex<Option<oneshot::Sender<oneshot::Sender<BlockCommitment>>>>>,
    events: Arc<Mutex<NodeEvents>>,
    handles: Vec<Handle<()>>,
}

impl NodeHandle {
    fn stop(self) {
        for h in self.handles {
            h.abort();
        }
    }

    async fn stop_and_wait(self) {
        let handles = self.handles;
        for h in &handles {
            h.abort();
        }
        drop(self.checker);
        drop(self.marshal);
        drop(self.app);
        for h in handles {
            let _ = h.await;
        }
    }
}

fn archive_cfg<C>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{prefix}-{name}-meta"),
        key_partition: format!("{prefix}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{prefix}-{name}-val"),
        compression: None,
        codec_config,
        items_per_section: NZU64!(16),
        key_write_buffer: NZUsize!(4096),
        value_write_buffer: NZUsize!(4096),
        replay_buffer: NZUsize!(4096),
    }
}

#[commonware_macros::boxed]
#[allow(clippy::too_many_arguments)]
async fn start_validator(
    context: &deterministic::Context,
    oracle: &Oracle<ValidatorKey, deterministic::Context>,
    fix: &Fixture,
    idx: usize,
    prefix: &str,
    tag: &str,
    key_epoch_len: NonZeroU64,
    fixed_report: Option<bool>,
    initial_withhold: HashSet<ValidatorKey>,
    drop_first_for: HashSet<ValidatorKey>,
) -> NodeHandle {
    start_validator_with_fault(
        context,
        oracle,
        fix,
        idx,
        prefix,
        tag,
        key_epoch_len,
        fixed_report,
        initial_withhold,
        HashSet::new(),
        drop_first_for,
        ShardFault::None,
    )
    .await
}

#[commonware_macros::boxed]
#[allow(clippy::too_many_arguments)]
async fn start_validator_with_fault(
    context: &deterministic::Context,
    oracle: &Oracle<ValidatorKey, deterministic::Context>,
    fix: &Fixture,
    idx: usize,
    prefix: &str,
    tag: &str,
    key_epoch_len: NonZeroU64,
    fixed_report: Option<bool>,
    initial_withhold: HashSet<ValidatorKey>,
    drop_early_for: HashSet<ValidatorKey>,
    drop_first_for: HashSet<ValidatorKey>,
    shard_fault: ShardFault,
) -> NodeHandle {
    let me = fix.participants[idx].clone();
    let my_index = Participant::new(idx as u32);
    let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
    let block_cfg = BlockCfg {
        participants: N as usize,
        max_transactions: MAX_TXS,
    };
    let coding_config = coding_config_for_participants(N as u16);
    let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(16));
    let vctx = context
        .child("validator")
        .with_attribute("idx", idx)
        .with_attribute("run", tag);
    let partition_prefix = format!("{prefix}-v{idx}");

    let (checker_actor, checker_mb) = Checker::init(
        vctx.child("checker"),
        CheckerConfig {
            partition_prefix: format!("{partition_prefix}-chk"),
            binding: Binding::Proposer,
            tag_bits: TAG_BITS,
            page_cache: page_cache.clone(),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            mailbox_size: NZUsize!(64),
        },
    )
    .await;
    let checker_h = checker_actor.start();
    let tag_checker = fixed_report.map_or_else(
        || TestChecker::Honest(checker_mb.clone()),
        TestChecker::Fixed,
    );

    let quota = Quota::per_second(NZU32!(1024));
    let control = oracle.control(me.clone());
    let pending = control.register(0, quota).await.unwrap();
    let recovered = control.register(1, quota).await.unwrap();
    let resolver_net = control.register(2, quota).await.unwrap();
    let backfill = control.register(3, quota).await.unwrap();
    let (shard_tx, mut shard_rx) = control.register(4, quota).await.unwrap();
    let (col_tx, col_rx) = control.register(5, quota).await.unwrap();

    let (col_actor, columns) = ColumnReceiver::new(
        vctx.child("columns"),
        col_rx,
        control.clone(),
        participants.clone(),
        TAG_BITS,
        MAX_TXS,
    );
    let col_h = col_actor.start();
    let forwarded = Arc::new(Mutex::new(Vec::new()));
    let sent_early_ids = Arc::new(Mutex::new(Vec::new()));
    let sent_finals = Arc::new(Mutex::new(Vec::new()));
    let sent_fulls = Arc::new(Mutex::new(Vec::new()));
    let col_sender = FilterColumnSender {
        inner: NetworkSender::new(col_tx),
        withhold: Arc::new(initial_withhold),
        drop_early_for: Arc::new(drop_early_for),
        drop_first_for: Arc::new(drop_first_for),
        dropped_once: Arc::new(Mutex::new(HashSet::new())),
        forwarded: Arc::clone(&forwarded),
        sent_early_ids: Arc::clone(&sent_early_ids),
        sent_finals: Arc::clone(&sent_finals),
        sent_fulls: Arc::clone(&sent_fulls),
    };

    let resolver = marshal_resolver::init(
        vctx.child("marshal_resolver"),
        marshal_resolver::Config {
            public_key: me.clone(),
            peer_provider: oracle.manager(),
            blocker: control.clone(),
            mailbox_size: NZUsize!(128),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        },
        backfill,
    );

    // Fresh Reports per start so restarted validators never inherit pre-restart in-memory reports.
    let participant_map: BiMap<ValidatorKey, ValidatorKey> = fix
        .participants
        .iter()
        .map(|pk| (pk.clone(), pk.clone()))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let reports = Reports::default();
    let scheme = ConsensusScheme::signer(
        CONSENSUS_NAMESPACE,
        participant_map,
        fix.private_keys[idx].clone(),
        reports.clone(),
    )
    .unwrap();
    let provider = ConstantProvider::new(scheme.clone());

    let (shards_engine, buffer) = shards::Engine::new(
        vctx.child("shards"),
        shards::Config {
            scheme_provider: provider.clone(),
            blocker: control.clone(),
            block_codec_config: block_cfg,
            strategy: Sequential,
            mailbox_size: NZUsize!(128),
            peer_buffer_size: NZUsize!(16),
            records: NZUsize!(16),
            peer_provider: oracle.manager(),
        },
    );
    let invalid_blob =
        matches!(shard_fault, ShardFault::InvalidBlob).then(|| InvalidBlobInjector {
            participants: participants.clone(),
            my_key: me.clone(),
            coding_config,
            reports: scheme.reports().clone(),
            shard_tx: Arc::new(Mutex::new(shard_tx.clone())),
            pending: Arc::new(Mutex::new(HashMap::new())),
        });
    let faulty_tx = FaultyShardSender {
        inner: shard_tx,
        fault: shard_fault.clone(),
    };
    let mut extra_handles = Vec::new();
    let broadcast_h = match shard_fault {
        ShardFault::DelayInboundExcept { allow, delay } => {
            let cap = shard_rx.capacity();
            let (fwd_tx, fwd_rx) = mpsc::unbounded_channel();
            let fwd_h = vctx.child("delay_shards").spawn(move |dctx| async move {
                while let Ok(msg) = shard_rx.recv().await {
                    if msg.0 == allow {
                        let _ = fwd_tx.send(msg);
                    } else {
                        let tx = fwd_tx.clone();
                        dctx.child("delay_one").spawn(move |clk| async move {
                            clk.sleep(delay).await;
                            let _ = tx.send(msg);
                        });
                    }
                }
            });
            extra_handles.push(fwd_h);
            shards_engine.start((
                faulty_tx,
                DelayingShardReceiver {
                    rx: fwd_rx,
                    capacity: cap,
                },
            ))
        }
        _ => shards_engine.start((faulty_tx, shard_rx)),
    };

    let finalizations = prunable::Archive::init(
        vctx.child("finalizations"),
        archive_cfg(&partition_prefix, "fin", page_cache.clone(), N as usize),
    )
    .await
    .unwrap();
    let finalized_blocks = prunable::Archive::<_, _, _, StoredCodedBlock>::init(
        vctx.child("blocks"),
        archive_cfg(&partition_prefix, "blk", page_cache.clone(), block_cfg),
    )
    .await
    .unwrap();
    let consensus_epocher = FixedEpocher::new(NZU64!(u64::MAX));
    let genesis_digested = Digested::compute(Block::genesis(coding_config), &Sequential).await;
    let genesis = Arc::new(CodedBlock::encode(genesis_digested, coding_config, &Sequential).await);
    let (marshal_actor, marshal, _) = MarshalActor::init(
        vctx.child("marshal"),
        finalizations,
        finalized_blocks,
        marshal::Config {
            provider: provider.clone(),
            epocher: consensus_epocher.clone(),
            start: marshal::Start::Genesis(genesis.clone()),
            partition_prefix: format!("{partition_prefix}-marshal"),
            mailbox_size: NZUsize!(128),
            view_retention: ViewDelta::new(10),
            prunable_items_per_section: NZU64!(16),
            page_cache: page_cache.clone(),
            replay_buffer: NZUsize!(4096),
            key_write_buffer: NZUsize!(4096),
            value_write_buffer: NZUsize!(4096),
            block_codec_config: block_cfg,
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(8),
            strategy: Sequential,
        },
    )
    .await;
    let pool = SharedPool::new(32, 128);
    let ledger = TestLedger::new(me.clone(), pool.clone());
    let marshal_h = marshal_actor.start(ledger.clone(), buffer.clone(), resolver);

    let notarizations = NotarizationCache::new();
    let built = BuiltColumns::new();
    let leader_reports = LeaderReports::new();
    let block_digests = BlockDigests::new();
    let events = Arc::new(Mutex::new(NodeEvents::default()));
    let app = Application::new(AppConfig {
        me: me.clone(),
        participants: participants.clone(),
        scheme: scheme.clone(),
        engine_epoch: ENGINE_EPOCH,
        key_epocher: FixedEpocher::new(key_epoch_len),
        max_transactions: MAX_TXS,
        tag_bits: TAG_BITS,
        pool: pool.clone(),
        checker: tag_checker.clone(),
        notarizations: notarizations.clone(),
        built: built.clone(),
        leader_reports: leader_reports.clone(),
        block_digests: block_digests.clone(),
    })
    .with_early_column_sender(col_sender.clone());
    let marshaled = Marshaled::new(
        vctx.child("marshaled"),
        MarshaledConfig {
            application: app.clone(),
            marshal: marshal.clone(),
            shards: buffer,
            scheme_provider: provider,
            strategy: Sequential,
            epocher: consensus_epocher,
        },
    );
    let stall_propose = Arc::new(Mutex::new(None));
    let observed_inner = ObservedInner {
        inner: marshaled,
        context: Arc::new(vctx.child("obs_inner")),
        events: Arc::clone(&events),
        stall_propose: Arc::clone(&stall_propose),
    };
    let verify_events = Arc::clone(&events);
    let vote_gate = MacVoteGate::new(
        vctx.child("vote_gate"),
        VoteGateConfig {
            participants,
            scheme: scheme.clone(),
            engine_epoch: ENGINE_EPOCH,
            max_transactions: MAX_TXS,
            tag_bits: TAG_BITS,
            marshal: marshal.clone(),
            columns: columns.clone(),
            checker: tag_checker,
            leader_reports,
            block_digests,
        },
    )
    .with_verify_observer(move |obs| verify_events.lock().verify_observations.push(obs));
    let gated = ObservedGated {
        inner: Gated::new(
            observed_inner,
            me,
            my_index,
            built,
            notarizations,
            col_sender,
            vote_gate,
        ),
        my_index,
        clock: Arc::new(vctx.child("obs_gate")),
        events: Arc::clone(&events),
        invalid_blob,
    };
    let engine = Engine::new(
        vctx.child("simplex"),
        config::Config {
            scheme,
            elector: RoundRobin::<Sha256>::default(),
            blocker: control,
            automaton: gated.clone(),
            relay: gated.clone(),
            reporter: gated,
            strategy: Sequential,
            partition: format!("{partition_prefix}-simplex"),
            mailbox_size: NZUsize!(128),
            epoch: ENGINE_EPOCH,
            floor: config::Floor::Genesis(genesis.commitment()),
            leader_timeout: Duration::from_secs(2),
            certification_timeout: Duration::from_secs(3),
            timeout_retry: Duration::from_secs(10),
            fetch_timeout: NZDuration!(Duration::from_secs(1)),
            fetch_retry_delay: Duration::from_millis(100),
            view_retention: ViewDelta::new(5),
            skip: SkipPolicy::Enabled {
                timeout: Duration::from_secs(11),
                budget: SkipBudget::Participants,
            },
            replay_buffer: NZUsize!(4096),
            write_buffer: NZUsize!(4096),
            page_cache,
            forward: ForwardPolicy::SilentVoters,
            track_historical_votes: false,
        },
    );
    let engine_h = engine.start(pending, recovered, resolver_net);
    let mut handles = vec![engine_h, marshal_h, broadcast_h, col_h, checker_h];
    handles.extend(extra_handles);
    NodeHandle {
        checker: checker_mb,
        marshal,
        app,
        pool,
        ledger,
        columns,
        forwarded,
        sent_early_ids,
        sent_finals,
        sent_fulls,
        stall_propose,
        events,
        handles,
    }
}
async fn setup_network(
    context: &deterministic::Context,
    participants: &[ValidatorKey],
    slow_peer: Option<usize>,
) -> (Handle<()>, Oracle<ValidatorKey, deterministic::Context>) {
    let block_cfg = BlockCfg {
        participants: N as usize,
        max_transactions: MAX_TXS,
    };
    let max_size = commonware_p2p::max_message_size([
        simplex::max_payload_size::<ConsensusScheme, BlockCommitment>(N),
        marshal::max_payload_size::<MarshalVariant, ConsensusScheme>(N, &block_cfg),
        ColumnMessage::max_encode_size(TAG_BITS, MAX_TXS),
    ]);
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        NetConfig {
            max_size,
            max_peers_per_set: NZUsize!(participants.len()),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        participants.to_vec(),
    )
    .await;
    let net_h = network.start();
    let fast = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    };
    let slow = Link {
        latency: Duration::from_millis(80),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    };
    for (i, a) in participants.iter().enumerate() {
        for (j, b) in participants.iter().enumerate() {
            if i != j {
                let link = if slow_peer == Some(i) || slow_peer == Some(j) {
                    slow.clone()
                } else {
                    fast.clone()
                };
                oracle.add_link(a.clone(), b.clone(), link).await.unwrap();
            }
        }
    }
    (net_h, oracle)
}

async fn wait_height(context: &deterministic::Context, nodes: &[&NodeHandle], target: u64) {
    while nodes.iter().any(|n| n.ledger.max_height() < target) {
        context.sleep(Duration::from_millis(20)).await;
    }
}

async fn assert_same_chain(nodes: &[&NodeHandle], up_to: u64) -> BTreeMap<Height, Digested<Block>> {
    let mut base = BTreeMap::new();
    for h in 1..=up_to {
        let hh = Height::new(h);
        let expected = nodes[0]
            .marshal
            .get_block(hh)
            .await
            .expect("base validator has finalized block");
        for node in &nodes[1..] {
            let got = node
                .marshal
                .get_block(hh)
                .await
                .expect("peer validator has finalized block");
            assert_eq!(
                got.digest(),
                expected.digest(),
                "chain diverged at height {h}"
            );
            assert_eq!(
                got.inner(),
                expected.inner(),
                "block contents diverged at height {h}"
            );
        }
        base.insert(hh, expected.inner_digested());
    }
    base
}

fn parent_status(next_block: &Block, parent_tx_count: usize) -> Vec<bool> {
    let r = next_block
        .notarization()
        .expect("height >= 2 carries parent R");
    let reports: Vec<&Report> = r.certificate.votes.iter().map(|v| &v.report).collect();
    report::status(reports, N, parent_tx_count)
}

async fn make_submission(
    nodes: &[NodeHandle],
    tx: Transaction,
    proposer: Participant,
    good_mask: &[bool],
) -> Submission {
    let digest = tx.digest();
    let mut tags = Tags::new(TAG_BITS);
    for (i, node) in nodes.iter().enumerate() {
        if good_mask[i] {
            let key = node
                .checker
                .key(tx.epoch, tx.account)
                .await
                .unwrap()
                .unwrap();
            let tag = key.tag(Binding::Proposer, tx.epoch, proposer, &digest, TAG_BITS);
            tags.push(&tag);
        } else {
            tags.push(&Tag::zero());
        }
    }
    Submission {
        transaction: tx,
        tags,
    }
}

#[test]
fn honest_run_forged_resubmission_and_partial_tags() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);
        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "honest",
                        "init",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        HashSet::new(),
                    )
                    .await,
                );
            }

            // Submit 3 honest transactions to different proposers (0, 1, 2).
            let all_good = [true; N as usize];
            let mut honest_digests = HashSet::new();
            for p in 0..3u32 {
                let tx = Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: u64::from(p),
                    to: bob,
                    amount: 10 + u64::from(p),
                };
                honest_digests.insert(tx.digest());
                let sub = make_submission(&nodes, tx, Participant::new(p), &all_good).await;
                assert_eq!(nodes[p as usize].pool.insert(sub), InsertResult::Inserted);
            }

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 7).await;
            let chain = assert_same_chain(&refs, 7).await;

            // Height 1 carries no R. Every later block carries R for its parent, every honest tx ordered once.
            assert!(
                chain
                    .get(&Height::new(1))
                    .unwrap()
                    .inner()
                    .notarization()
                    .is_none()
            );
            let mut seen_honest = HashMap::<Sha256Digest, usize>::new();
            for h in 1..=6u64 {
                let b = chain.get(&Height::new(h)).unwrap().inner();
                let next = chain.get(&Height::new(h + 1)).unwrap().inner();
                let r = next.notarization().unwrap();
                assert_eq!(
                    r.proposal.payload.block(),
                    chain.get(&Height::new(h)).unwrap().digest()
                );
                for v in &r.certificate.votes {
                    assert_eq!(
                        v.report.verdicts(b.transactions().len()),
                        Some(vec![true; b.transactions().len()])
                    );
                }
                let st = parent_status(next, b.transactions().len());
                for (tx, ok) in b.transactions().iter().zip(st) {
                    assert!(ok);
                    *seen_honest.entry(tx.digest()).or_default() += 1;
                }
            }
            for d in &honest_digests {
                assert_eq!(seen_honest.get(d).copied(), Some(1));
            }

            // Forged tx at proposer 0: ordered with status no, then re-submitted to proposer 0 with right tags -> still no.
            let forged_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 99,
                to: bob,
                amount: 77,
            };
            let bad_sub =
                make_submission(&nodes, forged_tx, Participant::new(0), &[false; N as usize]).await;
            assert_eq!(nodes[0].pool.insert(bad_sub), InsertResult::Inserted);
            let h_before = nodes[0].ledger.max_height();
            let mut forged_h = None;
            while forged_h.is_none() {
                context.sleep(Duration::from_millis(20)).await;
                let snap = nodes[0].ledger.snapshot();
                for (h, b) in snap {
                    if h.get() > h_before
                        && b.inner()
                            .transactions()
                            .iter()
                            .any(|t| t.digest() == forged_tx.digest())
                    {
                        forged_h = Some(h.get());
                    }
                }
            }
            let fh = forged_h.unwrap();
            wait_height(&context, &refs, fh + 1).await;
            let chain = assert_same_chain(&refs, fh + 1).await;
            let fb = chain.get(&Height::new(fh)).unwrap().inner();
            let fnext = chain.get(&Height::new(fh + 1)).unwrap().inner();
            let fidx = fb
                .transactions()
                .iter()
                .position(|t| t.digest() == forged_tx.digest())
                .unwrap();
            assert!(!parent_status(fnext, fb.transactions().len())[fidx]);

            // Re-submit same tx to proposer 0 with valid tags: honest Checkers still refuse it.
            let good_retry =
                make_submission(&nodes, forged_tx, Participant::new(0), &all_good).await;
            assert_eq!(nodes[0].pool.insert(good_retry), InsertResult::Inserted);
            let mut retry_h = None;
            while retry_h.is_none() {
                context.sleep(Duration::from_millis(20)).await;
                for (h, b) in nodes[0].ledger.snapshot() {
                    if h.get() > fh
                        && b.inner()
                            .transactions()
                            .iter()
                            .any(|t| t.digest() == forged_tx.digest())
                    {
                        retry_h = Some(h.get());
                    }
                }
            }
            let rh = retry_h.unwrap();
            wait_height(&context, &refs, rh + 1).await;
            let chain = assert_same_chain(&refs, rh + 1).await;
            let rb = chain.get(&Height::new(rh)).unwrap().inner();
            let rnext = chain.get(&Height::new(rh + 1)).unwrap().inner();
            let ridx = rb
                .transactions()
                .iter()
                .position(|t| t.digest() == forged_tx.digest())
                .unwrap();
            assert!(!parent_status(rnext, rb.transactions().len())[ridx]);

            // Partially right tags (right for 3 of 6 validators): finalizes and all validators agree on status.
            let partial_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 50,
                to: bob,
                amount: 1,
            };
            let partial_sub = make_submission(
                &nodes,
                partial_tx,
                Participant::new(1),
                &[true, true, true, false, false, false],
            )
            .await;
            assert_eq!(nodes[1].pool.insert(partial_sub), InsertResult::Inserted);
            let mut partial_h = None;
            while partial_h.is_none() {
                context.sleep(Duration::from_millis(20)).await;
                for (h, b) in nodes[0].ledger.snapshot() {
                    if h.get() > rh
                        && b.inner()
                            .transactions()
                            .iter()
                            .any(|t| t.digest() == partial_tx.digest())
                    {
                        partial_h = Some(h.get());
                    }
                }
            }
            let ph = partial_h.unwrap();
            wait_height(&context, &refs, ph + 1).await;
            let chain = assert_same_chain(&refs, ph + 1).await;
            let pb = chain.get(&Height::new(ph)).unwrap().inner();
            let pnext = chain.get(&Height::new(ph + 1)).unwrap().inner();
            let pidx = pb
                .transactions()
                .iter()
                .position(|t| t.digest() == partial_tx.digest())
                .unwrap();
            let expected_status = parent_status(pnext, pb.transactions().len())[pidx];
            for node in &nodes {
                let snap = node.ledger.snapshot();
                assert_eq!(
                    parent_status(
                        snap.get(&Height::new(ph + 1)).unwrap().inner(),
                        pb.transactions().len()
                    )[pidx],
                    expected_status
                );
            }
        });
    });
}

#[test]
fn lying_validator_all_yes_and_all_no_reports() {
    run_with_stack(|| {
        let alice = Account::from_bytes([3u8; 32]);
        let bob = Account::from_bytes([4u8; 32]);
        for lie in [true, false] {
            let mut rng = test_rng();
            let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);
            let prefix = if lie { "lie_yes" } else { "lie_no" };
            deterministic::Runner::timed(Duration::from_secs(120)).start(
                move |context| async move {
                    let (_nh, oracle) = setup_network(&context, &fix.participants, Some(4)).await;
                    let mut nodes = Vec::new();
                    for i in 0..N as usize {
                        let fixed_report = (i == 5).then_some(lie);
                        nodes.push(
                            start_validator(
                                &context,
                                &oracle,
                                &fix,
                                i,
                                prefix,
                                "init",
                                NZU64!(100),
                                fixed_report,
                                HashSet::new(),
                                HashSet::new(),
                            )
                            .await,
                        );
                    }

                    let good_tx = Transaction {
                        account: alice,
                        epoch: Epoch::zero(),
                        nonce: 0,
                        to: bob,
                        amount: 10,
                    };
                    let bad_tx = Transaction {
                        account: alice,
                        epoch: Epoch::zero(),
                        nonce: 1,
                        to: bob,
                        amount: 20,
                    };
                    let good_sub =
                        make_submission(&nodes, good_tx, Participant::new(0), &[true; N as usize])
                            .await;
                    let bad_sub =
                        make_submission(&nodes, bad_tx, Participant::new(0), &[false; N as usize])
                            .await;
                    assert_eq!(nodes[0].pool.insert(good_sub), InsertResult::Inserted);
                    assert_eq!(nodes[0].pool.insert(bad_sub), InsertResult::Inserted);

                    let honest: Vec<&NodeHandle> = nodes[..5].iter().collect();
                    let mut ordered_h = None;
                    while ordered_h.is_none() {
                        context.sleep(Duration::from_millis(20)).await;
                        for (h, b) in nodes[0].ledger.snapshot() {
                            if b.inner()
                                .transactions()
                                .iter()
                                .any(|t| t.digest() == good_tx.digest())
                            {
                                ordered_h = Some(h.get());
                            }
                        }
                    }
                    let oh = ordered_h.unwrap();
                    wait_height(&context, &honest, oh + 1).await;
                    let chain = assert_same_chain(&honest, oh + 1).await;
                    let ob = chain.get(&Height::new(oh)).unwrap().inner();
                    let onext = chain.get(&Height::new(oh + 1)).unwrap().inner();
                    let st = parent_status(onext, ob.transactions().len());
                    let gidx = ob
                        .transactions()
                        .iter()
                        .position(|t| t.digest() == good_tx.digest())
                        .unwrap();
                    let bidx = ob
                        .transactions()
                        .iter()
                        .position(|t| t.digest() == bad_tx.digest())
                        .unwrap();
                    // Confirm the lying validator (v5) actually entered R with its lying report.
                    let r = onext.notarization().unwrap();
                    let v5_pos = r
                        .certificate
                        .signers
                        .iter()
                        .position(|p| p == Participant::new(5))
                        .expect("lying validator v5 must appear in R");
                    assert_eq!(
                        r.certificate.votes[v5_pos]
                            .report
                            .verdicts(ob.transactions().len()),
                        Some(vec![lie; ob.transactions().len()]),
                    );
                    assert!(
                        st[gidx],
                        "honest tx must stay yes under lying validator ({lie})"
                    );
                    assert!(
                        !st[bidx],
                        "forged tx must stay no under lying validator ({lie})"
                    );
                },
            );
        }
    });
}

#[test]
fn withholding_columns_from_f_and_f_plus_one_validators() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                // Validator 0 drops only the initial Propose column to v5 so ForwardPolicy::SilentVoters
                // delivers it via Plan::Forward. Validator 1 withholds from f = 1 peer (v5).
                // Validator 2 withholds from f + 1 = 2 peers (v4, v5).
                let mut withhold = HashSet::new();
                let mut drop_first = HashSet::new();
                if i == 0 {
                    drop_first.insert(fix.participants[5].clone());
                } else if i == 1 {
                    withhold.insert(fix.participants[5].clone());
                } else if i == 2 {
                    withhold.insert(fix.participants[4].clone());
                    withhold.insert(fix.participants[5].clone());
                }
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "withhold",
                        "init",
                        NZU64!(100),
                        None,
                        withhold,
                        drop_first,
                    )
                    .await,
                );
            }

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 7).await;
            let chain = assert_same_chain(&refs, 7).await;

            // Validator 1's blocks (withholding from f = 1) still finalize.
            let v1_blocks = chain
                .values()
                .filter(|b| b.inner().consensus_context().leader == fix.participants[1])
                .count();
            assert!(
                v1_blocks >= 1,
                "leader withholding from f validators must still finalize"
            );

            // Validator 2's views (withholding from f + 1 = 2) are nullified and never finalize.
            let v2_blocks = chain
                .values()
                .filter(|b| b.inner().consensus_context().leader == fix.participants[2])
                .count();
            assert_eq!(
                v2_blocks, 0,
                "leader withholding from f + 1 validators must be nullified"
            );

            // Validator 0 dropped Propose columns to v5, and Plan::Forward delivered at least one to v5.
            let fwd_events = nodes[0].forwarded.lock().clone();
            assert!(
                !fwd_events.is_empty(),
                "Plan::Forward must retransmit dropped column to v5"
            );
            let (peer, fwd_digest) = fwd_events.last().cloned().unwrap();
            assert_eq!(peer, fix.participants[5]);
            let rx = nodes[5]
                .columns
                .subscribe(fix.participants[0].clone(), fwd_digest);
            assert!(
                rx.await.is_ok(),
                "v5 must receive column delivered through Plan::Forward"
            );
        });
    });
}

#[test]
fn byzantine_leader_steals_pending_txs_and_epoch_window() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);
        let alice = Account::from_bytes([5u8; 32]);
        let bob = Account::from_bytes([6u8; 32]);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            // Key epoch length = 8: heights 0..8 are epoch 0, 8..16 epoch 1, 16..24 epoch 2.
            // Length 8 exceeds N = 6 so every leader gets a turn inside key epoch 2.
            for i in 0..N as usize {
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "steal_ep",
                        "init",
                        NZU64!(8),
                        None,
                        HashSet::new(),
                        HashSet::new(),
                    )
                    .await,
                );
            }

            // RoundRobin::default() uses identity permutation (leader(view) = participants[view % 6]).
            // Wait for height 1 so all 6 validators are active, then pick byz = (cur_view + 2) % 6
            // and honest = (cur_view + 4) % 6 so byz reliably proposes before honest.
            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 1).await;
            let cur_h = nodes[0].ledger.max_height();
            let cur_view = nodes[0]
                .marshal
                .get_block(Height::new(cur_h))
                .await
                .unwrap()
                .inner()
                .consensus_context()
                .round
                .view()
                .get();
            let byz_idx = ((cur_view + 2) % u64::from(N)) as usize;
            let honest_idx = ((cur_view + 4) % u64::from(N)) as usize;
            let honest_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 15,
            };
            let honest_sub = make_submission(
                &nodes,
                honest_tx,
                Participant::new(honest_idx as u32),
                &[true; N as usize],
            )
            .await;
            let stolen_sub = make_submission(
                &nodes,
                honest_tx,
                Participant::new(byz_idx as u32),
                &[false; N as usize],
            )
            .await;
            assert_eq!(
                nodes[honest_idx].pool.insert(honest_sub),
                InsertResult::Inserted
            );
            assert_eq!(
                nodes[byz_idx].pool.insert(stolen_sub),
                InsertResult::Inserted
            );

            // Wait until byz's stolen block finalizes, and verify honest's pool still holds honest_tx.
            let mut h_byz = None;
            while h_byz.is_none() {
                context.sleep(Duration::from_millis(10)).await;
                for (h, b) in nodes[0].ledger.snapshot() {
                    if b.inner().consensus_context().leader == fix.participants[byz_idx]
                        && b.inner()
                            .transactions()
                            .iter()
                            .any(|t| t.digest() == honest_tx.digest())
                    {
                        h_byz = Some(h.get());
                    }
                }
            }
            let hb = h_byz.unwrap();
            assert!(
                nodes[honest_idx].pool.contains(&honest_tx.digest()),
                "honest leader must keep tx after steal"
            );

            let check_h = (hb + 6).max(8);
            wait_height(&context, &refs, check_h).await;
            let chain = assert_same_chain(&refs, check_h).await;

            // Verify byz proposed before honest (h_byz < h_honest), byz got status no, honest got status yes.
            let mut h_honest = None;
            for h in 1..check_h {
                let b = chain.get(&Height::new(h)).unwrap().inner();
                let next = chain.get(&Height::new(h + 1)).unwrap().inner();
                let st = parent_status(next, b.transactions().len());
                for (tx, ok) in b.transactions().iter().zip(st) {
                    if tx.digest() != honest_tx.digest() {
                        continue;
                    }
                    if b.consensus_context().leader == fix.participants[byz_idx] {
                        assert!(!ok, "stolen copy by Byzantine leader must be status no");
                    } else if b.consensus_context().leader == fix.participants[honest_idx] {
                        assert!(ok, "honest leader's copy must still be status yes");
                        h_honest = Some(h);
                    }
                }
            }
            assert!(
                hb < h_honest.unwrap(),
                "stolen block must precede honest leader block"
            );

            // Advance to height 16 (start of key epoch 2: heights 16..24).
            // In key epoch 2, epoch 1 (previous) is proposed and epoch 0 (2 back) is not.
            wait_height(&context, &refs, 16).await;
            for node in &nodes {
                let _ = node.checker.raise(Epoch::new(2)).await.unwrap();
            }
            let prev_epoch_tx = Transaction {
                account: alice,
                epoch: Epoch::new(1),
                nonce: 10,
                to: bob,
                amount: 1,
            };
            let stale_epoch_tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 11,
                to: bob,
                amount: 1,
            };
            let prev_sub = make_submission(
                &nodes,
                prev_epoch_tx,
                Participant::new(0),
                &[true; N as usize],
            )
            .await;
            let stale_sub = make_submission(
                &nodes,
                stale_epoch_tx,
                Participant::new(0),
                &[false; N as usize],
            )
            .await;
            assert_eq!(nodes[0].pool.insert(prev_sub), InsertResult::Inserted);
            assert_eq!(nodes[0].pool.insert(stale_sub), InsertResult::Inserted);

            let start_h = nodes[0].ledger.max_height();
            wait_height(&context, &refs, 23).await;
            let chain2 = assert_same_chain(&refs, 23).await;
            let mut saw_prev = false;
            for h in (start_h + 1)..=23 {
                let b = chain2.get(&Height::new(h)).unwrap().inner();
                for tx in b.transactions() {
                    assert_ne!(
                        tx.digest(),
                        stale_epoch_tx.digest(),
                        "leader must not propose tx from 2 epochs back"
                    );
                    if tx.digest() == prev_epoch_tx.digest() {
                        saw_prev = true;
                    }
                }
            }
            assert!(saw_prev, "leader must propose tx from previous key epoch");
        });
    });
}

#[test]
fn restart_one_validator_and_restart_all_validators() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

        let runner = deterministic::Runner::new(
            deterministic::Config::new()
                .with_seed(101)
                .with_timeout(Some(Duration::from_secs(120))),
        );
        let (h_before_all_restart, checkpoint) = runner.start_and_recover({
            let fix_participants = fix.participants.clone();
            let fix_private_keys = fix.private_keys.clone();
            let fix_schemes = fix.schemes.clone();
            let fix_verifier = fix.verifier.clone();
            move |context| async move {
                let local_fix = Fixture {
                    participants: fix_participants,
                    private_keys: fix_private_keys,
                    schemes: fix_schemes,
                    verifier: fix_verifier,
                };
                let (_nh, oracle) = setup_network(&context, &local_fix.participants, None).await;
                let mut nodes = Vec::new();
                for i in 0..N as usize {
                    nodes.push(
                        start_validator(
                            &context,
                            &oracle,
                            &local_fix,
                            i,
                            "restart",
                            "run1",
                            NZU64!(100),
                            None,
                            HashSet::new(),
                            HashSet::new(),
                        )
                        .await,
                    );
                }

                // Finalize height 4, then stop validator 5 while 0..5 continue to height 6.
                let refs: Vec<&NodeHandle> = nodes.iter().collect();
                wait_height(&context, &refs, 4).await;
                let _ = assert_same_chain(&refs, 4).await;

                let stopped_v5 = nodes.pop().unwrap();
                stopped_v5.stop();
                let five_refs: Vec<&NodeHandle> = nodes.iter().collect();
                wait_height(&context, &five_refs, 6).await;

                // Restart validator 5 on the same storage: it catches up and all 6 reach height 8.
                let restarted_v5 = start_validator(
                    &context,
                    &oracle,
                    &local_fix,
                    5,
                    "restart",
                    "run2",
                    NZU64!(100),
                    None,
                    HashSet::new(),
                    HashSet::new(),
                )
                .await;
                nodes.push(restarted_v5);
                let refs: Vec<&NodeHandle> = nodes.iter().collect();
                wait_height(&context, &refs, 8).await;
                let _ = assert_same_chain(&refs, 8).await;
                nodes.iter().map(|n| n.ledger.max_height()).min().unwrap()
            }
        });

        // Restart ALL 6 validators at once from the recovered storage checkpoint.
        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "restart",
                        "all2",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        HashSet::new(),
                    )
                    .await,
                );
            }
            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            let target = h_before_all_restart + 4;
            wait_height(&context, &refs, target).await;
            let chain = assert_same_chain(&refs, target).await;
            for h in (h_before_all_restart + 1)..=target {
                let b = chain.get(&Height::new(h)).unwrap().inner();
                assert!(
                    b.notarization().is_some(),
                    "post-restart block {h} must carry parent R"
                );
            }
        });
    });
}

#[test]
fn no_notarize_vote_signed_before_report_recorded() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);
        let alice = Account::from_bytes([7u8; 32]);
        let bob = Account::from_bytes([8u8; 32]);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let delay = Duration::from_millis(400);
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                // Delay gossip shards to v1 and v5 (2 of 6 > f = 1) while letting leader v0's
                // assigned shard arrive immediately so Marshaled::verify resolves early and the
                // 5-of-6 quorum must wait for v1 to reconstruct v0's block and record its report.
                let fault = if i == 1 || i == 5 {
                    ShardFault::DelayInboundExcept {
                        allow: fix.participants[0].clone(),
                        delay,
                    }
                } else {
                    ShardFault::None
                };
                nodes.push(
                    start_validator_with_fault(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "vote_wait",
                        "init",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        HashSet::new(),
                        HashSet::new(),
                        fault,
                    )
                    .await,
                );
            }

            let tx_good = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 25,
            };
            let tx_forged_v1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 10,
            };
            let sub_good =
                make_submission(&nodes, tx_good, Participant::new(0), &[true; N as usize]).await;
            let sub_forged = make_submission(
                &nodes,
                tx_forged_v1,
                Participant::new(0),
                &[true, false, true, true, true, true],
            )
            .await;
            assert_eq!(nodes[0].pool.insert(sub_good), InsertResult::Inserted);
            assert_eq!(nodes[0].pool.insert(sub_forged), InsertResult::Inserted);

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 8).await;
            let chain = assert_same_chain(&refs, 8).await;

            // Scheme::sign refuses to sign without a recorded report, so the real check that
            // MacVoteGate held v1's Notarize vote past assigned-shard verification until block
            // reconstruction and column checking finished is the >= 350ms timing gap below plus
            // v1's non-empty signed report flagging tx_forged_v1 as false.
            let v1_ev = nodes[1].events.lock();
            let mut checked_v0_views = 0usize;
            let mut saw_v1_forged_report = false;
            for blk in chain.values() {
                if blk.inner().consensus_context().leader != fix.participants[0] {
                    continue;
                }
                let round = blk.inner().consensus_context().round;
                let inner_t = v1_ev
                    .inner_verified
                    .iter()
                    .find(|(r, _, _)| *r == round)
                    .map(|(_, _, t)| *t);
                let vote_entry = v1_ev.notarizes.iter().find(|(r, _, _, _)| *r == round);
                if let (Some(t_inner), Some((_, _, t_vote, signed_report))) = (inner_t, vote_entry) {
                    let gap = t_vote
                        .duration_since(t_inner)
                        .expect("Notarize vote cannot precede inner shard verify");
                    assert!(
                        gap >= Duration::from_millis(350),
                        "v1 voted only {gap:?} after assigned shard verify in {round:?}; expected >= 350ms wait for block reconstruction and report"
                    );
                    checked_v0_views += 1;
                    if let Some(pos) = blk
                        .inner()
                        .transactions()
                        .iter()
                        .position(|t| *t == tx_forged_v1)
                    {
                        let verdicts = signed_report
                            .verdicts(blk.inner().transactions().len())
                            .expect("signed report must fit block tx count");
                        assert!(
                            !verdicts[pos],
                            "v1's signed Notarize report must mark forged tx as false"
                        );
                        assert_ne!(*signed_report, Report::empty());
                        saw_v1_forged_report = true;
                    }
                }
            }
            assert!(
                checked_v0_views >= 1,
                "expected at least one v0-led view observed on v1"
            );
            assert!(
                saw_v1_forged_report,
                "expected v1 to sign a non-empty report flagging tx_forged_v1 in a v0-led block"
            );
        });
    });
}

#[test]
fn validator_without_column_certifies_and_chain_proceeds() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);
        let alice = Account::from_bytes([11u8; 32]);
        let bob = Account::from_bytes([12u8; 32]);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            // Every other validator withholds columns from v5 on every view.
            for i in 0..N as usize {
                let mut withhold = HashSet::new();
                if i != 5 {
                    withhold.insert(fix.participants[5].clone());
                }
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "no_col_cert",
                        "init",
                        NZU64!(100),
                        None,
                        withhold,
                        HashSet::new(),
                    )
                    .await,
                );
            }

            // Submit a real transfer to v0 so a non-empty block has its column withheld from v5
            // and must still settle from the other 5 validators' reports.
            let tx = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 42,
            };
            let sub = make_submission(&nodes, tx, Participant::new(0), &[true; N as usize]).await;
            assert_eq!(nodes[0].pool.insert(sub), InsertResult::Inserted);

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 10).await;
            let chain = assert_same_chain(&refs, 10).await;

            // Find the block carrying tx (proposed by v0, column withheld from v5) and verify its
            // child's embedded notarization settles tx as accepted from the other validators'
            // reports.
            let (tx_height, tx_blk) = chain
                .iter()
                .find(|(_, b)| b.inner().transactions().contains(&tx))
                .expect("tx must be included in a finalized block");
            assert_eq!(tx_blk.inner().consensus_context().leader, fix.participants[0]);
            let tx_pos = tx_blk
                .inner()
                .transactions()
                .iter()
                .position(|t| *t == tx)
                .unwrap();
            let child = chain
                .get(&tx_height.next())
                .expect("child block settling tx must be finalized");
            let r = child
                .inner()
                .notarization()
                .expect("child block must carry parent notarization");
            let statuses =
                report::status(r.certificate.reports(), N, tx_blk.inner().transactions().len());
            assert!(
                statuses[tx_pos],
                "tx in block with column withheld from v5 must settle accepted from others' reports"
            );

            let v5_ev = nodes[5].events.lock();
            let mut v5_certified_without_col = 0usize;
            for blk in chain.values() {
                let round = blk.inner().consensus_context().round;
                if blk.inner().consensus_context().leader == fix.participants[5] {
                    continue;
                }
                assert!(
                    !v5_ev.notarizes.iter().any(|(r, _, _, _)| *r == round),
                    "v5 must not Notarize in {round:?} without its column"
                );
                if v5_ev.finalizes.iter().any(|(r, _)| *r == round) {
                    v5_certified_without_col += 1;
                }
            }
            assert!(
                v5_certified_without_col >= 4,
                "v5 must certify and cast Finalize without its column (got {v5_certified_without_col})"
            );
        });
    });
}

#[test]
fn faulty_leader_partial_and_inconsistent_shards_nullified_and_chain_continues() {
    run_with_stack(|| {
        for (label, invalid_blob) in [("partial", false), ("invalid_blob", true)] {
            let mut rng = test_rng();
            let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

            deterministic::Runner::timed(Duration::from_secs(120)).start(
                move |context| async move {
                    let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
                    let mut nodes = Vec::new();
                    for i in 0..N as usize {
                        let fault = if i == 2 {
                            if invalid_blob {
                                // Disperses shards with valid Merkle proofs for an undecodable
                                // blob: every honest validator's own shard verifies, reconstruction
                                // fails decoding, and no honest validator notarizes.
                                ShardFault::InvalidBlob
                            } else {
                                // Send only 1 shard (< k = 2) to v1: v1's assigned shard verifies,
                                // but no honest peer can reconstruct the block.
                                ShardFault::OnlySendTo(fix.participants[1].clone())
                            }
                        } else {
                            ShardFault::None
                        };
                        nodes.push(
                            start_validator_with_fault(
                                &context,
                                &oracle,
                                &fix,
                                i,
                                label,
                                "init",
                                NZU64!(100),
                                None,
                                HashSet::new(),
                                HashSet::new(),
                                HashSet::new(),
                                fault,
                            )
                            .await,
                        );
                    }

                    let honest: Vec<&NodeHandle> = nodes
                        .iter()
                        .enumerate()
                        .filter_map(|(i, n)| (i != 2).then_some(n))
                        .collect();
                    wait_height(&context, &honest, 7).await;
                    let chain = assert_same_chain(&honest, 7).await;

                    // Faulty leader v2's views never finalize.
                    let v2_blocks = chain
                        .values()
                        .filter(|b| b.inner().consensus_context().leader == fix.participants[2])
                        .count();
                    assert_eq!(
                        v2_blocks, 0,
                        "case {label}: faulty leader v2 must have 0 finalized blocks"
                    );

                    // No honest validator casts a Notarize vote in any view where RoundRobin
                    // elects v2 (view % 6 == 2).
                    let mut saw_v2_nullified = false;
                    let mut honest_verified_v2_shard = 0usize;
                    for (idx, node) in nodes.iter().enumerate() {
                        if idx == 2 {
                            continue;
                        }
                        let ev = node.events.lock();
                        for (round, _, _, _) in &ev.notarizes {
                            assert_ne!(
                                round.view().get() % u64::from(N),
                                2,
                                "case {label}: honest validator {idx} must not Notarize faulty v2 view {round:?}"
                            );
                        }
                        if ev
                            .nullifications
                            .iter()
                            .any(|r| r.view().get() % u64::from(N) == 2)
                        {
                            saw_v2_nullified = true;
                        }
                        if ev
                            .inner_verified
                            .iter()
                            .any(|(r, _, _)| r.view().get() % u64::from(N) == 2)
                        {
                            honest_verified_v2_shard += 1;
                        }
                    }
                    assert!(
                        saw_v2_nullified,
                        "case {label}: faulty leader v2's view must nullify"
                    );
                    if invalid_blob {
                        assert!(
                            honest_verified_v2_shard >= 4,
                            "invalid_blob case must exercise honest validators verifying valid Merkle-proofed shards from v2 (got {honest_verified_v2_shard})"
                        );
                    } else {
                        let v1_ev = nodes[1].events.lock();
                        assert!(
                            v1_ev
                                .inner_verified
                                .iter()
                                .any(|(r, _, _)| r.view().get() % u64::from(N) == 2),
                            "partial case must exercise v1 verifying its assigned shard from v2"
                        );
                    }
                },
            );
        }
    });
}

#[test]
fn prepare_hook_fires_in_simplex_and_hits_in_propose() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "prep_e2e",
                        "init",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        HashSet::new(),
                    )
                    .await,
                );
            }

            // Seed every validator's pool with distinct valid submissions so prepared blocks
            // carry real transfers and exercise ancestor exclusion and leader report staging.
            for (i, node) in nodes.iter().enumerate() {
                let proposer = Participant::new(i as u32);
                for nonce in 0..8u64 {
                    let tx = Transaction {
                        account: Account::from_bytes([(i as u8) + 1; 32]),
                        epoch: Epoch::zero(),
                        nonce,
                        to: Account::from_bytes([90u8; 32]),
                        amount: 5 + nonce,
                    };
                    let sub = make_submission(&nodes, tx, proposer, &[true; N as usize]).await;
                    assert_eq!(node.pool.insert(sub), InsertResult::Inserted);
                }
            }

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 12).await;
            let chain = assert_same_chain(&refs, 12).await;

            // Observe that Simplex invoked Application::prepare under RoundRobin, that only the
            // upcoming view's leader prepared, and that Application::propose consumed prepared
            // bodies on subsequent views.
            let mut total_prepare_calls = 0usize;
            let mut total_prepare_completed = 0usize;
            let mut total_prepare_hits = 0usize;
            let mut hit_records: Vec<(usize, Round, Sha256Digest, usize)> = Vec::new();
            for (i, node) in nodes.iter().enumerate() {
                let ev = node.events.lock();
                for ctx in &ev.prepares {
                    assert_eq!(
                        ctx.leader, fix.participants[i],
                        "non-leader validator {i} must never be asked to prepare"
                    );
                }
                total_prepare_calls += ev.prepares.len();
                let (completed, hits) = node.app.prepare_stats();
                total_prepare_completed += completed;
                total_prepare_hits += hits;
                for (round, digest, tx_count) in node.app.prepare_hit_records() {
                    hit_records.push((i, round, digest, tx_count));
                }
            }
            assert!(
                total_prepare_calls >= 1,
                "expected Simplex to invoke prepare (got {total_prepare_calls})"
            );
            assert!(
                total_prepare_completed >= total_prepare_hits,
                "completed prepares ({total_prepare_completed}) must cover hits ({total_prepare_hits})"
            );

            // Bind non-empty prepared hits to their finalized block digests and verify each
            // leader's own all-yes report appears in the next finalized block's R. View 1
            // proposes cold on certified genesis and each of the remaining N - 1 leaders
            // proposes from its disjoint local pool on subsequent views (including after
            // height 1 settles at height 2).
            let mut bound_non_empty = 0usize;
            let mut bound_post_exec = 0usize;
            for (leader_idx, hit_round, hit_digest, tx_count) in &hit_records {
                if *tx_count == 0 {
                    continue;
                }
                let Some((&h, blk)) = chain.iter().find(|(_, b)| {
                    b.inner().consensus_context().round == *hit_round && b.digest() == *hit_digest
                }) else {
                    continue;
                };
                assert_eq!(blk.inner().transactions().len(), *tx_count);
                let Some(next_blk) = chain.get(&h.next()) else {
                    continue;
                };
                let r = next_blk
                    .inner()
                    .notarization()
                    .expect("next finalized block carries parent notarization R");
                assert_eq!(r.proposal.round, *hit_round);
                assert_eq!(r.proposal.payload.block(), *hit_digest);
                assert!(
                    report::all_yes(r.certificate.reports(), N, *tx_count),
                    "prepared non-empty block at height {} must settle all-yes in next block R",
                    h.get()
                );
                let leader_ev = nodes[*leader_idx].events.lock();
                let leader_notarize = leader_ev
                    .notarizes
                    .iter()
                    .find(|(round, commit, _, _)| {
                        *round == *hit_round && commit.block() == *hit_digest
                    })
                    .expect("leader must have signed Notarize for its prepared block");
                assert_eq!(
                    leader_notarize.3,
                    Report::empty(),
                    "leader's own report for its valid prepared block must be all-yes"
                );
                bound_non_empty += 1;
                if h >= Height::new(3) {
                    bound_post_exec += 1;
                }
            }
            assert!(
                bound_non_empty >= (N as usize) - 1,
                "expected at least {} bound non-empty prepared blocks (got {bound_non_empty})",
                (N as usize) - 1
            );
            assert!(
                bound_post_exec >= 1,
                "expected prepared non-empty hits to continue after first execution (got {bound_post_exec})"
            );

            // Verify every finalized transfer appears at most once and all 48 settle.
            let mut seen_digests = HashSet::new();
            for blk in chain.values() {
                for tx in blk.inner().transactions() {
                    assert!(
                        seen_digests.insert(tx.digest()),
                        "duplicate transfer included across finalized blocks"
                    );
                }
            }
            assert_eq!(
                seen_digests.len(),
                (N as usize) * 8,
                "all 48 valid transfers must finalize across the chain"
            );
        });
    });
}

#[test]
fn early_column_mixed_delivery_and_forward_resend_identical_chain() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            // Drop Early columns to v5 (f = 1 peer) so v0..v4 verify prepared blocks via
            // Early + Final while v5 recovers via Plan::Forward Full resends.
            let mut drop_early = HashSet::new();
            drop_early.insert(fix.participants[5].clone());
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                nodes.push(
                    start_validator_with_fault(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "early_mix",
                        "init",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        drop_early.clone(),
                        HashSet::new(),
                        ShardFault::None,
                    )
                    .await,
                );
            }

            for (i, node) in nodes.iter().enumerate() {
                let proposer = Participant::new(i as u32);
                for nonce in 0..8u64 {
                    let tx = Transaction {
                        account: Account::from_bytes([(i as u8) + 21; 32]),
                        epoch: Epoch::zero(),
                        nonce,
                        to: Account::from_bytes([91u8; 32]),
                        amount: 10 + nonce,
                    };
                    let sub = make_submission(&nodes, tx, proposer, &[true; N as usize]).await;
                    assert_eq!(node.pool.insert(sub), InsertResult::Inserted);
                }
            }

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 12).await;
            let chain = assert_same_chain(&refs, 12).await;

            // Every non-empty transfer settles all-yes and once across all 6 validators.
            let mut seen = HashSet::new();
            for h in 1..=11u64 {
                let blk = chain.get(&Height::new(h)).unwrap().inner();
                let next = chain.get(&Height::new(h + 1)).unwrap().inner();
                let r = next.notarization().expect("next block carries parent R");
                assert!(report::all_yes(
                    r.certificate.reports(),
                    N,
                    blk.transactions().len()
                ));
                for tx in blk.transactions() {
                    assert!(seen.insert(tx.digest()));
                }
            }
            assert_eq!(seen.len(), (N as usize) * 8);

            // Validators 0..5 received Early + Final on non-empty prepared views.
            let early_hits_fast: usize = nodes[..5]
                .iter()
                .map(|n| {
                    n.events
                        .lock()
                        .verify_observations
                        .iter()
                        .filter(|o| o.column.early_arrived_at.is_some())
                        .count()
                })
                .sum();
            assert!(
                early_hits_fast >= 4,
                "expected v0..v5 to complete columns from Early + Final (got {early_hits_fast})"
            );

            // Validator 5 never saw Early, yet still verified cold blocks and received Full
            // columns via Plan::Forward for prepared blocks.
            {
                let ev = nodes[5].events.lock();
                assert!(
                    !ev.verify_observations.is_empty(),
                    "v5 must still verify and vote via Full / Plan::Forward"
                );
                assert!(
                    ev.verify_observations
                        .iter()
                        .all(|o| o.column.early_arrived_at.is_none()),
                    "v5 had Early dropped and must never observe early_arrived_at"
                );
            }
            let early_rounds: HashSet<Round> = nodes[..5]
                .iter()
                .flat_map(|n| {
                    n.events
                        .lock()
                        .verify_observations
                        .iter()
                        .filter(|o| o.column.early_arrived_at.is_some())
                        .map(|o| o.round)
                        .collect::<Vec<_>>()
                })
                .collect();
            let mut v5_recovered_prepared = 0usize;
            for blk in chain.values() {
                let ctx = blk.inner().consensus_context();
                if ctx.leader == fix.participants[5]
                    || blk.inner().transactions().is_empty()
                    || !early_rounds.contains(&ctx.round)
                {
                    continue;
                }
                let mut rx = nodes[5].columns.subscribe(ctx.leader.clone(), blk.digest());
                if let Ok(rec) = rx.try_recv() {
                    assert!(rec.delivery.early_arrived_at.is_none());
                    v5_recovered_prepared += 1;
                }
            }
            assert!(
                v5_recovered_prepared >= 1,
                "expected v5 to receive at least one Full column via Plan::Forward for a prepared block"
            );
        });
    });
}

#[test]
fn early_column_f_plus_one_drop_skips_view_and_chain_continues() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            // Validator 0 drops Early columns to f + 1 = 2 followers (v4, v5) on every
            // prepared view it leads, so its prepared view stalls until certification_timeout
            // and nullifies while the rest of the chain continues cleanly and settles.
            let mut drop_early_v0 = HashSet::new();
            drop_early_v0.insert(fix.participants[4].clone());
            drop_early_v0.insert(fix.participants[5].clone());
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                let drop_early = if i == 0 {
                    drop_early_v0.clone()
                } else {
                    HashSet::new()
                };
                nodes.push(
                    start_validator_with_fault(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "early_f1",
                        "init",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        drop_early,
                        HashSet::new(),
                        ShardFault::None,
                    )
                    .await,
                );
            }

            // Seed every leader's pool so v0's prepared views are non-empty and send Early.
            for (i, node) in nodes.iter().enumerate() {
                let proposer = Participant::new(i as u32);
                for nonce in 0..4u64 {
                    let tx = Transaction {
                        account: Account::from_bytes([(i as u8) + 41; 32]),
                        epoch: Epoch::zero(),
                        nonce,
                        to: Account::from_bytes([95u8; 32]),
                        amount: 10 + nonce,
                    };
                    let sub = make_submission(&nodes, tx, proposer, &[true; N as usize]).await;
                    assert_eq!(node.pool.insert(sub), InsertResult::Inserted);
                }
            }

            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, 10).await;
            let chain = assert_same_chain(&refs, 10).await;

            // At least one v0-led view (view % 6 == 0) was nullified because f + 1 followers
            // never received Early, and the chain continued past it with all other leaders'
            // transfers finalizing cleanly.
            let saw_v0_nullified = nodes.iter().any(|n| {
                n.events
                    .lock()
                    .nullifications
                    .iter()
                    .any(|r| r.view().get() % u64::from(N) == 0)
            });
            assert!(
                saw_v0_nullified,
                "dropping Early to f + 1 followers must nullify v0's prepared view"
            );
            let mut seen = HashSet::new();
            for h in 1..=9u64 {
                let blk = chain.get(&Height::new(h)).unwrap().inner();
                let next = chain.get(&Height::new(h + 1)).unwrap().inner();
                let r = next.notarization().expect("next block carries parent R");
                assert!(report::all_yes(
                    r.certificate.reports(),
                    N,
                    blk.transactions().len()
                ));
                for tx in blk.transactions() {
                    assert!(seen.insert(tx.digest()));
                }
            }
            // All 5 unaffected leaders' 20 transfers settled (v0's 4 also settle if a cold
            // v0 view runs after a nullification).
            assert!(
                seen.len() >= 20,
                "expected all 20 transfers from non-faulty leaders to finalize (got {})",
                seen.len()
            );
        });
    });
}

// Restart precondition: this test keeps one advancing deterministic RNG across the leader restart
// by restarting the validator on the same runtime context. Production draws each EarlyId from an
// advancing OS CSPRNG: reseeding a fixed seed across restart would replay pre-restart EarlyIds
// against receivers that still retain the old EarlyColumn.
#[test]
fn early_column_leader_restart_between_prepare_and_propose_completes() {
    run_with_stack(|| {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, CONSENSUS_NAMESPACE, N);

        deterministic::Runner::timed(Duration::from_secs(120)).start(move |context| async move {
            let (_nh, oracle) = setup_network(&context, &fix.participants, None).await;
            let mut nodes = Vec::new();
            for i in 0..N as usize {
                nodes.push(
                    start_validator(
                        &context,
                        &oracle,
                        &fix,
                        i,
                        "early_restart",
                        "run1",
                        NZU64!(100),
                        None,
                        HashSet::new(),
                        HashSet::new(),
                    )
                    .await,
                );
            }

            // Pre-build submissions for pre-restart prepare, post-restart cold propose, and
            // next prepared view (checker keys persist across validator 3's restart).
            let target = 3usize;
            let proposer = Participant::new(target as u32);
            let mut cold_subs = Vec::new();
            let mut cold_txs = HashSet::new();
            let mut next_prepared_subs = Vec::new();
            let mut next_prepared_txs = HashSet::new();
            for nonce in 0..3u64 {
                let pre_tx = Transaction {
                    account: Account::from_bytes([70u8; 32]),
                    epoch: Epoch::zero(),
                    nonce,
                    to: Account::from_bytes([96u8; 32]),
                    amount: 10 + nonce,
                };
                let pre_sub = make_submission(&nodes, pre_tx, proposer, &[true; N as usize]).await;
                assert_eq!(nodes[target].pool.insert(pre_sub), InsertResult::Inserted);

                let cold_tx = Transaction {
                    account: Account::from_bytes([71u8; 32]),
                    epoch: Epoch::zero(),
                    nonce,
                    to: Account::from_bytes([96u8; 32]),
                    amount: 20 + nonce,
                };
                cold_txs.insert(cold_tx.digest());
                cold_subs
                    .push(make_submission(&nodes, cold_tx, proposer, &[true; N as usize]).await);

                let prep_tx = Transaction {
                    account: Account::from_bytes([72u8; 32]),
                    epoch: Epoch::zero(),
                    nonce,
                    to: Account::from_bytes([96u8; 32]),
                    amount: 30 + nonce,
                };
                next_prepared_txs.insert(prep_tx.digest());
                next_prepared_subs
                    .push(make_submission(&nodes, prep_tx, proposer, &[true; N as usize]).await);
            }

            // Arm a crash hook on validator 3's first propose call so it completes prepare
            // (sending Early) and persists view 2's notarization before crashing at propose entry.
            let (propose_tx, propose_rx) = oneshot::channel();
            *nodes[target].stall_propose.lock() = Some(propose_tx);
            let _hold_propose = propose_rx.await.expect("validator 3 enters propose");

            let id_before = nodes[target]
                .sent_early_ids
                .lock()
                .first()
                .copied()
                .expect("validator 3 must have sent Early during prepare before propose");
            assert!(
                nodes[target].sent_finals.lock().is_empty()
                    && nodes[target].sent_fulls.lock().is_empty(),
                "validator 3 must be caught strictly between prepare (Early) and propose"
            );

            // Restart validator 3 on the same storage and advancing runtime context. Holding
            // _hold_propose until after stop_and_wait prevents Simplex from treating the stalled
            // propose as an error and nullifying view 3, so it boots straight into view 3 and
            // proposes cold (Full) while peers still retain id_before in early[v3].
            let stopped = nodes.remove(target);
            stopped.stop_and_wait().await;
            drop(_hold_propose);
            let restarted = start_validator(
                &context,
                &oracle,
                &fix,
                target,
                "early_restart",
                "run2",
                NZU64!(100),
                None,
                HashSet::new(),
                HashSet::new(),
            )
            .await;
            // Seed cold submissions synchronously before yielding so view 3 proposes cold (Full).
            for sub in cold_subs {
                assert_eq!(restarted.pool.insert(sub), InsertResult::Inserted);
            }
            nodes.insert(target, restarted);

            // Wait for the cold Full proposal from restarted validator 3 before any Final.
            for _ in 0..500 {
                if !nodes[target].sent_fulls.lock().is_empty()
                    || !nodes[target].sent_finals.lock().is_empty()
                {
                    break;
                }
                context.sleep(Duration::from_millis(2)).await;
            }
            assert!(
                !nodes[target].sent_fulls.lock().is_empty()
                    && nodes[target].sent_finals.lock().is_empty(),
                "first post-restart block must be a cold Full proposal, not a prepared Final"
            );

            // Seed fresh transactions for validator 3's next prepared view (while peers still
            // retain id_before in early[v3], capacity 2).
            for sub in next_prepared_subs {
                assert_eq!(nodes[target].pool.insert(sub), InsertResult::Inserted);
            }

            // Wait until restarted validator 3 sends Final for its next prepared view, then wait
            // two more heights so both that block and its child carrying its report finalize.
            loop {
                if !nodes[target].sent_finals.lock().is_empty() {
                    break;
                }
                context.sleep(Duration::from_millis(5)).await;
            }
            let target_height = nodes
                .iter()
                .map(|n| n.ledger.max_height())
                .max()
                .unwrap_or(0)
                + 3;
            let refs: Vec<&NodeHandle> = nodes.iter().collect();
            wait_height(&context, &refs, target_height).await;
            let chain = assert_same_chain(&refs, target_height).await;

            // Restarted leader proposed cold via Full, then drew a fresh EarlyId != id_before
            // for its next prepared view and finalized its block at receivers holding id_before.
            let full_blocks = nodes[target].sent_fulls.lock().clone();
            assert!(
                !full_blocks.is_empty(),
                "restarted leader must propose cold"
            );
            let post_earlies = nodes[target].sent_early_ids.lock().clone();
            assert!(
                !post_earlies.is_empty(),
                "restarted leader must send Early on its next prepared view"
            );
            assert!(
                post_earlies.iter().all(|id| *id != id_before),
                "post-restart EarlyId must differ from pre-restart EarlyId"
            );
            let post_finals = nodes[target].sent_finals.lock().clone();
            assert!(
                !post_finals.is_empty(),
                "restarted leader must complete a prepared view via Early + Final"
            );
            assert!(
                post_finals.iter().all(|(_, id)| *id != id_before),
                "post-restart Final must not reference pre-restart EarlyId"
            );

            let mut finalized_digests = HashSet::new();
            let mut finalized_txs = HashSet::new();
            for h in 1..target_height {
                let blk = chain.get(&Height::new(h)).unwrap().inner();
                let next = chain.get(&Height::new(h + 1)).unwrap().inner();
                let r = next.notarization().expect("next block carries parent R");
                assert!(report::all_yes(
                    r.certificate.reports(),
                    N,
                    blk.transactions().len()
                ));
                finalized_digests.insert(chain.get(&Height::new(h)).unwrap().digest());
                for tx in blk.transactions() {
                    finalized_txs.insert(tx.digest());
                }
            }
            assert!(
                full_blocks.iter().any(|d| finalized_digests.contains(d)),
                "cold Full proposal after restart must finalize"
            );
            assert!(
                post_finals
                    .iter()
                    .any(|(d, _)| finalized_digests.contains(d)),
                "prepared Early+Final block after restart must finalize"
            );
            assert!(
                cold_txs.is_subset(&finalized_txs),
                "all cold-proposed transactions after restart must finalize"
            );
            assert!(
                next_prepared_txs.is_subset(&finalized_txs),
                "all post-restart prepared transactions must finalize"
            );
        });
    });
}
