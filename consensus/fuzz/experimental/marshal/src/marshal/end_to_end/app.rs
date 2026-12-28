//! Block-building automaton for the multi-node end-to-end marshal model.
//!
//! Plays the simplex [`Automaton`](commonware_consensus::Automaton) /
//! [`Relay`](commonware_consensus::Relay) role (via the marshal
//! [`Deferred`](commonware_consensus::simplex::marshal::standard::Deferred),
//! [`Inline`](commonware_consensus::simplex::marshal::standard::Inline), or
//! [`Marshaled`](commonware_consensus::simplex::marshal::coding::Marshaled) wrapper) for
//! an end-to-end engine whose `reporter` is that wrapper. On `propose` it reads the parent
//! from the supplied ancestry and emits a contiguous child block
//! (`height = parent + 1`) that embeds the consensus context verbatim. `verify`
//! eventually accepts, with an optional per-view delay used to exercise
//! certification timeouts; ancestry, context, and parent-linkage checks are
//! enforced by the wrapper itself. Both calls may walk a bounded number of
//! further ancestors, checking that the stream yields a contiguous chain.
//!
//! Generic over the context type `C` so the same builder serves both variants:
//! standard uses `Context<Digest, K>`, coding uses `Context<Commitment, K>`.

use super::{
    hetero::PhaseVerifyDelay,
    input::MAX_TWINS_ROUNDS,
    invariants::{PREPARE_STAGE, PREPARE_VOTE, PREPARE_WAIT, REJECTED_VIEW_BUILD},
};
use arbitrary::Arbitrary;
use commonware_actor::Feedback;
use commonware_codec::Codec;
use commonware_consensus::{
    Application, Block as ConsensusBlock, CertifiableBlock, Epochable, Handoff, Heightable as _,
    Reporter, Viewable,
    simplex::marshal::{
        Update,
        ancestry::{self, Ancestry, BoxedAncestry},
        mocks::{
            application::Application as SinkApplication,
            block::{Block, ready},
        },
    },
    types::{Height, Round, TermLength, View},
};
use commonware_consensus_fuzz_core::reach;
use commonware_cryptography::{
    Digested, Sha256, certificate::Attester, sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::{FuzzRng, channel::mpsc, sync::Mutex};
use futures::StreamExt;
use rand_core::Rng as _;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    marker::PhantomData,
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

/// Buffer for delivery-height updates; far above the single-epoch block count so
/// a subscriber never misses one.
const PROGRESS_CHANNEL_CAPACITY: usize = 256;

/// Longest wait for one ancestor beyond the parent: enough for a peer fetch
/// over the harness links. An ancestor below a node's floor is never served,
/// so the walk must give up rather than hold the call.
const ANCESTRY_STEP_TIMEOUT: Duration = Duration::from_millis(500);

fn assert_contiguous<B: ConsensusBlock>(child: &B, parent: &B) {
    assert_eq!(
        parent.height().next(),
        child.height(),
        "ancestry stream skipped a height below {}",
        child.height().get(),
    );
    assert_eq!(
        parent.digest(),
        child.parent(),
        "ancestry stream yielded a non-parent below height {}",
        child.height().get(),
    );
}

/// Takes the stream head, then walks up to `depth` ancestors past it, checking
/// that each is the direct parent of the block before it. Returns the blocks
/// walked, newest first; empty if the stream is exhausted.
async fn walk_ancestry<B: ConsensusBlock>(
    runtime: &deterministic::Context,
    mut ancestry: impl Ancestry<B>,
    depth: u8,
) -> Vec<Digested<B>> {
    let mut walked = Vec::with_capacity(usize::from(depth) + 1);
    let Some(head) = ancestry.next().await else {
        return walked;
    };
    walked.push(head);
    let mut timed_out = false;
    for _ in 0..depth {
        let child = walked.last().expect("walked starts with the head");
        if let Some(parent) = ancestry.peek() {
            assert_contiguous(child.inner(), parent.inner());
        }
        let parent = select! {
            parent = ancestry.next() => parent,
            _ = runtime.sleep(ANCESTRY_STEP_TIMEOUT) => {
                timed_out = true;
                None
            },
        };
        let Some(parent) = parent else {
            break;
        };
        assert_contiguous(child.inner(), parent.inner());
        walked.push(parent);
    }
    if walked.len() > 1 {
        replay_ancestry(runtime, &walked, ancestry, !timed_out).await;
    }
    walked
}

/// Replays `walked` through the bounded and prefixed ancestry streams, which
/// must yield the same blocks. With `probe_tail`, the prefixed stream then
/// checks its boundary against the next block of `tail`; a walk that already
/// timed out skips the probe so the call waits at most once.
async fn replay_ancestry<B: ConsensusBlock>(
    runtime: &deterministic::Context,
    walked: &[Digested<B>],
    tail: impl Ancestry<B>,
    probe_tail: bool,
) {
    let mut bounded = ancestry::from_iter(walked.iter().cloned());
    for block in walked {
        assert_eq!(
            bounded.peek().map(|peeked| peeked.inner().digest()),
            Some(block.inner().digest()),
            "bounded ancestry peeked a different block",
        );
        assert_eq!(
            bounded.next().await.map(|yielded| yielded.inner().digest()),
            Some(block.inner().digest()),
            "bounded ancestry yielded a different block",
        );
    }
    assert!(
        bounded.next().await.is_none(),
        "bounded ancestry outlived its blocks"
    );

    let boxed = BoxedAncestry::new(tail);
    let mut prefixed = ancestry::with_prefix(walked.iter().cloned(), boxed.clone());
    for block in walked {
        assert_eq!(
            prefixed
                .next()
                .await
                .map(|yielded| yielded.inner().digest()),
            Some(block.inner().digest()),
            "prefixed ancestry yielded a different block",
        );
    }
    let oldest = walked.last().expect("walked is non-empty");
    if let Some(parent) = prefixed.peek() {
        assert_contiguous(oldest.inner(), parent.inner());
    }
    if !probe_tail {
        return;
    }
    let parent = select! {
        parent = prefixed.next() => parent,
        _ = runtime.sleep(ANCESTRY_STEP_TIMEOUT) => None,
    };
    if let Some(parent) = parent {
        assert_contiguous(oldest.inner(), parent.inner());
    }
}

/// Shared delivery-height progress for one node, so a liveness watcher can await a
/// target height on a channel instead of polling (and cloning) the application's
/// block map. All clones share one subscriber set.
#[derive(Clone)]
pub struct ProgressHandle {
    inner: Arc<Mutex<Progress>>,
}

struct Progress {
    latest: u64,
    subscribers: Vec<mpsc::Sender<u64>>,
}

impl ProgressHandle {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Progress {
                latest: 0,
                subscribers: Vec::new(),
            })),
        }
    }

    /// Highest delivered height recorded so far.
    pub(crate) fn latest(&self) -> u64 {
        self.inner.lock().latest
    }

    /// Subscribe to delivery-height updates: returns the current height and a
    /// receiver yielding each subsequent height.
    pub(crate) fn subscribe(&self) -> (u64, mpsc::Receiver<u64>) {
        let mut progress = self.inner.lock();
        let (tx, rx) = mpsc::channel(PROGRESS_CHANNEL_CAPACITY);
        progress.subscribers.push(tx);
        (progress.latest, rx)
    }

    fn record(&self, height: u64) {
        let mut progress = self.inner.lock();
        if height <= progress.latest {
            return;
        }
        progress.latest = height;
        progress.subscribers.retain(|tx| {
            !matches!(
                tx.try_send(height),
                Err(mpsc::error::TrySendError::Closed(_))
            )
        });
    }
}

/// A block an end-to-end application can build for its consensus context.
///
/// The coding stack's block is a newtype over the mock block (its context
/// embeds a commitment over the block itself), so applications build blocks
/// through this trait rather than naming the mock block directly.
pub(crate) trait BuildableBlock: CertifiableBlock<Digest = Sha256Digest> {
    fn build(context: Self::Context, parent: Sha256Digest, height: Height, timestamp: u64) -> Self;
}

impl<C> BuildableBlock for Block<Sha256Digest, C>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
{
    fn build(context: Self::Context, parent: Sha256Digest, height: Height, timestamp: u64) -> Self {
        Self::new::<Sha256>(context, parent, height, timestamp)
    }
}

#[derive(Clone)]
pub struct DeliveryReporter<B>
where
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    validator: usize,
    application: SinkApplication<B>,
    tips: Arc<Mutex<Vec<(Round, Height, Sha256Digest)>>>,
    max_pending_acks: Option<NonZeroUsize>,
    stack: Arc<str>,
    progress: Option<ProgressHandle>,
}

impl<B> DeliveryReporter<B>
where
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    pub fn new(
        validator: usize,
        application: SinkApplication<B>,
        max_pending_acks: Option<NonZeroUsize>,
        stack: Arc<str>,
    ) -> Self {
        Self {
            validator,
            application,
            tips: Arc::new(Mutex::new(Vec::new())),
            max_pending_acks,
            stack,
            progress: None,
        }
    }

    /// Publish delivery-height updates to `progress` so a liveness watcher can
    /// await progress on a channel instead of polling.
    pub fn with_progress(mut self, progress: ProgressHandle) -> Self {
        self.progress = Some(progress);
        self
    }
}

impl<B> Reporter for DeliveryReporter<B>
where
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match &activity {
            Update::Tip(round, height, digest) => {
                let mut tips = self.tips.lock();
                if let Some((last_round, last_height, _)) = tips.last() {
                    assert!(
                        height > last_height,
                        "marshal tip height did not increase: node{} previous_height={} \
                         next_height={}; tips={tips:?}; stack={}",
                        self.validator,
                        last_height.get(),
                        height.get(),
                        self.stack,
                    );
                    assert!(
                        round >= last_round,
                        "marshal tip round regressed: node{} previous_round={} \
                         next_round={}; tips={tips:?}; stack={}",
                        self.validator,
                        last_round,
                        round,
                        self.stack,
                    );
                }
                for (delivered_height, delivered_digest) in self.application.delivered() {
                    if delivered_height == *height {
                        assert_eq!(
                            delivered_digest,
                            *digest,
                            "marshal tip disagrees with delivery: node{} height={} \
                             delivered_digest={} tip_digest={}; stack={}",
                            self.validator,
                            height.get(),
                            delivered_digest,
                            digest,
                            self.stack,
                        );
                    }
                }
                tips.push((*round, *height, *digest));
            }
            Update::Block(block, _) => {
                super::coding_disrupter::check_not_embedded(self.validator, block.inner().digest());
                if let Some(max_pending_acks) = self.max_pending_acks {
                    super::invariants::check_pending_acks(
                        self.validator,
                        &self.application,
                        block.height(),
                        max_pending_acks,
                        &self.stack,
                    );
                }
                for (_, tip_height, tip_digest) in &*self.tips.lock() {
                    if *tip_height == block.height() {
                        assert_eq!(
                            *tip_digest,
                            block.inner().digest(),
                            "marshal delivery disagrees with tip: node{} height={} \
                             tip_digest={} delivered_digest={}; stack={}",
                            self.validator,
                            tip_height.get(),
                            tip_digest,
                            block.inner().digest(),
                            self.stack,
                        );
                    }
                }
                if let Some(progress) = &self.progress {
                    progress.record(block.height().get());
                }
            }
        }
        self.application.report(activity)
    }
}

/// The parent digest and the height a block carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockLink {
    pub(crate) parent: Sha256Digest,
    pub(crate) height: Height,
}

/// Out-of-band registry of blocks constructed by the fuzz applications (their
/// contexts, and the parent and height of each block recorded whole), of
/// those the compromised proposer corrupted, and of the height of every block
/// a fuzz application or a leading Disrupter built or an
/// [`AlwaysAcceptBlockBuilderApp`] verified. A faulty application's rejection
/// never reaches the inner application, so it records no height.
pub struct BlockContextRegistry<C> {
    contexts: Arc<Mutex<HashMap<Sha256Digest, C>>>,
    links: Arc<Mutex<HashMap<Sha256Digest, BlockLink>>>,
    corrupted: Arc<Mutex<HashSet<Sha256Digest>>>,
    heights: Arc<Mutex<HashMap<Sha256Digest, Height>>>,
}

impl<C> Default for BlockContextRegistry<C> {
    fn default() -> Self {
        Self {
            contexts: Arc::new(Mutex::new(HashMap::new())),
            links: Arc::new(Mutex::new(HashMap::new())),
            corrupted: Arc::new(Mutex::new(HashSet::new())),
            heights: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<C> Clone for BlockContextRegistry<C> {
    fn clone(&self) -> Self {
        Self {
            contexts: self.contexts.clone(),
            links: self.links.clone(),
            corrupted: self.corrupted.clone(),
            heights: self.heights.clone(),
        }
    }
}

impl<C> BlockContextRegistry<C> {
    pub fn record(&self, digest: Sha256Digest, context: C) {
        self.contexts.lock().insert(digest, context);
    }

    /// Records the context, the parent and the height of `block`.
    pub(crate) fn record_block<B>(&self, block: &B)
    where
        B: CertifiableBlock<Context = C, Digest = Sha256Digest>,
    {
        self.record(block.digest(), block.context());
        self.record_link(block);
    }

    /// Records the parent and the height of `block`.
    pub(crate) fn record_link<B: ConsensusBlock<Digest = Sha256Digest>>(&self, block: &B) {
        self.links.lock().insert(
            block.digest(),
            BlockLink {
                parent: block.parent(),
                height: block.height(),
            },
        );
    }

    /// The parent and the height of the block `digest`, when recorded.
    pub(crate) fn link(&self, digest: &Sha256Digest) -> Option<BlockLink> {
        self.links.lock().get(digest).copied()
    }

    /// Records `height` as the height of the block `digest`, which a fuzz
    /// application or a leading Disrupter built or an
    /// [`AlwaysAcceptBlockBuilderApp`] verified.
    pub(crate) fn record_height(&self, digest: Sha256Digest, height: Height) {
        self.heights.lock().insert(digest, height);
    }

    /// The height of the block `digest`, if a fuzz application or a leading
    /// Disrupter built it or an [`AlwaysAcceptBlockBuilderApp`] verified it.
    pub(crate) fn height_of(&self, digest: &Sha256Digest) -> Option<Height> {
        self.heights.lock().get(digest).copied()
    }

    /// Marks `digest` as a block the compromised proposer corrupted.
    pub(crate) fn record_corrupted(&self, digest: Sha256Digest) {
        self.corrupted.lock().insert(digest);
    }

    pub(crate) fn is_corrupted(&self, digest: &Sha256Digest) -> bool {
        self.corrupted.lock().contains(digest)
    }
}

impl<C: Clone> BlockContextRegistry<C> {
    pub(crate) fn get(&self, digest: &Sha256Digest) -> Option<C> {
        self.contexts.lock().get(digest).cloned()
    }
}

/// Whose application a block builder is: only an honest node's prepares count
/// as reach events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeRole {
    Honest,
    /// The compromised identity's primary, which runs the honest code.
    Compromised,
}

/// Honest block-building application, generic over the consensus context type.
pub struct AlwaysAcceptBlockBuilderApp<C, S, B = Block<Sha256Digest, C>>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    role: NodeRole,
    verification_delay: Option<(View, Duration)>,
    ancestry_depth: u8,
    /// The decision a handoff candidate is answered under. `Wait` builds nothing.
    handoff: Handoff<()>,
    block_contexts: Option<BlockContextRegistry<C>>,
    reporter: Option<DeliveryReporter<B>>,
    /// The slow verification of this node before GST.
    phase_delay: Option<PhaseVerifyDelay>,
    _marker: PhantomData<fn() -> S>,
}

impl<C, S, B> Clone for AlwaysAcceptBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    fn clone(&self) -> Self {
        Self {
            role: self.role,
            verification_delay: self.verification_delay,
            ancestry_depth: self.ancestry_depth,
            handoff: self.handoff,
            block_contexts: self.block_contexts.clone(),
            reporter: self.reporter.clone(),
            phase_delay: self.phase_delay.clone(),
            _marker: PhantomData,
        }
    }
}

impl<C, S, B> AlwaysAcceptBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    /// The application of a node in `role`. Answers every handoff candidate
    /// under `handoff`; with a `verification_delay`, delays verification at its
    /// view, then returns the normal successful verdict.
    pub const fn new(
        role: NodeRole,
        handoff: Handoff<()>,
        verification_delay: Option<(View, Duration)>,
    ) -> Self {
        Self {
            role,
            verification_delay,
            ancestry_depth: 0,
            handoff,
            block_contexts: None,
            reporter: None,
            phase_delay: None,
            _marker: PhantomData,
        }
    }

    /// Walk `depth` ancestors past the parent on every propose and verify.
    pub(crate) const fn with_ancestry_depth(mut self, depth: u8) -> Self {
        self.ancestry_depth = depth;
        self
    }

    pub fn with_block_contexts(mut self, block_contexts: BlockContextRegistry<C>) -> Self {
        self.block_contexts = Some(block_contexts);
        self
    }

    pub fn with_reporter(mut self, reporter: DeliveryReporter<B>) -> Self {
        self.reporter = Some(reporter);
        self
    }

    /// Sleep `phase_delay` before verifying, while it is not lifted.
    pub(crate) fn with_phase_delay(mut self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        self.phase_delay = phase_delay;
        self
    }
}

/// Builds the contiguous child of the ancestry's head around `consensus_context`,
/// walking `depth` ancestors past the parent, and records the block and the
/// parent's link (so the genesis block gets one too).
async fn build_child<C, B>(
    runtime: &deterministic::Context,
    consensus_context: C,
    ancestry: impl Ancestry<B>,
    depth: u8,
    block_contexts: Option<&BlockContextRegistry<C>>,
) -> Option<Digested<B>>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: BuildableBlock<Context = C>,
{
    // The first ancestor is the parent (highest height); the wrapper seeds
    // the stream with the parent it already fetched for this round.
    let walked = walk_ancestry(runtime, ancestry, depth).await;
    let parent = walked.first()?.inner();
    let height = parent.height().next();
    let block = B::build(consensus_context, parent.digest(), height, height.get());
    if let Some(block_contexts) = block_contexts {
        block_contexts.record_link(parent);
        block_contexts.record_block(&block);
        block_contexts.record_height(block.digest(), height);
    }
    Some(ready(block))
}

impl<C, S, B> Application<deterministic::Context> for AlwaysAcceptBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Epochable + Viewable + Clone + PartialEq + Send + Sync + 'static,
    S: Attester,
    B: BuildableBlock<Context = C>,
{
    type Verifier = S;
    type Context = C;
    type Block = B;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        let (runtime, consensus_context) = context;
        let built = if self.handoff.is_wait() {
            None
        } else {
            build_child(
                &runtime,
                consensus_context,
                ancestry,
                self.ancestry_depth,
                self.block_contexts.as_ref(),
            )
            .await
        };
        let answer = match built {
            Some(block) => self.handoff.map(|()| block),
            None => Handoff::Wait,
        };
        if self.role == NodeRole::Honest {
            reach::record(match answer {
                Handoff::Wait => PREPARE_WAIT,
                Handoff::Stage(_) => PREPARE_STAGE,
                Handoff::Vote(_) => PREPARE_VOTE,
            });
        }
        answer
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let (runtime, consensus_context) = context;
        build_child(
            &runtime,
            consensus_context,
            ancestry,
            self.ancestry_depth,
            self.block_contexts.as_ref(),
        )
        .await
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        let (runtime, consensus) = context;
        if let Some((view, delay)) = self.verification_delay
            && consensus.view() == view
        {
            runtime.sleep(delay).await;
        }
        if let Some(phase_delay) = &self.phase_delay {
            phase_delay.wait(&runtime).await;
        }
        // The stream head is the block under verification, followed by the
        // parent the wrapper fetched.
        let walked = walk_ancestry(&runtime, ancestry, self.ancestry_depth).await;
        if let (Some(block_contexts), Some(head)) = (&self.block_contexts, walked.first()) {
            let block = head.inner();
            block_contexts.record_height(block.digest(), block.height());
        }
        true
    }
}

impl<C, S, B> Reporter for AlwaysAcceptBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    S: Send + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Some(reporter) = &mut self.reporter else {
            return Feedback::Ok;
        };
        reporter.report(activity)
    }
}

const RANDOM_BUCKETS: u8 = 16;
const PROPOSE_NONE_BUCKET: u8 = 0;
const VERIFY_DELAY_BUCKETS: [u8; 2] = [0, 1];
const VERIFY_REJECT_BUCKET: u8 = 2;
const VERIFY_REJECT_TERM_END_BUCKET: u8 = 3;
const FAULT_BEHAVIOR_ROUNDS: usize = MAX_TWINS_ROUNDS as usize + 1;

/// Whether `view` is the last view of its term; the genesis view is none.
pub(crate) fn is_term_end(view: View, term_length: TermLength) -> bool {
    view != View::zero() && view.next().is_term_start(term_length)
}

/// Which verification faults the faulty honest application runs.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultTable {
    /// Per round from the fuzz bytes: omitted proposals, delayed verifications,
    /// rejected rounds and rejected term ends.
    Sampled,
    /// Every round of the fault window rejects the last view of its term and
    /// nothing else, so the block ending a compromised term certifies nowhere
    /// and is the next term's uncertified handoff parent.
    RejectTermEnds,
}

/// Honest application selected by the final byte of the general Twins input, or
/// sampled by the block-dissemination input.
#[derive(Arbitrary, Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationChoice {
    AlwaysAccept,
    /// May temporarily omit proposals, delay verification, or reject blocks.
    /// These behaviors are deterministic and shared by all honest validators.
    /// After the fault-injection prefix, proposals and verifications succeed normally.
    Faulty,
}

impl ApplicationChoice {
    pub(crate) const fn from_selector(selector: u8) -> Self {
        match selector % 2 {
            0 => Self::AlwaysAccept,
            _ => Self::Faulty,
        }
    }

    /// Whether the application this choice selects, configured by `config`,
    /// rejects every block it verifies under `context`.
    pub(crate) fn rejects<C>(self, config: FaultyConfig, context: &C) -> bool
    where
        C: Codec<Cfg = ()> + Viewable,
    {
        match self {
            Self::AlwaysAccept => false,
            Self::Faulty => config.rejects(context),
        }
    }
}

impl fmt::Display for ApplicationChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlwaysAccept => formatter.write_str("always-accept"),
            Self::Faulty => formatter.write_str("faulty"),
        }
    }
}

/// Input-derived per-round behavior shared by every faulty honest application.
///
/// The table is generated once from fuzz bytes, then indexed by the leader
/// term (round) of a view rather than call order, so honest validators make the
/// same validity decision and the faults cover a scripted Twins prefix under
/// any term length.
#[derive(Clone, Copy)]
pub struct FaultyConfig {
    omit_proposal: [bool; FAULT_BEHAVIOR_ROUNDS],
    verification: [VerificationBehavior; FAULT_BEHAVIOR_ROUNDS],
    /// Rounds, from the first, the behaviors cover.
    fault_rounds: u8,
    term_length: TermLength,
}

#[derive(Clone, Copy)]
enum VerificationBehavior {
    Delay(Duration),
    Reject,
    /// Rejects only the last view of the round's term, so the earlier views
    /// certify and the rejected block is the next term's handoff parent. The
    /// same as `Reject` under a single-view term.
    RejectTermEnd,
    Accept,
}

/// A round behavior resolved for one view.
#[derive(Clone, Copy)]
enum Verdict {
    Delay(Duration),
    Reject,
    Accept,
}

impl FaultyConfig {
    /// Behaviors for the first `fault_rounds` rounds of `term_length` views.
    pub(crate) fn new(rng: &mut FuzzRng, fault_rounds: u8, term_length: TermLength) -> Self {
        assert!(
            usize::from(fault_rounds) <= FAULT_BEHAVIOR_ROUNDS,
            "fault-injection rounds {fault_rounds} exceed the configured behavior table"
        );
        let mut omit_proposal = [false; FAULT_BEHAVIOR_ROUNDS];
        let mut verification = [VerificationBehavior::Accept; FAULT_BEHAVIOR_ROUNDS];
        for round in 0..FAULT_BEHAVIOR_ROUNDS {
            let mut samples = [0u8; 3];
            rng.fill_bytes(&mut samples);
            let [propose_sample, verify_sample, delay_sample] = samples;
            omit_proposal[round] = propose_sample % RANDOM_BUCKETS == PROPOSE_NONE_BUCKET;
            verification[round] = match verify_sample % RANDOM_BUCKETS {
                bucket if VERIFY_DELAY_BUCKETS.contains(&bucket) => VerificationBehavior::Delay(
                    Duration::from_secs(1 + u64::from(delay_sample % 3)),
                ),
                VERIFY_REJECT_BUCKET => VerificationBehavior::Reject,
                VERIFY_REJECT_TERM_END_BUCKET => VerificationBehavior::RejectTermEnd,
                _ => VerificationBehavior::Accept,
            };
        }
        Self {
            omit_proposal,
            verification,
            fault_rounds,
            term_length,
        }
    }

    /// The table whose only fault rejects the last view of each of the first
    /// `fault_rounds` terms.
    pub(crate) fn rejecting_term_ends(fault_rounds: u8, term_length: TermLength) -> Self {
        assert!(
            usize::from(fault_rounds) <= FAULT_BEHAVIOR_ROUNDS,
            "fault-injection rounds {fault_rounds} exceed the configured behavior table"
        );
        Self {
            omit_proposal: [false; FAULT_BEHAVIOR_ROUNDS],
            verification: [VerificationBehavior::RejectTermEnd; FAULT_BEHAVIOR_ROUNDS],
            fault_rounds,
            term_length,
        }
    }

    /// The table whose only fault rejects `view`'s round, so a byzantine leader
    /// of `view` proposes a block the honest applications reject.
    pub(crate) fn rejecting(view: View, term_length: TermLength) -> Self {
        let round = Self::round(view, term_length);
        assert!(
            round < FAULT_BEHAVIOR_ROUNDS,
            "rejected round {round} exceeds the configured behavior table"
        );
        let mut verification = [VerificationBehavior::Accept; FAULT_BEHAVIOR_ROUNDS];
        verification[round] = VerificationBehavior::Reject;
        Self {
            omit_proposal: [false; FAULT_BEHAVIOR_ROUNDS],
            verification,
            fault_rounds: u8::try_from(round + 1).expect("the table fits u8"),
            term_length,
        }
    }

    /// The round, from zero, `view` belongs to; the genesis view shares the
    /// first.
    fn round(view: View, term_length: TermLength) -> usize {
        usize::try_from(view.get().saturating_sub(1) / term_length.get())
            .expect("round must fit usize")
    }

    fn behavior_index<C: Viewable>(&self, context: &C) -> Option<usize> {
        let round = Self::round(context.view(), self.term_length);
        (round < usize::from(self.fault_rounds)).then_some(round)
    }

    fn omit_proposal<C>(&self, context: &C) -> bool
    where
        C: Codec<Cfg = ()> + Viewable,
    {
        self.behavior_index(context)
            .is_some_and(|view| self.omit_proposal[view])
    }

    fn verification<C>(&self, context: &C) -> Verdict
    where
        C: Codec<Cfg = ()> + Viewable,
    {
        let behavior = self
            .behavior_index(context)
            .map_or(VerificationBehavior::Accept, |round| {
                self.verification[round]
            });
        match behavior {
            VerificationBehavior::Delay(delay) => Verdict::Delay(delay),
            VerificationBehavior::Reject => Verdict::Reject,
            VerificationBehavior::RejectTermEnd
                if is_term_end(context.view(), self.term_length) =>
            {
                Verdict::Reject
            }
            VerificationBehavior::RejectTermEnd | VerificationBehavior::Accept => Verdict::Accept,
        }
    }

    pub(crate) fn rejects<C>(&self, context: &C) -> bool
    where
        C: Codec<Cfg = ()> + Viewable,
    {
        matches!(self.verification(context), Verdict::Reject)
    }
}

/// Block-building application that explores transient construction failures,
/// verification latency, and deterministic application rejection.
pub(crate) struct FaultyBlockBuilderApp<C, S, B = Block<Sha256Digest, C>>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    inner: AlwaysAcceptBlockBuilderApp<C, S, B>,
    config: FaultyConfig,
}

impl<C, S, B> FaultyBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    pub(crate) const fn new(
        role: NodeRole,
        config: FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        handoff: Handoff<()>,
    ) -> Self {
        Self {
            inner: AlwaysAcceptBlockBuilderApp::new(role, handoff, verification_delay),
            config,
        }
    }

    pub(crate) fn with_ancestry_depth(mut self, depth: u8) -> Self {
        self.inner = self.inner.with_ancestry_depth(depth);
        self
    }

    pub(crate) fn with_block_contexts(mut self, block_contexts: BlockContextRegistry<C>) -> Self {
        self.inner = self.inner.with_block_contexts(block_contexts);
        self
    }

    /// Whether the application builds nothing in `context`: a context it rejects
    /// or one whose proposal it omits. An honest node's refusal in a rejected
    /// context counts under [`REJECTED_VIEW_BUILD`].
    fn refuses_build(&self, context: &C) -> bool
    where
        C: Viewable,
    {
        let rejects = self.config.rejects(context);
        if rejects && self.inner.role == NodeRole::Honest {
            reach::record(REJECTED_VIEW_BUILD);
        }
        rejects || self.config.omit_proposal(context)
    }

    pub(crate) fn with_reporter(mut self, reporter: DeliveryReporter<B>) -> Self {
        self.inner = self.inner.with_reporter(reporter);
        self
    }

    pub(crate) fn with_phase_delay(mut self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        self.inner = self.inner.with_phase_delay(phase_delay);
        self
    }
}

impl<C, S, B> Clone for FaultyBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config,
        }
    }
}

impl<C, S, B> Reporter for FaultyBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    S: Send + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.inner.report(activity)
    }
}

impl<C, S, B> Application<deterministic::Context> for FaultyBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Epochable + Viewable + Clone + PartialEq + Send + Sync + 'static,
    S: Attester,
    B: BuildableBlock<Context = C>,
{
    type Verifier = S;
    type Context = C;
    type Block = B;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        // As for `propose`: a proposer commits to verifying its own block.
        if self.refuses_build(&context.1) {
            return Handoff::Wait;
        }
        self.inner.prepare(context, ancestry, input).await
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        // A proposer commits to verifying its own block, so skip contexts this
        // application would permanently reject.
        if self.refuses_build(&context.1) {
            return None;
        }
        self.inner.propose(context, ancestry, input).await
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        match self.config.verification(&context.1) {
            Verdict::Delay(delay) => {
                context.0.sleep(delay).await;
                self.inner.verify(context, ancestry).await
            }
            Verdict::Reject => false,
            Verdict::Accept => self.inner.verify(context, ancestry).await,
        }
    }
}

/// Runtime-selected application for the shared general Twins corpus.
pub(crate) enum SelectedBlockBuilderApp<C, S, B = Block<Sha256Digest, C>>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    AlwaysAccept(AlwaysAcceptBlockBuilderApp<C, S, B>),
    Faulty(FaultyBlockBuilderApp<C, S, B>),
}

impl<C, S, B> SelectedBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    pub(crate) const fn new(
        role: NodeRole,
        choice: ApplicationChoice,
        config: FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        handoff: Handoff<()>,
    ) -> Self {
        match choice {
            ApplicationChoice::AlwaysAccept => Self::AlwaysAccept(
                AlwaysAcceptBlockBuilderApp::new(role, handoff, verification_delay),
            ),
            ApplicationChoice::Faulty => Self::Faulty(FaultyBlockBuilderApp::new(
                role,
                config,
                verification_delay,
                handoff,
            )),
        }
    }

    pub(crate) fn with_ancestry_depth(self, depth: u8) -> Self {
        match self {
            Self::AlwaysAccept(application) => {
                Self::AlwaysAccept(application.with_ancestry_depth(depth))
            }
            Self::Faulty(application) => Self::Faulty(application.with_ancestry_depth(depth)),
        }
    }

    pub(crate) fn with_block_contexts(self, block_contexts: BlockContextRegistry<C>) -> Self {
        match self {
            Self::AlwaysAccept(application) => {
                Self::AlwaysAccept(application.with_block_contexts(block_contexts))
            }
            Self::Faulty(application) => {
                Self::Faulty(application.with_block_contexts(block_contexts))
            }
        }
    }

    pub(crate) fn with_reporter(self, reporter: DeliveryReporter<B>) -> Self {
        match self {
            Self::AlwaysAccept(inner) => Self::AlwaysAccept(inner.with_reporter(reporter)),
            Self::Faulty(inner) => Self::Faulty(inner.with_reporter(reporter)),
        }
    }

    pub(crate) fn with_phase_delay(self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        match self {
            Self::AlwaysAccept(inner) => Self::AlwaysAccept(inner.with_phase_delay(phase_delay)),
            Self::Faulty(inner) => Self::Faulty(inner.with_phase_delay(phase_delay)),
        }
    }

    pub(crate) fn rejects(choice: ApplicationChoice, config: FaultyConfig, context: &C) -> bool
    where
        C: Codec<Cfg = ()> + Viewable,
    {
        choice.rejects(config, context)
    }
}

impl<C, S, B> Clone for SelectedBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    fn clone(&self) -> Self {
        match self {
            Self::AlwaysAccept(application) => Self::AlwaysAccept(application.clone()),
            Self::Faulty(application) => Self::Faulty(application.clone()),
        }
    }
}

impl<C, S, B> Reporter for SelectedBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync + 'static,
    S: Send + 'static,
    B: ConsensusBlock<Digest = Sha256Digest>,
{
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match self {
            Self::AlwaysAccept(application) => application.report(activity),
            Self::Faulty(application) => application.report(activity),
        }
    }
}

impl<C, S, B> Application<deterministic::Context> for SelectedBlockBuilderApp<C, S, B>
where
    C: Codec<Cfg = ()> + Epochable + Viewable + Clone + PartialEq + Send + Sync + 'static,
    S: Attester,
    B: BuildableBlock<Context = C>,
{
    type Verifier = S;
    type Context = C;
    type Block = B;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        match self {
            Self::AlwaysAccept(application) => application.prepare(context, ancestry, input).await,
            Self::Faulty(application) => application.prepare(context, ancestry, input).await,
        }
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        match self {
            Self::AlwaysAccept(application) => application.propose(context, ancestry, input).await,
            Self::Faulty(application) => application.propose(context, ancestry, input).await,
        }
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        match self {
            Self::AlwaysAccept(application) => application.verify(context, ancestry).await,
            Self::Faulty(application) => application.verify(context, ancestry).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            coding_stack::{CodingB, CodingCtx, CommitmentOf},
            twins::SchemeOf,
        },
        *,
    };
    use commonware_consensus::{
        simplex::{
            marshal::{ancestry, mocks::harness::GENESIS_CODING_CONFIG},
            types::Context as SimplexContext,
        },
        types::Epoch,
    };
    use commonware_consensus_fuzz_core::{SimplexCertificateMock, simplex_certificate_mock};
    use commonware_cryptography::Digestible as _;
    use commonware_runtime::Runner as _;
    use commonware_utils::{Acknowledgement as _, acknowledgement::Exact, test_rng};

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest([byte; 32])
    }

    fn round(view: u64) -> Round {
        Round::new(Epoch::zero(), View::new(view))
    }

    fn reporter() -> DeliveryReporter<Block<Sha256Digest, u8>> {
        DeliveryReporter::new(0, SinkApplication::default(), None, "test".into())
    }

    /// A coding context in view 1, the first view of the first fault round.
    fn coding_context() -> CodingCtx<SimplexCertificateMock> {
        let leader = simplex_certificate_mock::fixture_with::<false, true, true, _>(
            &mut test_rng(),
            b"marshal-app",
            1,
        )
        .participants
        .remove(0);
        let parent = CommitmentOf::<SimplexCertificateMock>::from((
            digest(0),
            digest(1),
            digest(2),
            GENESIS_CODING_CONFIG,
        ));
        SimplexContext {
            round: round(1),
            leader,
            parent: (View::zero(), parent),
        }
    }

    /// The coding stack's selected application, asked to verify a block offered
    /// in a view `FaultyConfig::rejecting_term_ends` rejects, rejects it when
    /// faulty and accepts it when always accepting.
    #[test]
    fn the_faulty_coding_application_rejects_an_offer_in_a_rejected_view() {
        type P = SimplexCertificateMock;
        let config = FaultyConfig::rejecting_term_ends(1, TermLength::ONE);
        let context = coding_context();
        assert!(config.rejects(&context));
        let verify = |choice| {
            let context = context.clone();
            deterministic::Runner::default().start(|runtime| async move {
                let mut application = SelectedBlockBuilderApp::<
                    CodingCtx<P>,
                    SchemeOf<P>,
                    CodingB<P>,
                >::new(
                    NodeRole::Honest, choice, config, None, Handoff::Wait
                );
                application
                    .verify((runtime, context), ancestry::from_iter(Vec::new()))
                    .await
            })
        };
        assert!(!verify(ApplicationChoice::Faulty));
        assert!(verify(ApplicationChoice::AlwaysAccept));
    }

    #[test]
    fn matching_tip_and_delivery_are_allowed() {
        let mut reporter = reporter();
        let block = ready(Block::new::<Sha256>(0, digest(0), Height::new(1), 1));
        reporter.report(Update::Tip(round(1), Height::new(1), block.digest()));
        let (ack, _waiter) = Exact::handle();
        reporter.report(Update::Block(block, ack));
    }

    #[test]
    #[should_panic(expected = "tip height did not increase")]
    fn tip_heights_must_increase() {
        let mut reporter = reporter();
        reporter.report(Update::Tip(round(1), Height::new(2), digest(1)));
        reporter.report(Update::Tip(round(2), Height::new(1), digest(2)));
    }

    #[test]
    fn equal_tip_rounds_are_allowed() {
        let mut reporter = reporter();
        reporter.report(Update::Tip(round(1), Height::new(1), digest(1)));
        reporter.report(Update::Tip(round(1), Height::new(2), digest(2)));
    }

    #[test]
    #[should_panic(expected = "tip round regressed")]
    fn tip_rounds_must_not_regress() {
        let mut reporter = reporter();
        reporter.report(Update::Tip(round(2), Height::new(1), digest(1)));
        reporter.report(Update::Tip(round(1), Height::new(2), digest(2)));
    }

    #[test]
    #[should_panic(expected = "delivery disagrees with tip")]
    fn tip_and_delivery_must_agree() {
        let mut reporter = reporter();
        reporter.report(Update::Tip(round(1), Height::new(1), digest(1)));
        let block = ready(Block::new::<Sha256>(0, digest(0), Height::new(1), 1));
        let (ack, _waiter) = Exact::handle();
        reporter.report(Update::Block(block, ack));
    }

    #[test]
    #[should_panic(expected = "tip disagrees with delivery")]
    fn delivered_block_and_later_tip_must_agree() {
        let mut reporter = reporter();
        let block = ready(Block::new::<Sha256>(0, digest(0), Height::new(1), 1));
        let (ack, _waiter) = Exact::handle();
        reporter.report(Update::Block(block, ack));
        reporter.report(Update::Tip(round(1), Height::new(1), digest(1)));
    }
}
