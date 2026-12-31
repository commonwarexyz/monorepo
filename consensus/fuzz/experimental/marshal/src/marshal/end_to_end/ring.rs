//! The marshal side of the ring workload (see
//! `consensus/fuzz/experimental/core/src/workloads/`).
//!
//! A workload target runs the run of its basic target with three additions:
//!
//! - every honest node runs a [`RingApp`] around the basic application. It
//!   puts one ring operation into the timestamp of each block it proposes,
//!   refuses a block that is not valid, and hands each delivery to the
//!   [`Ledger`] of the node, which makes the comparison, applies the operation
//!   and makes the ring check;
//! - the Byzantine blocks carry operations that are valid or forged;
//! - at the end, every honest ledger makes the ring check again, before the
//!   end checks of the basic target.
//!
//! The input of a workload target is the input of its basic target, decoded
//! from the fuzzer's bytes unchanged, plus a ring stream over the same bytes
//! that gives the ring size and the operations of the Byzantine blocks. A
//! failed rule panics with the failure text of the core module `report`; the
//! log switch [`FUZZ_LOG_ENV`] prints the start line.
//!
//! Five more workload targets run a workload target under the fault wrappers
//! its basic run supports. The two disrupter targets take a [`FaultEnvelope`]:
//! clogs, slow links and one crash, run as the compound disrupter targets run
//! them. A node that the crash restarts keeps its ledger, so every delivery
//! after the restart is checked against the ring state it held. The
//! block-dissemination and the two Twins targets take [`Clogged`]: their basic
//! runs arm no crash.

use super::{
    MarshalDisrupterInput, MarshalMode, MarshalTwinsInput,
    app::{
        AlwaysAcceptBlockBuilderApp, BlockContextRegistry, BuildableBlock, DeliveryReporter,
        SelectedBlockBuilderApp,
    },
    block_disrupter::{BlockStamps, MarshalBroadcastFault, Stamps},
    coding_stack::{CodingB, CodingCtx, CommitmentOf, DigestLookups, FaultyProposer},
    compound,
    framing::{FramedInput, framed_input},
    hetero::PhaseVerifyDelay,
    invariants::ConsensusParentDigest,
    knobs::{self, Stack},
    runner::{HonestApps, dissemination_input, run_standard_disrupter_workload},
    twins::{
        Ctx, RefusedBlocks, SchemeOf, SecondInstance, TwinsRun, VerifiedHook,
        run_coding_twins_workload, run_standard_twins_workload,
        stack::{DEQUE_SIZE, DeferredMarshal, InlineMarshal, MarshalChoice, TwinsBlockBuilder},
    },
};
use commonware_actor::Feedback;
use commonware_codec::Codec;
use commonware_consensus::{
    Application, Epochable, Handoff, Reporter, Viewable,
    simplex::{
        marshal::{
            Update,
            ancestry::Ancestry,
            mocks::block::{Block as MockBlock, ready},
        },
        scheme::Scheme as SimplexScheme,
    },
    types::{Round, View},
};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV, MAX_RAW_BYTES, SimplexCertificateMock,
    byzantine::{self, TwinBuilt},
    clog::Clogged,
    fault_envelope::FaultEnvelope,
    ingress,
    knobs::reject_override,
    reach,
    simplex::Simplex,
    workloads::{
        ByzantineEntry, ByzantineOp, Delivered, FloorCopy, Ledger, Operation, Outcome,
        RING_FORGED_INVALID, RING_SPLIT_VALIDITY, Ring, RingStream, Violation, WORKLOAD_APPLIED,
        WORKLOAD_FLOOR_APPLIED, WORKLOAD_REFUSED, WORKLOAD_REFUSED_AT_CERTIFY, decode_word,
        draw_word, encode_word, failure_text, start_key, start_line,
    },
};
use commonware_cryptography::{Digested, sha256::Digest as Sha256Digest};
use commonware_p2p::simulated::SplitOrigin;
use commonware_runtime::deterministic;
use commonware_utils::sync::Mutex;
use futures::StreamExt as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

/// Blocks a dissemination can build: the block of a late eviction and the
/// other blocks it puts into the victim's cache.
const MAX_DISSEMINATED: usize = 1 + DEQUE_SIZE;

/// The view the dissemination target's Byzantine leader proposes in.
const DISSEMINATION_VIEW: u64 = 1;

/// The kinds of a forged Byzantine operation: `WrongReadSet`, `Stale`,
/// `SiblingValid` and `Replay`.
const FORGED_KINDS: u64 = 4;

/// A block that carries a ring operation in its timestamp.
pub(crate) trait RingBlock: BuildableBlock {
    /// The word of the operation the block carries.
    fn word(&self) -> u64;
}

impl<C> RingBlock for MockBlock<Sha256Digest, C>
where
    C: Codec<Cfg = ()> + Clone + Send + Sync,
    Self: BuildableBlock,
{
    fn word(&self) -> u64 {
        self.timestamp
    }
}

impl<P: Simplex> RingBlock for CodingB<P> {
    fn word(&self) -> u64 {
        self.0.timestamp
    }
}

/// What a workload adds to the standard disrupter run of
/// [`run_standard_disrupter_workload`].
pub(crate) trait StandardWorkload<P: Simplex> {
    /// The application of an honest node.
    type App: TwinsBlockBuilder<P>;

    /// The application of honest node `node` around the basic application
    /// `inner`; `genesis` is the digest of the genesis block, and
    /// `block_contexts` the registry of the blocks the applications build.
    fn application(
        &self,
        node: usize,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<Ctx<P>>,
        inner: SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>>,
    ) -> Self::App;

    /// The stamps of the blocks the dissemination actor builds.
    fn stamps(&self) -> Option<BlockStamps>;

    /// The hook that hears every verify of an honest node.
    fn verified(&self) -> Option<VerifiedHook<Sha256Digest>>;

    /// Whether the run checks safety only, whatever the basic target decided.
    fn safety_only(&self) -> bool;

    /// Whether the honest applications judge the contents of the blocks they
    /// verify. A leading Disrupter's blocks carry no contents a workload
    /// knows, so such a run keeps a Disrupter that does not lead.
    fn judges_contents(&self) -> bool;

    /// The end check of the workload. Panics when it fails.
    fn check_end(&self);
}

/// The standard disrupter run without a workload: the basic application and
/// nothing else.
pub(crate) struct NoWorkload;

impl<P: Simplex> StandardWorkload<P> for NoWorkload {
    type App = SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>>;

    fn application(
        &self,
        _node: usize,
        _genesis: Sha256Digest,
        _block_contexts: &BlockContextRegistry<Ctx<P>>,
        inner: SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>>,
    ) -> Self::App {
        inner
    }

    fn stamps(&self) -> Option<BlockStamps> {
        None
    }

    fn verified(&self) -> Option<VerifiedHook<Sha256Digest>> {
        None
    }

    fn safety_only(&self) -> bool {
        false
    }

    fn judges_contents(&self) -> bool {
        false
    }

    fn check_end(&self) {}
}

/// The ledger of one honest node: the node, its ledger, and the height of its
/// floor when it started from one.
struct NodeLedger {
    node: usize,
    ledger: Ledger<Sha256Digest>,
    floor: Option<u64>,
}

/// The validity of a block, and the ring state after it when it is valid.
#[derive(Clone, Copy)]
enum Known {
    Valid(Ring),
    Invalid,
}

/// The state of the workload that every node of a run shares.
struct RingRun {
    /// The first ring of the run.
    first: Ring,
    /// The input bytes the start-key draws read.
    draw: Vec<u8>,
    /// The label of a refusal for validity: Inline gives its verdict at
    /// verify, the other modes at certify.
    refused: &'static str,
    /// The ring stream after its first word, for the Byzantine blocks that a
    /// run makes while it runs.
    stream: Mutex<Option<RingStream>>,
    /// The Byzantine blocks built so far, in the order they were built.
    built: Mutex<Vec<ByzantineEntry>>,
    /// The validity of each Byzantine block, by digest.
    byzantine: Mutex<HashMap<Sha256Digest, bool>>,
    /// The marks given so far, by round.
    marks: Mutex<HashMap<(u64, u64), u32>>,
    /// The Byzantine blocks that are not valid and have no header fault.
    refused_blocks: RefusedBlocks,
    /// The blocks honest nodes verified, by round.
    verified: Mutex<BTreeMap<(u64, u64), Vec<Sha256Digest>>>,
    /// The rounds already counted under [RING_SPLIT_VALIDITY].
    split: Mutex<BTreeSet<(u64, u64)>>,
    /// The ledger of each honest node, in the order the nodes started.
    ledgers: Mutex<Vec<NodeLedger>>,
}

impl RingRun {
    fn new(
        first: Ring,
        draw: Vec<u8>,
        marshal: Option<MarshalChoice>,
        stream: Option<RingStream>,
    ) -> Self {
        Self {
            first,
            draw,
            refused: match marshal {
                Some(MarshalChoice::Inline) => WORKLOAD_REFUSED,
                Some(MarshalChoice::Deferred) | None => WORKLOAD_REFUSED_AT_CERTIFY,
            },
            stream: Mutex::new(stream),
            built: Mutex::new(Vec::new()),
            byzantine: Mutex::new(HashMap::new()),
            marks: Mutex::new(HashMap::new()),
            refused_blocks: Arc::new(Mutex::new(HashSet::new())),
            verified: Mutex::new(BTreeMap::new()),
            split: Mutex::new(BTreeSet::new()),
            ledgers: Mutex::new(Vec::new()),
        }
    }

    /// The ring node of honest `node`. Without `floor` it starts at the
    /// genesis block `genesis` with the first ring; with `floor` it starts
    /// from that copy, trusted as it is.
    ///
    /// A node that already has a ledger restarts: it keeps that ledger, so
    /// every delivery after the restart is checked against the ring state it
    /// held, and it knows the state of every block the ledger holds.
    ///
    /// # Panics
    ///
    /// Panics if a restarting node is given a floor.
    fn node<C>(
        self: &Arc<Self>,
        node: usize,
        genesis: Sha256Digest,
        floor: Option<FloorCopy<Sha256Digest>>,
        block_contexts: BlockContextRegistry<C>,
    ) -> RingNode<C> {
        let mut ledgers = self.ledgers.lock();
        let (floor, held) = if let Some(entry) = ledgers.iter().find(|entry| entry.node == node) {
            assert!(
                floor.is_none(),
                "restarting honest node {node} must not take a floor"
            );
            (entry.floor, entry.ledger.held_states())
        } else {
            let (ledger, start) = match floor {
                Some(copy) => (Ledger::from_floor(copy), (copy.digest, copy.ring)),
                None => (
                    Ledger::new(self.first.size(), genesis),
                    (genesis, self.first),
                ),
            };
            let floor = ledger.floor();
            ledgers.push(NodeLedger {
                node,
                ledger,
                floor,
            });
            (floor, vec![start])
        };
        drop(ledgers);
        let known = held
            .into_iter()
            .map(|(digest, ring)| (digest, Known::Valid(ring)))
            .collect();
        RingNode {
            index: node,
            run: self.clone(),
            known: Arc::new(Mutex::new(known)),
            children: Arc::new(Mutex::new(HashMap::new())),
            floor,
            origin: None,
            block_contexts,
        }
    }

    /// The ring node of the half `origin` of the Byzantine `node`: it judges
    /// blocks as an honest node does, and has no ledger.
    fn byzantine_node<C>(
        self: &Arc<Self>,
        node: usize,
        origin: SplitOrigin,
        genesis: Sha256Digest,
        block_contexts: BlockContextRegistry<C>,
    ) -> RingNode<C> {
        let mut known = HashMap::new();
        known.insert(genesis, Known::Valid(self.first));
        RingNode {
            index: node,
            run: self.clone(),
            known: Arc::new(Mutex::new(known)),
            children: Arc::new(Mutex::new(HashMap::new())),
            floor: None,
            origin: Some(origin),
            block_contexts,
        }
    }

    /// The floor copy of the block `digest`, from the honest node with the
    /// lowest index that started at genesis; `None` until it holds the block.
    fn floor_copy(&self, digest: Sha256Digest) -> Option<FloorCopy<Sha256Digest>> {
        self.ledgers
            .lock()
            .iter()
            .filter(|entry| entry.floor.is_none())
            .min_by_key(|entry| entry.node)
            .and_then(|entry| entry.ledger.floor_copy(&digest))
    }

    /// The next mark of a Byzantine block of `round`.
    fn next_mark(&self, round: (u64, u64)) -> u32 {
        let mut marks = self.marks.lock();
        let mark = marks.entry(round).or_insert(0);
        *mark += 1;
        *mark
    }

    /// Records that a Byzantine block `digest` of `round` was built. A block
    /// that is not valid enters the refused-block record, unless it has a
    /// header fault: honest nodes refuse such a block for its header and never
    /// judge its operation. Neither makes the run safety-only: the honest nodes
    /// refuse the block and finalize without it.
    fn record_built(&self, digest: Sha256Digest, entry: ByzantineEntry, header_fault: bool) {
        self.byzantine.lock().insert(digest, entry.valid);
        self.built.lock().push(entry);
        if !entry.valid {
            if !header_fault {
                self.refused_blocks.lock().insert(digest);
            }
            byzantine::record(RING_FORGED_INVALID);
        }
    }

    /// Records that an honest node verified `digest` in `round`, and counts
    /// [RING_SPLIT_VALIDITY] once for a round in which honest nodes verified
    /// two Byzantine blocks that differ in validity.
    fn record_verified(&self, round: Round, digest: Sha256Digest) {
        let key = (round.epoch().get(), round.view().get());
        let mut verified = self.verified.lock();
        let digests = verified.entry(key).or_default();
        if digests.contains(&digest) {
            return;
        }
        digests.push(digest);
        let byzantine = self.byzantine.lock();
        let validities: BTreeSet<bool> = digests
            .iter()
            .filter_map(|digest| byzantine.get(digest).copied())
            .collect();
        if validities.len() == 2 && self.split.lock().insert(key) {
            byzantine::record(RING_SPLIT_VALIDITY);
        }
    }

    /// The failure text of `violation` on the ledger of `node`.
    fn failure(&self, node: usize, violation: &Violation) -> String {
        failure_text(node, violation, &self.built.lock())
    }

    /// The rule at the delivery of `block` to `node`. A node without a ledger
    /// is Byzantine, and its deliveries are not checked. Panics with the
    /// failure text when the delivery breaks a rule.
    fn deliver<B>(&self, node: usize, block: &B)
    where
        B: RingBlock,
        B::Context: Epochable + Viewable,
    {
        let context = block.context();
        let delivered = Delivered {
            height: block.height().get(),
            round: (context.epoch().get(), context.view().get()),
            digest: block.digest(),
            word: block.word(),
        };
        let mut ledgers = self.ledgers.lock();
        let Some(entry) = ledgers.iter_mut().find(|entry| entry.node == node) else {
            return;
        };
        match entry.ledger.deliver(delivered) {
            Ok(Outcome::Applied) => {
                reach::record(WORKLOAD_APPLIED);
                if entry.floor.is_some() {
                    reach::record(WORKLOAD_FLOOR_APPLIED);
                }
            }
            Ok(Outcome::Held) => {}
            Err(violation) => {
                drop(ledgers);
                panic!("{}", self.failure(node, &violation));
            }
        }
    }

    /// The ring check at the end of the run, on every honest ledger.
    fn check_end(&self) {
        let failure = self.ledgers.lock().iter().find_map(|entry| {
            entry
                .ledger
                .check_end()
                .err()
                .map(|violation| (entry.node, violation))
        });
        if let Some((node, violation)) = failure {
            panic!("{}", self.failure(node, &violation));
        }
    }

    /// The next word of the ring stream.
    fn next_word(&self) -> u64 {
        self.stream
            .lock()
            .as_mut()
            .expect("a run that builds Byzantine blocks while it runs has a ring stream")
            .next_word()
    }
}

/// The valid children of each block a node knows, with their states.
type Children = HashMap<Sha256Digest, Vec<(Sha256Digest, Ring)>>;

/// The ring state one node knows: the validity of the blocks it has judged.
struct RingNode<C> {
    index: usize,
    run: Arc<RingRun>,
    known: Arc<Mutex<HashMap<Sha256Digest, Known>>>,
    /// The valid blocks the node knows, with their states, by parent, in the
    /// order the node learned them.
    children: Arc<Mutex<Children>>,
    /// The height of the floor block, for a node that started from a floor.
    floor: Option<u64>,
    /// The half of the twin pair, for a node of the Byzantine identity.
    origin: Option<SplitOrigin>,
    block_contexts: BlockContextRegistry<C>,
}

impl<C> Clone for RingNode<C> {
    fn clone(&self) -> Self {
        Self {
            index: self.index,
            run: self.run.clone(),
            known: self.known.clone(),
            children: self.children.clone(),
            floor: self.floor,
            origin: self.origin,
            block_contexts: self.block_contexts.clone(),
        }
    }
}

impl<C> RingNode<C> {
    /// Records the state of `digest`, a child of `parent`.
    fn learn(&self, digest: Sha256Digest, parent: Sha256Digest, state: Known) {
        self.known.lock().insert(digest, state);
        if let Known::Valid(ring) = state {
            self.children
                .lock()
                .entry(parent)
                .or_default()
                .push((digest, ring));
        }
    }

    /// The validity of the block at the head of `ancestry`, and the ring state
    /// after it. Reads ancestors down to the first block whose state the node
    /// knows. `None` when the stream ends first, or a node that started from a
    /// floor would need a block at or below its floor that it does not know.
    async fn state_of_head<B: RingBlock>(&self, mut ancestry: impl Ancestry<B>) -> Option<Known> {
        let mut unknown = Vec::new();
        let mut state = None;
        while let Some(block) = ancestry.next().await {
            let digest = block.inner().digest();
            if let Some(known) = self.known.lock().get(&digest).copied() {
                state = Some(known);
                break;
            }
            if self
                .floor
                .is_some_and(|floor| block.inner().height().get() <= floor)
            {
                return None;
            }
            unknown.push(block);
        }
        let mut state = state?;
        for block in unknown.iter().rev() {
            state = match state {
                Known::Invalid => Known::Invalid,
                Known::Valid(ring) => decode_word(block.inner().word(), ring.size())
                    .filter(|operation| ring.matches(operation))
                    .map_or(Known::Invalid, |operation| {
                        Known::Valid(ring.apply(&operation))
                    }),
            };
            self.learn(block.inner().digest(), block.inner().parent(), state);
        }
        Some(state)
    }

    /// `template` built again with `word` in its timestamp; the new block is
    /// recorded with the context, the parent and the height of `template`, and
    /// as corrupted when `template` is.
    fn rebuild<B>(&self, template: &Digested<B>, word: u64) -> Digested<B>
    where
        B: RingBlock<Context = C>,
        C: Clone,
    {
        let template = template.inner();
        let rebuilt = ready(B::build(
            template.context(),
            template.parent(),
            template.height(),
            word,
        ));
        let digest = rebuilt.inner().digest();
        self.block_contexts.record_block(rebuilt.inner());
        self.block_contexts.record_height(digest, template.height());
        if self.block_contexts.is_corrupted(&template.digest()) {
            self.block_contexts.record_corrupted(digest);
        }
        rebuilt
    }

    /// `block` with the operation of this node in `view` on the ring state
    /// `parent` in its timestamp.
    fn restamp<B>(&self, block: &Digested<B>, parent: &Ring, view: View) -> Digested<B>
    where
        B: RingBlock<Context = C>,
        C: Clone,
    {
        let draw = draw_word(&self.run.draw, self.index as u64, view.get());
        let operation = Operation::honest(parent, start_key(draw, parent.size()));
        let restamped = self.rebuild(block, encode_word(&operation, 0));
        self.learn(
            restamped.inner().digest(),
            restamped.inner().parent(),
            Known::Valid(parent.apply(&operation)),
        );
        restamped
    }

    /// `block` of the Byzantine node with an operation of the kind the ring
    /// stream picks, built on the block at the head of `ancestry`. The block is
    /// valid only when its parent is that block, the parent is valid and the
    /// operation passes the comparison with the parent's state.
    async fn forge<B>(&self, block: &Digested<B>, ancestry: impl Ancestry<B>) -> Digested<B>
    where
        B: RingBlock<Context = C>,
        C: Clone + Epochable + Viewable,
    {
        let head = ancestry.clone().next().await;
        let state = self.state_of_head(ancestry).await;
        let template = block.inner();
        let parent_state = match (&head, state) {
            (Some(head), Some(Known::Valid(ring)))
                if head.inner().digest() == template.parent() =>
            {
                Some(ring)
            }
            _ => None,
        };
        let base = parent_state.unwrap_or(self.run.first);
        let recipe = self.recipe(head.as_ref().map(|head| head.inner()), &base);
        let operation = recipe.build(&base, start_key(self.run.next_word(), base.size()));
        let context = template.context();
        let round = (context.epoch().get(), context.view().get());
        let word = encode_word(&operation, self.run.next_mark(round));
        let forged = self.rebuild(block, word);
        let valid = parent_state.is_some_and(|ring| ring.matches(&operation));
        let known = parent_state
            .filter(|_| valid)
            .map_or(Known::Invalid, |ring| Known::Valid(ring.apply(&operation)));
        self.learn(forged.inner().digest(), forged.inner().parent(), known);
        if let Some(origin) = self.origin {
            byzantine::record_twin_built(TwinBuilt {
                twin: self.index,
                origin,
                round,
                digest: forged.inner().digest().to_vec(),
                valid,
            });
        }
        self.run.record_built(
            forged.inner().digest(),
            ByzantineEntry {
                round,
                kind: recipe.kind(),
                valid,
            },
            self.block_contexts.is_corrupted(&template.digest()),
        );
        forged
    }

    /// The recipe of a Byzantine operation on `parent`, of state `base`: valid
    /// or forged with a chance of one half each, a forged one of the four
    /// forged kinds with equal chance. A kind that `parent` cannot give falls
    /// back: `SiblingValid` to `Stale`, `Stale` and `Replay` to
    /// `WrongReadSet`.
    fn recipe<B: RingBlock>(&self, parent: Option<&B>, base: &Ring) -> ByzantineOp {
        let word = self.run.next_word();
        if word & 1 == 0 {
            return ByzantineOp::Valid;
        }
        let stale = || {
            let known = self.known.lock();
            parent
                .and_then(|parent| known.get(&parent.parent()).copied())
                .and_then(|state| match state {
                    Known::Valid(ring) => Some(ByzantineOp::Stale(ring)),
                    Known::Invalid => None,
                })
                .unwrap_or(ByzantineOp::WrongReadSet)
        };
        match (word >> 1) % FORGED_KINDS {
            0 => ByzantineOp::WrongReadSet,
            1 => stale(),
            2 => parent
                .and_then(|parent| {
                    let digest = parent.digest();
                    self.children
                        .lock()
                        .get(&parent.parent())?
                        .iter()
                        .find(|(child, _)| *child != digest)
                        .map(|(_, ring)| ByzantineOp::SiblingValid(*ring))
                })
                .unwrap_or_else(stale),
            _ => parent
                .and_then(|parent| decode_word(parent.word(), base.size()))
                .map_or(ByzantineOp::WrongReadSet, ByzantineOp::Replay),
        }
    }
}

/// The application of an honest node of a workload target: the basic
/// application `A`, with a ring operation in each block it builds and the
/// validity of each block it verifies. Without a ring node it is `A`.
pub(crate) struct RingApp<A: Application<deterministic::Context>> {
    inner: A,
    node: Option<RingNode<A::Context>>,
}

impl<A: Application<deterministic::Context>> Clone for RingApp<A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            node: self.node.clone(),
        }
    }
}

impl<A> Application<deterministic::Context> for RingApp<A>
where
    A: Application<deterministic::Context, Input = ()>,
    A::Block: RingBlock<Context = A::Context>,
    A::Context: Viewable + Clone + Send + Sync,
{
    type Verifier = A::Verifier;
    type Context = A::Context;
    type Block = A::Block;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        let Some(node) = self.node.clone() else {
            return self.inner.prepare(context, ancestry, input).await;
        };
        // An honest proposer proposes nothing on a parent that is not valid.
        let Some(Known::Valid(parent)) = node.state_of_head(ancestry.clone()).await else {
            return Handoff::Wait;
        };
        let view = context.1.view();
        self.inner
            .prepare(context, ancestry, input)
            .await
            .map(|block| node.restamp(&block, &parent, view))
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let Some(node) = self.node.clone() else {
            return self.inner.propose(context, ancestry, input).await;
        };
        let Some(Known::Valid(parent)) = node.state_of_head(ancestry.clone()).await else {
            return None;
        };
        let view = context.1.view();
        let block = self.inner.propose(context, ancestry, input).await?;
        Some(node.restamp(&block, &parent, view))
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        let Some(node) = self.node.clone() else {
            return self.inner.verify(context, ancestry).await;
        };
        // A block whose state the node cannot know yet is never refused.
        let Some(state) = node.state_of_head(ancestry.clone()).await else {
            return futures::future::pending().await;
        };
        let valid = matches!(state, Known::Valid(_));
        if !valid {
            reach::record(node.run.refused);
        }
        let verdict = self.inner.verify(context, ancestry).await;
        verdict && valid
    }
}

impl<A> Reporter for RingApp<A>
where
    A: Application<deterministic::Context> + Reporter<Activity = Update<A::Block>>,
    A::Block: RingBlock<Context = A::Context>,
    A::Context: Viewable + Send + Sync,
{
    type Activity = Update<A::Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let (Some(node), Update::Block(block, _)) = (&self.node, &activity) {
            node.run.deliver(node.index, block.inner());
        }
        self.inner.report(activity)
    }
}

type StandardApp<P> = SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>>;

impl<P: Simplex> TwinsBlockBuilder<P> for RingApp<StandardApp<P>> {
    fn create(
        choice: super::app::ApplicationChoice,
        config: super::app::FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        block_contexts: BlockContextRegistry<Ctx<P>>,
        reporter: super::app::DeliveryReporter<super::twins::B<P>>,
        handoff: Handoff<()>,
    ) -> Self {
        Self {
            inner: <StandardApp<P> as TwinsBlockBuilder<P>>::create(
                choice,
                config,
                verification_delay,
                block_contexts,
                reporter,
                handoff,
            ),
            node: None,
        }
    }

    fn with_ancestry_depth(self, depth: u8) -> Self {
        Self {
            inner: <StandardApp<P> as TwinsBlockBuilder<P>>::with_ancestry_depth(self.inner, depth),
            node: self.node,
        }
    }

    fn with_phase_delay(self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        Self {
            inner: <StandardApp<P> as TwinsBlockBuilder<P>>::with_phase_delay(
                self.inner,
                phase_delay,
            ),
            node: self.node,
        }
    }

    fn rejects(
        choice: super::app::ApplicationChoice,
        config: super::app::FaultyConfig,
        context: &Ctx<P>,
    ) -> bool {
        <StandardApp<P> as TwinsBlockBuilder<P>>::rejects(choice, config, context)
    }

    fn rejects_round(
        choice: super::app::ApplicationChoice,
        config: super::app::FaultyConfig,
        round: Round,
    ) -> bool {
        <StandardApp<P> as TwinsBlockBuilder<P>>::rejects_round(choice, config, round)
    }
}

/// The ring workload of a standard disrupter run.
pub(crate) struct RingWorkload {
    run: Arc<RingRun>,
    stamps: Option<BlockStamps>,
}

impl<P: Simplex> StandardWorkload<P> for RingWorkload {
    type App = RingApp<StandardApp<P>>;

    fn application(
        &self,
        node: usize,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<Ctx<P>>,
        inner: StandardApp<P>,
    ) -> Self::App {
        RingApp {
            inner,
            node: Some(self.run.node(node, genesis, None, block_contexts.clone())),
        }
    }

    fn stamps(&self) -> Option<BlockStamps> {
        self.stamps.clone()
    }

    fn verified(&self) -> Option<VerifiedHook<Sha256Digest>> {
        let run = self.run.clone();
        Some(Arc::new(move |_node, round, digest| {
            run.record_verified(round, digest);
        }))
    }

    fn safety_only(&self) -> bool {
        false
    }

    fn judges_contents(&self) -> bool {
        true
    }

    fn check_end(&self) {
        self.run.check_end();
    }
}

/// The operations of the blocks the dissemination actor builds: one per
/// block index, each with its word and its validity on the genesis ring.
struct DisseminationStamps {
    run: Arc<RingRun>,
    blocks: [(ByzantineOp, u64, bool); MAX_DISSEMINATED],
}

impl Stamps for DisseminationStamps {
    fn timestamp(&self, index: usize) -> u64 {
        self.blocks
            .get(index)
            .map(|(_, word, _)| *word)
            .expect("a dissemination builds at most MAX_DISSEMINATED blocks")
    }

    fn built(&self, index: usize, digest: Sha256Digest) {
        let (op, _, valid) = self.blocks[index];
        self.run.record_built(
            digest,
            ByzantineEntry {
                round: (0, DISSEMINATION_VIEW),
                kind: op.kind(),
                valid,
            },
            false,
        );
    }
}

/// Input of a workload target whose basic target takes a
/// [`MarshalDisrupterInput`]: the fuzzer's bytes, and the input of the basic
/// target decoded from the same bytes as the basic target decodes it. The
/// ring stream reads the bytes from byte 0.
#[derive(Debug, Clone)]
pub struct RingDisrupterInput {
    /// The fuzzer's bytes, up to `MAX_RAW_BYTES`: the ring stream and the
    /// start-key draws read them.
    pub bytes: Vec<u8>,
    /// The input of the basic target.
    pub base: MarshalDisrupterInput,
}

impl FramedInput for RingDisrupterInput {
    type Config = <MarshalDisrupterInput as FramedInput>::Config;

    fn from_frame(extensions: Self::Config, tape: Vec<u8>, raw: &[u8]) -> Self {
        Self {
            bytes: raw[..raw.len().min(MAX_RAW_BYTES)].to_vec(),
            base: MarshalDisrupterInput::from_frame(extensions, tape, raw),
        }
    }

    fn to_frame(&self) -> (Self::Config, Vec<u8>) {
        self.base.to_frame()
    }

    fn stream(&self) -> Option<&[u8]> {
        Some(&self.bytes)
    }
}

framed_input!(RingDisrupterInput);

/// The number of blocks `fault` builds.
const fn disseminated(fault: MarshalBroadcastFault) -> usize {
    match fault {
        MarshalBroadcastFault::Omit | MarshalBroadcastFault::Partition => 1,
        MarshalBroadcastFault::Equivocate => 2,
        MarshalBroadcastFault::LateEvict => MAX_DISSEMINATED,
    }
}

/// The plan of a block-dissemination workload run: the ring size, then for
/// each block index a word that decides valid or forged (one half each) and a
/// word for the start key. A late-delivery run makes every operation valid.
/// The stream is read the same way for every mode, so a mode change keeps the
/// operations of the other blocks.
fn dissemination_plan(
    stream: &mut RingStream,
    first: &Ring,
    late_delivery: bool,
) -> [(ByzantineOp, u64, bool); MAX_DISSEMINATED] {
    std::array::from_fn(|index| {
        let forged = stream.next_word() & 1 == 1 && !late_delivery;
        let start = start_key(stream.next_word(), first.size());
        let op = if forged {
            ByzantineOp::WrongReadSet
        } else {
            ByzantineOp::Valid
        };
        let operation = op.build(first, start);
        let mark = u32::try_from(index + 1).expect("index fits u32");
        (op, encode_word(&operation, mark), first.matches(&operation))
    })
}

/// Prints the start line when the log switch is set.
fn print_start(first: &Ring, fixed: &[ByzantineEntry]) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("{}", start_line(first, fixed));
    }
}

/// Runs one case of the block-dissemination workload target; returns what
/// [`run_standard_disrupter_workload`] returns.
pub(crate) fn run_standard_block_dissemination_ring<P: Simplex>(
    input: RingDisrupterInput,
) -> (String, Duration, HonestApps<P>) {
    let (mut base, fault) = dissemination_input(input.base);
    let late_delivery = fault == MarshalBroadcastFault::LateEvict;
    if late_delivery {
        base.degraded_network = false;
    }
    let (size, mut stream) = RingStream::open(input.bytes.clone());
    let first = Ring::first(size);
    let blocks = dissemination_plan(&mut stream, &first, late_delivery);
    let fixed: Vec<ByzantineEntry> = blocks[..disseminated(fault)]
        .iter()
        .map(|(op, _, valid)| ByzantineEntry {
            round: (0, DISSEMINATION_VIEW),
            kind: op.kind(),
            valid: *valid,
        })
        .collect();
    print_start(&first, &fixed);
    let run = Arc::new(RingRun::new(
        first,
        input.bytes,
        Some(MarshalChoice::Deferred),
        None,
    ));
    let workload = RingWorkload {
        stamps: Some(Arc::new(DisseminationStamps {
            run: run.clone(),
            blocks,
        })),
        run,
    };
    run_standard_disrupter_workload::<P, DeferredMarshal, _>(
        MarshalChoice::Deferred,
        base,
        None,
        Some(fault),
        None,
        workload,
    )
}

/// The workload target on
/// [`fuzz_marshal_standard_block_dissemination`](super::fuzz_marshal_standard_block_dissemination):
/// the same run, with a ring operation in every block. The Byzantine leader's
/// blocks carry valid or forged operations, one half each, except in a
/// late-delivery run (`LateEvict`), where every operation is valid and the
/// degraded network is off. Honest nodes refuse a block with a forged
/// operation, and the run keeps the liveness check of the basic target.
/// Instantiate with the `P` of the basic target.
pub fn fuzz_marshal_standard_block_dissemination_ring<P: Simplex>(input: RingDisrupterInput) {
    reject_override("fuzz_marshal_standard_block_dissemination_ring");
    let _ = run_standard_block_dissemination_ring::<P>(input);
}

/// [`fuzz_marshal_standard_block_dissemination_ring`] under the clogs of
/// `input`, drawn from the same bytes. It arms no crash: a crash plan runs
/// only on the plain disrupter, as the dissemination leader's targets name the
/// nodes they need.
///
/// RD-2 is checked ([`ingress::checked`]): no honest node drops a decoded
/// message at a full ingress mailbox. Its precondition holds here. The only
/// such mailbox is the buffered broadcast engine's, which handles each block
/// without waiting on the network. Blocks come from leaders, about one per
/// view, and from the dissemination leader, at most two in its view, each
/// through the simulated network's quota; a late eviction hands at most
/// `1 + DEQUE_SIZE` blocks to the victim's own block channel, one at a time.
/// All are far below the mailbox's capacity. The clog layer releases what it
/// holds paced, at most four messages at one instant.
pub fn fuzz_marshal_standard_block_dissemination_ring_clog<P: Simplex>(
    input: Clogged<RingDisrupterInput>,
) {
    reject_override("fuzz_marshal_standard_block_dissemination_ring_clog");
    ingress::checked(|| input.run(fuzz_marshal_standard_block_dissemination_ring::<P>));
}

/// Runs one case of a disrupter workload target with the marshal wrapper `M`
/// that `marshal` names.
fn run_standard_disrupter_ring<P, M>(
    marshal: MarshalChoice,
    input: RingDisrupterInput,
) -> (String, Duration, HonestApps<P>)
where
    P: Simplex,
    M: super::twins::stack::TwinsMarshal<P, RingApp<StandardApp<P>>>,
{
    let (size, _) = RingStream::open(input.bytes.clone());
    let first = Ring::first(size);
    print_start(&first, &[]);
    let workload = RingWorkload {
        run: Arc::new(RingRun::new(first, input.bytes, Some(marshal), None)),
        stamps: None,
    };
    run_standard_disrupter_workload::<P, M, _>(marshal, input.base, None, None, None, workload)
}

/// The workload target on
/// [`fuzz_marshal_standard_disrupter`](super::fuzz_marshal_standard_disrupter):
/// the same run with Deferred marshal, with a ring operation in every block.
/// The disrupter builds no block, so every block is honest.
pub fn fuzz_marshal_standard_disrupter_ring<P: Simplex>(input: RingDisrupterInput) {
    let _knobs = knobs::arm(&input.base, Stack::Standard);
    let _ = run_standard_disrupter_ring::<P, DeferredMarshal>(MarshalChoice::Deferred, input);
}

/// The workload target on
/// [`fuzz_marshal_standard_inline_disrupter`](super::fuzz_marshal_standard_inline_disrupter):
/// the same run with Inline marshal, with a ring operation in every block.
pub fn fuzz_marshal_standard_inline_disrupter_ring<P: Simplex>(input: RingDisrupterInput) {
    let _knobs = knobs::arm(&input.base, Stack::Standard);
    let _ = run_standard_disrupter_ring::<P, InlineMarshal>(MarshalChoice::Inline, input);
}

/// Runs one case of a disrupter workload target with the marshal wrapper `M`
/// that `marshal` names, under the stacked faults of `envelope`: the compound
/// disrupter run ([`compound::run_with`]) over the input of the basic target,
/// with RD-2 checked as [`fuzz_marshal_standard_disrupter_ring_compound`]
/// states.
pub(crate) fn run_standard_disrupter_ring_compound<P, M>(
    marshal: MarshalChoice,
    envelope: FaultEnvelope<RingDisrupterInput>,
) -> compound::Report
where
    P: Simplex,
    M: super::twins::stack::TwinsMarshal<P, RingApp<StandardApp<P>>>,
{
    let _knobs = knobs::arm(&envelope.inner.base, Stack::Standard);
    ingress::checked(|| {
        compound::run_with(
            envelope,
            |input| &mut input.base,
            |input| {
                let _ = run_standard_disrupter_ring::<P, M>(marshal, input);
            },
        )
    })
}

/// [`fuzz_marshal_standard_disrupter_ring`] under the clogs, slow links, crash
/// and channel cut of
/// [`fuzz_marshal_standard_compound`](super::fuzz_marshal_standard_compound),
/// drawn from the same bytes and admitted by the same fault budget. A node
/// that the crash restarts keeps its ledger.
///
/// RD-2 is checked ([`ingress::checked`]) with the precondition of
/// `fuzz_marshal_standard_compound`: the ring application only puts an
/// operation into the timestamp of each block, and the disrupter sends no
/// block.
pub fn fuzz_marshal_standard_disrupter_ring_compound<P: Simplex>(
    envelope: FaultEnvelope<RingDisrupterInput>,
) -> compound::Report {
    run_standard_disrupter_ring_compound::<P, DeferredMarshal>(MarshalChoice::Deferred, envelope)
}

/// [`fuzz_marshal_standard_disrupter_ring_compound`] with Inline marshal: the
/// stacked faults of [`fuzz_marshal_standard_inline_disrupter_ring`].
pub fn fuzz_marshal_standard_inline_disrupter_ring_compound<P: Simplex>(
    envelope: FaultEnvelope<RingDisrupterInput>,
) -> compound::Report {
    run_standard_disrupter_ring_compound::<P, InlineMarshal>(MarshalChoice::Inline, envelope)
}

/// The application of an instance of the Byzantine identity of a Twins
/// workload target: the basic primary application `A`, whose every block
/// carries a valid or a forged operation. Its verdicts and deliveries are those
/// of `A`. Without a ring node it is `A`.
pub(crate) struct RingPrimary<A: Application<deterministic::Context>> {
    inner: A,
    node: Option<RingNode<A::Context>>,
}

impl<A: Application<deterministic::Context>> Clone for RingPrimary<A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            node: self.node.clone(),
        }
    }
}

impl<A> Application<deterministic::Context> for RingPrimary<A>
where
    A: Application<deterministic::Context, Input = ()>,
    A::Block: RingBlock<Context = A::Context>,
    A::Context: Viewable + Clone + Send + Sync,
{
    type Verifier = A::Verifier;
    type Context = A::Context;
    type Block = A::Block;
    type Input = ();

    async fn prepare(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        let decision = self.inner.prepare(context, ancestry.clone(), input).await;
        let Some(node) = self.node.clone() else {
            return decision;
        };
        match decision {
            Handoff::Vote(block) => Handoff::Vote(node.forge(&block, ancestry).await),
            Handoff::Stage(block) => Handoff::Stage(node.forge(&block, ancestry).await),
            Handoff::Wait => Handoff::Wait,
        }
    }

    async fn propose(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        input: Self::Input,
    ) -> Option<Digested<Self::Block>> {
        let block = self.inner.propose(context, ancestry.clone(), input).await?;
        let Some(node) = self.node.clone() else {
            return Some(block);
        };
        Some(node.forge(&block, ancestry).await)
    }

    async fn verify(
        &mut self,
        context: (deterministic::Context, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        self.inner.verify(context, ancestry).await
    }
}

impl<A> Reporter for RingPrimary<A>
where
    A: Application<deterministic::Context> + Reporter<Activity = Update<A::Block>>,
    A::Context: Send + Sync,
{
    type Activity = Update<A::Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.inner.report(activity)
    }
}

type StandardPrimaryApp<P> = AlwaysAcceptBlockBuilderApp<Ctx<P>, SchemeOf<P>>;

impl<P: Simplex> TwinsBlockBuilder<P> for RingPrimary<StandardPrimaryApp<P>> {
    fn create(
        choice: super::app::ApplicationChoice,
        config: super::app::FaultyConfig,
        verification_delay: Option<(View, Duration)>,
        block_contexts: BlockContextRegistry<Ctx<P>>,
        reporter: super::app::DeliveryReporter<super::twins::B<P>>,
        handoff: Handoff<()>,
    ) -> Self {
        Self {
            inner: <StandardPrimaryApp<P> as TwinsBlockBuilder<P>>::create(
                choice,
                config,
                verification_delay,
                block_contexts,
                reporter,
                handoff,
            ),
            node: None,
        }
    }

    fn with_ancestry_depth(self, depth: u8) -> Self {
        Self {
            inner: <StandardPrimaryApp<P> as TwinsBlockBuilder<P>>::with_ancestry_depth(
                self.inner, depth,
            ),
            node: self.node,
        }
    }

    fn with_phase_delay(self, phase_delay: Option<PhaseVerifyDelay>) -> Self {
        Self {
            inner: <StandardPrimaryApp<P> as TwinsBlockBuilder<P>>::with_phase_delay(
                self.inner,
                phase_delay,
            ),
            node: self.node,
        }
    }

    fn rejects(
        choice: super::app::ApplicationChoice,
        config: super::app::FaultyConfig,
        context: &Ctx<P>,
    ) -> bool {
        <StandardPrimaryApp<P> as TwinsBlockBuilder<P>>::rejects(choice, config, context)
    }

    fn rejects_round(
        choice: super::app::ApplicationChoice,
        config: super::app::FaultyConfig,
        round: Round,
    ) -> bool {
        <StandardPrimaryApp<P> as TwinsBlockBuilder<P>>::rejects_round(choice, config, round)
    }
}

/// What a workload adds to a standard Twins run whose honest nodes run `A`.
pub(crate) trait StandardTwinsWorkload<P: Simplex, A> {
    /// The application of an instance of the Byzantine identity.
    type Primary: TwinsBlockBuilder<P>;

    /// The application of honest `node` from `app`. The node starts from
    /// `floor` when it has one, else at the genesis block `genesis`.
    fn honest(
        &self,
        node: usize,
        genesis: Sha256Digest,
        floor: Option<FloorCopy<Sha256Digest>>,
        block_contexts: &BlockContextRegistry<Ctx<P>>,
        app: A,
    ) -> A;

    /// The application of the half `origin` of the Byzantine identity `node`,
    /// from `app`; each call gives an instance of its own.
    fn primary(
        &self,
        node: usize,
        origin: SplitOrigin,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<Ctx<P>>,
        app: StandardPrimaryApp<P>,
    ) -> Self::Primary;

    /// Whether a node that starts from a floor waits for the floor copy of
    /// its floor block.
    fn waits_for_floor_copy(&self) -> bool;

    /// The floor copy of the block `digest`, once there is one.
    fn floor_copy(&self, digest: Sha256Digest) -> Option<FloorCopy<Sha256Digest>>;

    /// The hook that hears every verify of an honest node.
    fn verified(&self) -> Option<VerifiedHook<Sha256Digest>>;

    /// The blocks every honest application refuses for the workload.
    fn refused_blocks(&self) -> Option<RefusedBlocks>;

    /// The end check of the workload. Panics when it fails.
    fn check_end(&self);
}

impl<P: Simplex, A> StandardTwinsWorkload<P, A> for NoWorkload {
    type Primary = StandardPrimaryApp<P>;

    fn honest(
        &self,
        _node: usize,
        _genesis: Sha256Digest,
        _floor: Option<FloorCopy<Sha256Digest>>,
        _block_contexts: &BlockContextRegistry<Ctx<P>>,
        app: A,
    ) -> A {
        app
    }

    fn primary(
        &self,
        _node: usize,
        _origin: SplitOrigin,
        _genesis: Sha256Digest,
        _block_contexts: &BlockContextRegistry<Ctx<P>>,
        app: StandardPrimaryApp<P>,
    ) -> Self::Primary {
        app
    }

    fn waits_for_floor_copy(&self) -> bool {
        false
    }

    fn floor_copy(&self, _digest: Sha256Digest) -> Option<FloorCopy<Sha256Digest>> {
        None
    }

    fn verified(&self) -> Option<VerifiedHook<Sha256Digest>> {
        None
    }

    fn refused_blocks(&self) -> Option<RefusedBlocks> {
        None
    }

    fn check_end(&self) {}
}

type CodingHonestApp<P> =
    DigestLookups<P, SelectedBlockBuilderApp<CodingCtx<P>, SchemeOf<P>, CodingB<P>>>;
type CodingPrimaryApp<P> =
    FaultyProposer<P, AlwaysAcceptBlockBuilderApp<CodingCtx<P>, SchemeOf<P>, CodingB<P>>>;

/// An application of a coding run.
pub(crate) trait CodingApplication<P: Simplex>:
    Application<
        deterministic::Context,
        Verifier = SchemeOf<P>,
        Context = CodingCtx<P>,
        Block = CodingB<P>,
        Input = (),
    >
{
}

impl<P: Simplex, A> CodingApplication<P> for A where
    A: Application<
            deterministic::Context,
            Verifier = SchemeOf<P>,
            Context = CodingCtx<P>,
            Block = CodingB<P>,
            Input = (),
        >
{
}

/// What a workload adds to a coding Twins run.
pub(crate) trait CodingTwinsWorkload<P: Simplex> {
    /// The application of an honest node.
    type Honest: CodingApplication<P>;
    /// The application of an instance of the Byzantine identity.
    type Primary: CodingApplication<P>;
    /// What the marshal actor of a node reports its deliveries to.
    type Reporter: Reporter<Activity = Update<CodingB<P>>>;

    /// The reporter of the marshal actor of `node`, around its delivery
    /// reporter `inner`.
    fn reporter(&self, node: usize, inner: DeliveryReporter<CodingB<P>>) -> Self::Reporter;

    /// The application of honest `node` from `app`, at the genesis block
    /// `genesis`.
    fn honest(
        &self,
        node: usize,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<CodingCtx<P>>,
        app: CodingHonestApp<P>,
    ) -> Self::Honest;

    /// The application of the half `origin` of the Byzantine identity `node`,
    /// from `app`; each call gives an instance of its own.
    fn primary(
        &self,
        node: usize,
        origin: SplitOrigin,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<CodingCtx<P>>,
        app: CodingPrimaryApp<P>,
    ) -> Self::Primary;

    /// The hook that hears every verify of an honest node.
    fn verified(&self) -> Option<VerifiedHook<CommitmentOf<P>>>;

    /// The blocks every honest application refuses for the workload.
    fn refused_blocks(&self) -> Option<RefusedBlocks>;

    /// The end check of the workload. Panics when it fails.
    fn check_end(&self);

    /// Whether the run may hold an honest node back to start from a floor.
    fn holds_floor_node(&self) -> bool;
}

impl<P: Simplex> CodingTwinsWorkload<P> for NoWorkload {
    type Honest = CodingHonestApp<P>;
    type Primary = CodingPrimaryApp<P>;
    type Reporter = DeliveryReporter<CodingB<P>>;

    fn reporter(&self, _node: usize, inner: DeliveryReporter<CodingB<P>>) -> Self::Reporter {
        inner
    }

    fn honest(
        &self,
        _node: usize,
        _genesis: Sha256Digest,
        _block_contexts: &BlockContextRegistry<CodingCtx<P>>,
        app: CodingHonestApp<P>,
    ) -> Self::Honest {
        app
    }

    fn primary(
        &self,
        _node: usize,
        _origin: SplitOrigin,
        _genesis: Sha256Digest,
        _block_contexts: &BlockContextRegistry<CodingCtx<P>>,
        app: CodingPrimaryApp<P>,
    ) -> Self::Primary {
        app
    }

    fn verified(&self) -> Option<VerifiedHook<CommitmentOf<P>>> {
        None
    }

    fn refused_blocks(&self) -> Option<RefusedBlocks> {
        None
    }

    fn check_end(&self) {}

    fn holds_floor_node(&self) -> bool {
        true
    }
}

/// A marshal actor's reporter that hands each delivery to the ledger of its
/// node first.
#[derive(Clone)]
pub(crate) struct LedgerReporter<R> {
    inner: R,
    node: usize,
    run: Arc<RingRun>,
}

impl<R, B> Reporter for LedgerReporter<R>
where
    R: Reporter<Activity = Update<B>>,
    B: RingBlock,
    B::Context: Epochable + Viewable,
{
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, _) = &activity {
            self.run.deliver(self.node, block.inner());
        }
        self.inner.report(activity)
    }
}

/// The ring workload of a Twins run.
pub(crate) struct RingTwinsWorkload {
    run: Arc<RingRun>,
}

impl RingTwinsWorkload {
    fn verified<D: ConsensusParentDigest>(&self) -> Option<VerifiedHook<D>> {
        let run = self.run.clone();
        Some(Arc::new(move |_node, round, digest: D| {
            run.record_verified(round, digest.block_digest());
        }))
    }
}

impl<P: Simplex> StandardTwinsWorkload<P, RingApp<StandardApp<P>>> for RingTwinsWorkload {
    type Primary = RingPrimary<StandardPrimaryApp<P>>;

    fn honest(
        &self,
        node: usize,
        genesis: Sha256Digest,
        floor: Option<FloorCopy<Sha256Digest>>,
        block_contexts: &BlockContextRegistry<Ctx<P>>,
        app: RingApp<StandardApp<P>>,
    ) -> RingApp<StandardApp<P>> {
        RingApp {
            inner: app.inner,
            node: Some(self.run.node(node, genesis, floor, block_contexts.clone())),
        }
    }

    fn primary(
        &self,
        node: usize,
        origin: SplitOrigin,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<Ctx<P>>,
        app: StandardPrimaryApp<P>,
    ) -> Self::Primary {
        RingPrimary {
            inner: app,
            node: Some(
                self.run
                    .byzantine_node(node, origin, genesis, block_contexts.clone()),
            ),
        }
    }

    fn waits_for_floor_copy(&self) -> bool {
        true
    }

    fn floor_copy(&self, digest: Sha256Digest) -> Option<FloorCopy<Sha256Digest>> {
        self.run.floor_copy(digest)
    }

    fn verified(&self) -> Option<VerifiedHook<Sha256Digest>> {
        Self::verified(self)
    }

    fn refused_blocks(&self) -> Option<RefusedBlocks> {
        Some(self.run.refused_blocks.clone())
    }

    fn check_end(&self) {
        self.run.check_end();
    }
}

impl<P: Simplex> CodingTwinsWorkload<P> for RingTwinsWorkload {
    type Honest = RingApp<CodingHonestApp<P>>;
    type Primary = RingPrimary<CodingPrimaryApp<P>>;
    type Reporter = LedgerReporter<DeliveryReporter<CodingB<P>>>;

    fn reporter(&self, node: usize, inner: DeliveryReporter<CodingB<P>>) -> Self::Reporter {
        LedgerReporter {
            inner,
            node,
            run: self.run.clone(),
        }
    }

    fn honest(
        &self,
        node: usize,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<CodingCtx<P>>,
        app: CodingHonestApp<P>,
    ) -> Self::Honest {
        RingApp {
            inner: app,
            node: Some(self.run.node(node, genesis, None, block_contexts.clone())),
        }
    }

    fn primary(
        &self,
        node: usize,
        origin: SplitOrigin,
        genesis: Sha256Digest,
        block_contexts: &BlockContextRegistry<CodingCtx<P>>,
        app: CodingPrimaryApp<P>,
    ) -> Self::Primary {
        RingPrimary {
            inner: app,
            node: Some(
                self.run
                    .byzantine_node(node, origin, genesis, block_contexts.clone()),
            ),
        }
    }

    fn verified(&self) -> Option<VerifiedHook<CommitmentOf<P>>> {
        Self::verified(self)
    }

    fn refused_blocks(&self) -> Option<RefusedBlocks> {
        Some(self.run.refused_blocks.clone())
    }

    fn check_end(&self) {
        self.run.check_end();
    }

    // The ledger of each node follows its deliveries from genesis, with no
    // copy of the chain below a floor.
    fn holds_floor_node(&self) -> bool {
        false
    }
}

/// Input of a workload target whose basic target takes a
/// [`MarshalTwinsInput`]: the fuzzer's bytes, and the input of the basic
/// target decoded from the same bytes as the basic target decodes it. The
/// ring stream reads the bytes from byte 0.
#[derive(Debug, Clone)]
pub struct RingTwinsInput {
    /// The fuzzer's bytes, up to `MAX_RAW_BYTES`: the ring stream and the
    /// start-key draws read them.
    pub bytes: Vec<u8>,
    /// The input of the basic target.
    pub base: MarshalTwinsInput,
}

impl FramedInput for RingTwinsInput {
    type Config = <MarshalTwinsInput as FramedInput>::Config;

    fn from_frame(extensions: Self::Config, tape: Vec<u8>, raw: &[u8]) -> Self {
        Self {
            bytes: raw[..raw.len().min(MAX_RAW_BYTES)].to_vec(),
            base: MarshalTwinsInput::from_frame(extensions, tape, raw),
        }
    }

    fn to_frame(&self) -> (Self::Config, Vec<u8>) {
        self.base.to_frame()
    }

    fn stream(&self) -> Option<&[u8]> {
        Some(&self.bytes)
    }
}

framed_input!(RingTwinsInput);

/// The ring workload of a Twins run over `bytes`, whose honest nodes give
/// their ring verdicts as `marshal` does. Prints the start line.
fn twins_workload(bytes: Vec<u8>, marshal: Option<MarshalChoice>) -> RingTwinsWorkload {
    let (size, stream) = RingStream::open(bytes.clone());
    let first = Ring::first(size);
    print_start(&first, &[]);
    RingTwinsWorkload {
        run: Arc::new(RingRun::new(first, bytes, marshal, Some(stream))),
    }
}

/// Runs one case of the standard Twins workload target; returns what
/// [`run_standard_twins_workload`] returns.
pub(crate) fn run_standard_twins_ring(input: RingTwinsInput) -> TwinsRun {
    let workload = twins_workload(input.bytes, input.base.marshal.standard());
    run_standard_twins_workload::<RingApp<StandardApp<SimplexCertificateMock>>, _>(
        input.base,
        None,
        workload,
        SecondInstance::Engine,
    )
}

/// The workload target on
/// [`fuzz_marshal_standard_twins`](super::fuzz_marshal_standard_twins): the
/// same run, with a ring operation in every block, and with a second engine in
/// place of the basic target's second instance: both instances of the
/// Byzantine identity build and propose their own blocks, each to its half of
/// the split. Every Byzantine block carries a valid or a forged operation, one
/// half each; honest nodes refuse a block that is not valid, and the run keeps
/// the liveness check of the basic target. A node
/// that starts from a floor takes its ring state from the honest node with the
/// lowest index that started at genesis.
pub fn fuzz_marshal_standard_twins_ring(input: RingTwinsInput) {
    reject_override("fuzz_marshal_standard_twins_ring");
    let _ = run_standard_twins_ring(input);
}

/// [`fuzz_marshal_standard_twins_ring`] under the clogs of `input`, drawn from
/// the same bytes. The clogs end before the post-prefix liveness wait.
///
/// RD-2 is checked ([`ingress::checked`]): no honest node drops a decoded
/// message at a full ingress mailbox. Its precondition holds here. The only
/// such mailbox is the buffered broadcast engine's, which handles each block
/// without waiting on the network. Blocks come only from leaders through the
/// simulated network's quota: about one per view, or one per half of the
/// Twins split in a view the Byzantine identity leads, as both instances
/// propose. That is far below the mailbox's capacity. The clog layer releases
/// what it holds paced, at most four messages at one instant.
pub fn fuzz_marshal_standard_twins_ring_clog(input: Clogged<RingTwinsInput>) {
    reject_override("fuzz_marshal_standard_twins_ring_clog");
    ingress::checked(|| input.run(fuzz_marshal_standard_twins_ring));
}

/// Runs one case of the coding Twins workload target; returns what
/// [`run_coding_twins_workload`] returns.
pub(crate) fn run_coding_twins_ring<P>(mut input: RingTwinsInput) -> TwinsRun
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    input.base.marshal = MarshalMode::Coding;
    let workload = twins_workload(input.bytes, None);
    run_coding_twins_workload::<P, _>(input.base, None, workload, SecondInstance::Engine)
}

/// The workload target on
/// [`fuzz_marshal_coding_twins`](super::fuzz_marshal_coding_twins): the same
/// run, with a ring operation in every block, and with a second coding engine
/// in place of the double voter: both instances of the Byzantine identity
/// build and propose their own blocks, each to its half of the split. Every
/// Byzantine block carries a valid or a forged operation, one half each, put
/// in after its header fault; honest nodes refuse a block that is not valid,
/// for its operation or for its header, and the run keeps the liveness check
/// of the basic target. Instantiate with the `P` of the basic target.
pub fn fuzz_marshal_coding_twins_ring<P>(input: RingTwinsInput)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    reject_override("fuzz_marshal_coding_twins_ring");
    let _ = run_coding_twins_ring::<P>(input);
}

/// [`fuzz_marshal_coding_twins_ring`] under the clogs of `input`, drawn from
/// the same bytes. The clogs end before the post-prefix liveness wait. The
/// run makes the checks of its basic run, RD-1 over the honest shard engines
/// included, as the basic coding Twins targets do. Instantiate with the `P` of
/// the basic target.
pub fn fuzz_marshal_coding_twins_ring_clog<P>(input: Clogged<RingTwinsInput>)
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    reject_override("fuzz_marshal_coding_twins_ring_clog");
    input.run(fuzz_marshal_coding_twins_ring::<P>);
}

#[cfg(test)]
mod tests {
    use super::{
        super::framing::{
            FramedCompoundDisrupter, FramedRingCloggedDisrupter, FramedRingCloggedTwins,
            FramedRingCompoundDisrupter, MARSHAL_TAPE_PAD_TAG, tape_from,
        },
        *,
    };
    use commonware_codec::{Copying, DecodeExt};
    use commonware_consensus::{Block as _, CertifiableBlock as _, Heightable as _};
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMock, SimplexCertificateMockByzantineFirstLeader,
        byzantine::{TwinNotarize, TwinRecord},
        fault_envelope::{self, Axes},
        workloads::ByzantineKind,
    };
    use commonware_cryptography::Digestible as _;

    fn decode(bytes: &[u8]) -> RingDisrupterInput {
        RingDisrupterInput::decode(bytes)
    }

    /// A leading Disrupter publishes blocks in the plain standard disrupter
    /// run, and not in a ring run, whose applications judge block contents.
    #[test]
    fn only_runs_that_ignore_block_contents_let_the_disrupter_lead() {
        assert!(!StandardWorkload::<SimplexCertificateMock>::judges_contents(&NoWorkload));
        let (size, _) = RingStream::open(vec![0; 8]);
        let workload = RingWorkload {
            run: Arc::new(RingRun::new(
                Ring::first(size),
                vec![0; 8],
                Some(MarshalChoice::Deferred),
                None,
            )),
            stamps: None,
        };
        assert!(StandardWorkload::<SimplexCertificateMock>::judges_contents(
            &workload
        ));
    }

    #[test]
    fn empty_input_is_a_live_late_delivery_run() {
        let input = decode(&[]);
        let (_, fault) = dissemination_input(input.base.clone());
        assert_eq!(fault, MarshalBroadcastFault::LateEvict);
        assert!(!input.base.degraded_network);
        reach::reset();
        byzantine::reset();
        let (_, _, honest) = run_standard_block_dissemination_ring::<
            SimplexCertificateMockByzantineFirstLeader,
        >(input);
        assert!(
            reach::count(WORKLOAD_APPLIED) > 0,
            "{:?}",
            reach::snapshot()
        );
        assert_eq!(byzantine::count(RING_FORGED_INVALID), 0);
        assert_eq!(honest.len(), 3);
    }

    #[test]
    fn plan_is_valid_in_late_delivery_runs() {
        for seed in 0u8..64 {
            let (size, mut stream) = RingStream::open(vec![seed; 9]);
            let first = Ring::first(size);
            let plan = dissemination_plan(&mut stream, &first, true);
            assert!(
                plan.iter()
                    .all(|(op, _, valid)| *valid && *op == ByzantineOp::Valid)
            );
            let words: BTreeSet<u64> = plan.iter().map(|(_, word, _)| *word).collect();
            assert_eq!(
                words.len(),
                MAX_DISSEMINATED,
                "every block has a mark of its own"
            );
        }
    }

    #[test]
    fn plan_forges_about_half_of_the_blocks() {
        let mut forged = 0;
        let mut total = 0;
        for seed in 0u16..200 {
            let (size, mut stream) = RingStream::open(seed.to_be_bytes().to_vec());
            let first = Ring::first(size);
            for (op, word, valid) in dissemination_plan(&mut stream, &first, false) {
                total += 1;
                let operation = decode_word(word, size).expect("a planned word decodes");
                assert_eq!(first.matches(&operation), valid);
                assert_eq!(op == ByzantineOp::Valid, valid);
                forged += usize::from(!valid);
            }
        }
        assert!(
            (total * 2 / 5..=total * 3 / 5).contains(&forged),
            "{forged}/{total}"
        );
    }

    #[test]
    fn disrupter_rings_apply_operations() {
        for marshal in [MarshalChoice::Deferred, MarshalChoice::Inline] {
            reach::reset();
            let input = decode(&[]);
            match marshal {
                MarshalChoice::Deferred => run_standard_disrupter_ring::<
                    SimplexCertificateMock,
                    DeferredMarshal,
                >(marshal, input),
                MarshalChoice::Inline => run_standard_disrupter_ring::<
                    SimplexCertificateMock,
                    InlineMarshal,
                >(marshal, input),
            };
            assert!(reach::count(WORKLOAD_APPLIED) > 0, "{marshal}");
        }
    }

    fn diag_inputs() -> impl Iterator<Item = Vec<u8>> {
        let count: u64 = std::env::var("RING_DIAG_INPUTS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(64);
        (0..count).map(|seed| {
            let len = 8 + (seed % 120) as usize;
            (0..len)
                .map(|i| commonware_utils::rng::mix64(seed * 1_000 + i as u64) as u8)
                .collect()
        })
    }

    #[test]
    fn twins_rings_apply_operations() {
        let bytes = [0u8; 64];
        reach::reset();
        byzantine::reset();
        run_standard_twins_ring(decode_twins(&bytes));
        assert!(reach::count(WORKLOAD_APPLIED) > 0, "standard");
        reach::reset();
        run_coding_twins_ring::<SimplexCertificateMock>(decode_twins(&bytes));
        assert!(reach::count(WORKLOAD_APPLIED) > 0, "coding");
    }

    /// The coding Twins workload follows every honest node from genesis, so a
    /// run of it holds no node back for a floor: on an input whose slot-1 node
    /// waits for the first finalized block, every honest node starts from
    /// genesis and the run passes every check.
    #[test]
    fn a_coding_twins_workload_run_starts_every_node_from_genesis() {
        let input = MarshalTwinsInput {
            marshal: MarshalMode::Coding,
            raw_bytes: vec![0, 0],
            rounds: 1,
            case_selector: 0,
            sustained: false,
            strategy: commonware_consensus_fuzz_core::strategy::StrategyChoice::SmallScope {
                fault_rounds: 1,
                fault_rounds_bound: 1,
            },
            trailing_blocks: 2,
            forwarding: commonware_consensus::simplex::ForwardPolicy::Disabled,
            floor: Some(super::super::FloorStart { slot: 1, height: 1 }),
            term_length: commonware_consensus::types::TermLength::ONE,
            optimistic_views: commonware_consensus::types::ViewDelta::zero(),
            handoff: Handoff::Wait,
            fault_table: super::super::app::FaultTable::Sampled,
            fault_scope: super::super::coding_stack::FaultScope::Term,
        };
        let bytes = vec![1u8; 64];
        let (size, stream) = RingStream::open(bytes.clone());
        let run = Arc::new(RingRun::new(Ring::first(size), bytes, None, Some(stream)));
        let (floor, _, _) = run_coding_twins_workload::<SimplexCertificateMock, _>(
            input,
            None,
            RingTwinsWorkload { run },
            SecondInstance::Engine,
        );
        assert_eq!(floor, None);
    }

    /// A coding Twins ring run in which every Byzantine block has the
    /// `WrongParent` header fault, in the configuration whose liveness the
    /// basic target checks: honest nodes refuse those blocks for their
    /// header, so the run keeps its liveness check and records no refused
    /// block.
    #[test]
    fn header_faulted_blocks_keep_the_liveness_check() {
        let mut input = decode_twins(&[0u8; 64]).base;
        input.marshal = MarshalMode::Coding;
        // Stack selector: always-accept application, `WrongParent` fault.
        input.raw_bytes.push(0b1000_0000);
        input.handoff = Handoff::Wait;
        input.optimistic_views = commonware_consensus::types::ViewDelta::zero();
        input.term_length = commonware_consensus::types::TermLength::ONE;
        input.fault_scope = super::super::coding_stack::FaultScope::Term;
        let bytes = vec![1u8; 64];
        let (size, stream) = RingStream::open(bytes.clone());
        let run = Arc::new(RingRun::new(Ring::first(size), bytes, None, Some(stream)));
        run_coding_twins_workload::<SimplexCertificateMock, _>(
            input,
            None,
            RingTwinsWorkload { run: run.clone() },
            SecondInstance::Engine,
        );
        assert!(
            run.built.lock().iter().any(|entry| !entry.valid),
            "no header-faulted Byzantine block was built"
        );
        assert!(
            run.refused_blocks.lock().is_empty(),
            "refused blocks recorded"
        );
    }

    /// Runs the Twins ring workload on the coding or the standard stack: the
    /// basic input of the zero bytes, with `trailing_blocks` past the prefix
    /// when given, and the ring stream of [forged_twins_bytes]. Returns the
    /// ring run and the run's panic, if any.
    fn forged_twins_run(
        coding: bool,
        trailing_blocks: Option<u8>,
    ) -> (Arc<RingRun>, Option<String>) {
        let mut input = RingTwinsInput {
            bytes: forged_twins_bytes(),
            base: decode_twins(&[0u8; 64]).base,
        };
        if let Some(trailing_blocks) = trailing_blocks {
            input.base.trailing_blocks = trailing_blocks;
        }
        let (size, stream) = RingStream::open(input.bytes.clone());
        let marshal = if coding {
            None
        } else {
            input.base.marshal.standard()
        };
        let run = Arc::new(RingRun::new(
            Ring::first(size),
            input.bytes.clone(),
            marshal,
            Some(stream),
        ));
        let workload = RingTwinsWorkload { run: run.clone() };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if coding {
                let mut base = input.base;
                base.marshal = MarshalMode::Coding;
                run_coding_twins_workload::<SimplexCertificateMock, _>(
                    base,
                    None,
                    workload,
                    SecondInstance::Engine,
                );
            } else {
                run_standard_twins_workload::<RingApp<StandardApp<SimplexCertificateMock>>, _>(
                    input.base,
                    None,
                    workload,
                    SecondInstance::Engine,
                );
            }
        }));
        let panic = result.err().map(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string()))
                .unwrap_or_default()
        });
        (run, panic)
    }

    /// The ring stream of [forged_twins_run]: the bytes of
    /// [header_faulted_blocks_keep_the_liveness_check].
    fn forged_twins_bytes() -> Vec<u8> {
        vec![1u8; 64]
    }

    /// A built Byzantine block enters the refused-block record only when it is
    /// not valid and has no header fault, and no recorded block makes the ring
    /// workload safety-only.
    #[test]
    fn only_forged_blocks_without_a_header_fault_are_refused_blocks() {
        let (size, _) = RingStream::open(vec![0; 8]);
        let run = Arc::new(RingRun::new(Ring::first(size), vec![0; 8], None, None));
        let entry = |kind, valid| ByzantineEntry {
            round: (0, 1),
            kind,
            valid,
        };
        let digest = |byte| Sha256Digest::from([byte; 32]);
        run.record_built(digest(1), entry(ByzantineKind::Valid, true), false);
        run.record_built(digest(2), entry(ByzantineKind::WrongReadSet, false), true);
        run.record_built(digest(3), entry(ByzantineKind::WrongReadSet, false), false);
        run.record_built(digest(4), entry(ByzantineKind::Replay, false), false);
        assert_eq!(
            *run.refused_blocks.lock(),
            HashSet::from([digest(3), digest(4)])
        );
        let workload = RingWorkload { run, stamps: None };
        assert!(!StandardWorkload::<SimplexCertificateMock>::safety_only(
            &workload
        ));
    }

    /// A Twins ring run on each stack, over the ring stream of
    /// [forged_twins_bytes], keeps the liveness check of the basic target and
    /// passes it.
    #[test]
    fn twins_ring_runs_keep_the_liveness_check() {
        for coding in [false, true] {
            reach::reset();
            byzantine::reset();
            let (_, panic) = forged_twins_run(coding, None);
            assert_eq!(panic, None, "coding={coding}");
            assert_eq!(
                reach::count(reach::labels::oracle::LIVENESS_CHECKED),
                1,
                "coding={coding}: {:?}",
                reach::snapshot()
            );
            assert_eq!(
                reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY),
                0,
                "coding={coding}"
            );
        }
    }

    /// Planted control of [twins_ring_runs_keep_the_liveness_check]: the same
    /// standard Twins ring run with more blocks past the prefix than an epoch
    /// holds fails with the named failure, although the Byzantine identity
    /// built a forged block without a header fault.
    #[test]
    fn a_forged_block_run_that_stalls_fails_liveness() {
        let unreachable = u8::try_from(super::super::MAX_REQUIRED + 1).expect("an epoch fits u8");
        let (run, panic) = forged_twins_run(false, Some(unreachable));
        assert!(
            !run.refused_blocks.lock().is_empty(),
            "no forged Byzantine block without a header fault was built"
        );
        let panic = panic.expect("a forged-block run without progress must fail");
        assert!(
            panic.starts_with("marshal Twins mutator made no post-prefix progress"),
            "{panic}"
        );
    }

    #[test]
    fn a_recipe_without_a_parent_is_valid_or_a_wrong_read_set() {
        let genesis = Ring::first(6);
        let mut seen = BTreeSet::new();
        for seed in 0u8..64 {
            let (_, stream) = RingStream::open(vec![seed; 8]);
            let run = Arc::new(RingRun::new(genesis, Vec::new(), None, Some(stream)));
            let node = run.byzantine_node::<Ctx<SimplexCertificateMock>>(
                0,
                SplitOrigin::Primary,
                Sha256Digest::from([0; 32]),
                BlockContextRegistry::default(),
            );
            let recipe =
                node.recipe::<super::super::twins::B<SimplexCertificateMock>>(None, &genesis);
            assert!(
                matches!(recipe, ByzantineOp::Valid | ByzantineOp::WrongReadSet),
                "{recipe:?}"
            );
            seen.insert(recipe.kind().to_string());
        }
        assert_eq!(seen.len(), 2, "{seen:?}");
    }

    /// `count` fixed pseudo-random inputs, the first ones of [`diag_inputs`].
    fn fixed_inputs(count: u64) -> impl Iterator<Item = Vec<u8>> {
        (0..count).map(|seed| {
            let len = 8 + (seed % 120) as usize;
            (0..len)
                .map(|i| commonware_utils::rng::mix64(seed * 1_000 + i as u64) as u8)
                .collect()
        })
    }

    fn decode_twins(bytes: &[u8]) -> RingTwinsInput {
        RingTwinsInput::decode(bytes)
    }

    /// Runs `run` twice from fresh counters and requires the same auditor
    /// state, the same simulated end time and the same counters; returns the
    /// operations the run applied.
    fn assert_replays(label: &str, run: impl Fn() -> (String, Duration)) -> u64 {
        reach::reset();
        byzantine::reset();
        let first = run();
        let counts = (reach::snapshot(), byzantine::snapshot());
        reach::reset();
        byzantine::reset();
        let second = run();
        assert_eq!(first, second, "{label}: auditor state and end time");
        assert_eq!(
            counts,
            (reach::snapshot(), byzantine::snapshot()),
            "{label}: counters"
        );
        counts.0.get(WORKLOAD_APPLIED).copied().unwrap_or(0)
    }

    /// Replays the first inputs of one target; at least one run applies
    /// operations, so the comparison is not between two empty runs.
    fn assert_target_replays(label: &str, run: impl Fn(&[u8]) -> (String, Duration)) {
        let applied: u64 = fixed_inputs(3)
            .map(|bytes| assert_replays(label, || run(&bytes)))
            .sum();
        assert!(applied > 0, "{label}: no operation applied");
    }

    #[test]
    fn block_dissemination_ring_replays_the_same_run() {
        assert_target_replays("block dissemination", |bytes| {
            let (state, end, _) = run_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(decode(bytes));
            (state, end)
        });
    }

    #[test]
    fn deferred_disrupter_ring_replays_the_same_run() {
        assert_target_replays("deferred disrupter", |bytes| {
            let (state, end, _) = run_standard_disrupter_ring::<
                SimplexCertificateMock,
                DeferredMarshal,
            >(MarshalChoice::Deferred, decode(bytes));
            (state, end)
        });
    }

    #[test]
    fn inline_disrupter_ring_replays_the_same_run() {
        assert_target_replays("inline disrupter", |bytes| {
            let (state, end, _) = run_standard_disrupter_ring::<
                SimplexCertificateMock,
                InlineMarshal,
            >(MarshalChoice::Inline, decode(bytes));
            (state, end)
        });
    }

    /// The standard Twins workload target with the marshal mode `mode` set
    /// on the decoded input, so both standard modes are replayed.
    fn standard_twins_in(mode: MarshalMode, bytes: &[u8]) -> (String, Duration) {
        let mut input = decode_twins(bytes);
        input.base.marshal = mode;
        let (_, state, end) = run_standard_twins_ring(input);
        (state, end)
    }

    #[test]
    fn deferred_standard_twins_ring_replays_the_same_run() {
        assert_target_replays("standard twins, deferred", |bytes| {
            standard_twins_in(MarshalMode::StandardDeferred, bytes)
        });
    }

    #[test]
    fn inline_standard_twins_ring_replays_the_same_run() {
        assert_target_replays("standard twins, inline", |bytes| {
            standard_twins_in(MarshalMode::StandardInline, bytes)
        });
    }

    #[test]
    fn coding_twins_ring_replays_the_same_run() {
        assert_target_replays("coding twins", |bytes| {
            let (_, state, end) =
                run_coding_twins_ring::<SimplexCertificateMock>(decode_twins(bytes));
            (state, end)
        });
    }

    /// The rounds of one Twins run's record in which both halves of the twin
    /// pair built a block of their own and proposed it to the honest nodes of
    /// their half. `block_digest` turns a proposal's payload into the digest
    /// of its block. With `strict`, every proposal of a built block must come
    /// from the half that built it and reach exactly the honest nodes of that
    /// half; the basic target's second instance breaks the first part on
    /// purpose, as it sends the first half's block under its own header.
    fn twin_rounds(
        record: &TwinRecord,
        block_digest: impl Fn(&[u8]) -> Option<Vec<u8>>,
        strict: bool,
    ) -> usize {
        let mut proposed: Vec<(&TwinBuilt, Vec<usize>)> = Vec::new();
        for built in &record.built {
            let proposals: Vec<&TwinNotarize> = record
                .notarizes
                .iter()
                .filter(|notarize| {
                    notarize.twin == built.twin
                        && notarize.round == built.round
                        && block_digest(&notarize.payload).as_ref() == Some(&built.digest)
                })
                .collect();
            for proposal in proposals.iter().filter(|_| strict) {
                assert_eq!(
                    proposal.origin, built.origin,
                    "a block is proposed only by the half that built it"
                );
                assert_eq!(
                    proposal.recipients, proposal.half,
                    "a proposal reaches exactly the honest nodes of its half"
                );
            }
            if let Some(proposal) = proposals
                .iter()
                .find(|proposal| proposal.origin == built.origin && !proposal.recipients.is_empty())
            {
                proposed.push((built, proposal.recipients.clone()));
            }
        }
        let mut rounds = BTreeSet::new();
        for (first, first_recipients) in &proposed {
            for (second, second_recipients) in &proposed {
                if first.origin == SplitOrigin::Primary
                    && second.origin == SplitOrigin::Secondary
                    && first.twin == second.twin
                    && first.round == second.round
                    && first.digest != second.digest
                    && first_recipients
                        .iter()
                        .all(|node| !second_recipients.contains(node))
                {
                    rounds.insert((first.twin, first.round));
                }
            }
        }
        rounds.len()
    }

    /// The twin record of one run of `run`.
    fn recorded(run: impl FnOnce()) -> TwinRecord {
        byzantine::start_twin_record();
        run();
        byzantine::stop_twin_record()
    }

    #[test]
    fn both_twin_halves_propose_their_own_blocks_to_their_halves() {
        let standard = |payload: &[u8]| Some(payload.to_vec());
        let coding = |payload: &[u8]| {
            <CommitmentOf<SimplexCertificateMock> as DecodeExt<()>>::decode(Copying(payload))
                .ok()
                .map(|commitment| commitment.block_digest().to_vec())
        };
        let (mut standard_rounds, mut coding_rounds) = (0, 0);
        for bytes in fixed_inputs(16) {
            let record = recorded(|| {
                run_standard_twins_ring(decode_twins(&bytes));
            });
            standard_rounds += twin_rounds(&record, standard, true);
            let record = recorded(|| {
                run_coding_twins_ring::<SimplexCertificateMock>(decode_twins(&bytes));
            });
            coding_rounds += twin_rounds(&record, coding, true);
        }
        assert!(
            standard_rounds > 0,
            "standard twins: no round of two halves"
        );
        assert!(coding_rounds > 0, "coding twins: no round of two halves");
    }

    #[test]
    fn the_basic_second_instance_builds_no_block() {
        // The same workload with the basic target's own second instance: only
        // the first half builds, so no round of two halves can be found.
        for bytes in fixed_inputs(4) {
            let input = decode_twins(&bytes);
            let workload = twins_workload(input.bytes, input.base.marshal.standard());
            let record = recorded(|| {
                run_standard_twins_workload::<RingApp<StandardApp<SimplexCertificateMock>>, _>(
                    input.base,
                    None,
                    workload,
                    SecondInstance::Disrupter,
                );
            });
            assert!(
                record
                    .built
                    .iter()
                    .all(|built| built.origin == SplitOrigin::Primary),
                "{:?}",
                record.built
            );
            assert_eq!(
                twin_rounds(&record, |payload| Some(payload.to_vec()), false),
                0
            );
        }
    }

    type Mock = SimplexCertificateMock;
    type ChainBlock = super::super::twins::B<Mock>;

    /// A chain of honest blocks on the genesis block of a ring of `size` keys:
    /// the genesis block, then `len` children, each with the ring state after
    /// it.
    fn honest_chain(size: usize, len: u64) -> Vec<(ChainBlock, Ring)> {
        let leader = commonware_consensus_fuzz_core::simplex_certificate_mock::fixture_with::<
            false,
            true,
            true,
            _,
        >(
            &mut commonware_utils::test_rng(),
            b"marshal-ring-restart",
            1,
        )
        .participants
        .remove(0);
        let mut chain = vec![(
            super::super::twins::stack::genesis_block::<Mock>(leader.clone()),
            Ring::first(size),
        )];
        for height in 1..=len {
            let (parent, ring) = chain.last().expect("the chain has its genesis block");
            let operation = Operation::honest(ring, height as usize % size);
            let after = ring.apply(&operation);
            let context = Ctx::<Mock> {
                round: Round::new(
                    commonware_consensus::types::Epoch::zero(),
                    View::new(height),
                ),
                leader: leader.clone(),
                parent: (View::new(height - 1), parent.digest()),
            };
            let block = ChainBlock::build(
                context,
                parent.digest(),
                commonware_consensus::types::Height::new(height),
                encode_word(&operation, 0),
            );
            chain.push((block, after));
        }
        chain
    }

    /// A run with the ring of `chain`, and the ring node of honest node 1,
    /// which has applied the blocks of `chain` up to `delivered`, then
    /// restarted.
    fn restarted(
        chain: &[(ChainBlock, Ring)],
        delivered: usize,
    ) -> (Arc<RingRun>, RingNode<Ctx<Mock>>) {
        let (genesis, first) = &chain[0];
        let run = Arc::new(RingRun::new(*first, Vec::new(), None, None));
        let _: RingNode<Ctx<Mock>> =
            run.node(1, genesis.digest(), None, BlockContextRegistry::default());
        for (block, _) in &chain[1..=delivered] {
            run.deliver(1, block);
        }
        let node = run.node(1, genesis.digest(), None, BlockContextRegistry::default());
        (run, node)
    }

    /// A restarted honest node keeps its one ledger: a block it holds is held
    /// again and applies nothing, the next block applies on the ring state it
    /// held, and it knows the state of every block it holds.
    #[test]
    fn ring_run_node_reuses_ledger_across_restart() {
        let chain = honest_chain(7, 3);
        let (run, node) = restarted(&chain, 2);
        assert_eq!(run.ledgers.lock().len(), 1);
        let held = run.ledgers.lock()[0].ledger.held_states();
        run.deliver(1, &chain[2].0);
        assert_eq!(run.ledgers.lock()[0].ledger.held_states(), held);
        run.deliver(1, &chain[3].0);
        let ledgers = run.ledgers.lock();
        assert_eq!(ledgers[0].ledger.height(), 3);
        assert_eq!(ledgers[0].ledger.ring(), chain[3].1);
        drop(ledgers);
        let known = node.known.lock();
        for (block, ring) in &chain[..3] {
            assert!(
                matches!(known.get(&block.digest()), Some(Known::Valid(state)) if state == ring),
                "height {}",
                block.height().get()
            );
        }
        assert!(!known.contains_key(&chain[3].0.digest()));
    }

    /// Planted fault: after the restart, another block at a height the node
    /// held before the crash fails the redelivery rule.
    #[test]
    #[should_panic(expected = "workload: redelivery")]
    fn restarted_node_conflicting_redelivery_fails_redelivery_rule() {
        let chain = honest_chain(6, 1);
        let other = honest_chain(6, 2);
        let (run, _) = restarted(&chain, 1);
        let conflicting = ChainBlock::build(
            chain[1].0.context(),
            chain[1].0.parent(),
            chain[1].0.height(),
            other[2].0.word(),
        );
        assert_ne!(conflicting.digest(), chain[1].0.digest());
        run.deliver(1, &conflicting);
    }

    /// Planted fault: after the restart, a block whose operation is valid
    /// only on the genesis ring fails the comparison with the ring state the
    /// node held before the crash.
    #[test]
    #[should_panic(expected = "workload: comparison")]
    fn restarted_node_stale_operation_fails_comparison_rule() {
        let chain = honest_chain(5, 2);
        let (run, _) = restarted(&chain, 1);
        let stale = ChainBlock::build(
            chain[2].0.context(),
            chain[2].0.parent(),
            chain[2].0.height(),
            chain[1].0.word(),
        );
        run.deliver(1, &stale);
    }

    /// The fault wrappers decode the workload input's configuration and ring
    /// bytes as the unwrapped input does, its tape from after the 16-byte
    /// fault-plan slot, and the empty input has no fault plan.
    #[test]
    fn fault_wrapped_ring_inputs_decode_the_inner_input_around_the_slot() {
        let envelope = FramedRingCompoundDisrupter::decode(&[]).into_inner();
        assert_eq!(envelope.axes, Axes::default());
        assert!(envelope.clogs.is_empty() && envelope.slow.is_empty());
        assert_eq!(envelope.third(fault_envelope::CRASH_TAG), None);
        let clogged = FramedRingCloggedDisrupter::decode(&[]).into_inner();
        assert!(clogged.plan.is_empty());
        let clogged = FramedRingCloggedTwins::decode(&[]).into_inner();
        assert!(clogged.plan.is_empty());
        for bytes in std::iter::once(Vec::new()).chain(fixed_inputs(8)) {
            let tape = tape_from(&bytes, 6 + 16, MARSHAL_TAPE_PAD_TAG);
            let mut direct = decode(&bytes);
            direct.base.raw_bytes = tape.clone();
            let direct = format!("{direct:?}");
            let envelope = FramedRingCompoundDisrupter::decode(&bytes).into_inner();
            assert_eq!(format!("{:?}", envelope.inner), direct);
            let clogged = FramedRingCloggedDisrupter::decode(&bytes).into_inner();
            assert_eq!(format!("{:?}", clogged.inner), direct);
            let clogged = FramedRingCloggedTwins::decode(&bytes).into_inner();
            let mut twins = decode_twins(&bytes);
            twins.base.raw_bytes = tape;
            assert_eq!(format!("{:?}", clogged.inner), format!("{twins:?}"));
        }
    }

    /// The compound preparation of a workload input is the preparation of its
    /// basic input: the same axes, crash, network plans, budget, settings and
    /// channel cut from the same bytes, and the same basic input after it.
    #[test]
    fn compound_prepare_with_matches_marshal_prepare() {
        for bytes in std::iter::once(Vec::new()).chain(fixed_inputs(16)) {
            let ring = FramedRingCompoundDisrupter::decode(&bytes).into_inner();
            let plain = FramedCompoundDisrupter::decode(&bytes).into_inner();
            let (ring, ring_crash, ring_budget, ring_settings, ring_cut) =
                compound::prepare_with(ring, |input| &mut input.base);
            let (plain, plain_crash, plain_budget, plain_settings, plain_cut) =
                compound::prepare(plain);
            assert_eq!(
                (
                    ring.axes,
                    &ring.clogs,
                    &ring.slow,
                    ring_crash,
                    ring_budget,
                    ring_settings,
                    ring_cut
                ),
                (
                    plain.axes,
                    &plain.clogs,
                    &plain.slow,
                    plain_crash,
                    plain_budget,
                    plain_settings,
                    plain_cut
                ),
                "{bytes:?}"
            );
            assert_eq!(
                format!("{:?}", ring.inner.base),
                format!("{:?}", plain.inner)
            );
        }
    }

    /// The disrupter workload run of `input` with the marshal wrapper
    /// `marshal` names: its auditor state and end time.
    fn disrupter_ring(marshal: MarshalChoice, input: RingDisrupterInput) -> (String, Duration) {
        let (state, end, _) = match marshal {
            MarshalChoice::Deferred => {
                run_standard_disrupter_ring::<Mock, DeferredMarshal>(marshal, input)
            }
            MarshalChoice::Inline => {
                run_standard_disrupter_ring::<Mock, InlineMarshal>(marshal, input)
            }
        };
        (state, end)
    }

    /// The compound disrupter workload run of `bytes` with the marshal wrapper
    /// `marshal` names: its report, and the auditor state and end time of its
    /// run.
    fn disrupter_ring_compound(
        marshal: MarshalChoice,
        bytes: &[u8],
    ) -> (compound::Report, String, Duration) {
        let envelope = FramedRingCompoundDisrupter::decode(bytes).into_inner();
        let mut run = None;
        let report = ingress::checked(|| {
            compound::run_with(
                envelope,
                |input| &mut input.base,
                |input| run = Some(disrupter_ring(marshal, input)),
            )
        });
        let (state, end) = run.expect("the compound run ran its workload run");
        (report, state, end)
    }

    /// A compound disrupter workload run ends in the same report, auditor
    /// state, end time and counters when it runs again.
    #[test]
    fn disrupter_ring_compound_replays_the_same_run() {
        for marshal in [MarshalChoice::Deferred, MarshalChoice::Inline] {
            for bytes in fixed_inputs(2) {
                let _ = assert_replays(&format!("{marshal} compound"), || {
                    let (report, state, end) = disrupter_ring_compound(marshal, &bytes);
                    (format!("{state} {report:?}"), end)
                });
            }
        }
    }

    /// The empty input of each fault-composed workload target runs the
    /// fault-free baseline of its workload target unchanged.
    #[test]
    fn empty_inputs_run_the_fault_free_baseline() {
        for marshal in [MarshalChoice::Deferred, MarshalChoice::Inline] {
            let (report, state, end) = disrupter_ring_compound(marshal, &[]);
            assert_eq!(report.axes, Axes::default(), "{marshal}");
            assert_eq!(
                (state, end),
                disrupter_ring(marshal, decode(&[])),
                "{marshal}"
            );
        }
        let dissemination = |input: RingDisrupterInput| {
            let (state, end, _) = run_standard_block_dissemination_ring::<
                SimplexCertificateMockByzantineFirstLeader,
            >(input);
            (state, end)
        };
        let clogged = FramedRingCloggedDisrupter::decode(&[]).into_inner();
        assert_eq!(clogged.run(dissemination), dissemination(decode(&[])));
        let standard = |input: RingTwinsInput| {
            let (_, state, end) = run_standard_twins_ring(input);
            (state, end)
        };
        let clogged = FramedRingCloggedTwins::decode(&[]).into_inner();
        assert_eq!(clogged.run(standard), standard(decode_twins(&[])));
        let clogged = FramedRingCloggedTwins::decode(&[]).into_inner();
        assert_eq!(
            clogged.run(run_coding_twins_ring::<Mock>),
            run_coding_twins_ring::<Mock>(decode_twins(&[]))
        );
    }

    /// Each fault-composed workload target runs its empty input and a short
    /// input with a fault plan without a panic.
    #[test]
    fn fault_composed_ring_targets_smoke() {
        let short: Vec<u8> = fixed_inputs(3).last().expect("three inputs");
        for bytes in [Vec::new(), short] {
            let envelope = || FramedRingCompoundDisrupter::decode(&bytes).into_inner();
            let _ = fuzz_marshal_standard_disrupter_ring_compound::<Mock>(envelope());
            let _ = fuzz_marshal_standard_inline_disrupter_ring_compound::<Mock>(envelope());
            fuzz_marshal_standard_block_dissemination_ring_clog::<
                SimplexCertificateMockByzantineFirstLeader,
            >(FramedRingCloggedDisrupter::decode(&bytes).into_inner());
            fuzz_marshal_standard_twins_ring_clog(
                FramedRingCloggedTwins::decode(&bytes).into_inner(),
            );
            fuzz_marshal_coding_twins_ring_clog::<Mock>(
                FramedRingCloggedTwins::decode(&bytes).into_inner(),
            );
        }
    }

    /// Regression input: the Inline ring compound run of a safety-only input (a
    /// faulty application under single-view terms) under a temporary cut that
    /// leaves the broadcast open, which ends before any honest node decodes a
    /// broadcast block. RD-2 checks drops without an end-of-run sample. The
    /// congestion plan is forced off: the input's bytes draw temporary
    /// congestion, under which honest nodes decode blocks, so the run would no
    /// longer test the end-of-run sample.
    #[test]
    fn a_faulty_application_run_without_a_broadcast_passes_rd2() {
        let _congestion = super::super::congestion::seams::force(
            commonware_consensus_fuzz_core::congestion::CongestionPlan::OFF,
        );
        let envelope = FramedRingCompoundDisrupter::decode(&[0x7a, 0x00]).into_inner();
        assert_eq!(
            envelope.inner.base.application,
            super::super::app::ApplicationChoice::Faulty
        );
        assert_eq!(
            envelope.inner.base.term_length,
            commonware_consensus::types::TermLength::ONE
        );
        let _ = fuzz_marshal_standard_inline_disrupter_ring_compound::<SimplexCertificateMock>(
            envelope,
        );
    }

    /// Heterogeneous settings and a slow pair run on the Deferred and the
    /// Inline ring stacks (on Inline the slow verification holds back the
    /// node's notarize vote) through a crash, GST and the heal without a
    /// panic.
    #[test]
    fn heterogeneous_settings_run_on_both_ring_stacks() {
        use super::super::{
            Crash, Crashed,
            app::ApplicationChoice,
            hetero::{Settings, VerifyDelayPlan},
        };
        use commonware_consensus::types::{TermLength, ViewDelta};
        use commonware_consensus_fuzz_core::{
            clog::CLOG_STEP,
            hetero::{FORWARDING, HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, RETENTION, TIMERS},
            utils::Partition,
        };
        use commonware_utils::NZU32;
        use std::time::Duration;

        let decoded = decode(&fixed_inputs(3).last().expect("three inputs"));
        let input = RingDisrupterInput {
            bytes: decoded.bytes,
            base: MarshalDisrupterInput {
                required_containers: 3,
                term_length: TermLength::new(NZU32!(2)),
                optimistic_views: ViewDelta::zero(),
                handoff: Handoff::Wait,
                application: ApplicationChoice::AlwaysAccept,
                degraded_network: false,
                partition: Partition::Connected,
                ..decoded.base
            },
        };
        let settings = Settings {
            hetero: HeteroPlan::new(
                HeteroMode::LivenessSafe,
                LOOKAHEAD | TIMERS | RETENTION | FORWARDING,
                Pattern::AllDistinct,
                1,
            ),
            verify_delay: VerifyDelayPlan::slow(&[1, 2], 150, 3),
        };
        let crashed = || Crashed {
            inner: input.clone(),
            crash: Some(Crash {
                node: 0,
                cut: 0,
                start: CLOG_STEP * 5,
                isolate: Duration::from_millis(500),
                down: Duration::from_secs(1),
                ack_delay: Duration::ZERO,
            }),
        };
        settings.run(|| {
            crashed().run(|input| {
                run_standard_disrupter_ring::<Mock, DeferredMarshal>(MarshalChoice::Deferred, input)
            })
        });
        settings.run(|| {
            crashed().run(|input| {
                run_standard_disrupter_ring::<Mock, InlineMarshal>(MarshalChoice::Inline, input)
            })
        });
    }

    /// Heterogeneous settings with a slow pair and a temporary channel cut of
    /// node 1's broadcast and backfill compose on the Deferred and the Inline
    /// ring compound targets, RD-2 checked as in the targets: each run carries
    /// both plans.
    #[test]
    fn heterogeneous_settings_and_a_channel_cut_run_on_both_ring_stacks() {
        use super::super::{
            app::ApplicationChoice,
            channel_cut,
            hetero::{self, Settings, VerifyDelayPlan},
        };
        use commonware_consensus::types::{TermLength, ViewDelta};
        use commonware_consensus_fuzz_core::{
            channel_cut::{ChannelCutMode, ChannelCutPlan, ChannelMask, Direction, Scope},
            fault_envelope::Plans,
            hetero::{FORWARDING, HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, RETENTION, TIMERS},
            utils::Partition,
        };
        use commonware_utils::NZU32;

        let decoded = decode(&fixed_inputs(3).last().expect("three inputs"));
        let input = RingDisrupterInput {
            bytes: decoded.bytes,
            base: MarshalDisrupterInput {
                required_containers: 3,
                term_length: TermLength::new(NZU32!(2)),
                optimistic_views: ViewDelta::zero(),
                handoff: Handoff::Wait,
                application: ApplicationChoice::AlwaysAccept,
                degraded_network: false,
                partition: Partition::Connected,
                ..decoded.base
            },
        };
        let settings = Settings {
            hetero: HeteroPlan::new(
                HeteroMode::LivenessSafe,
                LOOKAHEAD | TIMERS | RETENTION | FORWARDING,
                Pattern::AllDistinct,
                1,
            ),
            verify_delay: VerifyDelayPlan::slow(&[1, 2], 150, 3),
        };
        let plan = ChannelCutPlan::from_marshal_parts(
            ChannelCutMode::Temporary,
            ChannelMask::select_marshal(31),
            Direction::Inbound,
            Scope::SingleHonest,
            0,
        );
        let _settings = hetero::seams::force(settings);
        let _forced = channel_cut::seams::force(plan);
        for marshal in [MarshalChoice::Deferred, MarshalChoice::Inline] {
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&[], 0));
            let report = match marshal {
                MarshalChoice::Deferred => {
                    run_standard_disrupter_ring_compound::<Mock, DeferredMarshal>(marshal, envelope)
                }
                MarshalChoice::Inline => {
                    run_standard_disrupter_ring_compound::<Mock, InlineMarshal>(marshal, envelope)
                }
            };
            assert_eq!(report.channel_cut, plan, "{marshal:?}: {report}");
            assert_eq!(
                (report.hetero, report.verify_delay),
                (settings.hetero, settings.verify_delay),
                "{marshal:?}: {report}"
            );
        }
    }

    /// Diagnostic: replays `RING_DIAG_INPUTS` pseudo-random inputs of the two
    /// Twins workload targets and prints what they reached.
    #[test]
    #[ignore]
    fn diag_twins_sweep() {
        for coding in [false, true] {
            let (mut runs, mut split, mut forged, mut refused, mut floor) = (0, 0, 0, 0, 0);
            let (mut split_runs, mut double_rounds) = (0, 0);
            let mut kinds = BTreeMap::new();
            for bytes in diag_inputs() {
                let input = RingTwinsInput::decode(&bytes);
                reach::reset();
                byzantine::reset();
                let (size, stream) = RingStream::open(input.bytes.clone());
                let marshal = if coding {
                    None
                } else {
                    input.base.marshal.standard()
                };
                let run = Arc::new(RingRun::new(
                    Ring::first(size),
                    input.bytes.clone(),
                    marshal,
                    Some(stream),
                ));
                let workload = RingTwinsWorkload { run: run.clone() };
                if coding {
                    let mut base = input.base;
                    base.marshal = MarshalMode::Coding;
                    run_coding_twins_workload::<SimplexCertificateMock, _>(
                        base,
                        None,
                        workload,
                        SecondInstance::Engine,
                    );
                } else {
                    run_standard_twins_workload::<RingApp<StandardApp<SimplexCertificateMock>>, _>(
                        input.base,
                        None,
                        workload,
                        SecondInstance::Engine,
                    );
                }
                runs += 1;
                split += byzantine::count(RING_SPLIT_VALIDITY);
                split_runs += usize::from(byzantine::count(RING_SPLIT_VALIDITY) > 0);
                let mut rounds = BTreeMap::new();
                for entry in run.built.lock().iter() {
                    *rounds.entry(entry.round).or_insert(0) += 1;
                }
                double_rounds += rounds.values().filter(|count| **count >= 2).count();
                forged += byzantine::count(RING_FORGED_INVALID);
                refused +=
                    reach::count(WORKLOAD_REFUSED) + reach::count(WORKLOAD_REFUSED_AT_CERTIFY);
                floor += reach::count(WORKLOAD_FLOOR_APPLIED);
                for entry in run.built.lock().iter() {
                    *kinds
                        .entry(format!("{}/{}", entry.kind, entry.valid))
                        .or_insert(0) += 1;
                }
            }
            println!(
                "coding={coding}: runs={runs} split_rounds={split} split_runs={split_runs} \
                 rounds_with_two_byzantine_blocks={double_rounds} forged_invalid={forged} \
                 refused={refused} floor_applied={floor} kinds={kinds:?}"
            );
        }
    }

    /// Diagnostic: replays `RING_DIAG_INPUTS` pseudo-random inputs of the two
    /// disrupter workload targets and prints how many operations they applied.
    #[test]
    #[ignore]
    fn diag_disrupter_sweep() {
        for marshal in [MarshalChoice::Deferred, MarshalChoice::Inline] {
            let mut applied = 0;
            let mut refused = 0;
            let mut runs = 0;
            for bytes in diag_inputs() {
                reach::reset();
                let input = decode(&bytes);
                match marshal {
                    MarshalChoice::Deferred => run_standard_disrupter_ring::<
                        SimplexCertificateMock,
                        DeferredMarshal,
                    >(marshal, input),
                    MarshalChoice::Inline => run_standard_disrupter_ring::<
                        SimplexCertificateMock,
                        InlineMarshal,
                    >(marshal, input),
                };
                runs += 1;
                applied += reach::count(WORKLOAD_APPLIED);
                refused +=
                    reach::count(WORKLOAD_REFUSED) + reach::count(WORKLOAD_REFUSED_AT_CERTIFY);
            }
            println!("{marshal}: runs={runs} applied={applied} refused={refused}");
        }
    }

    /// Diagnostic: replays `RING_DIAG_INPUTS` pseudo-random inputs of the
    /// block-dissemination workload target and prints what they reached.
    #[test]
    #[ignore]
    fn diag_dissemination_sweep() {
        let mut faults = BTreeMap::new();
        let mut split = 0;
        let mut refused = 0;
        for bytes in diag_inputs() {
            let input = decode(&bytes);
            let (_, fault) = dissemination_input(input.base.clone());
            *faults.entry(format!("{fault:?}")).or_insert(0) += 1;
            reach::reset();
            byzantine::reset();
            run_standard_block_dissemination_ring::<SimplexCertificateMockByzantineFirstLeader>(
                input,
            );
            split += usize::from(byzantine::count(RING_SPLIT_VALIDITY) > 0);
            refused += usize::from(reach::count(WORKLOAD_REFUSED_AT_CERTIFY) > 0);
        }
        println!("faults={faults:?} split={split} refused_at_certify={refused}");
    }
}
