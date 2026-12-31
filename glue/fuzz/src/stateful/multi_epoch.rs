//! The multi-epoch driver: the restart cluster of four correct identities over
//! the `any` backend, with short epochs, crossing one to three epoch
//! boundaries under paced restarts, clogs, slow links and periodic pruning.
//!
//! Every node runs the standard marshal over a scheme for each epoch
//! `0..=MAX_EPOCHS`, all over the same four identities and one signing ledger,
//! each under its own namespace ([`epoch_namespace`]), so a certificate of one
//! epoch never verifies under the scheme of another. The round-robin elector
//! shifts the leader order by one participant per epoch. Each node's engine
//! runs an epoch orchestrator ([`orchestrate`]) in place of one Simplex engine:
//! - the vote, certificate and resolver channels are split by a [`Muxer`] into
//!   one subchannel per epoch. A vote or certificate that arrives on the
//!   subchannel of a later epoch (up to `MAX_EPOCHS`) hints marshal at the last
//!   height of the current epoch, naming its sender;
//! - on every start the orchestrator enters the epoch of the height after
//!   marshal's processed one. The engine of an epoch above zero starts from the
//!   block at the last height of the epoch before, read from marshal, or from
//!   the boundary payload the node recorded when it crossed, which survives its
//!   restarts;
//! - marshal's delivery of the last height of the current epoch is held
//!   unacknowledged ([`Boundary`]) while the orchestrator checks the
//!   finalizations marshal serves for the epoch's heights (I19), records the
//!   boundary payload, stops the epoch's engine and starts the next epoch's,
//!   each with its own journal partition; then it acknowledges the boundary.
//!   Until then marshal's processed height stays below the boundary, so
//!   neither pruning nor a restart passes it before the node entered the next
//!   epoch.
//!
//! The run requires every node to apply the [`target_height`] of the input,
//! the `post_boundary_blocks`-th height of epoch `boundaries`. Post-GST
//! liveness (I16) is checked as on the restart targets
//! ([`liveness::classify_prune_mode`]): clogs and slow links that heal at GST
//! are healed there ([`net_faults::heal_at_gst`]), persistent ones keep the
//! run safety-only, and under pruning the never-crashed nodes are watched when
//! no clog or slow link is armed and at most one identity restarted, while a
//! pruned run with any armed stays safety-only. Epoch [`MAX_EPOCHS`] is open
//! past every height a run applies ([`FuzzEpocher::TailOpen`]), so the
//! cluster never stops at its end. Every watched node must then apply at
//! least that target and one height past the highest any node applied before
//! GST, within the window of
//! [`liveness::multi_epoch_post_gst_window`] for the height it must reach
//! ([`post_gst_window`]). Such a run whose post-GST wait completed also
//! requires every node but one waited for and not watched to have entered
//! every epoch up to `boundaries` (I18). A safety-only run waits for every
//! restarted node to apply one height past its baseline at GST, at most
//! [`liveness::SAFETY_TAIL_WINDOW`].
//!
//! A run with restarts draws a storage fault plan from its tape, as the
//! database-adapter restart target does ([`StorageFaults`]): its victim takes
//! over one restart event, and its faults hit every partition of the victim
//! ([`stack::epoch_partitions`]), the voter journal of each epoch's engine
//! among them. The orchestrator ends with its epoch's engine, and the node
//! with its orchestrator or any of its other actors (`stack::spawn_engine`),
//! so a stop on a storage failure ends the node. A victim on a flipped blob, left down, or
//! with a failure that had not reached its code at GST is held to neither
//! I16 nor I18.

use super::{
    MAX_TERM_LENGTH, NUM_IDENTITIES, PublicKey, Scheme,
    app::Block,
    backend::Any,
    framing::{ConfigExtension, FramedInner, FramedInput, framed_arbitrary},
    input::{PruneControls, PruneExt},
    invariants::{self, EngineObservations},
    knobs::{ClusterSettings, EngineKnobs, WindowScale},
    liveness::{self, HealMode, HealNetwork, Phase, TargetPolicy, WaitResult},
    marshal::{FuzzEpocher, Marshal, Standard},
    net_faults::{self, NetFaults, NetFaultsReport},
    reach,
    run_digest::RecordedRunner as _,
    runner::{self, CorrectEngine, NodeConfig, Reportable, RestartEvent, RunReport},
    stack::{self, PipelineConfig, SimplexConfig, start_simplex},
    storage_io::{self, StorageFaults, StorageIoPlan},
    trace_oracle, yielding_sync,
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    Epochable as _, Heightable as _, Reporter,
    simplex::marshal::{
        Update,
        core::{Mailbox as MarshalMailbox, Variant},
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, TermLength, View},
};
use commonware_consensus_fuzz_core::{clog::ClogPlan, ingress::Sample, slow::SlowPlan};
use commonware_cryptography::certificate::{Scoped, mocks::Shared};
use commonware_macros::select;
use commonware_p2p::{
    Manager as _, Message, Receiver as ReceiverTrait, Sender as SenderTrait,
    simulated::Oracle,
    utils::mux::{Builder as _, Muxer},
};
use commonware_parallel::Sequential;
#[cfg(test)]
use commonware_runtime::Runner as _;
use commonware_runtime::{
    Clock as _, Metrics as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    telemetry::traces::collector::TraceStorage,
};
use commonware_utils::{
    FuzzRng, NZU32, NZU64, Participant, TryCollect as _,
    acknowledgement::{Acknowledgement as _, Exact},
    channel::mpsc,
    ordered::Set,
    sync::Mutex,
    test_rng,
    vec::NonEmptyVec,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

/// The highest epoch a node holds a scheme for. A target height lies in epoch
/// 3 at most; epoch 4 is the headroom a cluster enters past it, open to more
/// heights than any run applies ([`FuzzEpocher::TailOpen`]).
pub const MAX_EPOCHS: u64 = 4;
/// The fewest heights per epoch.
pub const MIN_EPOCH_LENGTH: u8 = 2;
/// The most heights per epoch.
pub const MAX_EPOCH_LENGTH: u8 = 4;
/// The most epoch boundaries a run must cross.
pub const MAX_BOUNDARIES: u8 = 3;
/// The largest restart schedule a run may draw.
pub const MAX_RESTARTS: u8 = 3;
/// The start of every epoch's namespace; the epoch's number follows it.
const NAMESPACE_PREFIX: &str = "_COMMONWARE_GLUE_FUZZ_MULTI_EPOCH_E";
/// Label this driver reports under.
const TARGET: &str = "glue-stateful-multi-epoch";
/// How often a run reads the epochs every node entered while it waits for
/// them.
const ENTRY_POLL: Duration = Duration::from_millis(10);
/// How long a run whose post-GST wait completed waits for every orchestrator
/// to start the engine of the target's epoch: a node can apply heights past a
/// boundary before its orchestrator releases it.
const ENTRY_WINDOW: Duration = Duration::from_secs(5);

/// The namespace of `epoch`'s schemes.
pub fn epoch_namespace(epoch: Epoch) -> Vec<u8> {
    format!("{NAMESPACE_PREFIX}{}", epoch.get()).into_bytes()
}

/// The `post_boundary_blocks`-th height of epoch `boundaries` with epochs of
/// `epoch_length` heights: epoch `e` spans heights `e * epoch_length` to
/// `(e + 1) * epoch_length - 1`, height 0 being genesis.
pub const fn target_height(epoch_length: u8, boundaries: u8, post_boundary_blocks: u8) -> u64 {
    (boundaries as u64 * epoch_length as u64 + post_boundary_blocks as u64).saturating_sub(1)
}

/// One run of the multi-epoch target.
#[derive(Clone)]
pub struct StatefulMultiEpochFuzzInput {
    /// Heights per epoch: `MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH`.
    pub epoch_length: u8,
    /// Epoch boundaries to cross: `1..=MAX_BOUNDARIES`.
    pub boundaries: u8,
    /// Heights to apply in the last epoch: `1..=epoch_length`.
    pub post_boundary_blocks: u8,
    /// Leader term length.
    pub term_length: TermLength,
    /// Scheduled crash/restart events over the correct identities:
    /// `0..=MAX_RESTARTS`.
    pub restarts: u8,
    /// Periodic marshal and QMDB pruning, or none.
    pub prune: Option<PruneControls>,
    /// Whether the run keeps the clogs and slow links its bytes draw; a run
    /// without them checks I16 when it does not prune.
    pub network_faults: bool,
    /// Byte tape seeding the deterministic runtime, the restart schedule and
    /// the pipeline configuration.
    pub raw_bytes: Vec<u8>,
}

/// The run shape of a multi-epoch input (2 bytes).
///
/// Byte 0: `restarts` (bits 0..=1), `term_length - 1` (bits 2..=3),
/// `network_faults` (bit 4) and `post_boundary_blocks - 1`, bits 5..=7 modulo
/// `epoch_length`. Byte 1, modulo 9: `epoch_length - MIN_EPOCH_LENGTH` is its
/// remainder by 3 and `boundaries - 1` its quotient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MultiEpochExt {
    pub(crate) epoch_length: u8,
    pub(crate) boundaries: u8,
    pub(crate) post_boundary_blocks: u8,
    pub(crate) term_length: TermLength,
    pub(crate) restarts: u8,
    pub(crate) network_faults: bool,
}

/// The epoch lengths a run may draw.
const EPOCH_LENGTHS: u8 = MAX_EPOCH_LENGTH - MIN_EPOCH_LENGTH + 1;

// The bit widths of `MultiEpochExt` hold exactly these ranges.
const _: () = {
    assert!(MAX_RESTARTS == 3);
    assert!(MAX_TERM_LENGTH == 4);
    assert!(MAX_EPOCH_LENGTH <= 8);
    assert!(EPOCH_LENGTHS * MAX_BOUNDARIES == 9);
};

impl ConfigExtension for MultiEpochExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = 0x37;

    fn mild_default() -> Self {
        Self::decode(&[0; Self::LEN])
    }

    fn decode(bytes: &[u8]) -> Self {
        let (b0, b1) = (bytes[0], bytes[1]);
        let shape = b1 % (EPOCH_LENGTHS * MAX_BOUNDARIES);
        let epoch_length = MIN_EPOCH_LENGTH + shape % EPOCH_LENGTHS;
        Self {
            epoch_length,
            boundaries: 1 + shape / EPOCH_LENGTHS,
            post_boundary_blocks: 1 + (b0 >> 5) % epoch_length,
            term_length: TermLength::new(NZU32!(u32::from((b0 >> 2) & 0x03) + 1)),
            restarts: b0 & 0x03,
            network_faults: b0 & 0x10 != 0,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        let term = (self.term_length.get().saturating_sub(1) as u8) & 0x03;
        out[0] = (self.restarts & 0x03)
            | (term << 2)
            | (u8::from(self.network_faults) << 4)
            | ((self.post_boundary_blocks.saturating_sub(1) & 0x07) << 5);
        out[1] = self.epoch_length.saturating_sub(MIN_EPOCH_LENGTH)
            + EPOCH_LENGTHS * self.boundaries.saturating_sub(1);
    }
}

/// The extensions of the multi-epoch input (4 bytes).
pub(crate) type MultiEpochLayout = (MultiEpochExt, PruneExt<true>);

impl StatefulMultiEpochFuzzInput {
    /// The height every node must apply.
    pub const fn target_height(&self) -> u64 {
        target_height(
            self.epoch_length,
            self.boundaries,
            self.post_boundary_blocks,
        )
    }

    /// The most heights a post-GST window budgets for,
    /// `(MAX_EPOCHS + 1) * epoch_length - 1`: as if epoch `MAX_EPOCHS` were as
    /// long as the epochs before it. A watched node must apply at most one
    /// height above it that the cluster has not finalized; it catches up on
    /// the others through marshal's backfill.
    pub const fn window_height(&self) -> u64 {
        let epoch_length = if self.epoch_length == 0 {
            1
        } else {
            self.epoch_length as u64
        };
        (MAX_EPOCHS + 1) * epoch_length - 1
    }

    /// The epocher of the run: epochs of `epoch_length` heights below
    /// `MAX_EPOCHS`, and epoch `MAX_EPOCHS` open past every height a run
    /// applies.
    pub(super) fn epocher(&self) -> FuzzEpocher {
        FuzzEpocher::TailOpen {
            fixed: FixedEpocher::new(NZU64!(u64::from(self.epoch_length.max(1)))),
            last: Epoch::new(MAX_EPOCHS),
        }
    }

    /// Deterministic per-run pipeline configuration seeded from this input's
    /// decoded controls and byte tape.
    pub(super) fn pipeline(&self) -> PipelineConfig {
        let (prune, maintenance, marshal, qmdb) = self.prune.map_or((0, 0, 0, 0), |prune| {
            (
                1,
                prune.maintenance_interval,
                prune.retained_marshal_blocks,
                prune.retained_qmdb_blocks,
            )
        });
        let knobs = [
            self.epoch_length,
            self.boundaries,
            self.post_boundary_blocks,
            self.term_length.get() as u8,
            self.restarts,
            prune,
            maintenance,
            marshal,
            qmdb,
        ];
        PipelineConfig::draw(&knobs, &self.raw_bytes, self.term_length)
    }
}

impl fmt::Debug for StatefulMultiEpochFuzzInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatefulMultiEpochFuzzInput")
            .field("epoch_length", &self.epoch_length)
            .field("boundaries", &self.boundaries)
            .field("post_boundary_blocks", &self.post_boundary_blocks)
            .field("term_length", &self.term_length)
            .field("restarts", &self.restarts)
            .field("prune", &self.prune)
            .field("network_faults", &self.network_faults)
            .field("raw_bytes_len", &self.raw_bytes.len())
            .finish()
    }
}

impl StatefulMultiEpochFuzzInput {
    /// Decodes `raw` (`MultiEpochLayout`). The target decodes its input
    /// through [`NetFaults::decode`], whose plan slot follows these
    /// extensions.
    pub fn decode(raw: &[u8]) -> Self {
        Self::from_framed(FramedInput::decode(raw))
    }

    /// The bytes that decode to this input when its tape has
    /// `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode(&self) -> Vec<u8> {
        self.clone().into_framed().encode()
    }
}

impl FramedInner for StatefulMultiEpochFuzzInput {
    type Config = MultiEpochLayout;

    fn from_framed(framed: FramedInput<Self::Config>) -> Self {
        let FramedInput {
            extensions: (shape, prune),
            tape,
        } = framed;
        Self {
            epoch_length: shape.epoch_length,
            boundaries: shape.boundaries,
            post_boundary_blocks: shape.post_boundary_blocks,
            term_length: shape.term_length,
            restarts: shape.restarts,
            prune: prune.prune,
            network_faults: shape.network_faults,
            raw_bytes: tape,
        }
    }

    fn into_framed(self) -> FramedInput<Self::Config> {
        FramedInput {
            extensions: (
                MultiEpochExt {
                    epoch_length: self.epoch_length,
                    boundaries: self.boundaries,
                    post_boundary_blocks: self.post_boundary_blocks,
                    term_length: self.term_length,
                    restarts: self.restarts,
                    network_faults: self.network_faults,
                },
                PruneExt { prune: self.prune },
            ),
            tape: self.raw_bytes,
        }
    }
}

framed_arbitrary!(StatefulMultiEpochFuzzInput);

/// The input of `stateful_cert_mock_multi_epoch`: the multi-epoch input with
/// the clogs and slow links of its run.
pub type StatefulMultiEpochClogFuzzInput = NetFaults<StatefulMultiEpochFuzzInput>;

/// One node's epochs: its scheme of every epoch, the epocher, and what
/// survives its restarts (the boundary payloads it recorded, the epochs it
/// entered, the engines it started from a recorded boundary payload, and the
/// finalizations it checked under I19).
#[derive(Clone)]
pub(super) struct Epochs {
    epocher: FuzzEpocher,
    schemes: Arc<[Arc<Scheme>]>,
    participants: Set<PublicKey>,
    anchors: Arc<Mutex<BTreeMap<Epoch, Bytes>>>,
    entered: Arc<Mutex<BTreeSet<Epoch>>>,
    anchor_floors: Arc<AtomicUsize>,
    certificates: Arc<AtomicUsize>,
}

impl Epochs {
    fn new(epocher: FuzzEpocher, schemes: Vec<Scheme>, participants: Set<PublicKey>) -> Self {
        Self {
            epocher,
            schemes: schemes.into_iter().map(Arc::new).collect(),
            participants,
            anchors: Arc::default(),
            entered: Arc::default(),
            anchor_floors: Arc::default(),
            certificates: Arc::default(),
        }
    }

    /// The scheme of epoch `e` at index `e`.
    pub(super) fn schemes(&self) -> Arc<[Arc<Scheme>]> {
        self.schemes.clone()
    }

    /// The epocher of the run.
    pub(super) fn epocher(&self) -> FuzzEpocher {
        self.epocher.clone()
    }

    fn scheme(&self, epoch: Epoch) -> Option<Arc<Scheme>> {
        self.schemes
            .get(usize::try_from(epoch.get()).ok()?)
            .cloned()
    }

    fn last(&self, epoch: Epoch) -> Height {
        self.epocher
            .last(epoch)
            .expect("the epocher covers every epoch")
    }

    fn enter(&self, epoch: Epoch) {
        #[cfg(test)]
        if seams::forgotten() == Some(epoch) {
            return;
        }
        self.entered.lock().insert(epoch);
    }

    /// Every epoch this node entered.
    fn entered(&self) -> BTreeSet<Epoch> {
        self.entered.lock().clone()
    }
}

/// What [`Boundary`] hands the orchestrator: the epoch whose last height
/// marshal delivered, and that delivery's acknowledgement.
pub(super) type Delivery = (Epoch, Exact);

/// The marshal reporter that holds a node's boundaries: it acknowledges every
/// delivered block at once except the last height of an epoch below
/// [`MAX_EPOCHS`], whose acknowledgement it hands to the orchestrator.
pub(super) struct Boundary<M> {
    epocher: FuzzEpocher,
    sender: mpsc::UnboundedSender<Delivery>,
    _marshal: PhantomData<fn() -> M>,
}

impl<M> Boundary<M> {
    /// A reporter over the epochs of `epochs`, and the orchestrator's end of
    /// its deliveries.
    pub(super) fn channel(epochs: &Epochs) -> (Self, mpsc::UnboundedReceiver<Delivery>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (
            Self {
                epocher: epochs.epocher(),
                sender,
                _marshal: PhantomData,
            },
            receiver,
        )
    }
}

impl<M> Clone for Boundary<M> {
    fn clone(&self) -> Self {
        Self {
            epocher: self.epocher.clone(),
            sender: self.sender.clone(),
            _marshal: PhantomData,
        }
    }
}

impl<M: Marshal> Reporter for Boundary<M> {
    type Activity = Update<Block<M>>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = update {
            let info = self
                .epocher
                .containing(block.height())
                .expect("the epocher covers every height");
            if block.height() != info.last() || info.epoch().get() >= MAX_EPOCHS {
                ack.acknowledge();
            } else if self.sender.send((info.epoch(), ack)).is_err() {
                return Feedback::Closed;
            }
        }
        Feedback::Ok
    }
}

/// What the orchestrator drives: the elector, the automaton every epoch's
/// engine shares, the node's marshal and the boundaries it delivers, the
/// genesis payload, the node's journal prefix and page cache, and its knobs.
pub(super) struct Consensus<M: Marshal, EC> {
    pub(super) elector: EC,
    pub(super) automaton: M::Automaton,
    pub(super) marshal: MarshalMailbox<Scheme, M::Variant>,
    pub(super) boundaries: mpsc::UnboundedReceiver<Delivery>,
    pub(super) genesis: M::Payload,
    pub(super) partition_prefix: String,
    pub(super) page_cache: CacheRef,
    /// The node's knobs, which every epoch's engine runs with.
    pub(super) knobs: EngineKnobs,
}

/// The epoch orchestrator of one start of a node (see the module
/// documentation). It runs until the node is crashed, marshal stops, or the
/// engine of its current epoch ends, so a stop of that engine on a storage
/// failure ends the node.
pub(super) async fn orchestrate<M, EC, VS, CS, RS>(
    context: deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    identity: PublicKey,
    epochs: Epochs,
    consensus: Consensus<M, EC>,
    channels: (
        (VS, impl ReceiverTrait<Name = PublicKey>),
        (CS, impl ReceiverTrait<Name = PublicKey>),
        (RS, impl ReceiverTrait<Name = PublicKey>),
    ),
) where
    M: Marshal,
    EC: super::stack::ElectorConfig,
    VS: SenderTrait<Name = PublicKey>,
    CS: SenderTrait<Name = PublicKey>,
    RS: SenderTrait<Name = PublicKey>,
{
    let (vote, certificate, resolver) = channels;
    let (mux, mut votes, mut vote_backup) =
        Muxer::builder(context.child("vote_mux"), vote.0, vote.1)
            .with_backup()
            .build();
    mux.start();
    let (mux, mut certificates, mut certificate_backup) = Muxer::builder(
        context.child("certificate_mux"),
        certificate.0,
        certificate.1,
    )
    .with_backup()
    .build();
    mux.start();
    let (mux, mut resolvers) = Muxer::new(context.child("resolver_mux"), resolver.0, resolver.1);
    mux.start();

    let marshal = consensus.marshal.clone();
    let mut boundaries = consensus.boundaries;
    let next = marshal
        .get_processed()
        .await
        .map_or(Height::zero(), |processed| processed.height().next());
    let mut epoch = epochs
        .epocher
        .containing(next)
        .expect("the epocher covers every height")
        .epoch();
    let mut held: Option<Exact> = None;
    loop {
        let floor = floor::<M>(&marshal, &epochs, epoch, consensus.genesis).await;
        let _ = oracle
            .manager()
            .track(epoch.get(), epochs.participants.clone());
        let subchannel = epoch.get();
        let vote = votes.register(subchannel).await.expect("vote muxer runs");
        let certificate = certificates
            .register(subchannel)
            .await
            .expect("certificate muxer runs");
        let resolver = resolvers
            .register(subchannel)
            .await
            .expect("resolver muxer runs");
        let scheme = epochs
            .scheme(epoch)
            .expect("a node holds a scheme for every epoch");
        let mut engine = start_simplex::<M, EC>(
            storage_io::wrap(
                context.child("engine").with_attribute("epoch", epoch),
                &consensus.partition_prefix,
            ),
            &oracle,
            identity.clone(),
            SimplexConfig {
                scheme: Scheme::clone(&scheme),
                elector: consensus.elector.clone(),
                automaton: consensus.automaton.clone(),
                partition: format!("{}-simplex-e{}", consensus.partition_prefix, epoch.get()),
                epoch,
                floor,
                page_cache: consensus.page_cache.clone(),
                knobs: consensus.knobs,
            },
            vote,
            certificate,
            resolver,
        );
        epochs.enter(epoch);
        // The boundary of the epoch before stays unprocessed until this
        // epoch's engine runs.
        if let Some(ack) = held.take() {
            ack.acknowledge();
        }

        // The last epoch with a scheme has no successor: [`Boundary`]
        // acknowledges its heights itself, and its engine runs on.
        let ack = loop {
            select! {
                delivery = boundaries.recv() => {
                    let Some((closed, ack)) = delivery else {
                        // Marshal stopped: the node is being crashed.
                        return;
                    };
                    assert_eq!(
                        closed, epoch,
                        "marshal delivers the boundary of the epoch the node is in",
                    );
                    break ack;
                },
                message = vote_backup.recv() => hint(&marshal, &epochs, epoch, message),
                message = certificate_backup.recv() => hint(&marshal, &epochs, epoch, message),
                // The epoch's engine ended: the node stops with it.
                _ = &mut engine => return,
            }
        };
        // The epoch's engine runs until the handoff aborts it: a stop of it
        // before then stops the node too.
        let block = select! {
            _ = &mut engine => return,
            block = async {
                #[cfg(test)]
                if let Some(stall) = seams::take_handoff_stall() {
                    context.sleep(stall).await;
                }
                check_epoch_certificates::<M>(&marshal, &epochs, epoch, &identity).await;
                marshal.try_get_block(epochs.last(epoch)).await
            } => block,
        };
        // A dropped reply means marshal stopped, on a crash of the node or a
        // storage failure: the node stops with it.
        let Ok(block) = block else {
            return;
        };
        let block =
            block.expect("marshal keeps a delivered boundary block until the node acknowledges it");
        let next = epoch.next();
        epochs
            .anchors
            .lock()
            .insert(next, M::Variant::commitment(&block).encode());
        engine.abort();
        let _ = engine.await;
        held = Some(ack);
        epoch = next;
    }
}

/// The payload `epoch`'s engine starts from: `genesis` for epoch 0; otherwise
/// the block at the last height of the epoch before, as marshal serves it, or
/// the boundary payload the node recorded when it crossed.
async fn floor<M: Marshal>(
    marshal: &MarshalMailbox<Scheme, M::Variant>,
    epochs: &Epochs,
    epoch: Epoch,
    genesis: M::Payload,
) -> M::Payload {
    let Some(previous) = epoch.previous() else {
        return genesis;
    };
    #[cfg(test)]
    let from_marshal = !seams::anchors_only();
    #[cfg(not(test))]
    let from_marshal = true;
    if from_marshal && let Some(block) = marshal.get_block(epochs.last(previous)).await {
        let payload = M::Variant::commitment(&block);
        epochs
            .anchors
            .lock()
            .entry(epoch)
            .or_insert_with(|| payload.encode());
        return payload;
    }
    epochs.anchor_floors.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    if seams::anchors_lost() {
        epochs.anchors.lock().clear();
    }
    let anchor = epochs
        .anchors
        .lock()
        .get(&epoch)
        .cloned()
        .expect("a node records the boundary payload before it enters the next epoch");
    M::Payload::decode(anchor).expect("a recorded boundary payload decodes")
}

/// Hints marshal at the last height of `epoch` when a backup message came on
/// the subchannel of a later epoch that has a scheme.
fn hint<V: Variant>(
    marshal: &MarshalMailbox<Scheme, V>,
    epochs: &Epochs,
    epoch: Epoch,
    message: Option<(u64, Message<PublicKey>)>,
) {
    let Some((subchannel, (from, _))) = message else {
        return;
    };
    if subchannel > epoch.get() && subchannel <= MAX_EPOCHS {
        marshal.hint_finalized(epochs.last(epoch), NonEmptyVec::new(from));
    }
}

/// I19: every finalization `marshal` of `identity` serves for a height of
/// `epoch` is of that epoch, verifies under the epoch's scheme and under no
/// adjacent epoch's. A height whose finalization marshal no longer serves
/// (pruned, or finalized only by a descendant) is skipped.
async fn check_epoch_certificates<M: Marshal>(
    marshal: &MarshalMailbox<Scheme, M::Variant>,
    epochs: &Epochs,
    epoch: Epoch,
    identity: &PublicKey,
) {
    let first = epochs
        .epocher
        .first(epoch)
        .expect("the epocher covers every epoch");
    let last = epochs.last(epoch);
    let verifies =
        |finalization: &commonware_consensus::simplex::types::Finalization<Scheme, M::Payload>,
         epoch: Epoch| {
            epochs.scheme(epoch).is_some_and(|scheme| {
                finalization.verify(&mut test_rng(), &Scoped::full(scheme), &Sequential)
            })
        };
    for height in first.get().max(1)..=last.get() {
        let Some(finalization) = marshal.get_finalization(Height::new(height)).await else {
            continue;
        };
        assert_eq!(
            finalization.epoch(),
            epoch,
            "I19 violated: the marshal of {identity} serves a finalization of epoch {} at \
             height {height}, which is in epoch {epoch}",
            finalization.epoch(),
        );
        assert!(
            verifies(&finalization, epoch),
            "I19 violated: the marshal of {identity} serves a finalization at height {height} \
             that does not verify under the scheme of epoch {epoch}",
        );
        for adjacent in [epoch.previous(), Some(epoch.next())].into_iter().flatten() {
            assert!(
                !verifies(&finalization, adjacent),
                "I19 violated: the marshal of {identity} serves a finalization of epoch {epoch} \
                 at height {height} that verifies under the scheme of epoch {adjacent}",
            );
        }
        epochs.certificates.fetch_add(1, Ordering::Relaxed);
    }
}

/// The schemes of `participants` for every epoch `0..=MAX_EPOCHS`, by
/// participant and then epoch, recording into one ledger.
fn epoch_schemes(participants: &[PublicKey], shared_namespace: bool) -> Vec<Vec<Scheme>> {
    let set: Set<PublicKey> = participants
        .iter()
        .cloned()
        .try_collect()
        .expect("participants are unique");
    let shared = Shared::default();
    let by_epoch: Vec<Vec<Scheme>> = (0..=MAX_EPOCHS)
        .map(|epoch| {
            let namespace = if shared_namespace {
                epoch_namespace(Epoch::zero())
            } else {
                epoch_namespace(Epoch::new(epoch))
            };
            (0..participants.len())
                .map(|index| {
                    Scheme::signer(
                        &namespace,
                        set.clone(),
                        Participant::new(u32::try_from(index).expect("committee size fits in u32")),
                        shared.clone(),
                    )
                    .expect("every index is a participant")
                })
                .collect()
        })
        .collect();
    (0..participants.len())
        .map(|index| {
            by_epoch
                .iter()
                .map(|schemes| schemes[index].clone())
                .collect()
        })
        .collect()
}

/// What a run of the multi-epoch target measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiEpochReport {
    /// What the cluster's checks compared, with the clogs and slow links.
    pub faults: NetFaultsReport,
    /// The height every node had to apply.
    pub target: u64,
    /// The highest epoch each node entered, by engine.
    pub epochs: Vec<(usize, Epoch)>,
    /// Engines started from a recorded boundary payload, marshal no longer
    /// serving the boundary block.
    pub anchor_floors: usize,
    /// Finalizations checked under I19.
    pub certificates: usize,
}

impl MultiEpochReport {
    /// The lowest epoch every node entered.
    pub fn lowest_epoch(&self) -> Epoch {
        self.epochs
            .iter()
            .map(|(_, epoch)| *epoch)
            .min()
            .unwrap_or(Epoch::zero())
    }
}

impl fmt::Display for MultiEpochReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} target={} epochs={:?} anchor_floors={} epoch_certificates={}",
            self.faults,
            self.target,
            self.epochs
                .iter()
                .map(|(engine, epoch)| (*engine, epoch.get()))
                .collect::<Vec<_>>(),
            self.anchor_floors,
            self.certificates,
        )
    }
}

impl Reportable for MultiEpochReport {
    fn measured(&self) -> bool {
        self.faults.measured()
    }
}

/// `input` without its clogs and slow links when its network-fault knob is
/// off.
fn with_network_faults(
    mut input: StatefulMultiEpochClogFuzzInput,
) -> StatefulMultiEpochClogFuzzInput {
    if !input.inner.network_faults {
        input.clogs = ClogPlan::default();
        input.slow = SlowPlan::default();
    }
    input
}

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_multi_epoch(input: StatefulMultiEpochClogFuzzInput) {
    let input = with_network_faults(input);
    let raw_bytes = input.inner.raw_bytes.clone();
    let controls = format!(
        "{:?} {} {} {} clogs={:?} slow={:?} heal_at_gst={}",
        input.inner,
        input.inner.pipeline(),
        StorageIoPlan::draw(&raw_bytes),
        ClusterSettings::draw(&raw_bytes),
        input.clogs,
        input.slow,
        input.heal_at_gst,
    );
    runner::report_input(&controls, &raw_bytes, || run_stateful_multi_epoch(input));
}

/// Run one multi-epoch case with the input's clogs and slow links, and return
/// what it measured.
///
/// A run is fully determined by its input.
pub fn run_stateful_multi_epoch(input: StatefulMultiEpochClogFuzzInput) -> MultiEpochReport {
    run_planned(input, None)
}

/// [`run_stateful_multi_epoch`] under the storage fault plan `plan`, or under
/// the plan its tape draws ([`StorageIoPlan::draw`]) when `plan` is `None`.
fn run_planned(
    input: StatefulMultiEpochClogFuzzInput,
    plan: Option<StorageIoPlan>,
) -> MultiEpochReport {
    let input = with_network_faults(input);
    let mut measured = None;
    let faults = input.run(|inner| {
        let plan = plan.unwrap_or_else(|| StorageIoPlan::draw(&inner.raw_bytes));
        let (run, epochs) = execute(inner, plan);
        measured = Some(epochs);
        run
    });
    let Measured {
        target,
        epochs,
        anchor_floors,
        certificates,
    } = measured.expect("the run returns what it measured");
    MultiEpochReport {
        faults,
        target,
        epochs,
        anchor_floors,
        certificates,
    }
}

/// What a run measured beyond its [`RunReport`].
struct Measured {
    target: u64,
    epochs: Vec<(usize, Epoch)>,
    anchor_floors: usize,
    certificates: usize,
}

/// The heal mode of a run of `input` whose restart schedule takes down the
/// identities `restarted`, under the cluster settings `settings` and the
/// network plans armed on this thread.
fn heal_mode(
    input: &StatefulMultiEpochFuzzInput,
    restarted: &BTreeSet<usize>,
    settings: &ClusterSettings,
) -> HealMode {
    liveness::apply_settings(
        liveness::classify_prune_mode(
            net_faults::persistent_degraded(),
            net_faults::any_armed(),
            input.prune.is_some(),
            restarted.len(),
        ),
        settings,
    )
}

/// Records what a run of `input` decides before its runtime starts: its
/// pipeline `pipeline`, its restart schedule `events`, which takes down the
/// identities `restarted`, its storage fault plan `storage` and its heal mode
/// `mode`, under the network plans armed on this thread.
fn record_modes(
    input: &StatefulMultiEpochFuzzInput,
    pipeline: PipelineConfig,
    events: &[RestartEvent],
    restarted: &BTreeSet<usize>,
    storage: StorageIoPlan,
    mode: HealMode,
) {
    reach::Plan {
        driver: reach::labels::glue::DRIVER_MULTI_EPOCH,
        backend: reach::backend::<Any>(),
        pipeline,
        term_length: input.term_length,
        prune: reach::Prune::of(
            input.prune.is_some(),
            net_faults::any_armed(),
            restarted.len(),
        ),
        restarts: events.len(),
        torn: false,
        storage,
        mode,
    }
    .record();
}

/// Records what [`run_stateful_multi_epoch`] decides for `input` before its
/// runtime starts, under its plans and the storage fault plan its tape draws,
/// as [`execute`] records it: after the plan's victim takes over its event.
/// Nothing starts.
pub(super) fn record_planned(input: StatefulMultiEpochClogFuzzInput) {
    record_planned_with_plan(input, None);
}

/// [`record_planned`] under the storage fault plan `plan`, or under the plan
/// its tape draws when `plan` is `None`, as [`run_planned`] runs it.
fn record_planned_with_plan(input: StatefulMultiEpochClogFuzzInput, plan: Option<StorageIoPlan>) {
    let _ = with_network_faults(input).armed(|input| {
        let mut events = runner::tape_schedule(&input.raw_bytes, input.restarts);
        let (faults, _scope) = StorageFaults::arm(
            plan.unwrap_or_else(|| StorageIoPlan::draw(&input.raw_bytes)),
            &input.raw_bytes,
            &mut events,
            |prefix| stack::epoch_partitions::<Any>(prefix, MAX_EPOCHS),
        );
        let restarted = liveness::prune_vulnerable(&events);
        let mode = heal_mode(&input, &restarted, &ClusterSettings::draw(&input.raw_bytes));
        record_modes(
            &input,
            input.pipeline(),
            &events,
            &restarted,
            faults.plan(),
            mode,
        );
    });
}

/// The post-GST window of a run of `input` in `mode`, whose settings stretch
/// its windows by `scale`, when its watched nodes must apply `height`: the
/// window of [`liveness::multi_epoch_post_gst_window`] for `height`, capped at
/// [`StatefulMultiEpochFuzzInput::window_height`], and for the boundaries up
/// to `height`. It never exceeds the window for `window_height`, which the
/// runtime deadline counts, so an I16 failure comes before the deadline.
fn post_gst_window(
    input: &StatefulMultiEpochFuzzInput,
    mode: HealMode,
    scale: WindowScale,
    height: u64,
) -> Duration {
    let heights = height.min(input.window_height());
    let boundaries = input
        .epocher()
        .containing(Height::new(height))
        .map_or(MAX_EPOCHS, |info| info.epoch().get())
        .min(MAX_EPOCHS);
    liveness::phase_window(
        mode,
        scale,
        liveness::multi_epoch_post_gst_window(
            input.term_length,
            u8::try_from(heights).expect("the window's heights fit in u8"),
            u8::try_from(boundaries).expect("an epoch fits in u8"),
        ),
    )
}

/// Runs one case over the cluster of four correct nodes under the storage
/// fault plan `plan`, whose victim takes over one restart event before the
/// run's mode is decided, and returns its report and what it measured of the
/// epochs.
fn execute(input: StatefulMultiEpochFuzzInput, plan: StorageIoPlan) -> (RunReport, Measured) {
    let pipeline = input.pipeline();
    let mut events = runner::tape_schedule(&input.raw_bytes, input.restarts);
    let (faults, _scope) = StorageFaults::arm(plan, &input.raw_bytes, &mut events, |prefix| {
        stack::epoch_partitions::<Any>(prefix, MAX_EPOCHS)
    });
    let planned = !faults.plan().is_mild();
    let restarted = liveness::prune_vulnerable(&events);
    let settings = ClusterSettings::draw(&input.raw_bytes);
    let mode = heal_mode(&input, &restarted, &settings);
    record_modes(&input, pipeline, &events, &restarted, faults.plan(), mode);
    // The longest post-GST window any run of this input waits.
    let window = post_gst_window(&input, mode, settings.window_scale(), input.window_height());
    let fault_window = net_faults::fault_window_without_restarts(events.len());
    let latest_gst = runner::latest_restart_phase(input.restarts)
        + fault_window
        + net_faults::drain_bound(&runner::LINK)
        + if planned {
            storage_io::STORAGE_IO_EXTRA
        } else {
            Duration::ZERO
        };
    let entropy = input.raw_bytes.clone();
    // A victim stops on a storage failure by panicking in one of its tasks.
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(entropy.clone()))
        .with_timeout(Some(liveness::runtime_timeout(latest_gst, window)))
        .with_catch_panics(planned);
    let _suspend = yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS);
    let _sizes = super::sizes::arm(&entropy);
    trace_oracle::run_with_oracle(|trace| {
        deterministic::Runner::new(config).start_recorded(|context| {
            run(
                context, input, events, restarted, faults, pipeline, settings, mode, trace,
            )
        })
    })
}

#[allow(clippy::too_many_arguments)]
async fn run(
    mut context: deterministic::Context,
    input: StatefulMultiEpochFuzzInput,
    events: Vec<RestartEvent>,
    mut restarted: BTreeSet<usize>,
    mut faults: StorageFaults,
    pipeline: PipelineConfig,
    settings: ClusterSettings,
    mode: HealMode,
    trace: TraceStorage,
) -> (RunReport, Measured) {
    let cluster = runner::setup::<Any, Standard>(&mut context).await;
    let nodes = runner::note_settings(settings.nodes(pipeline, input.term_length));
    let prune = input.prune.map(PruneControls::config);
    let target = input.target_height();
    #[cfg(test)]
    let shared_namespace = seams::shared_namespace();
    #[cfg(not(test))]
    let shared_namespace = false;
    let schemes = epoch_schemes(&cluster.participants, shared_namespace);
    let participants: Set<PublicKey> = cluster
        .participants
        .iter()
        .cloned()
        .try_collect()
        .expect("participants are unique");

    let observations: Vec<EngineObservations> = (0..NUM_IDENTITIES as usize)
        .map(|_| EngineObservations::new())
        .collect();
    let epochs: Vec<Epochs> = schemes
        .into_iter()
        .map(|schemes| Epochs::new(input.epocher(), schemes, participants.clone()))
        .collect();
    let mut correct = Vec::with_capacity(observations.len());
    for (index, node) in observations.iter().enumerate() {
        let config = NodeConfig {
            epochs: Some(epochs[index].clone()),
            ..NodeConfig::round_robin(input.term_length, prune, pipeline, nodes[index])
        };
        correct.push(
            CorrectEngine::<Any, Standard, _>::start(
                &context,
                &cluster,
                index,
                config,
                node.clone(),
            )
            .await,
        );
    }

    // The clogs of a clogged run start at its first applied height.
    net_faults::open_on_progress(&context, &observations);

    // Phases 0 and 1: paced restarts, at most one node down at a time. A run
    // without restarts keeps its temporary clogs and slow links for their
    // window instead.
    let fault_window = net_faults::fault_window_without_restarts(events.len());
    if faults.plan().is_mild() {
        runner::note_restarts(format!("{events:?}"));
    } else {
        runner::note_restarts(format!("{events:?} {}", faults.plan()));
    }
    faults
        .paced_restarts(&context, &cluster, &mut correct, &observations, events)
        .await;
    net_faults::hold_without_restarts(&context, fault_window).await;
    // A victim on a flipped blob, left down, or with a failure that had not
    // reached its code at GST, may stop at any time: the other three, a
    // quorum, are held to I16 and I18 without it.
    if let Some(unwatched) = faults.unwatched() {
        restarted.remove(&unwatched);
    }
    let watched = faults.watched(correct.iter().map(|node| node.engine));

    // Phase 2: heal barrier, then every watched node must apply the target
    // height and make fresh progress. A heal at GST that leaves a node blind
    // fails I16, raised after the end-of-run safety checks.
    let blind = if net_faults::temporary_degraded() {
        let drained: Vec<_> = watched
            .iter()
            .map(|engine| cluster.participants[*engine].clone())
            .collect();
        net_faults::heal_at_gst(
            &context,
            &cluster.oracle,
            &cluster.participants,
            &drained,
            &runner::LINK,
            mode,
        )
        .await
    } else {
        None
    };
    // The nodes waited for and not watched, which I18 does not cover.
    let (wait, mut unwatched) = if let Some(stall) = blind {
        (
            WaitResult::Stalled(format!("{stall} {pipeline}")),
            BTreeSet::new(),
        )
    } else {
        let mut heal = liveness::end_fault_phase(
            &context,
            HealNetwork {
                oracle: &cluster.oracle,
                participants: &cluster.participants,
                link: &runner::LINK,
            },
            &watched,
            &observations,
            mode,
            TargetPolicy::AdvanceGlobalMax { required: target },
        )
        .await;
        heal.mark_restarted(&restarted, mode, input.prune.is_some());
        let window = post_gst_window(&input, mode, settings.window_scale(), heal.target);
        let phase = Phase {
            failure: liveness::NO_PROGRESS_AFTER_GST,
            name: "multi-epoch-post-gst",
            since: heal.at,
            window,
            mode,
        };
        let wait = liveness::wait_post_gst(
            &context,
            &phase,
            &heal,
            &observations,
            usize::try_from(target).expect("a target height fits in usize"),
            View::zero(),
            || {
                let entered: Vec<_> = epochs
                    .iter()
                    .map(|epochs| {
                        epochs
                            .entered()
                            .into_iter()
                            .map(|e| e.get())
                            .collect::<Vec<_>>()
                    })
                    .collect();
                format!(" {pipeline} entered={entered:?}")
            },
        )
        .await;
        let unwatched: BTreeSet<usize> = heal
            .watches
            .iter()
            .filter(|watch| watch.unwatched.is_some())
            .map(|watch| watch.node)
            .collect();
        (wait, unwatched)
    };
    unwatched.extend(faults.unwatched());

    // The end-of-run checks also cover the wait for epoch entries, of every
    // node but one waited for and not watched and a storage fault victim left
    // out of I16.
    let entries = mode == HealMode::Progress && matches!(wait, WaitResult::Completed { .. });
    let judged: Vec<(usize, &Epochs)> = epochs
        .iter()
        .enumerate()
        .filter(|(engine, _)| !unwatched.contains(engine))
        .collect();
    if entries {
        let deadline = context.current() + ENTRY_WINDOW;
        while !entered_every_epoch(&judged, input.boundaries) && context.current() < deadline {
            context.sleep(ENTRY_POLL).await;
        }
    }
    // The storage faults are judged first: a failure that has not reached the
    // victim's code by then is dropped with the victim's crash, so none
    // reaches it unjudged. The checks after the last await see every stop,
    // panic, block and event of the run.
    faults.check_end(&context, &mut correct).await;
    invariants::check_no_correct_blocked(&cluster.oracle, &cluster.participants, None).await;
    faults.check_settled(&mut correct);
    runner::check_engines_running(&mut correct, Some(&faults));
    net_faults::check_ingress(|| context.encode(), &watched, Sample::Required);
    trace_oracle::check(&trace);
    let counts = runner::check_invariants(&correct, &observations, &cluster.genesis, prune);
    let (outcome, liveness) = wait.finish();
    if entries {
        check_epochs_entered(&judged, input.boundaries);
    }
    let report = runner::build_report::<Any, Standard>(TARGET, pipeline, outcome, liveness, counts);
    let highest = epochs
        .iter()
        .enumerate()
        .map(|(engine, epochs)| {
            (
                engine,
                epochs.entered().last().copied().unwrap_or(Epoch::zero()),
            )
        })
        .collect();
    let sum = |count: fn(&Epochs) -> &AtomicUsize| {
        epochs
            .iter()
            .map(|epochs| count(epochs).load(Ordering::Relaxed))
            .sum()
    };
    let measured = Measured {
        target,
        epochs: highest,
        anchor_floors: sum(|epochs| &epochs.anchor_floors),
        certificates: sum(|epochs| &epochs.certificates),
    };
    (report, measured)
}

/// Whether every node of `epochs`, by engine, entered every epoch
/// `0..=boundaries`.
fn entered_every_epoch(epochs: &[(usize, &Epochs)], boundaries: u8) -> bool {
    epochs.iter().all(|(_, epochs)| {
        let entered = epochs.entered();
        (0..=u64::from(boundaries)).all(|epoch| entered.contains(&Epoch::new(epoch)))
    })
}

/// I18: on a run whose post-GST wait under [`HealMode::Progress`] completed,
/// every node of `epochs`, by engine (every node but one waited for and not
/// watched and a storage fault victim left out of I16), entered every epoch
/// `0..=boundaries` within [`ENTRY_WINDOW`] of the wait's end.
fn check_epochs_entered(epochs: &[(usize, &Epochs)], boundaries: u8) {
    for (engine, epochs) in epochs {
        let entered = epochs.entered();
        for epoch in 0..=u64::from(boundaries) {
            assert!(
                entered.contains(&Epoch::new(epoch)),
                "I18 violated: engine {engine} never entered epoch {epoch}; entered={:?}",
                entered.iter().map(|epoch| epoch.get()).collect::<Vec<_>>(),
            );
        }
    }
}

/// Test seams of the multi-epoch driver.
#[cfg(test)]
pub(super) mod seams {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static SHARED_NAMESPACE: Cell<bool> = const { Cell::new(false) };
        static FORGOTTEN: Cell<Option<Epoch>> = const { Cell::new(None) };
        static ANCHORS_ONLY: Cell<bool> = const { Cell::new(false) };
        static ANCHORS_LOST: Cell<bool> = const { Cell::new(false) };
        static HANDOFF_STALL: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    /// Resets a planted seam when it drops, also when the test unwinds.
    #[must_use = "the seam resets when the guard drops"]
    pub(crate) struct Planted(fn());

    impl Drop for Planted {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// Plants a marshal that never serves a boundary block to the floor of an
    /// engine, so every engine above epoch 0 starts from a recorded boundary
    /// payload.
    pub(crate) fn use_anchors_only() -> Planted {
        ANCHORS_ONLY.set(true);
        Planted(|| ANCHORS_ONLY.set(false))
    }

    pub(super) fn anchors_only() -> bool {
        ANCHORS_ONLY.get()
    }

    /// Plants a node that loses every boundary payload it recorded.
    pub(crate) fn lose_anchors() -> Planted {
        ANCHORS_LOST.set(true);
        Planted(|| ANCHORS_LOST.set(false))
    }

    pub(super) fn anchors_lost() -> bool {
        ANCHORS_LOST.get()
    }

    /// Plants one namespace for every epoch's schemes.
    pub(crate) fn share_namespace() -> Planted {
        SHARED_NAMESPACE.set(true);
        Planted(|| SHARED_NAMESPACE.set(false))
    }

    pub(super) fn shared_namespace() -> bool {
        SHARED_NAMESPACE.get()
    }

    /// Plants a node record that drops every entry into `epoch`.
    pub(crate) fn forget(epoch: Epoch) -> Planted {
        FORGOTTEN.set(Some(epoch));
        Planted(|| FORGOTTEN.set(None))
    }

    pub(super) fn forgotten() -> Option<Epoch> {
        FORGOTTEN.get()
    }

    /// Stalls the first orchestrator handed a boundary for `stall` before it
    /// goes on, while marshal holds the boundary unacknowledged.
    pub(crate) fn stall_handoff(stall: Duration) -> Planted {
        HANDOFF_STALL.set(Some(stall));
        Planted(|| HANDOFF_STALL.set(None))
    }

    pub(super) fn take_handoff_stall() -> Option<Duration> {
        HANDOFF_STALL.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        backend::plant::{self, Reported},
        framing::{
            MIN_TAPE_LEN,
            tests::{Framed, boundary_reach_and_locality, extension_round_trips, framed_contract},
        },
        knobs,
        net_faults::tests::plan_slot_contract,
        stack::round_robin,
    };
    use commonware_consensus::{
        simplex::{
            elector::{Config as ElectorConfig, Elector},
            mocks::scheme::fixture_with,
            types::{Finalization, Finalize, Proposal},
        },
        types::{Round, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        clog::{self, Clog, ClogPlan, Dir},
        slow::{self, NODES, SlowPlan},
    };
    use commonware_cryptography::{Hasher as _, Sha256, certificate::Roster as _};
    use commonware_utils::non_empty;

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        epoch_length: u8,
        boundaries: u8,
        post_boundary_blocks: u8,
        restarts: u8,
        prune: Option<PruneControls>,
        seed: u8,
    ) -> StatefulMultiEpochFuzzInput {
        StatefulMultiEpochFuzzInput {
            epoch_length,
            boundaries,
            post_boundary_blocks,
            term_length: TermLength::new(NZU32!(1)),
            restarts,
            prune,
            network_faults: true,
            raw_bytes: tape(seed),
        }
    }

    fn decode(data: &[u8]) -> StatefulMultiEpochClogFuzzInput {
        StatefulMultiEpochClogFuzzInput::decode(data)
    }

    /// The run of `input` without a storage fault plan, whatever its tape
    /// draws.
    fn unplanned(input: StatefulMultiEpochClogFuzzInput) -> MultiEpochReport {
        run_planned(input, Some(StorageIoPlan::OFF))
    }

    /// `inner` with neither clogs nor slow links.
    fn connected(inner: StatefulMultiEpochFuzzInput) -> StatefulMultiEpochClogFuzzInput {
        NetFaults {
            inner,
            clogs: ClogPlan::default(),
            slow: SlowPlan::default(),
            heal_at_gst: true,
        }
    }

    const AGGRESSIVE_PRUNE: PruneControls = PruneControls {
        maintenance_interval: 1,
        retained_marshal_blocks: 0,
        retained_qmdb_blocks: 0,
    };

    #[test]
    fn target_height_is_inside_the_last_epoch() {
        for epoch_length in MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH {
            let epocher = FixedEpocher::new(NZU64!(u64::from(epoch_length)));
            for boundaries in 1..=MAX_BOUNDARIES {
                for post in 1..=epoch_length {
                    let target = Height::new(target_height(epoch_length, boundaries, post));
                    let info = epocher.containing(target).unwrap();
                    assert_eq!(info.epoch(), Epoch::new(u64::from(boundaries)));
                    assert_eq!(target.get() - info.first().get() + 1, u64::from(post));
                    assert!(info.epoch().get() < MAX_EPOCHS);
                }
            }
        }
        assert_eq!(target_height(2, 1, 1), 2);
        assert_eq!(target_height(4, 3, 4), 15);
    }

    /// The empty input decodes to the smallest fault-free run.
    #[test]
    fn empty_input_decodes_to_the_baseline() {
        let input = decode(&[]);
        let inner = &input.inner;
        assert_eq!(
            (
                inner.epoch_length,
                inner.boundaries,
                inner.post_boundary_blocks,
                inner.term_length.get(),
                inner.restarts,
                inner.prune,
                inner.network_faults,
            ),
            (2, 1, 1, 1, 0, None, false)
        );
        assert!(input.clogs.clogs().is_empty());
        assert_eq!(input.slow, SlowPlan::default());
        assert!(inner.raw_bytes.is_empty());
    }

    /// Two inputs too short to reach the tape seed different runtime tapes of
    /// the shortest length.
    #[test]
    fn short_inputs_seed_different_runtime_tapes() {
        let (one, two) = (decode(&[1]).inner.raw_bytes, decode(&[2]).inner.raw_bytes);
        assert_ne!(one, two);
        assert_eq!((one.len(), two.len()), (MIN_TAPE_LEN, MIN_TAPE_LEN));
    }

    /// The bytes of the multi-epoch input's extensions.
    const CONFIG: usize = 4;

    impl Framed for StatefulMultiEpochFuzzInput {
        const PREFIX: usize = CONFIG;

        fn decode(raw: &[u8]) -> Self {
            Self::decode(raw)
        }

        fn encode_from(&self, _: &[u8]) -> Vec<u8> {
            self.encode()
        }

        fn tape(&self) -> Vec<u8> {
            self.raw_bytes.clone()
        }
    }

    #[test]
    fn the_clogged_input_keeps_the_format_contract() {
        assert_eq!(FramedInput::<MultiEpochLayout>::PREFIX_LEN, CONFIG);
        extension_round_trips::<MultiEpochExt>();
        framed_contract::<StatefulMultiEpochFuzzInput>();
        framed_contract::<StatefulMultiEpochClogFuzzInput>();
        boundary_reach_and_locality::<StatefulMultiEpochClogFuzzInput>(&[0..2, 2..4]);
        plan_slot_contract::<StatefulMultiEpochFuzzInput>();
    }

    /// Exactly half of the values of the first prune byte (byte 2) give no
    /// pruning.
    #[test]
    fn prune_none_share_is_one_half() {
        let none = (0..=u8::MAX)
            .filter(|selector| {
                let mut raw = [0u8; CONFIG + 16 + MIN_TAPE_LEN];
                raw[2] = *selector;
                decode(&raw).inner.prune.is_none()
            })
            .count();
        assert_eq!(none, 128);
    }

    /// One-byte inputs reach every restart count, both pruning choices and
    /// both network-fault choices.
    #[test]
    fn one_byte_inputs_reach_every_fault() {
        let decoded: Vec<_> = (0..=u8::MAX).map(|byte| decode(&[byte]).inner).collect();
        let restarts: BTreeSet<u8> = decoded.iter().map(|input| input.restarts).collect();
        assert_eq!(restarts, (0..=MAX_RESTARTS).collect());
        for pruned in [false, true] {
            assert!(decoded.iter().any(|input| input.prune.is_some() == pruned));
        }
        for faults in [false, true] {
            assert!(decoded.iter().any(|input| input.network_faults == faults));
        }
        assert!(
            decoded.iter().any(|input| {
                input.restarts > 0 && input.prune.is_none() && !input.network_faults
            })
        );
    }

    /// Every input decodes to knobs inside their ranges.
    #[test]
    fn decoded_knobs_stay_in_range() {
        for first in 0..=u8::MAX {
            for second in [0, 1, 2, 3, 4, 7, 15, 16, 63, 64, 255] {
                let input = decode(&[first, second, 0xff, 0xff, 0xff]).inner;
                assert!((MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH).contains(&input.epoch_length));
                assert!((1..=MAX_BOUNDARIES).contains(&input.boundaries));
                assert!((1..=input.epoch_length).contains(&input.post_boundary_blocks));
                assert!((1..=u64::from(MAX_TERM_LENGTH)).contains(&input.term_length.get()));
                assert!(input.restarts <= MAX_RESTARTS);
            }
        }
    }

    /// A long input whose network-fault knob is off runs without clogs and
    /// slow links, whatever plans its bytes draw; with the knob on it keeps
    /// them.
    #[test]
    fn the_network_fault_knob_decides_the_plans() {
        let mut data = vec![0u8; 64];
        for (index, byte) in data.iter_mut().enumerate().skip(2) {
            *byte = (index as u8).wrapping_mul(37);
        }
        let off = decode(&data);
        assert!(!off.inner.network_faults);
        let off = with_network_faults(off);
        assert!(off.clogs.clogs().is_empty());
        assert_eq!(off.slow, SlowPlan::default());
        // Bit 4 of the first byte is the network-fault knob.
        data[0] = 0x10;
        let on = decode(&data);
        assert!(on.inner.network_faults);
        let drawn = (on.clogs.clone(), on.slow.clone());
        assert!(!drawn.0.is_empty() || !drawn.1.is_empty());
        let kept = with_network_faults(on);
        assert_eq!((kept.clogs, kept.slow), drawn);
    }

    /// The post-GST window of every target, those past what a `u8` holds
    /// included, budgets at most `window_height` heights and `MAX_EPOCHS`
    /// boundaries, so it never exceeds the window of `window_height` and
    /// every boundary, which the runtime deadline counts. Up to
    /// `window_height`, it is the window of the target and of the epoch the
    /// fixed epocher of the run's length places it in.
    #[test]
    fn the_post_gst_window_never_exceeds_the_deadline_window() {
        let modes = [
            HealMode::Progress,
            HealMode::SafetyOnly(liveness::LivenessSkip::PruneEnabled),
        ];
        let scales = [
            WindowScale::DEFAULT,
            WindowScale::new(true, knobs::MAX_SCALE_PCT),
        ];
        let baselines = (0..=1_000).chain([u64::from(u8::MAX), u64::MAX - 1, u64::MAX]);
        for epoch_length in MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH {
            let fixed = FixedEpocher::new(NZU64!(u64::from(epoch_length)));
            for term in 1..=MAX_TERM_LENGTH {
                let input = StatefulMultiEpochFuzzInput {
                    term_length: TermLength::new(NZU32!(term)),
                    ..input(epoch_length, 1, 1, 0, None, 0)
                };
                let budget = input.window_height();
                assert_eq!(budget, (MAX_EPOCHS + 1) * u64::from(epoch_length) - 1);
                let policy = TargetPolicy::AdvanceGlobalMax {
                    required: input.target_height(),
                };
                for (mode, scale) in modes.into_iter().flat_map(|m| scales.map(|s| (m, s))) {
                    let window = |heights: u64, boundaries: u64| {
                        liveness::phase_window(
                            mode,
                            scale,
                            liveness::multi_epoch_post_gst_window(
                                input.term_length,
                                u8::try_from(heights).unwrap(),
                                u8::try_from(boundaries).unwrap(),
                            ),
                        )
                    };
                    let deadline = post_gst_window(&input, mode, scale, budget);
                    assert_eq!(deadline, window(budget, MAX_EPOCHS));
                    for baseline in baselines.clone() {
                        let target = policy.target(&[baseline, 0, 0, 0]);
                        let phase = post_gst_window(&input, mode, scale, target);
                        assert!(phase <= deadline, "{epoch_length} {term} {target}");
                        if target <= budget {
                            let epoch = fixed.containing(Height::new(target)).unwrap().epoch();
                            assert_eq!(phase, window(target, epoch.get()), "{target}");
                        }
                    }
                }
            }
        }
    }

    /// The window adds one transition allowance per boundary, longer for
    /// multi-view terms.
    #[test]
    fn the_window_grows_with_every_boundary() {
        let rotating = TermLength::new(NZU32!(1));
        let stable = TermLength::new(NZU32!(2));
        assert_eq!(
            liveness::epoch_transition_allowance(rotating),
            Duration::from_millis(3_000)
        );
        assert_eq!(
            liveness::epoch_transition_allowance(stable),
            Duration::from_millis(5_750)
        );
        assert_eq!(
            liveness::multi_epoch_post_gst_window(rotating, 7, 3),
            liveness::post_gst_window(rotating, 7) + Duration::from_millis(3 * 3_000)
        );
    }

    /// Each epoch's scheme is over the same identities in the same order, and
    /// the round-robin elector moves the first leader of an epoch one
    /// participant on per epoch, through every participant.
    #[test]
    fn epochs_rotate_leaders_over_the_same_identities() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = fixture_with::<false, true, true, _>(
                &mut context,
                super::super::NAMESPACE,
                NUM_IDENTITIES,
            );
            let schemes = epoch_schemes(&fixture.participants, false);
            let set: Set<PublicKey> = fixture.participants.iter().cloned().try_collect().unwrap();
            for (index, by_epoch) in schemes.iter().enumerate() {
                assert_eq!(by_epoch.len(), MAX_EPOCHS as usize + 1);
                for scheme in by_epoch {
                    assert_eq!(
                        scheme.me().and_then(|me| me.signer()),
                        Some(Participant::new(index as u32))
                    );
                    assert_eq!(scheme.participants(), &set);
                }
            }
            let elector = <_ as ElectorConfig<Scheme>>::build(
                round_robin(TermLength::new(NZU32!(1)), ViewDelta::zero()),
                &set,
            );
            let leaders: Vec<_> = (0..4)
                .map(|epoch| {
                    Elector::<Scheme>::elect(
                        &elector,
                        Round::new(Epoch::new(epoch), View::new(1)),
                        (),
                    )
                })
                .collect();
            assert_eq!(
                leaders.iter().collect::<BTreeSet<_>>().len(),
                4,
                "{leaders:?}"
            );
            for epoch in 0..3 {
                assert_eq!(
                    leaders[epoch + 1].get(),
                    (leaders[epoch].get() + 1) % 4,
                    "{leaders:?}"
                );
            }
        });
    }

    /// A finalization of epoch 0 verifies under epoch 0's scheme and not
    /// under epoch 1's, and with one namespace for both it verifies under
    /// both.
    #[test]
    fn a_certificate_verifies_under_its_own_epoch_only() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = fixture_with::<false, true, true, _>(
                &mut context,
                super::super::NAMESPACE,
                NUM_IDENTITIES,
            );
            for shared in [false, true] {
                let schemes = epoch_schemes(&fixture.participants, shared);
                let proposal = Proposal::new(
                    Round::new(Epoch::zero(), View::new(1)),
                    View::zero(),
                    Sha256::hash(&[b"block"]),
                );
                let votes: Vec<_> = schemes
                    .iter()
                    .map(|by_epoch| Finalize::sign(&by_epoch[0], proposal.clone()).unwrap())
                    .collect();
                let finalization =
                    Finalization::from_finalizes(&schemes[0][0], non_empty![@&votes], &Sequential)
                        .unwrap();
                let under = |epoch: usize| {
                    finalization.verify(
                        &mut test_rng(),
                        &Scoped::full(Arc::new(schemes[0][epoch].clone())),
                        &Sequential,
                    )
                };
                assert!(under(0));
                assert_eq!(under(1), shared);
            }
        });
    }

    /// The empty input and small inputs with restarts, clogs that heal at GST
    /// or persist past it, and pruning run without a panic.
    #[test]
    fn small_inputs_run() {
        let clog = |node, start| Clog {
            node,
            dir: Dir::Receive,
            start: Duration::from_millis(start),
            length: Duration::from_millis(1_500),
        };
        run_stateful_multi_epoch(decode(&[]));
        run_stateful_multi_epoch(connected(input(2, 3, 2, 3, None, 3)));
        for heal_at_gst in [false, true] {
            run_stateful_multi_epoch(NetFaults {
                inner: input(3, 3, 1, 2, None, 11),
                clogs: ClogPlan::new(vec![clog(1, 1_000), clog(2, 2_000)]),
                slow: SlowPlan::default(),
                heal_at_gst,
            });
        }
        run_stateful_multi_epoch(connected(input(2, 3, 2, 3, Some(AGGRESSIVE_PRUNE), 7)));
    }

    /// Every engine above epoch 0 starting from a recorded boundary payload,
    /// across pruned restarts, runs without a panic.
    #[test]
    fn boundary_payloads_restart_pruned_nodes() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = seams::use_anchors_only();
        run_stateful_multi_epoch(connected(input(2, 3, 2, 3, Some(AGGRESSIVE_PRUNE), 7)));
    }

    /// Control of the boundary-payload fallback: the same run with every
    /// recorded payload lost fails where an engine reads one.
    #[test]
    fn lost_boundary_payloads_fail_the_fallback() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = seams::use_anchors_only();
        let _lost = seams::lose_anchors();
        let message =
            runner::failure(|| unplanned(connected(input(2, 3, 2, 3, Some(AGGRESSIVE_PRUNE), 7))));
        assert!(
            message.starts_with("a node records the boundary payload"),
            "{message}"
        );
    }

    /// A node whose handoff stalls for 3 s while the other nodes go on, under
    /// aggressive pruning and restarts, runs without a panic: marshal keeps
    /// the boundary it holds unacknowledged.
    #[test]
    fn a_stalled_handoff_under_pruning_runs() {
        let _planted = seams::stall_handoff(Duration::from_secs(3));
        run_stateful_multi_epoch(connected(input(4, 3, 4, 2, Some(AGGRESSIVE_PRUNE), 17)));
    }

    /// Mixed per-node lookaheads and handoff decisions over stretched
    /// liveness-safe timers ([`ClusterSettings::MIXED`]) across two epoch
    /// boundaries with restarts and two-view terms: every safety check
    /// passes and a replay measures the same (I6). Its liveness outcome is
    /// printed, not asserted.
    #[test]
    fn mixed_node_settings_smoke_and_replay() {
        let _knobs = knobs::force(ClusterSettings::MIXED);
        let run = || {
            run_stateful_multi_epoch(connected(StatefulMultiEpochFuzzInput {
                term_length: TermLength::new(NZU32!(2)),
                ..input(3, 2, 2, 2, None, 25)
            }))
        };
        let first = run();
        println!("{first}");
        assert_eq!(first, run());
    }

    /// I6: a replayed input measures the same.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_multi_epoch(connected(input(3, 2, 2, 2, None, 21)));
        let second = run_stateful_multi_epoch(connected(input(3, 2, 2, 2, None, 21)));
        assert_eq!(first, second);
    }

    /// Control of I16 across a boundary: a node cut off at GST, before epoch 1,
    /// fails the run by name before the runtime times out.
    #[test]
    fn a_node_cut_off_before_the_boundary_fails_i16() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::report(Reported::StallAfterGst(2));
        let message =
            runner::failure(|| run_stateful_multi_epoch(connected(input(2, 2, 1, 0, None, 5))));
        assert!(
            message.starts_with(liveness::NO_PROGRESS_AFTER_GST),
            "{message}"
        );
    }

    /// Control of fresh post-GST progress: a node cut off after GST fails I16
    /// in a run whose restarts carry every node past the target height before
    /// GST.
    #[test]
    fn a_node_cut_off_past_the_target_fails_i16() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::report(Reported::StallAfterGst(2));
        let message = runner::failure(|| unplanned(connected(input(2, 1, 1, 1, None, 5))));
        assert!(
            message.starts_with(liveness::NO_PROGRESS_AFTER_GST),
            "{message}"
        );
    }

    /// A planted control of the liveness check on the epoch orchestrator's
    /// node: node 1's block dissemination engine, and then in a second run its
    /// probe, ends once node 1 applied its first height, so node 1's engine
    /// ends with it, and the run, which restarts no node, fails at its end.
    /// The same run passes unplanted.
    #[test]
    fn actor_liveness_fails_an_ended_actor_beside_the_orchestrator() {
        use crate::stateful::stack::plant::{Actor, Ended, end};
        let control = || run_stateful_multi_epoch(connected(input(2, 1, 1, 0, None, 9)));
        let _ = control();
        for actor in [Actor::Dissemination, Actor::Probe] {
            let message = {
                let _planted = end(Ended {
                    engine: 1,
                    actor,
                    start: 0,
                });
                runner::failure(control)
            };
            assert!(
                message.starts_with(runner::ACTOR_LIVENESS),
                "{actor:?}: {message}"
            );
        }
    }

    /// Control of I18: a node record that drops the entry into epoch 1 fails
    /// the checked run.
    #[test]
    fn a_missing_epoch_entry_fails_i18() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = seams::forget(Epoch::new(1));
        let message =
            runner::failure(|| run_stateful_multi_epoch(connected(input(2, 1, 1, 0, None, 9))));
        assert!(message.starts_with("I18 violated"), "{message}");
    }

    /// Control of I19: with one namespace for every epoch, a finalization of
    /// epoch 0 verifies under epoch 1's scheme.
    #[test]
    fn one_namespace_for_every_epoch_fails_i19() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = seams::share_namespace();
        let message =
            runner::failure(|| run_stateful_multi_epoch(connected(input(2, 1, 1, 0, None, 13))));
        assert!(message.starts_with("I19 violated"), "{message}");
    }

    /// Planted-fault control of I16 and I18 over the never-crashed quorum: a
    /// pruned run with one instant restart, which reaches GST within a few
    /// heights, watches the nodes that never crash. Its victim, isolated at
    /// GST, fails neither I16 nor I18 and is reported as excluded; a
    /// never-crashed node isolated at GST fails I16.
    #[test]
    fn a_pruned_single_victim_run_checks_the_three_node_quorum() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _downtime = runner::force_downtime(Duration::ZERO);
        let inner = input(MAX_EPOCH_LENGTH, 3, 2, 1, Some(AGGRESSIVE_PRUNE), 5);
        let events = runner::tape_schedule(&inner.raw_bytes, inner.restarts);
        let victim = events[0].victim;

        let stranded = {
            let _planted = plant::report(Reported::StallAfterGst(victim));
            unplanned(connected(inner.clone()))
        };
        assert!(
            matches!(
                stranded.faults.run.liveness,
                liveness::LivenessOutcome::Checked {
                    excluded: Some(liveness::LivenessSkip::PruneEnabled),
                    ..
                }
            ),
            "{stranded}"
        );

        let _planted = plant::report(Reported::StallAfterGst(
            (victim + 1) % NUM_IDENTITIES as usize,
        ));
        let message = runner::failure(|| unplanned(connected(inner)));
        assert!(
            message.starts_with(liveness::NO_PROGRESS_AFTER_GST),
            "{message}"
        );
    }

    /// Planted-fault control of the heal at GST on the multi-epoch target: an
    /// unpruned run without restarts, with class-2 slow links and a clog that
    /// would hold everything node 1 sends or receives for the whole clog
    /// window, longer than the post-GST window. Healing at GST, the clog
    /// holds node 1 only for the run's fault window, every ordered pair gets
    /// the baseline link exactly once after GST, and I16 is checked with no
    /// node excluded; node 1, watched after GST, fails I16 once it is
    /// isolated after the heal. Persisting past GST, the run skips I16 as
    /// `DegradedNetwork`.
    #[test]
    fn a_temporary_degraded_network_checks_i16() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let faults = |heal_at_gst| {
            let mut classes = [[2; NODES]; NODES];
            for (node, row) in classes.iter_mut().enumerate() {
                row[node] = 0;
            }
            NetFaults {
                inner: input(2, 1, 1, 0, None, 9),
                clogs: ClogPlan::new(vec![Clog {
                    node: 1,
                    dir: Dir::Both,
                    start: Duration::ZERO,
                    length: clog::CLOG_WINDOW,
                }]),
                slow: SlowPlan::new(classes),
                heal_at_gst,
            }
        };

        let temporary = faults(true);
        let plan = temporary.slow.clone();
        let healed = run_stateful_multi_epoch(temporary);
        slow::check_log_healed(
            &slow::log(),
            &plan,
            &slow::MARSHAL_CLASSES,
            |_, _| runner::LINK,
            |_, _| runner::LINK,
        );
        assert!(
            matches!(
                healed.faults.run.liveness,
                liveness::LivenessOutcome::Checked { excluded: None, .. }
            ),
            "{healed}"
        );

        let persistent = run_stateful_multi_epoch(faults(false));
        assert_eq!(
            persistent.faults.run.liveness,
            liveness::LivenessOutcome::Skipped(liveness::LivenessSkip::DegradedNetwork),
            "{persistent}"
        );

        let _planted = plant::report(Reported::StallAfterGst(1));
        let message = runner::failure(|| run_stateful_multi_epoch(faults(true)));
        assert!(
            message.starts_with(liveness::NO_PROGRESS_AFTER_GST),
            "{message}"
        );
    }

    /// Runs `run` with node 2 cut off at GST and checks that it fails I16 by
    /// name.
    fn assert_cut_off_at_gst_fails_i16(run: StatefulMultiEpochClogFuzzInput) {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::report(Reported::StallAfterGst(2));
        let message = runner::failure(|| run_stateful_multi_epoch(run));
        assert!(
            message.starts_with(liveness::NO_PROGRESS_AFTER_GST),
            "{message}"
        );
    }

    /// Planted-fault control of I16 on a connected run without restarts: a
    /// node cut off at GST fails the run by name.
    #[test]
    fn a_node_cut_off_at_gst_without_restarts_fails_i16() {
        assert_cut_off_at_gst_fails_i16(connected(input(2, 3, 2, 0, None, 11)));
    }

    /// Planted-fault control of I16 on a run without restarts whose class-1
    /// slow links and clog of another node heal at GST, at the end of the
    /// fault window: a node cut off at GST fails the run by name.
    #[test]
    fn a_node_cut_off_after_the_fault_window_fails_i16() {
        let mut classes = [[1; NODES]; NODES];
        for (node, row) in classes.iter_mut().enumerate() {
            row[node] = 0;
        }
        assert_cut_off_at_gst_fails_i16(NetFaults {
            inner: input(2, 3, 2, 0, None, 11),
            clogs: ClogPlan::new(vec![Clog {
                node: 3,
                dir: Dir::Both,
                start: Duration::ZERO,
                length: clog::CLOG_WINDOW,
            }]),
            slow: SlowPlan::new(classes),
            heal_at_gst: true,
        });
    }

    /// A run without restarts keeps a temporary plan before it heals at GST:
    /// a clog of node 1 that starts after the network does engages, at its
    /// start or later, and holds messages of node 1. A clog that has not
    /// started at GST never starts, so GST, at the end of the fault window,
    /// comes after that start. Node 1 is watched after GST, and I16 is
    /// checked.
    #[test]
    fn a_run_without_restarts_keeps_its_faults_before_gst() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let start = Duration::from_millis(500);
        let report = run_stateful_multi_epoch(NetFaults {
            inner: input(2, 1, 1, 0, None, 9),
            clogs: ClogPlan::new(vec![Clog {
                node: 1,
                dir: Dir::Both,
                start,
                length: net_faults::FAULT_WINDOW - start,
            }]),
            slow: SlowPlan::default(),
            heal_at_gst: true,
        });
        let log = clog::log();
        let engaged = log
            .iter()
            .find(|(_, node, send, receive)| *node == 1 && *send && *receive)
            .map(|(at, ..)| *at);
        assert!(
            engaged.is_some_and(|at| at >= start),
            "the clog never engaged before GST: {log:?} {report}"
        );
        assert!(report.faults.held > 0, "{report}");
        assert!(
            matches!(
                report.faults.run.liveness,
                liveness::LivenessOutcome::Checked { .. }
            ),
            "{report}"
        );
    }

    /// A plan of `mode` at a rate of 100% on identity 2 at the first restart,
    /// failing `ops` when it fails a live operation.
    fn storage_plan(mode: storage_io::StorageIoMode, ops: storage_io::Ops) -> StorageIoPlan {
        StorageIoPlan {
            mode,
            ops,
            rate: 100,
            victim_select: 2,
            trigger_step: 0,
            bit: 0,
        }
    }

    /// The unpruned run of two restarts across two boundaries under `plan`,
    /// its failures and flips confined to the victim's epoch journals, with
    /// `plant` planted: what it measured and what the plan did.
    fn epoch_journal_run(
        plan: StorageIoPlan,
        plant: Option<storage_io::seams::Plant>,
    ) -> (MultiEpochReport, storage_io::seams::Summary) {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _confined = storage_io::seams::confine("-simplex-e");
        let _journal = storage_io::seams::flip_journal();
        let _planted = plant.map(storage_io::seams::plant);
        let report = run_planned(connected(input(2, 2, 1, 2, None, 3)), Some(plan));
        let summary = storage_io::seams::last().expect("a planned run records what its plan did");
        (report, summary)
    }

    /// The plans of every mode that acts, on the victim's epoch journals.
    fn epoch_journal_plans() -> [StorageIoPlan; 3] {
        use storage_io::{Ops, RESTART_OPS, StorageIoMode};
        [
            storage_plan(StorageIoMode::IoError, Ops::ALL),
            storage_plan(StorageIoMode::Bitflip, Ops::NONE),
            storage_plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS),
        ]
    }

    /// A run whose plan fails the victim's epoch journals live or at a
    /// restart, or flips a bit of one at a crash, passes its checks and
    /// repeats.
    #[test]
    fn storage_faults_in_the_epoch_journals_repeat() {
        for plan in epoch_journal_plans() {
            assert_eq!(
                epoch_journal_run(plan, None),
                epoch_journal_run(plan, None),
                "{plan}"
            );
        }
    }

    /// The decoder records what a pruned run of two restarts records, oracle
    /// labels aside, with no plan and under a plan of each mode that acts.
    /// Each plan's victim takes over the event that changes the identities
    /// the schedule takes down from one to two or from two to one: a pruned
    /// run checks progress with one and safety only with two, so the takeover
    /// decides the pruning and heal labels.
    #[test]
    fn the_decoder_records_what_a_run_records_under_each_storage_plan() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let inner = input(2, 2, 1, 2, Some(AGGRESSIVE_PRUNE), 3);
        let events = runner::tape_schedule(&inner.raw_bytes, inner.restarts);
        let (first, second) = (events[0].victim, events[1].victim);
        // Distinct victims become one, and one victim becomes two.
        let (victim, step) = if first == second {
            ((first + 1) % NUM_IDENTITIES as usize, 0)
        } else {
            (first, 1)
        };
        let takeover = |plan: StorageIoPlan| StorageIoPlan {
            victim_select: u8::try_from(victim).expect("an identity fits in a byte"),
            trigger_step: step,
            ..plan
        };
        let plans = [StorageIoPlan::OFF]
            .into_iter()
            .chain(epoch_journal_plans().map(takeover));
        for plan in plans {
            let planned = connected(inner.clone());
            let decoded =
                reach::plan_labels(|| record_planned_with_plan(planned.clone(), Some(plan)));
            let executed = reach::plan_labels(|| {
                run_planned(planned, Some(plan));
            });
            assert_eq!(
                decoded.contains_key(reach::labels::fault::STORAGE_IO_ACTIVE),
                !plan.is_mild(),
                "{plan}"
            );
            assert_eq!(decoded, executed, "{plan}");
        }
    }

    /// The message of the run of [`epoch_journal_run`] under `plan` with
    /// `plant`, which must fail.
    fn epoch_journal_failure(plan: StorageIoPlan, plant: storage_io::seams::Plant) -> String {
        runner::failure(|| epoch_journal_run(plan, Some(plant)))
    }

    /// The control of the stop check on the epochs' engines: a live failure
    /// of an epoch journal that the victim swallows fails the run.
    #[test]
    fn a_swallowed_live_failure_of_an_epoch_journal_fails_the_run() {
        let [live, _, _] = epoch_journal_plans();
        let message = epoch_journal_failure(live, storage_io::seams::Plant::SwallowLiveFailure);
        assert!(
            message.starts_with(storage_io::LIVE_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the faulty restart on the epochs' engines: a failure
    /// of an epoch journal at a restart that the victim swallows fails the
    /// run.
    #[test]
    fn a_swallowed_restart_failure_of_an_epoch_journal_fails_the_run() {
        let [_, _, restart] = epoch_journal_plans();
        let message =
            epoch_journal_failure(restart, storage_io::seams::Plant::SwallowRestartFailure);
        assert!(
            message.starts_with(storage_io::RESTART_FAILURE_SWALLOWED),
            "{message}"
        );
    }

    /// The control of the read-back of the epoch journals: a record of a
    /// journal's ground truth that returns changed fails the run.
    #[test]
    fn a_readback_that_changes_an_epoch_journal_record_fails_the_run() {
        let [_, _, restart] = epoch_journal_plans();
        let message =
            epoch_journal_failure(restart, storage_io::seams::Plant::ReadbackChangesRecord);
        assert!(
            message.starts_with(storage_io::READBACK_DIVERGED),
            "{message}"
        );
    }

    /// The control of the judged flip of an epoch journal: a replay that
    /// lacks a record of a section the flip did not change fails the run.
    #[test]
    fn a_lost_record_of_an_unflipped_epoch_journal_section_fails_the_run() {
        let [_, flip, _] = epoch_journal_plans();
        let message =
            epoch_journal_failure(flip, storage_io::seams::Plant::FlipLosesUnflippedRecord);
        assert!(message.starts_with(storage_io::FLIP_DIVERGED), "{message}");
    }

    /// The control of the panic filter on the multi-epoch target: a panic
    /// outside the victim fails the run.
    #[test]
    fn a_stray_panic_fails_the_multi_epoch_run() {
        let [live, _, _] = epoch_journal_plans();
        let message = epoch_journal_failure(live, storage_io::seams::Plant::StrayPanic);
        assert!(message.starts_with(storage_io::STRAY_PANIC), "{message}");
    }
}
