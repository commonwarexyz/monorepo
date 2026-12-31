//! Multi-epoch end-to-end runs of the standard deferred marshal
//! (`exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch`): the committee
//! the runtime tape draws (`committee`: `N4F1C3`, `N4F0C4`, `N5F1C4`, `N6F1C5`
//! or `N7F2C5`) with short epochs, crossing one to three epoch boundaries under the clogs, slow
//! links and crash of [`FaultEnvelope`]. The coding marshal's runs
//! (`exp_marshal_e2e_coding_cert_mock_multi_epoch`) share the input, the
//! epochs, the orchestration and the checks ([`fuzz_marshal_coding_multi_epoch`]).
//!
//! The input is a [`FaultEnvelope`] around [`MarshalMultiEpochInput`]: an epoch
//! length of 2 to 4 heights, 1 to 3 boundaries to cross, the number of heights
//! to deliver in the last epoch, whether to prune completed epochs, and the
//! [`MarshalDisrupterInput`] of the basic disrupter target. The run requires
//! every honest node to deliver the [`target_height`] of the input: the
//! `post_boundary_blocks`-th height of epoch `boundaries`. The faults come from
//! the envelope as the compound target draws them (see `compound::run_with`),
//! the congestion plan asked of the budget after a pruning run moved it to
//! safety only (`compound::congestion_of`); a crash's lead-in is taken modulo
//! the target height, so it lands before, at or after any boundary.
//!
//! Every validator holds a scheme for each epoch `0..=MAX_EPOCHS`, all over the
//! same identities and one signing ledger, each under its own namespace
//! ([`epoch_namespace`]), so a certificate of one epoch never verifies under the
//! scheme of another. The round-robin elector shifts the leader order by one
//! participant per epoch.
//!
//! Each honest node runs an epoch orchestrator over its own marshal, whose
//! finalized stores are prunable archives:
//! - the vote, certificate and resolver channels are split by a [`Muxer`]
//!   into one subchannel per epoch. A vote or certificate that arrives on the
//!   subchannel of a later epoch (up to `MAX_EPOCHS`) hints marshal at the last
//!   height of the current epoch, naming its sender;
//! - on every start the orchestrator enters the epoch of the height after the
//!   processed one. The engine of an epoch above zero starts from the block at
//!   the last height of the epoch before, read from marshal, or from the
//!   boundary digest the node recorded when it crossed;
//! - marshal's delivery of the last height of the current epoch is held
//!   unacknowledged while the orchestrator records the boundary digest, stops
//!   the engine of the epoch and starts the engine of the next one, each with
//!   its own voter journal; then it acknowledges the boundary. With pruning
//!   armed it then waits until marshal processed the boundary and asks it to
//!   prune below it.
//!
//! Each Byzantine node runs one disrupter per epoch, each on that epoch's
//! subchannel, started when the first honest node enters the epoch. For each
//! epoch above zero a draw from the tape makes that disrupter stale: it signs
//! and stamps its messages for the epoch before.
//!
//! The run checks safety on every input: in-order delivery with parent links
//! across boundaries, agreement, the tie of every delivery to a verified
//! finalization, the crashed node's recovery bracket, its retention of every
//! delivered block and of every finalization a completed sync covered unless
//! a prune removed it, the durability of what its engine reported, RD-2, that
//! a prune request removes what the finalized stores held below it and keeps
//! the rest (`completed_epochs_are_pruned`), and that every finalization a
//! marshal serves at the end belongs to the epoch of its height, verifies
//! under that epoch's scheme and under no adjacent epoch's
//! (`check_epoch_certificates`). Liveness is checked as on the basic target (a
//! faulty application makes the run safety-only); every
//! run that prunes completed epochs is safety-only too, since raw marshal has
//! no state sync to bring a lagging node past a pruned height. After GST every honest node
//! below the target height must reach it within `MARSHAL_LIVENESS_WINDOW`
//! plus [`PER_EPOCH_TRANSITION_WINDOW`] per boundary the slowest node has not
//! crossed.

#[cfg(test)]
use super::runner::plant;
use super::{
    MarshalDisrupterInput,
    app::{
        ApplicationChoice, BlockContextRegistry, DeliveryReporter, FaultyConfig,
        SelectedBlockBuilderApp,
    },
    block_disrupter::LeadPublisher,
    channel_cut, committee, compound, congestion, crash,
    finalized_log::FinalizedLog,
    framing::{FramedInput, MarshalConfigExt, framed_input},
    hetero,
    input::{MAX_TWINS_ROUNDS, MarshalDisrupterExt},
    invariants::{
        self, CertificationAgreementInvariant, FinalizationTap, HeaderMismatchInvariant,
        HonestFinalizations, Liveness, Restart,
    },
    knobs::{self, Stack},
    modes,
    processed_tap::{ProcessedTap, TappedContext},
    runner::{
        HonestTasks, LiveTasks, MARSHAL_LIVENESS_WINDOW, NO_POST_GST_PROGRESS, Observed, POLL,
        Recovery, check_ingress, check_ingress_at_end, delivered, heal_mode, highest_delivered,
        node_task, restarts_of, signer_of, wait_for_targets,
    },
    storage_io::{self, Faults, Restarted},
    trace_oracle::{self, TraceProfile},
    twins::{
        B, Ctx, ObservedMarshal, PublicKeyOf, SchemeOf,
        stack::{
            DEQUE_SIZE, MarshalChoice, TwinsBlockBuilder, genesis_block, register_engine_networks,
            setup_network, setup_network_links, spawn_acknowledger, stall_state,
        },
    },
};
use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_codec::Read;
use commonware_consensus::{
    Block, Epochable as _, Heightable as _, Reporter, Reporters,
    simplex::{
        Engine, Floor, config,
        marshal::{
            Config, Start, Update,
            core::{Actor, Mailbox, Variant},
            mocks::{
                block::ready,
                harness::{LINK, PAGE_CACHE_SIZE, PAGE_SIZE, TEST_QUOTA},
            },
            resolver::p2p as resolver,
            standard::{Deferred, Standard},
            store::{BlockReader, Blocks, Certificates},
        },
        scheme::Scheme as SimplexScheme,
        types::Finalization,
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    EngineSettings, FAULT_PHASE, SimplexCertificateMock,
    channel_cut::Channel as CutChannel,
    clog, disrupter,
    durability::{DurabilityTap, ReportedArtifacts, check_reported_durable},
    fault_budget::{self, Fault, Phase as BudgetPhase},
    fault_envelope::FaultEnvelope,
    hetero::WindowScale,
    ingress::{self, Sample},
    journaled_votes,
    knobs::KnobPlan,
    mode_liveness::ModeLivenessInput,
    progress::{
        self, FaultPhaseOutcome, HealMode, Phase, PipelineOutcome, PostGstPlan, TargetPolicy,
    },
    reach,
    simplex::Simplex,
    simplex_certificate_mock, sizes, slow, start_disrupter_with_epoch, state_bounds,
    storage_io::{victim, wrap_context},
    try_journaled_votes,
    utils::{BaselineTopology, apply_partition},
    yielding_sync,
};
use commonware_cryptography::{
    Digestible,
    certificate::{Provider, Scoped, UnboundedCodec, Verifier, mocks::Shared},
    sha256::Digest as Sha256Digest,
};
use commonware_macros::select;
use commonware_p2p::{
    Manager as _,
    simulated::Oracle,
    utils::mux::{Builder as _, MuxHandle, Muxer},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    reschedule,
};
use commonware_storage::{
    archive::{Identifier, Lookup, prunable},
    translator::TwoCap,
};
use commonware_utils::{
    Acknowledgement as _, FuzzRng, NZU64, NZUsize, NonZeroDuration, Participant, TryCollect as _,
    acknowledgement::Exact, channel::mpsc, ordered::Set, sync::Mutex, test_rng, vec::NonEmptyVec,
};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

mod coding;
pub use coding::fuzz_marshal_coding_multi_epoch;

/// The highest epoch a validator holds a scheme for. A target height lies in
/// epoch 3 at most; epoch 4 is the headroom a cluster may enter past it.
pub const MAX_EPOCHS: u64 = 4;
/// The fewest heights per epoch.
pub const MIN_EPOCH_LENGTH: u8 = 2;
/// The most heights per epoch.
pub const MAX_EPOCH_LENGTH: u8 = 4;
/// The most epoch boundaries a run must cross.
pub const MAX_BOUNDARIES: u8 = 3;
/// The post-GST time each boundary the slowest honest node has not crossed at
/// GST adds to the base marshal liveness window.
pub const PER_EPOCH_TRANSITION_WINDOW: Duration = Duration::from_secs(60);
/// The start of every epoch's namespace; the epoch's number follows it.
const NAMESPACE_PREFIX: &str = "_COMMONWARE_MARSHAL_FUZZ_MULTI_EPOCH_E";
/// Mixed into every byte of the stream that draws which disrupters are stale.
const STALE_TAG: u8 = 0x3d;
/// Draws of the stale stream: one in this many disrupters above epoch 0 is stale.
const STALE_ONE_IN: u8 = 4;
/// Marshal backlog of every honest node, unless the run's size plan gives a
/// smaller one (`sizes::max_pending_acks`).
const MAX_PENDING_ACKS: NonZeroUsize = NZUsize!(64);
/// Heights per section of the finalized archives, small so that a prune at
/// these low heights removes sections.
const ARCHIVE_ITEMS_PER_SECTION: NonZeroU64 = NZU64!(2);
/// How long marshal may take to complete a prune of both finalized stores
/// after a node asked it to.
const PRUNE_WINDOW: Duration = Duration::from_secs(10);

/// Reach events: the lowest epoch every honest node entered, by its number.
const LOWEST_EPOCH: [&str; MAX_EPOCHS as usize + 1] = [
    "marshal_multi_epoch_lowest_epoch_0",
    "marshal_multi_epoch_lowest_epoch_1",
    "marshal_multi_epoch_lowest_epoch_2",
    "marshal_multi_epoch_lowest_epoch_3",
    "marshal_multi_epoch_lowest_epoch_4",
];
/// Reach event: a backup message hinted marshal at a boundary.
pub(crate) const HINTED: &str = "marshal_multi_epoch_hinted";
/// Reach event: a node pruned a completed epoch.
pub(crate) const PRUNED: &str = "marshal_multi_epoch_pruned";
/// Reach event: a started engine took its floor from a recorded boundary
/// digest, as marshal no longer served the boundary block.
const ANCHOR_FALLBACK: &str = "marshal_multi_epoch_anchor_fallback";
/// Reach event: a stale disrupter started.
const STALE: &str = "marshal_multi_epoch_stale_disrupter";
/// Reach event: a checked post-GST wait found every honest node at the target.
const UNMEASURED: &str = "marshal_multi_epoch_post_gst_unmeasured";

/// The namespace of `epoch`'s schemes.
pub fn epoch_namespace(epoch: Epoch) -> Vec<u8> {
    format!("{NAMESPACE_PREFIX}{}", epoch.get()).into_bytes()
}

/// The input of `exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch`.
#[derive(Clone, Debug)]
pub struct MarshalMultiEpochInput {
    /// Heights per epoch: `MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH`.
    pub epoch_length: u8,
    /// Epoch boundaries to cross: `1..=MAX_BOUNDARIES`.
    pub boundaries: u8,
    /// Heights to deliver in the last epoch: `1..=epoch_length`.
    pub post_boundary_blocks: u8,
    /// Whether every honest node prunes the epoch it completed once it enters
    /// the next.
    pub prune_completed_epochs: bool,
    /// The input of the basic disrupter target. Its `required_containers` is
    /// the target height.
    pub base: MarshalDisrupterInput,
}

/// Mixed into a short input to complete a [`MarshalMultiEpochExt`].
pub(crate) const MARSHAL_MULTI_EPOCH_TAG: u8 = 0x46;

/// The epoch combinations byte 0 of a [`MarshalMultiEpochExt`] selects: each
/// epoch length with each boundary count.
const EPOCH_COMBINATIONS: u8 = (MAX_EPOCH_LENGTH - MIN_EPOCH_LENGTH + 1) * MAX_BOUNDARIES;

/// The epoch knobs of the multi-epoch target (2 bytes), before the disrupter
/// extension. Each field is its raw selector; the methods resolve them.
///
/// ```text
/// Byte 0: epochs (val = b0 % 9: epoch_length = 2 + val % 3, boundaries = 1 + val / 3)
/// Byte 1: post_boundary (bits 0-2) | prune (3) | unused (4-7)
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MarshalMultiEpochExt {
    /// Selects the epoch length and the boundaries.
    pub(crate) epochs: u8,
    /// Selects the heights of the last epoch.
    pub(crate) post_boundary: u8,
    /// Whether every honest node prunes the epochs it completed.
    pub(crate) prune: u8,
}

impl MarshalMultiEpochExt {
    /// Heights per epoch.
    pub(crate) const fn epoch_length(&self) -> u8 {
        let val = self.epochs % EPOCH_COMBINATIONS;
        MIN_EPOCH_LENGTH + val % (MAX_EPOCH_LENGTH - MIN_EPOCH_LENGTH + 1)
    }

    /// Epoch boundaries to cross.
    pub(crate) const fn boundaries(&self) -> u8 {
        let val = self.epochs % EPOCH_COMBINATIONS;
        1 + val / (MAX_EPOCH_LENGTH - MIN_EPOCH_LENGTH + 1)
    }

    /// Heights to deliver in the last epoch.
    pub(crate) const fn post_boundary_blocks(&self) -> u8 {
        1 + (self.post_boundary & 0x07) % self.epoch_length()
    }

    /// The canonical extension of `input`'s knobs.
    ///
    /// # Panics
    ///
    /// Panics if a knob is out of its range.
    fn of(input: &MarshalMultiEpochInput) -> Self {
        assert!(
            (MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH).contains(&input.epoch_length)
                && (1..=MAX_BOUNDARIES).contains(&input.boundaries)
                && (1..=input.epoch_length).contains(&input.post_boundary_blocks),
            "epoch knobs {input:?}"
        );
        Self {
            epochs: (input.boundaries - 1) * (MAX_EPOCH_LENGTH - MIN_EPOCH_LENGTH + 1)
                + (input.epoch_length - MIN_EPOCH_LENGTH),
            post_boundary: input.post_boundary_blocks - 1,
            prune: u8::from(input.prune_completed_epochs),
        }
    }
}

impl MarshalConfigExt for MarshalMultiEpochExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = MARSHAL_MULTI_EPOCH_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            epochs: bytes[0],
            post_boundary: bytes[1] & 0x07,
            prune: (bytes[1] >> 3) & 0x01,
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0] = self.epochs;
        out[1] = (self.post_boundary & 0x07) | (self.prune & 0x01) << 3;
    }
}

impl FramedInput for MarshalMultiEpochInput {
    type Config = (MarshalMultiEpochExt, MarshalDisrupterExt);

    fn from_frame((epochs, base): Self::Config, tape: Vec<u8>, _raw: &[u8]) -> Self {
        let (epoch_length, boundaries, post_boundary_blocks) = (
            epochs.epoch_length(),
            epochs.boundaries(),
            epochs.post_boundary_blocks(),
        );
        let mut base = base.into_disrupter_input(tape);
        base.required_containers =
            target_height(epoch_length, boundaries, post_boundary_blocks).get();
        Self {
            epoch_length,
            boundaries,
            post_boundary_blocks,
            prune_completed_epochs: epochs.prune != 0,
            base,
        }
    }

    fn to_frame(&self) -> (Self::Config, Vec<u8>) {
        // The target height replaces the base's required containers.
        assert!(
            self.base.required_containers == self.target_height().get(),
            "required containers {} other than the target height {}",
            self.base.required_containers,
            self.target_height()
        );
        let base = MarshalDisrupterExt::of(&self.base, true);
        (
            (MarshalMultiEpochExt::of(self), base),
            self.base.raw_bytes.clone(),
        )
    }
}

framed_input!(MarshalMultiEpochInput);

impl MarshalMultiEpochInput {
    /// The epocher of the run.
    pub fn epocher(&self) -> FixedEpocher {
        FixedEpocher::new(NZU64!(u64::from(self.epoch_length.max(1))))
    }

    /// The height every honest node must deliver.
    pub fn target_height(&self) -> Height {
        target_height(
            self.epoch_length,
            self.boundaries,
            self.post_boundary_blocks,
        )
    }
}

/// The `post_boundary_blocks`-th height of epoch `boundaries` with epochs of
/// `epoch_length` heights: epoch `e` spans heights `e * epoch_length` to
/// `(e + 1) * epoch_length - 1`, height 0 being genesis.
pub fn target_height(epoch_length: u8, boundaries: u8, post_boundary_blocks: u8) -> Height {
    Height::new(
        (u64::from(boundaries) * u64::from(epoch_length) + u64::from(post_boundary_blocks))
            .saturating_sub(1),
    )
}

/// A consensus scheme whose validators can hold one scheme per epoch over the
/// same identities.
pub trait MultiEpochSimplex: Simplex {
    /// The schemes of `participants` (sorted, unique) for `epoch`, one per
    /// participant in their order, recording into `shared`, under `namespace`.
    fn epoch_schemes(
        participants: &[PublicKeyOf<Self>],
        namespace: &[u8],
        shared: &Shared,
    ) -> Vec<SchemeOf<Self>>;
}

impl MultiEpochSimplex for SimplexCertificateMock {
    fn epoch_schemes(
        participants: &[PublicKeyOf<Self>],
        namespace: &[u8],
        shared: &Shared,
    ) -> Vec<SchemeOf<Self>> {
        let set: Set<PublicKeyOf<Self>> = participants
            .iter()
            .cloned()
            .try_collect()
            .expect("participants are unique");
        (0..participants.len())
            .map(|index| {
                simplex_certificate_mock::Scheme::signer(
                    namespace,
                    set.clone(),
                    Participant::new(u32::try_from(index).expect("committee size fits in u32")),
                    shared.clone(),
                )
                .expect("every index is a participant")
            })
            .collect()
    }
}

/// A validator's schemes by epoch, `0..=MAX_EPOCHS`.
#[derive(Clone)]
pub struct MultiEpochProvider<S: Verifier>(Arc<Vec<Arc<S>>>);

impl<S: Verifier> MultiEpochProvider<S> {
    /// The provider of `schemes`, the scheme of epoch `e` at index `e`.
    pub fn new(schemes: impl IntoIterator<Item = S>) -> Self {
        Self(Arc::new(schemes.into_iter().map(Arc::new).collect()))
    }
}

impl<S: UnboundedCodec> Provider for MultiEpochProvider<S> {
    type Scope = Epoch;
    type Verifier = S;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<S>> {
        self.0
            .get(usize::try_from(epoch.get()).ok()?)
            .cloned()
            .map(Scoped::full)
    }

    fn certificate_codec_config_unbounded(&self) -> <S::Certificate as Read>::Cfg {
        S::certificate_codec_config_unbounded()
    }
}

/// What one multi-epoch run did, read at its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The stacked faults of the run.
    pub compound: compound::Report,
    /// The height every honest node had to deliver.
    pub target: Height,
    /// Whether the run checked post-GST progress.
    pub checked: bool,
    /// The highest epoch each honest node entered, by participant index.
    pub epochs: Vec<(usize, Epoch)>,
    /// The highest height each honest node delivered, by participant index.
    pub delivered: Vec<(usize, u64)>,
    /// The runtime's auditor state at the end of the run.
    pub state: String,
}

impl Report {
    /// The lowest epoch every honest node entered.
    pub fn lowest_epoch(&self) -> Epoch {
        self.epochs
            .iter()
            .map(|(_, epoch)| *epoch)
            .min()
            .unwrap_or(Epoch::zero())
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "target={} checked={} epochs={:?} delivered={:?} {}",
            self.target.get(),
            self.checked,
            self.epochs
                .iter()
                .map(|(idx, epoch)| (*idx, epoch.get()))
                .collect::<Vec<_>>(),
            self.delivered,
            self.compound,
        )
    }
}

/// What a run of [`run_multi_epoch`] returns to its entry.
struct Outcome {
    target: Height,
    checked: bool,
    epochs: Vec<(usize, Epoch)>,
    delivered: Vec<(usize, u64)>,
    state: String,
    /// The simulated time at the end of the run's checks.
    #[cfg(test)]
    end: Duration,
}

/// The entry of `exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch`: the
/// multi-epoch run of `envelope`'s input under its stacked faults (see the
/// module documentation).
///
/// RD-2 is checked ([`ingress::checked`]) with the precondition of
/// `fuzz_marshal_standard_compound`: the honest nodes run the same marshal,
/// broadcast and clog layers, and a [`Muxer`] forwards each message it reads
/// to its subchannel without waiting.
pub fn fuzz_marshal_standard_multi_epoch<P: MultiEpochSimplex>(
    mut envelope: FaultEnvelope<MarshalMultiEpochInput>,
) -> Report {
    let _committee = committee::arm::<P>(&mut envelope.inner.base);
    let _knobs = knobs::arm(&envelope.inner.base, Stack::Standard);
    ingress::checked(|| run_envelope(envelope, run_multi_epoch::<P>))
}

/// The run `run` of `envelope`'s input under its stacked faults: the compound
/// preparation of the input's disrupter input, a pruning run's budget moved to
/// safety only before the congestion plan is asked for, and the report of the
/// run.
fn run_envelope(
    envelope: FaultEnvelope<MarshalMultiEpochInput>,
    run: impl FnOnce(MarshalMultiEpochInput) -> Outcome,
) -> Report {
    let (envelope, crash, mut budget, settings, cut) =
        compound::prepare_with(envelope, |input| &mut input.base);
    if envelope.inner.prune_completed_epochs && budget.phase() == BudgetPhase::PreGst {
        budget.enter(BudgetPhase::SafetyOnly);
    }
    let congestion =
        compound::congestion_of(envelope.axes, &envelope.inner.base.raw_bytes, &mut budget);
    let mut outcome = None;
    let compound = compound::run_prepared(
        envelope,
        crash,
        budget,
        settings,
        cut,
        congestion,
        |input| {
            outcome = Some(run(input));
        },
    );
    let outcome = outcome.expect("the run returns its outcome");
    Report {
        compound,
        target: outcome.target,
        checked: outcome.checked,
        epochs: outcome.epochs,
        delivered: outcome.delivered,
        state: outcome.state,
    }
}

/// `envelope` with its disrupter input as the coding runner runs it, which
/// forges heights ([`MarshalDisrupterInput::forge`]), keeping the target
/// height as its required containers: its faults are admitted for the run
/// that runs.
pub(crate) fn forged(
    mut envelope: FaultEnvelope<MarshalMultiEpochInput>,
) -> FaultEnvelope<MarshalMultiEpochInput> {
    let required = envelope.inner.base.required_containers;
    envelope.inner.base = envelope.inner.base.forge();
    envelope.inner.base.required_containers = required;
    envelope
}

/// The liveness contract of a run: as the basic disrupter target decides it
/// under the armed settings, and safety-only when the run prunes completed
/// epochs or has a persistent channel cut or persistent congestion. Raw
/// marshal has no state sync, so a node that lags behind a slow link, a cut
/// or ordinary jitter cannot fetch a height every other node has pruned.
fn liveness(input: &MarshalMultiEpochInput) -> Liveness {
    let base = &input.base;
    let mode = ModeLivenessInput {
        accepting_application: base.application == ApplicationChoice::AlwaysAccept,
        channel_cut_liveness_safe: !channel_cut::is_persistent(),
        congestion_liveness_safe: !congestion::is_persistent(),
        prune_completed_epochs: input.prune_completed_epochs,
        ..Liveness::mode(base.handoff, base.optimistic_views, base.term_length)
    };
    hetero::armed().liveness(mode, base.term_length, hetero::base(base))
}

/// The boundary deliveries of one marshal: each delivery of the last height of
/// an epoch below `MAX_EPOCHS` goes to the orchestrator with its
/// acknowledgement; every other delivery is acknowledged at once.
struct Boundary<Bk> {
    epocher: FixedEpocher,
    sender: mpsc::UnboundedSender<(Epoch, Sha256Digest, Exact)>,
    _block: PhantomData<fn() -> Bk>,
}

impl<Bk> Clone for Boundary<Bk> {
    fn clone(&self) -> Self {
        Self {
            epocher: self.epocher.clone(),
            sender: self.sender.clone(),
            _block: PhantomData,
        }
    }
}

impl<Bk> Reporter for Boundary<Bk>
where
    Bk: commonware_consensus::Block<Digest = Sha256Digest>,
{
    type Activity = Update<Bk>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = update {
            let info = self
                .epocher
                .containing(block.height())
                .expect("the epocher covers every height");
            if block.height() != info.last() || info.epoch().get() >= MAX_EPOCHS {
                ack.acknowledge();
            } else if self
                .sender
                .send((info.epoch(), block.digest(), ack))
                .is_err()
            {
                return Feedback::Closed;
            }
        }
        Feedback::Ok
    }
}

/// What survives an honest node's crash: its sink, the boundary digests it
/// recorded, the epochs it entered, the record of its running engine, its
/// latest marshal mailbox and what its finalized stores did.
struct NodeState<P: Simplex> {
    application: commonware_consensus::simplex::marshal::mocks::application::Application<B<P>>,
    anchors: Arc<Mutex<BTreeMap<Epoch, Sha256Digest>>>,
    entered: Arc<Mutex<BTreeSet<Epoch>>>,
    engine: EngineRecord,
    mailbox: SharedMailbox<P>,
    stores: Stores,
}

impl<P: Simplex> Clone for NodeState<P> {
    fn clone(&self) -> Self {
        Self {
            application: self.application.clone(),
            anchors: self.anchors.clone(),
            entered: self.entered.clone(),
            engine: self.engine.clone(),
            mailbox: self.mailbox.clone(),
            stores: self.stores.clone(),
        }
    }
}

impl<P: Simplex> NodeState<P> {
    fn new() -> Self {
        Self {
            application:
                commonware_consensus::simplex::marshal::mocks::application::Application::manual_ack(
                ),
            anchors: Arc::default(),
            entered: Arc::default(),
            engine: Arc::default(),
            mailbox: Arc::default(),
            stores: Stores::default(),
        }
    }

    fn highest_epoch(&self) -> Epoch {
        self.entered.lock().last().copied().unwrap_or(Epoch::zero())
    }
}

/// What one finalized store of a node did: the heights the current
/// incarnation put, how many of them a completed sync covers, the height each
/// prune of every incarnation started below, and for each completed prune the
/// height it pruned below and the newest height the store held at or below
/// the requested height when it started.
#[derive(Default)]
struct StoreLog {
    puts: Vec<Height>,
    durable: usize,
    started: Vec<Height>,
    completed: Vec<Completed>,
}

/// A completed prune: the height it pruned below, and the newest height the
/// store held at or below the requested height when it started.
type Completed = (Height, Option<Height>);

/// A node's finalized stores, as they survive its crash: what each did and
/// the highest height the node asked marshal to prune below.
#[derive(Clone, Default)]
struct Stores {
    blocks: Arc<Mutex<StoreLog>>,
    certificates: Arc<Mutex<StoreLog>>,
    requested: Arc<Mutex<Option<Height>>>,
}

impl Stores {
    /// Wraps the stores of node `idx`'s new incarnation, whose puts start
    /// empty.
    fn wrap<Bs, Cs>(
        &self,
        blocks: Bs,
        certificates: Cs,
        idx: usize,
        stack: &Arc<str>,
    ) -> (Tracked<Bs>, Tracked<Cs>) {
        (
            self.tracked(blocks, &self.blocks, idx, "finalized blocks", stack),
            self.tracked(
                certificates,
                &self.certificates,
                idx,
                "finalizations",
                stack,
            ),
        )
    }

    fn tracked<T>(
        &self,
        inner: T,
        log: &Arc<Mutex<StoreLog>>,
        idx: usize,
        store: &'static str,
        stack: &Arc<str>,
    ) -> Tracked<T> {
        let mut started = log.lock();
        started.puts.clear();
        started.durable = 0;
        drop(started);
        Tracked {
            inner,
            log: log.clone(),
            requested: self.requested.clone(),
            idx,
            store,
            stack: stack.clone(),
        }
    }

    /// Records a request to prune below `height`.
    fn request(&self, height: Height) {
        let mut requested = self.requested.lock();
        *requested = (*requested).max(Some(height));
    }

    /// The heights below which the finalized blocks and the finalizations may
    /// be pruned: the highest each store started a prune below.
    fn floors(&self) -> (Height, Height) {
        let floor = |log: &Arc<Mutex<StoreLog>>| {
            log.lock()
                .started
                .iter()
                .copied()
                .max()
                .unwrap_or(Height::zero())
        };
        (floor(&self.blocks), floor(&self.certificates))
    }

    /// Whether a completed sync covers the current incarnation's finalization
    /// at `height`: the sync's handle completes once every write accepted
    /// before it started is durable.
    fn durable_finalization(&self, height: Height) -> bool {
        let log = self.certificates.lock();
        log.puts[..log.durable].contains(&height)
    }

    /// The prunes each store completed so far.
    fn completed(&self) -> (usize, usize) {
        (
            self.blocks.lock().completed.len(),
            self.certificates.lock().completed.len(),
        )
    }

    /// The latest prune each store completed.
    fn latest(&self) -> (Option<Completed>, Option<Completed>) {
        (
            self.blocks.lock().completed.last().copied(),
            self.certificates.lock().completed.last().copied(),
        )
    }
}

/// A finalized store that logs what it does into its node's [`Stores`] and
/// checks each prune.
///
/// Invariant: completed_epochs_are_pruned. Marshal asks a store to prune only
/// after the node asked marshal to, and never above the height the node
/// requested; after a store prunes below a height it holds none of the
/// heights below it that it held before, and every height at or above it that
/// it held. The store trait lets heights below the prune height remain; the
/// stores here are prunable archives, which hide every index below it.
struct Tracked<T> {
    inner: T,
    log: Arc<Mutex<StoreLog>>,
    requested: Arc<Mutex<Option<Height>>>,
    idx: usize,
    store: &'static str,
    stack: Arc<str>,
}

impl<T> Tracked<T> {
    /// Checks that the node asked marshal to prune before marshal asks this
    /// store to prune below `min`, and returns the requested height and the
    /// height marshal forwards.
    fn requested(&self, min: Height) -> (Height, Height) {
        let requested = (*self.requested.lock()).unwrap_or_else(|| {
            panic!(
                "Invariant violation: completed_epochs_are_pruned: marshal asked the {} store \
                 of node{} to prune below height {} before the node asked it to prune; \
                 stack={}",
                self.store,
                self.idx,
                min.get(),
                self.stack,
            )
        });
        assert!(
            min <= requested,
            "Invariant violation: completed_epochs_are_pruned: marshal asked the {} store of \
             node{} to prune below height {}, above the requested height {}; stack={}",
            self.store,
            self.idx,
            min.get(),
            requested.get(),
            self.stack,
        );
        #[cfg(test)]
        if seams::prune_plant() == Some(seams::PrunePlant::Zero) {
            return (requested, Height::zero());
        }
        (requested, min)
    }

    /// Logs a prune below `min` and returns the height the store prunes
    /// below.
    fn start_prune(&self, min: Height) -> Height {
        self.log.lock().started.push(min);
        #[cfg(test)]
        match seams::prune_plant() {
            Some(seams::PrunePlant::NoOp) => return Height::zero(),
            Some(seams::PrunePlant::PastBoundary) => return min.next(),
            _ => {}
        }
        min
    }

    /// The newest of the heights `held` at or below `requested`.
    fn newest(held: &[Height], requested: Height) -> Option<Height> {
        held.iter()
            .copied()
            .filter(|height| *height <= requested)
            .max()
    }

    /// Checks what the store `holds` after a prune below `min` against the
    /// heights `held` it held before, and logs the completed prune with
    /// `newest`, the newest height it held at or below the requested height.
    fn complete_prune(
        &self,
        min: Height,
        held: &[Height],
        holds: BTreeSet<Height>,
        newest: Option<Height>,
    ) {
        #[cfg(test)]
        let holds = {
            let mut holds = holds;
            if seams::prune_plant() == Some(seams::PrunePlant::LostAbove)
                && let Some(lost) = held.iter().copied().filter(|height| *height > min).max()
            {
                holds.remove(&lost);
            }
            holds
        };
        for height in held {
            if *height < min {
                assert!(
                    !holds.contains(height),
                    "Invariant violation: completed_epochs_are_pruned: the {} store of node{} \
                     still holds height {} after a prune below height {}; stack={}",
                    self.store,
                    self.idx,
                    height.get(),
                    min.get(),
                    self.stack,
                );
            } else {
                assert!(
                    holds.contains(height),
                    "Invariant violation: completed_epochs_are_pruned: the {} store of node{} \
                     lost height {} in a prune below height {}; stack={}",
                    self.store,
                    self.idx,
                    height.get(),
                    min.get(),
                    self.stack,
                );
            }
        }
        if held.iter().any(|height| *height < min) {
            reach::record(PRUNED);
        }
        self.log.lock().completed.push((min, newest));
    }

    /// Wraps the `handle` of a sync started now: once it completes, every put
    /// made so far is durable.
    fn covering(&self, handle: Handle<()>) -> Handle<()> {
        let log = self.log.clone();
        let covered = log.lock().puts.len();
        Handle::from_future(async move {
            let result = handle.await;
            if result.is_ok() {
                let mut log = log.lock();
                log.durable = log.durable.max(covered);
            }
            result
        })
    }
}

impl<T: Blocks> Blocks for Tracked<T> {
    type Block = T::Block;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    fn prepare_read_by_digest(
        &self,
        digest: <Self::Block as Digestible>::Digest,
    ) -> Lookup<
        impl Future<Output = Result<Option<Self::Block>, <Self::Reader as BlockReader>::Error>>
        + Send
        + 'static,
    > {
        self.inner.prepare_read_by_digest(digest)
    }

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(digest, block).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        self.inner.get(id).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        let (requested, min) = self.requested(min);
        let last = self
            .inner
            .last_index()
            .map_or(requested, |last| last.max(requested));
        let mut held = Vec::new();
        for height in 0..=last.get() {
            if self.inner.get(Identifier::Index(height)).await?.is_some() {
                held.push(Height::new(height));
            }
        }
        let newest = Self::newest(&held, requested);
        let below = self.start_prune(min);
        self.inner = self.inner.prune(below).await?;
        let mut holds = BTreeSet::new();
        for height in &held {
            if self
                .inner
                .get(Identifier::Index(height.get()))
                .await?
                .is_some()
            {
                holds.insert(*height);
            }
        }
        self.complete_prune(min, &held, holds, newest);
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.inner.missing_items(start, max)
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        self.inner.next_gap(value)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }
}

impl<T: Certificates> Certificates for Tracked<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(height, digest, finalization).await?;
        self.log.lock().puts.push(height);
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        let covered = self.log.lock().puts.len();
        self.inner = self.inner.sync().await?;
        let mut log = self.log.lock();
        log.durable = log.durable.max(covered);
        drop(log);
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        let handle = self.covering(handle);
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        self.inner.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.inner.has(height).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        let (requested, min) = self.requested(min);
        let last = self
            .inner
            .last_index()
            .map_or(requested, |last| last.max(requested));
        let mut held = Vec::new();
        for height in 0..=last.get() {
            if self.inner.has(Height::new(height)).await? {
                held.push(Height::new(height));
            }
        }
        let newest = Self::newest(&held, requested);
        let below = self.start_prune(min);
        self.inner = self.inner.prune(below).await?;
        let mut holds = BTreeSet::new();
        for height in &held {
            if self.inner.has(*height).await? {
                holds.insert(*height);
            }
        }
        self.complete_prune(min, &held, holds, newest);
        Ok(self)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        self.inner.ranges_from(from)
    }
}

/// The epoch and journal partition of a node's running engine, with what that
/// engine reported of its own votes and of certificates.
type EngineRecord =
    Arc<Mutex<Option<(Epoch, String, Arc<Mutex<ReportedArtifacts<Sha256Digest>>>)>>>;

/// The honest node's application.
type App<P> = SelectedBlockBuilderApp<Ctx<P>, SchemeOf<P>>;
/// A node's marshal mailbox, set once its actor starts.
type SharedMailbox<P> = Arc<Mutex<Option<Mailbox<SchemeOf<P>, Standard<B<P>>>>>>;

/// What every honest node of a run shares.
struct Cluster<P: Simplex> {
    participants: Vec<PublicKeyOf<P>>,
    /// The schemes of every epoch, by epoch and then participant.
    schemes: Vec<Vec<SchemeOf<P>>>,
    epocher: FixedEpocher,
    genesis: B<P>,
    block_contexts: BlockContextRegistry<Ctx<P>>,
    log: FinalizedLog,
    finalized: HonestFinalizations,
    stack: Arc<str>,
    input: MarshalMultiEpochInput,
    faulty_config: FaultyConfig,
    /// The highest epoch an honest node entered.
    cluster_epoch: Arc<AtomicU64>,
    /// The anchor the engines of each entered epoch start from, as the first
    /// honest node to enter the epoch read it.
    anchors: Arc<Mutex<BTreeMap<Epoch, Sha256Digest>>>,
    /// The acknowledgement window of every honest marshal.
    max_pending_acks: NonZeroUsize,
    /// The certification verdicts of every honest node.
    certification_agreement: CertificationAgreementInvariant,
    /// The header checks of each honest node, by participant index, shared by
    /// its incarnations.
    header_mismatch: Vec<HeaderMismatchInvariant<P, FaultyConfig>>,
    /// The run's input, as the automaton checks print it.
    probe_input: Arc<str>,
    nodes: Vec<NodeState<P>>,
}

impl<P: MultiEpochSimplex> Cluster<P> {
    fn partition(idx: usize, epoch: Epoch) -> String {
        format!("marshal-multi-epoch-{idx}-simplex-e{}", epoch.get())
    }

    /// Starts honest node `idx` with every task under `parent`; `ack_delay` makes
    /// its application slow to acknowledge. Returns the height its marshal
    /// dispatches first with the processed height its actor records, and its
    /// tasks.
    async fn start_honest(
        &self,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        parent: &deterministic::Context,
        idx: usize,
        ack_delay: Duration,
    ) -> ((Height, ProcessedTap), LiveTasks) {
        let validator = self.participants[idx].clone();
        let node = self.nodes[idx].clone();
        let context = parent
            .child("validator")
            .with_attribute("public_key", &validator);
        let (vote, certificate, simplex_resolver) = channel_cut::wrap_engine(
            &validator,
            register_engine_networks::<P>(parent, oracle, validator.clone()).await,
        );
        let provider = MultiEpochProvider::new(
            self.schemes
                .iter()
                .map(|by_participant| by_participant[idx].clone()),
        );

        spawn_acknowledger(&context, &node.application, ack_delay);
        let page_cache = CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE));
        let prefix = storage_io::marshal_prefix(&validator);
        let config = Config {
            provider: provider.clone(),
            epocher: self.epocher.clone(),
            start: Start::Genesis(ready(self.genesis.clone())),
            mailbox_size: sizes::mailbox(NZUsize!(100)),
            view_retention: ViewDelta::new(10),
            max_repair: sizes::max_repair(NZUsize!(10)),
            max_pending_acks: self.max_pending_acks,
            block_codec_config: (),
            partition_prefix: prefix.clone(),
            prunable_items_per_section: sizes::items_per_section(NZU64!(10)),
            replay_buffer: NZUsize!(1024),
            key_write_buffer: NZUsize!(1024),
            value_write_buffer: NZUsize!(1024),
            page_cache: page_cache.clone(),
            strategy: Sequential,
        };
        let control = oracle.control(validator.clone());
        let (backfill_sender, backfill_receiver) = control.register(1, TEST_QUOTA).await.unwrap();
        let backfill_receiver = channel_cut::wrap(
            &validator,
            CutChannel::MarshalBackfill,
            clog::wrap(&context, &validator, backfill_receiver),
        );
        let production = knobs::armed().production;
        let backfill = resolver::init(
            context.child("resolver"),
            knobs::resolver_config(resolver::Config {
                name: validator.clone(),
                peer_provider: oracle.manager(),
                blocker: oracle.control(validator.clone()),
                mailbox_size: config.mailbox_size,
                fetch_timeout: NonZeroDuration::new_panic(production.fetch_timeout()),
                fetch_retry_delay: production.fetch_retry_delay(),
                priority_requests: production.priority_requests(),
                priority_responses: production.priority_responses(),
            }),
            (backfill_sender, backfill_receiver),
        );
        let (broadcast_engine, buffer) = buffered::Engine::new(
            context.child("broadcast"),
            buffered::Config {
                name: validator.clone(),
                mailbox_size: config.mailbox_size,
                deque_size: DEQUE_SIZE,
                priority: false,
                codec_config: (),
                peer_provider: oracle.manager(),
                blocker: oracle.control(validator.clone()),
                strategy: Sequential,
            },
        );
        let (broadcast_sender, broadcast_receiver) = control.register(2, TEST_QUOTA).await.unwrap();
        let broadcast = broadcast_engine.start((
            broadcast_sender,
            ingress::counted(
                &validator,
                channel_cut::wrap(
                    &validator,
                    CutChannel::BlockRelay,
                    clog::wrap(&context, &validator, broadcast_receiver),
                ),
            ),
        ));

        let storage = |label| wrap_context(context.child(label), &prefix);
        let finalizations = prunable::Archive::init(
            storage("finalizations_by_height"),
            archive_config(
                &prefix,
                "finalizations-by-height",
                page_cache.clone(),
                SchemeOf::<P>::certificate_codec_config_unbounded(),
            ),
        )
        .await
        .expect("failed to initialize the finalizations archive");
        let blocks = prunable::Archive::init(
            storage("finalized_blocks"),
            archive_config(&prefix, "finalized-blocks", page_cache, ()),
        )
        .await
        .expect("failed to initialize the finalized blocks archive");
        let (blocks, finalizations) = node.stores.wrap(
            self.log.blocks(blocks),
            self.log.certificates(finalizations, provider),
            idx,
            &self.stack,
        );
        let processed = ProcessedTap::default();
        let (actor, mailbox, floor) = Actor::<_, Standard<B<P>>, _, _, _, _, _, Exact>::init(
            wrap_context(
                TappedContext::new(context.child("actor"), processed.clone()),
                &prefix,
            ),
            finalizations,
            blocks,
            config,
        )
        .await;
        let dispatch_from = floor
            .processed()
            .map_or(Height::zero(), |processed| processed.height().next());

        let config = hetero::armed().node(
            idx,
            self.input.base.term_length,
            hetero::base(&self.input.base),
        );
        let application = <App<P> as TwinsBlockBuilder<P>>::create(
            self.input.base.application,
            self.faulty_config,
            None,
            self.block_contexts.clone(),
            DeliveryReporter::new(
                idx,
                node.application.clone(),
                Some(self.max_pending_acks),
                self.stack.clone(),
            ),
            config.handoff,
        )
        .with_phase_delay(hetero::verify_delay(
            idx,
            config.knobs.certification_timeout(),
        ));
        let (sender, boundaries) = mpsc::unbounded_channel();
        let boundary = Boundary {
            epocher: self.epocher.clone(),
            sender,
            _block: PhantomData,
        };
        let actor_task = actor.start(
            Reporters::<App<P>, Boundary<B<P>>>::from((Some(application.clone()), Some(boundary))),
            buffer,
            backfill,
        );
        let deferred = Deferred::new(
            context.child("deferred"),
            application,
            mailbox.clone(),
            self.epocher.clone(),
        );
        let observed = ObservedMarshal {
            validator: idx,
            probe_input: self.probe_input.clone(),
            context: Arc::new(Mutex::new(context.child("automaton_invariants"))),
            inner: deferred.clone(),
            certification_agreement: self.certification_agreement.clone(),
            header_mismatch: self.header_mismatch[idx].clone(),
            verified: None,
            refused_blocks: None,
        };
        *node.mailbox.lock() = Some(mailbox.clone());

        let (mux, votes, vote_backup) = Muxer::builder(context.child("vote_mux"), vote.0, vote.1)
            .with_backup()
            .build();
        mux.start();
        let (mux, certificates, certificate_backup) = Muxer::builder(
            context.child("certificate_mux"),
            certificate.0,
            certificate.1,
        )
        .with_backup()
        .build();
        mux.start();
        let (mux, resolvers) = Muxer::new(
            context.child("resolver_mux"),
            simplex_resolver.0,
            simplex_resolver.1,
        );
        mux.start();

        let orchestrator = Orchestrator::<P> {
            idx,
            node,
            schemes: self
                .schemes
                .iter()
                .map(|by_participant| by_participant[idx].clone())
                .collect(),
            participants: self.participants.clone(),
            oracle: oracle.clone(),
            epocher: self.epocher.clone(),
            genesis: self.genesis.digest(),
            mailbox,
            deferred,
            observed,
            finalized: self.finalized.clone(),
            votes,
            certificates,
            resolvers,
            vote_backup,
            certificate_backup,
            boundaries,
            prune: self.input.prune_completed_epochs,
            stack: self.stack.clone(),
            term_length: self.input.base.term_length,
            optimistic_views: config.optimistic_views,
            forwarding: config.forwarding,
            knobs: config.knobs,
            cluster_epoch: self.cluster_epoch.clone(),
            cluster_anchors: self.anchors.clone(),
            storage_victim: victim(&prefix).is_some(),
        };
        let orchestrator_task = context
            .child("orchestrator")
            .spawn(move |context| orchestrator.run(context));
        #[cfg(test)]
        let broadcast = plant::task(parent, idx, plant::Actor::Broadcast, broadcast);
        (
            (dispatch_from, processed),
            LiveTasks::new(
                [("actor", actor_task), ("orchestrator", orchestrator_task)],
                [("broadcast", broadcast)],
            ),
        )
    }
}

/// Prunable archive configuration for a marshal's finalized stores.
fn archive_config<C>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{prefix}-{name}-metadata"),
        key_partition: format!("{prefix}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{prefix}-{name}-value"),
        compression: None,
        codec_config,
        items_per_section: ARCHIVE_ITEMS_PER_SECTION,
        key_write_buffer: NZUsize!(1024),
        value_write_buffer: NZUsize!(1024),
        replay_buffer: NZUsize!(1024),
    }
}

type NetworkSender<P> = commonware_p2p::simulated::Sender<PublicKeyOf<P>, deterministic::Context>;
type Backup<P> = mpsc::Receiver<(u64, commonware_p2p::Message<PublicKeyOf<P>>)>;
/// A node's Deferred wrapper.
type NodeDeferred<P> = Deferred<deterministic::Context, SchemeOf<P>, App<P>, B<P>, FixedEpocher>;

/// The epoch orchestrator of one incarnation of an honest node.
struct Orchestrator<P: Simplex> {
    idx: usize,
    node: NodeState<P>,
    schemes: Vec<SchemeOf<P>>,
    participants: Vec<PublicKeyOf<P>>,
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    epocher: FixedEpocher,
    genesis: Sha256Digest,
    mailbox: Mailbox<SchemeOf<P>, Standard<B<P>>>,
    deferred: NodeDeferred<P>,
    /// The automaton the engines run: `deferred` behind the automaton checks.
    observed: ObservedMarshal<P, NodeDeferred<P>>,
    finalized: HonestFinalizations,
    votes: MuxHandle<NetworkSender<P>>,
    certificates: MuxHandle<NetworkSender<P>>,
    resolvers: MuxHandle<NetworkSender<P>>,
    vote_backup: Backup<P>,
    certificate_backup: Backup<P>,
    boundaries: mpsc::UnboundedReceiver<(Epoch, Sha256Digest, Exact)>,
    prune: bool,
    stack: Arc<str>,
    term_length: commonware_consensus::types::TermLength,
    optimistic_views: ViewDelta,
    forwarding: commonware_consensus::simplex::ForwardPolicy,
    /// The engine timers, view retention, skip policy and vote tracking.
    knobs: KnobPlan,
    cluster_epoch: Arc<AtomicU64>,
    /// The run's record of each entered epoch's anchor.
    cluster_anchors: Arc<Mutex<BTreeMap<Epoch, Sha256Digest>>>,
    /// Whether the node's marshal storage is the victim of a storage plan, whose
    /// failures stop the marshal actor and close the reporter.
    storage_victim: bool,
}

impl<P: MultiEpochSimplex> Orchestrator<P> {
    /// The last height of `epoch`.
    fn last(&self, epoch: Epoch) -> Height {
        self.epocher
            .last(epoch)
            .expect("the epocher covers every epoch")
    }

    /// The floor of `epoch`'s engine: genesis for epoch 0; otherwise the block
    /// at the last height of the epoch before, as marshal serves it, or the
    /// boundary digest the node recorded when it crossed.
    async fn floor(&self, epoch: Epoch) -> Sha256Digest {
        let Some(previous) = epoch.previous() else {
            return self.genesis;
        };
        #[cfg(test)]
        let from_marshal = !seams::anchors_only();
        #[cfg(not(test))]
        let from_marshal = true;
        if from_marshal && let Some(block) = self.mailbox.get_block(self.last(previous)).await {
            return block.digest();
        }
        reach::record(ANCHOR_FALLBACK);
        #[cfg(test)]
        if seams::anchors_lost() {
            self.node.anchors.lock().clear();
        }
        *self
            .node
            .anchors
            .lock()
            .get(&epoch)
            .expect("a node records the boundary digest before it acknowledges the boundary")
    }

    /// Starts the engine of `epoch` on that epoch's subchannels.
    async fn start_engine(&mut self, context: &deterministic::Context, epoch: Epoch) -> Handle<()> {
        let floor = self.floor(epoch).await;
        let scheme =
            self.schemes[usize::try_from(epoch.get()).expect("epoch fits in usize")].clone();
        let participants: Set<PublicKeyOf<P>> = self
            .participants
            .iter()
            .cloned()
            .try_collect()
            .expect("participants are unique");
        let _ = self.oracle.manager().track(epoch.get(), participants);
        let subchannel = epoch.get();
        let vote = self
            .votes
            .register(subchannel)
            .await
            .expect("vote muxer runs");
        let certificate = self
            .certificates
            .register(subchannel)
            .await
            .expect("certificate muxer runs");
        let resolver = self
            .resolvers
            .register(subchannel)
            .await
            .expect("resolver muxer runs");
        let partition = Cluster::<P>::partition(self.idx, epoch);
        let reported = Arc::new(Mutex::new(ReportedArtifacts::default()));
        *self.node.engine.lock() = Some((epoch, partition.clone(), reported.clone()));
        let reporter = FinalizationTap::new(
            DurabilityTap::new(
                self.deferred.clone(),
                Some((signer_of::<P>(&scheme), reported)),
            ),
            self.finalized.clone(),
        );
        let settings = EngineSettings::from_knobs(&self.knobs);
        let engine = Engine::new(
            wrap_context(
                context.child("engine").with_attribute("epoch", epoch),
                &partition,
            ),
            config::Config {
                blocker: self.oracle.control(self.participants[self.idx].clone()),
                scheme,
                elector: P::elector(self.term_length, self.optimistic_views),
                automaton: self.observed.clone(),
                relay: self.deferred.clone(),
                reporter,
                partition,
                mailbox_size: sizes::mailbox(NZUsize!(1024)),
                epoch,
                floor: Floor::Genesis(floor),
                leader_timeout: knobs::leader_timeout(NonZeroDuration::new_panic(
                    self.knobs.leader_timeout(),
                )),
                certification_timeout: self.knobs.certification_timeout(),
                timeout_retry: NonZeroDuration::new_panic(settings.timeout_retry),
                fetch_timeout: settings.fetch_timeout,
                fetch_retry_delay: settings.fetch_retry_delay,
                view_retention: settings.view_retention,
                skip: settings.skip,
                views_per_section: settings.views_per_section,
                replay_buffer: settings.replay_buffer,
                write_buffer: settings.write_buffer,
                page_cache: CacheRef::new(PAGE_SIZE, sizes::page_cache(PAGE_CACHE_SIZE)),
                strategy: Sequential,
                forward: self.forwarding,
                track_historical_votes: settings.track_historical_votes,
            },
        );
        self.node.entered.lock().insert(epoch);
        self.cluster_anchors.lock().entry(epoch).or_insert(floor);
        self.cluster_epoch.fetch_max(epoch.get(), Ordering::Relaxed);
        engine.start(vote, certificate, resolver)
    }

    /// Hints marshal at the last height of `epoch` when a backup message came
    /// on the subchannel of a later epoch.
    fn hint(&self, epoch: Epoch, message: Option<(u64, commonware_p2p::Message<PublicKeyOf<P>>)>) {
        hint::<P, _>(&self.mailbox, epoch, self.last(epoch), message);
    }

    /// Asks marshal to prune below `last` and waits for both finalized stores
    /// ([`prune_below`]).
    async fn prune(&self, context: &deterministic::Context, last: Height) {
        prune_below::<P, _>(
            context,
            &self.mailbox,
            &self.node.stores,
            self.idx,
            last,
            &self.stack,
        )
        .await;
    }

    async fn run(mut self, context: deterministic::Context) {
        let next = self
            .mailbox
            .get_processed()
            .await
            .map_or(Height::zero(), |processed| processed.height().next());
        let mut epoch = self
            .epocher
            .containing(next)
            .expect("the epocher covers every height")
            .epoch();
        if epoch.get() > MAX_EPOCHS {
            epoch = Epoch::new(MAX_EPOCHS);
        }
        let mut held: Option<Exact> = None;
        loop {
            let engine = self.start_engine(&context, epoch).await;
            #[cfg(test)]
            let engine = plant::task(&context, self.idx, plant::Actor::Epoch, engine);
            let mut engine = engine;
            if let Some(ack) = held.take() {
                ack.acknowledge();
            }
            if self.prune
                && let Some(previous) = epoch.previous()
            {
                let last = self.last(previous);
                while self
                    .mailbox
                    .get_processed()
                    .await
                    .is_none_or(|processed| processed.height() < last)
                {
                    context.sleep(POLL).await;
                }
                self.prune(&context, last).await;
            }
            let (closed, digest, ack) = loop {
                #[cfg(test)]
                if plant::at_boundary(self.idx) {
                    while self.boundaries.is_empty() {
                        select! {
                            vote = self.vote_backup.recv() => self.hint(epoch, vote),
                            certificate = self.certificate_backup.recv() => {
                                self.hint(epoch, certificate);
                            },
                            _ = context.sleep(POLL) => {},
                        }
                    }
                    engine.abort();
                    engine = context.child("planted_end").spawn(|_| async {});
                    context.sleep(POLL).await;
                }
                // The orchestrator ends with its epoch's engine, so the storage
                // oracle judges that end on a storage victim and the liveness
                // check on every other honest node. The select is biased, so an
                // engine that ended wins over a boundary that is also ready.
                let engine_ended = async {
                    let _ = (&mut engine).await;
                };
                select! {
                    _ = engine_ended => return,
                    delivery = self.boundaries.recv() => match delivery {
                        Some(delivery) => break delivery,
                        // The storage oracle judges the stop of a victim's marshal.
                        None if self.storage_victim => return,
                        None => panic!("the marshal reporter outlives the orchestrator"),
                    },
                    vote = self.vote_backup.recv() => self.hint(epoch, vote),
                    certificate = self.certificate_backup.recv() => self.hint(epoch, certificate),
                }
            };
            assert_eq!(
                closed, epoch,
                "node{} was delivered the boundary of epoch {closed} while in epoch {epoch}",
                self.idx
            );
            let next = epoch.next();
            self.node.anchors.lock().insert(next, digest);
            engine.abort();
            let _ = (&mut engine).await;
            epoch = next;
            held = Some(ack);
        }
    }
}

/// Hints `mailbox` at `last`, the last height of the current epoch `epoch`,
/// naming the sender, when the backup `message` came on the subchannel of a
/// later epoch (up to `MAX_EPOCHS`).
fn hint<P: Simplex, V: Variant>(
    mailbox: &Mailbox<SchemeOf<P>, V>,
    epoch: Epoch,
    last: Height,
    message: Option<(u64, commonware_p2p::Message<PublicKeyOf<P>>)>,
) {
    let Some((subchannel, (from, _))) = message else {
        return;
    };
    if subchannel > epoch.get() && subchannel <= MAX_EPOCHS {
        reach::record(HINTED);
        mailbox.hint_finalized(last, NonEmptyVec::new(from));
    }
}

/// Asks the marshal of `mailbox` of node `idx` to prune below `last`, the last
/// height of the epoch the node completed and processed, and waits until both
/// of its finalized stores, which `stores` logs, completed a prune.
///
/// Invariant: completed_epochs_are_pruned. Marshal acts on a request to
/// prune a processed height: within [`PRUNE_WINDOW`] both finalized stores
/// complete a prune, each below at least the newest finalization the node
/// held at or below the requested height. Marshal keeps that finalization
/// and may keep older blocks, so this is the least a request removes.
async fn prune_below<P: Simplex, V: Variant>(
    context: &deterministic::Context,
    mailbox: &Mailbox<SchemeOf<P>, V>,
    stores: &Stores,
    idx: usize,
    last: Height,
    stack: &str,
) {
    let (blocks, certificates) = stores.completed();
    #[cfg(test)]
    let (record, send) = {
        let plant = seams::prune_plant();
        if plant == Some(seams::PrunePlant::AboveFloor) {
            mailbox.prune(Height::new(u64::MAX));
        }
        (
            plant != Some(seams::PrunePlant::Unrequested),
            plant != Some(seams::PrunePlant::Unsent),
        )
    };
    #[cfg(not(test))]
    let (record, send) = (true, true);
    if record {
        stores.request(last);
    }
    if send {
        mailbox.prune(last);
    }
    let deadline = context.current() + PRUNE_WINDOW;
    loop {
        let (blocks_now, certificates_now) = stores.completed();
        if blocks_now > blocks && certificates_now > certificates {
            break;
        }
        assert!(
            context.current() < deadline,
            "Invariant violation: completed_epochs_are_pruned: node{idx} asked marshal to prune \
             below height {}, and its finalized stores completed no prune within {:?}; \
             stack={stack}",
            last.get(),
            PRUNE_WINDOW,
        );
        context.sleep(POLL).await;
    }
    let (Some((blocks_min, _)), Some((certificates_min, Some(newest)))) = stores.latest() else {
        return;
    };
    for (store, min) in [("blocks", blocks_min), ("finalizations", certificates_min)] {
        assert!(
            min >= newest,
            "Invariant violation: completed_epochs_are_pruned: node{idx} asked marshal to prune \
             below height {}, and its {store} store pruned only below height {}, under \
             height {}, the newest finalization it held at or below the requested height; \
             stack={stack}",
            last.get(),
            min.get(),
            newest.get(),
        );
    }
}

/// Starts Byzantine validator `idx`: one disrupter per epoch on that epoch's
/// subchannels, each started once an honest node entered its epoch with the
/// validator's own plan ([`committee::with_own_plan`]). The
/// disrupter of an epoch above zero is stale when `stale` says so. With
/// `lead`, the publisher of epoch 0 of a leading plan, each disrupter
/// publishes its blocks through the publisher of its subchannel's epoch,
/// anchored at genesis in epoch 0 and above it at the block `anchors` holds
/// for that epoch; a stale disrupter's rounds name the epoch before, which
/// holds none of those heights, so it publishes nothing.
#[allow(clippy::too_many_arguments)]
async fn start_byzantine<P: MultiEpochSimplex>(
    context: deterministic::Context,
    idx: usize,
    schemes: Vec<SchemeOf<P>>,
    input: MarshalDisrupterInput,
    stale: Vec<bool>,
    cluster_epoch: Arc<AtomicU64>,
    anchors: Arc<Mutex<BTreeMap<Epoch, Sha256Digest>>>,
    lead: Option<LeadPublisher<P>>,
    channels: commonware_consensus_fuzz_core::NetworkChannels<PublicKeyOf<P>>,
) {
    let (vote, certificate, resolver) = channels;
    let (mux, mut votes) = Muxer::new(context.child("vote_mux"), vote.0, vote.1);
    mux.start();
    let (mux, mut certificates) = Muxer::new(
        context.child("certificate_mux"),
        certificate.0,
        certificate.1,
    );
    mux.start();
    let (mux, mut resolvers) = Muxer::new(context.child("resolver_mux"), resolver.0, resolver.1);
    mux.start();
    context.child("byzantine").spawn(move |context| async move {
        let mut next = 0u64;
        loop {
            let highest = cluster_epoch.load(Ordering::Relaxed);
            while next <= highest.min(MAX_EPOCHS) {
                let index = usize::try_from(next).expect("epoch fits in usize");
                let (epoch, scheme) = if next > 0 && stale[index] {
                    reach::record(STALE);
                    (Epoch::new(next - 1), schemes[index - 1].clone())
                } else {
                    (Epoch::new(next), schemes[index].clone())
                };
                let vote = votes.register(next).await.expect("vote muxer runs");
                let certificate = certificates
                    .register(next)
                    .await
                    .expect("certificate muxer runs");
                let resolver = resolvers.register(next).await.expect("resolver muxer runs");
                let publisher = lead.as_ref().map(|lead| {
                    let entered = Epoch::new(next);
                    let anchor = if next == 0 {
                        disrupter::Publisher::genesis(lead)
                    } else {
                        *anchors
                            .lock()
                            .get(&entered)
                            .expect("an honest node records an epoch's anchor before it enters it")
                    };
                    Arc::new(lead.of_epoch(entered, anchor))
                        as Arc<dyn disrupter::Publisher<PublicKeyOf<P>>>
                });
                let (tape, term_length) = (&input.raw_bytes, input.term_length);
                committee::with_own_plan(tape, idx, term_length, true, || {
                    start_disrupter_with_epoch::<P>(
                        context.child("disrupter").with_attribute("epoch", next),
                        scheme,
                        &input.strategy,
                        input.required_containers,
                        epoch,
                        vote,
                        certificate,
                        resolver,
                        publisher,
                    );
                });
                next += 1;
            }
            context.sleep(POLL).await;
        }
    });
}

/// Which disrupter of each epoch `0..=MAX_EPOCHS` is stale, drawn from `tape`.
fn stale_draws(tape: &[u8]) -> Vec<bool> {
    let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ STALE_TAG).collect());
    (0..=MAX_EPOCHS)
        .map(|epoch| epoch > 0 && stream.random_range(0..STALE_ONE_IN) == STALE_ONE_IN - 1)
        .collect()
}

/// The stale draws ([`stale_draws`]) of Byzantine validator `idx` in the run
/// whose runtime tape is `tape`, over its own tape ([`committee::own_tape`]).
fn byzantine_stale_draws(tape: &[u8], idx: usize) -> Vec<bool> {
    stale_draws(&committee::own_tape(tape, idx))
}

/// The post-GST window of a run whose slowest honest node is at `lowest`:
/// [`MARSHAL_LIVENESS_WINDOW`] plus [`PER_EPOCH_TRANSITION_WINDOW`] for each of
/// the first `boundaries` epochs whose last height is above `lowest`.
fn post_gst_window(epocher: &FixedEpocher, boundaries: u8, lowest: u64) -> Duration {
    let remaining = (0..u64::from(boundaries))
        .filter(|epoch| {
            epocher
                .last(Epoch::new(*epoch))
                .is_some_and(|last| last.get() > lowest)
        })
        .count();
    MARSHAL_LIVENESS_WINDOW
        + PER_EPOCH_TRANSITION_WINDOW * u32::try_from(remaining).expect("at most three")
}

/// The longest post-GST window of any run.
const MAX_POST_GST_WINDOW: Duration = Duration::from_secs(
    MARSHAL_LIVENESS_WINDOW.as_secs()
        + PER_EPOCH_TRANSITION_WINDOW.as_secs() * MAX_BOUNDARIES as u64,
);

/// Invariant: finalizations_belong_to_their_epoch
///
/// Every finalization `mailbox` of honest node `idx` serves for a height it
/// delivered is of the epoch of that height, verifies under that epoch's
/// scheme and under no adjacent epoch's. A height whose finalization marshal
/// no longer serves (pruned, or finalized only by a descendant) is skipped.
async fn check_epoch_certificates<P, V>(
    idx: usize,
    mailbox: &Mailbox<SchemeOf<P>, V>,
    heights: &BTreeSet<Height>,
    epocher: &FixedEpocher,
    provider: &MultiEpochProvider<SchemeOf<P>>,
    stack: &str,
) -> usize
where
    P: Simplex,
    V: Variant,
    SchemeOf<P>: SimplexScheme<V::Commitment>,
{
    let mut checked = 0;
    for height in heights.iter().filter(|height| !height.is_zero()) {
        let Some(finalization) = mailbox.get_finalization(*height).await else {
            continue;
        };
        let epoch = epocher
            .containing(*height)
            .expect("the epocher covers every height")
            .epoch();
        assert_eq!(
            finalization.epoch(),
            epoch,
            "Invariant violation: finalizations_belong_to_their_epoch: node{idx} serves a \
             finalization of epoch {} at height {}, which is in epoch {epoch}; stack={stack}",
            finalization.epoch(),
            height.get(),
        );
        let verifies = |epoch: Epoch| {
            provider
                .scoped(epoch)
                .is_some_and(|scoped| finalization.verify(&mut test_rng(), &scoped, &Sequential))
        };
        assert!(
            verifies(epoch),
            "Invariant violation: finalizations_belong_to_their_epoch: node{idx} serves a \
             finalization at height {} that does not verify under the scheme of epoch \
             {epoch}; stack={stack}",
            height.get(),
        );
        for adjacent in [epoch.previous(), Some(epoch.next())].into_iter().flatten() {
            assert!(
                !verifies(adjacent),
                "Invariant violation: finalizations_belong_to_their_epoch: node{idx} serves a \
                 finalization of epoch {epoch} at height {} that verifies under the scheme of \
                 epoch {adjacent}; stack={stack}",
                height.get(),
            );
        }
        checked += 1;
    }
    checked
}

/// Runs one multi-epoch case (see the module documentation).
fn run_multi_epoch<P: MultiEpochSimplex>(input: MarshalMultiEpochInput) -> Outcome {
    let _reach = reach::RunLog::start();
    let committee = committee::armed();
    let base = input.base.clone();
    let target = input.target_height();
    let epocher = input.epocher();
    let rng = FuzzRng::new(base.raw_bytes.clone());
    let scale = hetero::armed().window_scale(base.term_length, hetero::base(&base));
    let _sizes = sizes::arm(&base.raw_bytes);
    let _storage_io = storage_io::arm(&base.raw_bytes);
    let storage_faults = !storage_io::armed().is_mild();
    let cfg = deterministic::Config::new()
        .with_rng(rng)
        .with_catch_panics(storage_faults)
        .with_timeout(Some(
            FAULT_PHASE
                + scale.scale_window(MAX_POST_GST_WINDOW)
                + progress::DEADLINE_MARGIN
                + if storage_faults {
                    storage_io::STORAGE_IO_EXTRA
                } else {
                    Duration::ZERO
                },
        ));
    modes::record_marshal_disrupter_modes(&input.base);
    modes::record_disrupter_stack::<P>(modes::Variant::Deferred);
    modes::record_multi_epoch(&input);
    modes::record_armed_faults();
    let _disrupter = disrupter::arm(&base.raw_bytes, base.term_length);
    let crash = crash::armed().map(|crash| {
        let mut plan = crash.plan(&base.partition);
        plan.lead_in %= target.get();
        plan
    });
    let liveness = liveness(&input);
    let _suspend = crash
        .is_some()
        .then(|| yielding_sync::scope(yielding_sync::SYNC_SUSPEND_TURNS));
    #[cfg(test)]
    let isolate = seams::isolated();
    #[cfg(test)]
    let shared_namespace = seams::shared_namespace();
    #[cfg(not(test))]
    let shared_namespace = false;

    // Every run crosses an epoch boundary, and each epoch has its disrupter.
    let trace_profile = TraceProfile {
        all_honest: false,
        single_epoch: false,
    };

    let executor = deterministic::Runner::new(cfg);
    let outcome = trace_oracle::start(trace_profile, executor, |mut context| async move {
        let (participants, _) = P::setup(
            &mut context,
            commonware_consensus_fuzz_core::NAMESPACE,
            committee.n,
        );
        let shared = Shared::default();
        let schemes: Vec<Vec<SchemeOf<P>>> = (0..=MAX_EPOCHS)
            .map(|epoch| {
                let namespace = if shared_namespace {
                    epoch_namespace(Epoch::zero())
                } else {
                    epoch_namespace(Epoch::new(epoch))
                };
                P::epoch_schemes(&participants, &namespace, &shared)
            })
            .collect();

        // The storage plan of the crash victim, in force before it is built.
        let mut faults = crash.and_then(|plan| {
            Faults::start(
                plan.victim,
                storage_io::multi_epoch_prefixes(&participants[plan.victim], plan.victim),
                &base.raw_bytes,
            )
        });

        let mut oracle = setup_network::<P>(context.child("network"), participants.clone()).await;
        setup_network_links::<P>(&mut oracle, &participants).await;
        if base.degraded_network {
            degrade::<P>(&mut oracle, &participants, base.degraded_victim).await;
        }
        if let Some(partition) = base.partition.set_partition()
            && crash.is_none()
        {
            apply_partition(&oracle, &participants, Some(partition), &LINK).await;
        }
        // The armed congestion's limits start here, once the baseline links are
        // in place, or at the crash's cut in a crash run.
        if crash.is_none() {
            congestion::apply_armed(&oracle, &participants).await;
        }
        slow::spells(&context, &oracle, &participants);

        let genesis = genesis_block::<P>(participants[0].clone());
        let block_contexts = BlockContextRegistry::<Ctx<P>>::default();
        block_contexts.record(genesis.digest(), genesis.context.clone());
        let mut fault_rng = FuzzRng::new(base.raw_bytes.clone());
        let faulty_config = match base.application {
            ApplicationChoice::AlwaysAccept => {
                FaultyConfig::new(&mut fault_rng, 0, base.term_length)
            }
            ApplicationChoice::Faulty => {
                FaultyConfig::rejecting_term_ends(MAX_TWINS_ROUNDS, base.term_length)
            }
        };
        let rejects = <App<P> as TwinsBlockBuilder<P>>::rejects;
        let stack: Arc<str> = format!(
            "multi_epoch epoch_length={} boundaries={} post_boundary_blocks={} prune={} \
             application={} marshal=deferred",
            input.epoch_length,
            input.boundaries,
            input.post_boundary_blocks,
            input.prune_completed_epochs,
            base.application,
        )
        .into();
        let cluster = Cluster::<P> {
            participants: participants.clone(),
            schemes: schemes.clone(),
            epocher: epocher.clone(),
            genesis: genesis.clone(),
            block_contexts: block_contexts.clone(),
            log: FinalizedLog::default(),
            finalized: HonestFinalizations::default(),
            stack: stack.clone(),
            input: input.clone(),
            faulty_config,
            cluster_epoch: Arc::new(AtomicU64::new(0)),
            anchors: Arc::default(),
            max_pending_acks: sizes::max_pending_acks(MAX_PENDING_ACKS),
            certification_agreement: CertificationAgreementInvariant::new(
                stack.clone(),
                MarshalChoice::Deferred,
                base.term_length,
            ),
            header_mismatch: (0..participants.len())
                .map(|_| {
                    HeaderMismatchInvariant::new(
                        base.application,
                        faulty_config,
                        rejects,
                        block_contexts.clone(),
                        MarshalChoice::Deferred,
                        stack.clone(),
                    )
                })
                .collect(),
            probe_input: format!("{input:?}").into(),
            nodes: (0..participants.len()).map(|_| NodeState::new()).collect(),
        };

        let mut honest: Vec<usize> = Vec::new();
        let mut victim_task = None;
        // The tasks of every honest node the liveness check watches: neither
        // a Byzantine slot nor a storage plan's victim.
        let live = HonestTasks::default();
        for (idx, validator) in participants.iter().enumerate() {
            if committee::byzantine(committee).contains(&idx) {
                let channels =
                    register_engine_networks::<P>(&context, &oracle, validator.clone()).await;
                let byzantine = context
                    .child("validator")
                    .with_attribute("public_key", validator);
                // A leading plan publishes the Disrupters' blocks on a
                // block-gossip engine of the Byzantine node's own. Each
                // Byzantine validator follows its own plan.
                let (tape, term_length) = (&base.raw_bytes, base.term_length);
                let plan = committee::with_own_plan(tape, idx, term_length, true, disrupter::plan);
                let lead = if plan.lead {
                    Some(
                        LeadPublisher::<P>::start(
                            byzantine.child("lead_publisher"),
                            &oracle,
                            validator,
                            epocher.clone(),
                            genesis.digest(),
                            cluster.block_contexts.clone(),
                        )
                        .await,
                    )
                } else {
                    None
                };
                let stale = byzantine_stale_draws(&base.raw_bytes, idx);
                #[cfg(test)]
                let stale = seams::stale(stale);
                start_byzantine::<P>(
                    byzantine,
                    idx,
                    schemes.iter().map(|by| by[idx].clone()).collect(),
                    base.clone(),
                    stale,
                    cluster.cluster_epoch.clone(),
                    cluster.anchors.clone(),
                    lead,
                    channels,
                )
                .await;
                continue;
            }
            match crash.filter(|plan| plan.victim == idx) {
                Some(plan) => {
                    let (task, parent) = node_task(&context).await;
                    let (_, tasks) = cluster
                        .start_honest(&mut oracle, &parent, idx, plan.ack_delay)
                        .await;
                    match &faults {
                        Some(faults) => faults.started(&context, tasks.into_storage()),
                        None => live.watch(idx, tasks),
                    }
                    victim_task = Some(task);
                }
                None => {
                    let (_, tasks) = cluster
                        .start_honest(&mut oracle, &context, idx, Duration::ZERO)
                        .await;
                    live.watch(idx, tasks);
                }
            }
            honest.push(idx);
        }
        let apps: Vec<_> = honest
            .iter()
            .map(|idx| (*idx, cluster.nodes[*idx].application.clone()))
            .collect();
        clog::open_when(&context, || {
            let (clock, apps) = (context.child("clog_progress"), apps.clone());
            async move {
                while !apps.iter().any(|(_, app)| highest_delivered(app) > 0) {
                    clock.sleep(POLL).await;
                }
            }
        });
        #[cfg(test)]
        if let Some(idx) = isolate {
            seams::isolate_in_epoch_one::<P>(&context, &oracle, &participants, idx, &cluster);
        }

        let hold_to_gst = crash.is_some() || slow::slowed_run();
        let gst = context.current() + FAULT_PHASE;
        let mut restarts = Vec::new();
        if let (Some(plan), Some(task)) = (crash, victim_task) {
            let idx = plan.victim;
            let node = cluster.nodes[idx].clone();
            let deadline = context.current() + crash::MAX_START;
            while highest_delivered(&node.application) < plan.lead_in
                && context.current() < deadline
            {
                context.sleep(POLL).await;
            }
            let mailbox = node.mailbox.lock().take().expect("the victim is running");
            let before = Observed::read(&context, &mailbox, &node.application, idx, &stack).await;
            // Every honest node runs until the harness drops its handle to the
            // victim's mailbox.
            live.check();
            drop(mailbox);
            congestion::apply_armed(&oracle, &participants).await;
            apply_partition(&oracle, &participants, Some(&plan.cut), &LINK).await;
            channel_cut::activate::<PublicKeyOf<P>>(&context);
            context.sleep(plan.isolate).await;
            check_ingress(
                &context,
                "public_key",
                &honest_keys::<P>(&participants, &honest),
                Sample::Optional,
            );
            #[cfg(test)]
            storage_io::seams::stray_panic(&context).await;
            if let Some(faults) = &faults {
                faults.before_crash(&context).await;
            }
            // Every honest node runs up to the planned crash.
            live.check();
            live.forget(idx);
            task.abort();
            let _ = task.await;
            let record = node.engine.lock().take();
            if let Some((epoch, partition, reported)) = record {
                let scheme = &schemes[usize::try_from(epoch.get()).expect("epoch fits")][idx];
                let journaled =
                    journaled_votes::<P>(context.child("crash"), scheme, &partition, 0).await;
                check_reported_durable(&participants[idx], &reported.lock(), &journaled);
            }
            reschedule().await;
            if let Some(faults) = faults.as_mut() {
                faults
                    .flip(&context, async |partition, read| {
                        let epoch = partition.rsplit_once("-e")?.1.parse::<usize>().ok()?;
                        let records = try_journaled_votes::<P>(
                            context
                                .child("storage_io")
                                .with_attribute("partition", partition),
                            schemes.get(epoch)?.get(idx)?,
                            partition,
                            read,
                        )
                        .await;
                        Some(records.map_err(|error| format!("{error:?}")))
                    })
                    .await;
            }
            crash::note_crash(highest_delivered(&node.application) > 0);
            let stores = node.stores.clone();
            #[cfg_attr(not(test), allow(unused_mut))]
            let mut at_crash = before.claiming(
                |height| stores.durable_finalization(height),
                &node.application,
                cluster.max_pending_acks,
            );
            #[cfg(test)]
            let plant = super::runner::seams::take_crash_plant();
            #[cfg(test)]
            at_crash.plant(plant);
            context.sleep(plan.down).await;
            // Every incarnation that starts, also one that a storage plan
            // stops again, continues the delivery log.
            let mut incarnations = Vec::new();
            let mut start = async |parent: &deterministic::Context| {
                let delivered = node.application.delivered();
                let at = delivered.len();
                let bracket = at_crash.bracket_after(incarnations.last(), &delivered);
                let ((from, processed), tasks) = cluster
                    .start_honest(&mut oracle, parent, idx, Duration::ZERO)
                    .await;
                #[cfg(test)]
                let from = super::runner::seams::recovered(plant, &incarnations, from);
                incarnations.push(Recovery {
                    restart: Restart { at, from },
                    bracket,
                    processed,
                });
                (from, tasks)
            };
            let restarted = match faults.as_ref() {
                Some(faults) if faults.down() => Restarted::Down,
                Some(faults) => {
                    faults
                        .restart(&context, async |parent| {
                            let (up, tasks) = start(parent).await;
                            (up, tasks.into_storage())
                        })
                        .await
                }
                None => {
                    let (_task, parent) = node_task(&context).await;
                    let (up, tasks) = start(&parent).await;
                    live.watch(idx, tasks);
                    Restarted::Up(up)
                }
            };
            if let Restarted::Up(_) = restarted {
                if faults.as_ref().is_none_or(Faults::checks_restart) {
                    let mailbox = node
                        .mailbox
                        .lock()
                        .clone()
                        .expect("the restarted node is running");
                    at_crash
                        .check_retained(idx, &incarnations, &mailbox, || stores.floors(), &stack)
                        .await;
                }
                fault_budget::healed(idx, Fault::Crashed);
            }
            if !incarnations.is_empty() {
                restarts.push((idx, restarts_of(&incarnations)));
            }
            if let Some(faults) = &faults {
                faults.check();
            }
        }
        // A flip that changed the victim's storage checks safety only.
        let liveness = match &faults {
            Some(faults) if faults.safety_only() => {
                faults.enter_safety_only();
                Liveness::SafetyOnly
            }
            _ => liveness,
        };
        // The victim, when it stays down to the end.
        let down = || {
            faults
                .as_ref()
                .filter(|faults| faults.down())
                .and(crash)
                .map(|plan| plan.victim)
        };

        let finish = async || {
            if let Some(faults) = &faults {
                faults.settle().await;
                faults.check();
            }
            reach::record(reach::labels::oracle::SAFETY_MEASURED);
            invariants::check_all_blocks(
                &apps,
                genesis.digest(),
                Height::zero(),
                &restarts,
                &|context| rejects(base.application, faulty_config, context),
                None,
            );
            invariants::check_finalized_delivery(&apps, &cluster.finalized, &cluster.log, &stack);
            // Every proposer of a committee without a Byzantine validator
            // registers the context of each block it builds.
            if committee::byzantine(committee).is_empty() {
                invariants::check_block_contexts_registered(&cluster.header_mismatch);
            }
            invariants::check_network_blocks(&oracle, &participants, |index| {
                honest.contains(&index)
            })
            .await;
            for (idx, app) in &apps {
                let mailbox = cluster.nodes[*idx].mailbox.lock().clone();
                let Some(mailbox) = mailbox.filter(|_| down() != Some(*idx)) else {
                    continue;
                };
                let provider = MultiEpochProvider::new(schemes.iter().map(|by| by[*idx].clone()));
                let heights: BTreeSet<Height> = app
                    .delivered()
                    .into_iter()
                    .map(|(height, _)| height)
                    .collect();
                #[cfg(test)]
                storage_io::seams::stray_panic_for(
                    &context,
                    storage_io::seams::Plant::StrayInEndChecks,
                )
                .await;
                check_epoch_certificates::<P, _>(
                    *idx, &mailbox, &heights, &epocher, &provider, &stack,
                )
                .await;
            }
            // A reader that fails in the reads above drops its reply, which
            // they skip: its stop or stray panic is judged here.
            if let Some(faults) = &faults {
                faults.end().await;
                faults.check();
            }
            // Every honest node runs up to the end of the run.
            live.check();
            let state = context.auditor().state();
            let up: Vec<usize> = honest
                .iter()
                .copied()
                .filter(|idx| down() != Some(*idx))
                .collect();
            check_ingress_at_end(
                &context,
                "public_key",
                &honest_keys::<P>(&participants, &up),
            );
            Outcome {
                target,
                checked: liveness == Liveness::Checked,
                epochs: honest
                    .iter()
                    .map(|idx| (*idx, cluster.nodes[*idx].highest_epoch()))
                    .collect(),
                delivered: apps
                    .iter()
                    .map(|(idx, app)| (*idx, highest_delivered(app)))
                    .collect(),
                state,
                #[cfg(test)]
                end: commonware_utils::SystemTimeExt::epoch(&context.current()),
            }
        };
        let driver = MultiEpochDriver::<P, _, _> {
            oracle: &oracle,
            participants: &participants,
            apps: &apps,
            target: target.get(),
            liveness,
            gst: hold_to_gst.then_some(gst),
            epocher: &epocher,
            boundaries: input.boundaries,
            scale,
            stack: &stack,
            #[cfg(test)]
            isolate: isolate.map(|idx| (&oracle, idx)),
            finish,
        };
        progress::run_three_phase(&context, &oracle, &participants, driver).await
    });
    record_lowest_epoch(&outcome.epochs);
    outcome
}

/// Records the lowest of `epochs`, the highest epoch each honest node
/// entered.
fn record_lowest_epoch(epochs: &[(usize, Epoch)]) {
    let lowest = epochs
        .iter()
        .map(|(_, epoch)| epoch.get())
        .min()
        .unwrap_or(0);
    reach::record(LOWEST_EPOCH[lowest.min(MAX_EPOCHS) as usize]);
}

/// The public keys of the honest nodes `honest`.
fn honest_keys<P: Simplex>(
    participants: &[PublicKeyOf<P>],
    honest: &[usize],
) -> Vec<PublicKeyOf<P>> {
    honest
        .iter()
        .map(|idx| participants[*idx].clone())
        .collect()
}

/// Gives validator `victim`'s links the degraded link of the basic target
/// until GST.
async fn degrade<P: Simplex>(
    oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    participants: &[PublicKeyOf<P>],
    victim: usize,
) {
    let degraded = super::runner::degraded_link();
    for peer in (0..participants.len()).filter(|peer| *peer != victim) {
        for (from, to) in [(victim, peer), (peer, victim)] {
            commonware_consensus_fuzz_core::utils::set_link(
                oracle,
                participants[from].clone(),
                participants[to].clone(),
                slow::link(from, to, &degraded),
            )
            .await
            .unwrap();
        }
    }
}

/// The [`progress::ThreePhaseDriver`] of a multi-epoch run: phase 1 until every
/// honest node reaches `target`, or until `gst` when the run holds its faults
/// to GST; then the lift of the slow verification, the heal and, unless every
/// honest node is at the target, the post-GST wait for every honest node below
/// it. A checked run's window is stretched by `scale`; a safety-only run waits
/// at most [`progress::SAFETY_TAIL_WINDOW`], which outlasts [`PRUNE_WINDOW`].
/// The run ends with `finish`, its end-of-run checks.
struct MultiEpochDriver<'a, P: Simplex, Bk: Block, F> {
    /// The network of the run.
    oracle: &'a Oracle<PublicKeyOf<P>, deterministic::Context>,
    /// The participants, in index order.
    participants: &'a [PublicKeyOf<P>],
    /// The honest nodes' applications, by participant index.
    apps: &'a [(
        usize,
        commonware_consensus::simplex::marshal::mocks::application::Application<Bk>,
    )],
    /// The height every honest node must reach.
    target: u64,
    /// Whether the run checks liveness.
    liveness: Liveness,
    /// The run's GST, when it holds its faults to GST.
    gst: Option<SystemTime>,
    /// The run's epocher.
    epocher: &'a FixedEpocher,
    /// The epoch boundaries the run crosses.
    boundaries: u8,
    /// The slowest engine's stretch of the post-GST window.
    scale: WindowScale,
    /// The run's stack label.
    stack: &'a str,
    /// The network and the honest node a test cuts off right after the heal.
    #[cfg(test)]
    isolate: Option<(&'a Oracle<PublicKeyOf<P>, deterministic::Context>, usize)>,
    /// The end-of-run checks.
    finish: F,
}

impl<P, Bk, F, T> progress::ThreePhaseDriver for MultiEpochDriver<'_, P, Bk, F>
where
    P: Simplex,
    Bk: Block,
    F: AsyncFnOnce() -> T,
{
    type Key = PublicKeyOf<P>;
    type EndResult = T;

    fn mode(&self) -> HealMode {
        heal_mode(self.liveness)
    }

    fn baseline(&self) -> BaselineTopology {
        BaselineTopology::full_mesh(self.participants.len(), &LINK)
    }

    fn failure_prefix(&self, _healed: bool) -> &'static str {
        NO_POST_GST_PROGRESS
    }

    async fn run_fault_phase(&mut self, context: &deterministic::Context) -> FaultPhaseOutcome {
        let targets: Vec<(usize, u64)> = self
            .apps
            .iter()
            .map(|(idx, _)| (*idx, self.target))
            .collect();
        let early = match self.gst {
            None => wait_for_targets(context, self.apps, &targets, FAULT_PHASE).await,
            Some(gst) => {
                context.sleep_until(gst).await;
                false
            }
        };
        hetero::lift();
        // Temporary bandwidth and backlog limits lift first, so what they held
        // arrives within its link's latency and the heal's barrier finds the
        // congestion healed.
        congestion::clear_temporary(self.oracle, self.participants).await;
        // A temporary channel cut heals before anything held is released.
        channel_cut::heal_temporary::<PublicKeyOf<P>>();
        if early {
            FaultPhaseOutcome::CompletedBeforeGst
        } else {
            FaultPhaseOutcome::Heal
        }
    }

    async fn after_heal(&mut self, _context: &deterministic::Context, _healed_at: SystemTime) {
        #[cfg(test)]
        if let Some((oracle, idx)) = self.isolate {
            seams::cut_off::<P>(oracle, self.participants, idx).await;
        }
    }

    async fn plan_post_gst(
        &mut self,
        _context: &deterministic::Context,
        _healed_at: Option<SystemTime>,
    ) -> PostGstPlan {
        let (nodes, baselines): (Vec<usize>, Vec<u64>) = self
            .apps
            .iter()
            .map(|(idx, app)| (*idx, highest_delivered(app)))
            .filter(|(_, baseline)| *baseline < self.target)
            .unzip();
        if nodes.is_empty() {
            if self.liveness == Liveness::Checked {
                reach::record(UNMEASURED);
            }
            return PostGstPlan::Unmeasured;
        }
        let watches = progress::watch(&nodes, &baselines, TargetPolicy::Fixed(self.target));
        let lowest = baselines.iter().copied().min().unwrap_or(0);
        PostGstPlan::Wait {
            watches,
            progress_window: self.scale.scale_window(post_gst_window(
                self.epocher,
                self.boundaries,
                lowest,
            )),
            safety_tail: progress::SAFETY_TAIL_WINDOW,
        }
    }

    async fn wait_gate(
        &mut self,
        context: &deterministic::Context,
        phase: &Phase<'_>,
        watches: &[progress::Watch],
    ) -> bool {
        let watched: Vec<(usize, u64)> = watches
            .iter()
            .map(|watch| (watch.node, watch.target))
            .collect();
        let reached = wait_for_targets(context, self.apps, &watched, phase.window).await;
        #[cfg(test)]
        seams::record_gate(reached);
        reached
    }

    async fn current_progress(&mut self, node: usize) -> u64 {
        delivered(self.apps, node)
    }

    fn on_stall(
        &mut self,
        context: &deterministic::Context,
        _stall: &progress::Stall<'_>,
    ) -> Option<String> {
        Some(stall_state(
            context,
            self.apps,
            |node| state_bounds::Node::public_key(&self.participants[node]),
            self.stack,
        ))
    }

    async fn check_safety(self, _context: &deterministic::Context, _outcome: PipelineOutcome) -> T {
        (self.finish)().await
    }
}

/// Test seams of the multi-epoch runner.
#[cfg(test)]
pub(super) mod seams {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static ISOLATED: Cell<Option<usize>> = const { Cell::new(None) };
        static SHARED_NAMESPACE: Cell<bool> = const { Cell::new(false) };
        static ANCHORS_ONLY: Cell<bool> = const { Cell::new(false) };
        static PRUNE_PLANT: Cell<Option<PrunePlant>> = const { Cell::new(None) };
        static ANCHORS_LOST: Cell<bool> = const { Cell::new(false) };
        static GATE: Cell<Option<bool>> = const { Cell::new(None) };
        static CURRENT: Cell<bool> = const { Cell::new(false) };
        static LATE: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// How long [`late_boundaries`] holds each boundary delivery.
    pub(super) const LATE_BOUNDARY: Duration = Duration::from_secs(5);

    /// Plants an honest node `idx` whose orchestrator gets each boundary
    /// delivery [`LATE_BOUNDARY`] late, on this thread's later coding runs.
    pub(crate) fn late_boundaries_of(idx: usize) -> Planted {
        LATE.set(Some(idx));
        Planted(|| LATE.set(None))
    }

    /// The boundary deliveries `boundaries` of node `idx`, each forwarded
    /// [`LATE_BOUNDARY`] late by a task under `context` while
    /// [`late_boundaries_of`] names the node; else `boundaries`.
    pub(super) fn late_boundaries(
        context: &deterministic::Context,
        idx: usize,
        mut boundaries: mpsc::UnboundedReceiver<(Epoch, Sha256Digest, Exact)>,
    ) -> mpsc::UnboundedReceiver<(Epoch, Sha256Digest, Exact)> {
        if LATE.get() != Some(idx) {
            return boundaries;
        }
        let (sender, late) = mpsc::unbounded_channel();
        context
            .child("late_boundaries")
            .spawn(move |context| async move {
                while let Some(delivery) = boundaries.recv().await {
                    context.sleep(LATE_BOUNDARY).await;
                    if sender.send(delivery).is_err() {
                        return;
                    }
                }
            });
        late
    }

    /// Makes the disrupter of every epoch current on this thread's later runs.
    pub(crate) fn current_disrupters() -> Planted {
        CURRENT.set(true);
        Planted(|| CURRENT.set(false))
    }

    /// The stale `draws`, none while [`current_disrupters`] holds.
    pub(super) fn stale(draws: Vec<bool>) -> Vec<bool> {
        if CURRENT.get() {
            vec![false; draws.len()]
        } else {
            draws
        }
    }

    /// Records whether the post-GST gate of a run on this thread met its
    /// targets.
    pub(super) fn record_gate(reached: bool) {
        GATE.set(Some(reached));
    }

    /// Whether the last post-GST gate on this thread met its targets, `None`
    /// when none ran since the last call.
    pub(crate) fn take_gate() -> Option<bool> {
        GATE.take()
    }

    /// Resets a planted seam when it drops, also when the test unwinds.
    #[must_use = "the seam resets when the guard drops"]
    pub(crate) struct Planted(fn());

    impl Drop for Planted {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// A fault planted into the pruning of completed epochs.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum PrunePlant {
        /// A finalized store asked to prune removes nothing.
        NoOp,
        /// A finalized store asked to prune below a height removes that height
        /// too.
        PastBoundary,
        /// A node records its request to prune but never sends it to marshal.
        Unsent,
        /// A node sends its request to prune without recording it.
        Unrequested,
        /// Marshal forwards every request to its stores as height zero.
        Zero,
        /// A finalized store asked to prune below a height also loses the
        /// highest height above it that it held, planted into what the prune
        /// check reads back.
        LostAbove,
        /// A node also asks marshal to prune above any processed floor before
        /// each request.
        AboveFloor,
    }

    /// Plants `plant` into the pruning of this thread's later runs.
    pub(crate) fn plant_prune(plant: PrunePlant) -> Planted {
        PRUNE_PLANT.set(Some(plant));
        Planted(|| PRUNE_PLANT.set(None))
    }

    pub(super) fn prune_plant() -> Option<PrunePlant> {
        PRUNE_PLANT.get()
    }

    /// Plants a marshal that never serves a boundary block to the floor of an
    /// engine, so every engine above epoch 0 starts from a recorded boundary
    /// digest.
    pub(crate) fn use_anchors_only() -> Planted {
        ANCHORS_ONLY.set(true);
        Planted(|| ANCHORS_ONLY.set(false))
    }

    pub(super) fn anchors_only() -> bool {
        ANCHORS_ONLY.get()
    }

    /// Plants a node that loses every boundary digest it recorded.
    pub(crate) fn lose_anchors() -> Planted {
        ANCHORS_LOST.set(true);
        Planted(|| ANCHORS_LOST.set(false))
    }

    pub(super) fn anchors_lost() -> bool {
        ANCHORS_LOST.get()
    }

    /// Plants an honest node `idx` cut off from every peer from the time it
    /// enters epoch 1 to the end of the run, the heal included.
    pub(crate) fn isolate(idx: usize) -> Planted {
        ISOLATED.set(Some(idx));
        Planted(|| ISOLATED.set(None))
    }

    pub(super) fn isolated() -> Option<usize> {
        ISOLATED.get()
    }

    /// Plants one namespace for every epoch's schemes.
    pub(crate) fn share_namespace() -> Planted {
        SHARED_NAMESPACE.set(true);
        Planted(|| SHARED_NAMESPACE.set(false))
    }

    pub(super) fn shared_namespace() -> bool {
        SHARED_NAMESPACE.get()
    }

    /// Removes every link to and from node `idx`.
    pub(super) async fn cut_off<P: Simplex>(
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        idx: usize,
    ) {
        for (peer, key) in participants.iter().enumerate() {
            if peer != idx {
                let _ = oracle
                    .remove_link(participants[idx].clone(), key.clone())
                    .await;
                let _ = oracle
                    .remove_link(key.clone(), participants[idx].clone())
                    .await;
            }
        }
    }

    /// Cuts node `idx` off once it entered epoch 1.
    pub(super) fn isolate_in_epoch_one<P: Simplex>(
        context: &deterministic::Context,
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        idx: usize,
        cluster: &Cluster<P>,
    ) {
        let (oracle, participants) = (oracle.clone(), participants.to_vec());
        let node = cluster.nodes[idx].clone();
        context.child("isolate").spawn(move |context| async move {
            while node.highest_epoch() < Epoch::new(1) {
                context.sleep(POLL).await;
            }
            cut_off::<P>(&oracle, &participants, idx).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            block_disrupter::{LED_IN_FIRST_EPOCH, LED_IN_LATER_EPOCH},
            input::LAST_VALIDATOR,
            runner::seams as runner_seams,
        },
        *,
    };
    use commonware_consensus::{
        Handoff,
        simplex::{ForwardPolicy, marshal::mocks::harness::NUM_VALIDATORS},
        types::{Round, TermLength, View},
    };
    use commonware_consensus_fuzz_core::{
        N4F0C4, N4F1C3,
        fault_envelope::Plans,
        hetero::{HANDOFF, HeteroMode, HeteroPlan, LOOKAHEAD, Pattern, TIMERS},
        strategy::StrategyChoice,
        utils::Partition,
    };
    use commonware_runtime::Runner as _;
    use commonware_utils::NZU32;
    use std::panic;

    type Mock = SimplexCertificateMock;

    pub(super) fn decode(data: &[u8]) -> FaultEnvelope<MarshalMultiEpochInput> {
        super::super::framing::FramedMultiEpoch::decode(data).into_inner()
    }

    /// Planted control of the block-context check of a committee without a
    /// Byzantine validator: a refused block without its context fails the
    /// run.
    #[test]
    fn an_unregistered_refused_block_fails_an_n4f0c4_run() {
        let _committee = committee::arm_configuration(N4F0C4);
        let _planted = invariants::seams::plant_unregistered_refusal();
        let message = failure(|| {
            run_multi_epoch::<Mock>(input(2, 1, 1, false, vec![9; 16]));
        });
        assert!(
            message.starts_with(invariants::UNREGISTERED_BLOCK_CONTEXTS),
            "{message}"
        );
    }

    /// The first Byzantine validator keeps the run's stale draws, and the
    /// second draws its own: on some tape the two differ.
    #[test]
    fn each_byzantine_validator_draws_its_own_stale_disrupters() {
        let tapes = || (0..=u8::MAX).map(|byte| vec![byte; 8]);
        for tape in tapes() {
            assert_eq!(byzantine_stale_draws(&tape, 0), stale_draws(&tape));
        }
        assert!(
            tapes().any(|tape| byzantine_stale_draws(&tape, 1) != byzantine_stale_draws(&tape, 0))
        );
    }

    /// A checked base input: single-view terms, no lookahead, handoff `Wait`,
    /// the always-accepting application, a connected reliable network.
    fn base(raw_bytes: Vec<u8>) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            raw_bytes,
            required_containers: 0,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
            height_offset: super::super::HeightOffset::Zero,
            application: ApplicationChoice::AlwaysAccept,
            degraded_network: false,
            degraded_victim: LAST_VALIDATOR,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    pub(super) fn input(
        epoch_length: u8,
        boundaries: u8,
        post_boundary_blocks: u8,
        prune_completed_epochs: bool,
        raw_bytes: Vec<u8>,
    ) -> MarshalMultiEpochInput {
        let mut base = base(raw_bytes);
        base.required_containers =
            target_height(epoch_length, boundaries, post_boundary_blocks).get();
        MarshalMultiEpochInput {
            epoch_length,
            boundaries,
            post_boundary_blocks,
            prune_completed_epochs,
            base,
        }
    }

    /// The envelope of `input` with the plans drawn from `plan_bytes`.
    pub(super) fn envelope(
        input: MarshalMultiEpochInput,
        plan_bytes: &[u8],
    ) -> FaultEnvelope<MarshalMultiEpochInput> {
        FaultEnvelope::new(input, Plans::of(plan_bytes, 0))
    }

    /// The panic message of `run`, which must fail.
    pub(super) fn failure(run: impl FnOnce()) -> String {
        let payload =
            panic::catch_unwind(panic::AssertUnwindSafe(run)).expect_err("the run must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .expect("a panic carries a string")
    }

    #[test]
    fn target_height_is_inside_the_last_epoch() {
        for epoch_length in MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH {
            let epocher = FixedEpocher::new(NZU64!(u64::from(epoch_length)));
            for boundaries in 1..=MAX_BOUNDARIES {
                for post in 1..=epoch_length {
                    let target = target_height(epoch_length, boundaries, post);
                    let info = epocher.containing(target).unwrap();
                    assert_eq!(info.epoch(), Epoch::new(u64::from(boundaries)));
                    assert_eq!(target.get() - info.first().get() + 1, u64::from(post));
                    assert!(info.epoch().get() < MAX_EPOCHS);
                }
            }
        }
        assert_eq!(target_height(2, 1, 1), Height::new(2));
        assert_eq!(target_height(4, 3, 4), Height::new(15));
    }

    /// The empty input decodes to the smallest fault-free run: two heights per
    /// epoch, one boundary, the first height of epoch 1, no pruning, no axis.
    #[test]
    fn empty_input_decodes_to_the_baseline() {
        let envelope = decode(&[]);
        let input = &envelope.inner;
        assert_eq!(
            (
                input.epoch_length,
                input.boundaries,
                input.post_boundary_blocks,
                input.prune_completed_epochs
            ),
            (2, 1, 1, false)
        );
        assert_eq!(input.base.required_containers, 2);
        assert_eq!(envelope.axes.bits(), 0);
    }

    /// Every decoded input stays inside its ranges.
    #[test]
    fn decoded_inputs_stay_in_range() {
        for seed in 0u16..512 {
            let data: Vec<u8> = (0..48u16)
                .map(|i| (seed.wrapping_mul(31).wrapping_add(i * 7)) as u8)
                .collect();
            let input = decode(&data).inner;
            assert!((MIN_EPOCH_LENGTH..=MAX_EPOCH_LENGTH).contains(&input.epoch_length));
            assert!((1..=MAX_BOUNDARIES).contains(&input.boundaries));
            assert!((1..=input.epoch_length).contains(&input.post_boundary_blocks));
            assert_eq!(input.base.required_containers, input.target_height().get());
        }
    }

    /// The provider gives each epoch its own scheme over the same identities;
    /// the round-robin elector moves the first leader of an epoch one
    /// participant on per epoch, through every participant.
    #[test]
    fn epochs_rotate_leaders_and_separate_namespaces() {
        deterministic::Runner::default().start(|mut context| async move {
            let (participants, _) = Mock::setup(
                &mut context,
                commonware_consensus_fuzz_core::NAMESPACE,
                NUM_VALIDATORS,
            );
            let shared = Shared::default();
            let schemes: Vec<_> = (0..=MAX_EPOCHS)
                .map(|epoch| {
                    Mock::epoch_schemes(&participants, &epoch_namespace(Epoch::new(epoch)), &shared)
                })
                .collect();
            let set: Set<_> = participants.iter().cloned().try_collect().unwrap();
            for by_participant in &schemes {
                for (idx, scheme) in by_participant.iter().enumerate() {
                    assert_eq!(signer_of::<Mock>(scheme), Participant::new(idx as u32));
                    assert_eq!(
                        commonware_cryptography::certificate::Roster::participants(scheme),
                        &set
                    );
                }
            }
            let elector = commonware_consensus::simplex::elector::Config::<SchemeOf<Mock>>::build(
                Mock::elector(TermLength::ONE, ViewDelta::zero()),
                &set,
            );
            let leaders: Vec<_> = (0..4)
                .map(|epoch| {
                    commonware_consensus::simplex::elector::Elector::<SchemeOf<Mock>>::elect(
                        &elector,
                        Round::new(Epoch::new(epoch), View::new(1)),
                        (),
                    )
                })
                .collect();
            let distinct: BTreeSet<_> = leaders.iter().collect();
            assert_eq!(distinct.len(), 4, "{leaders:?}");
            for epoch in 0..3 {
                assert_eq!(
                    leaders[epoch + 1].get(),
                    (leaders[epoch].get() + 1) % 4,
                    "{leaders:?}"
                );
            }
            assert_ne!(
                epoch_namespace(Epoch::zero()),
                epoch_namespace(Epoch::new(1))
            );
        });
    }

    /// The window adds one transition allowance per boundary the slowest node
    /// has not crossed.
    #[test]
    fn post_gst_window_counts_uncrossed_boundaries() {
        let epocher = FixedEpocher::new(NZU64!(2));
        assert_eq!(
            post_gst_window(&epocher, 3, 0),
            MARSHAL_LIVENESS_WINDOW + PER_EPOCH_TRANSITION_WINDOW * 3
        );
        assert_eq!(
            post_gst_window(&epocher, 3, 1),
            MARSHAL_LIVENESS_WINDOW + PER_EPOCH_TRANSITION_WINDOW * 2
        );
        assert_eq!(post_gst_window(&epocher, 3, 5), MARSHAL_LIVENESS_WINDOW);
        assert!(post_gst_window(&epocher, 3, 0) <= MAX_POST_GST_WINDOW);
    }

    /// A run that prunes completed epochs checks safety only; an unpruned run
    /// keeps the liveness contract of the basic target.
    #[test]
    fn pruned_runs_check_safety_only() {
        assert_eq!(
            liveness(&input(2, 1, 1, true, vec![1, 2, 3])),
            Liveness::SafetyOnly
        );
        assert_eq!(
            liveness(&input(2, 1, 1, false, vec![1, 2, 3])),
            Liveness::Checked
        );
    }

    /// The adversary smoke test of the multi-epoch lead: a run whose current
    /// Disrupters lead every view they can passes its checks, and the
    /// Disrupter led a block in epoch 0 and one after the boundary, each
    /// through the publisher of its epoch.
    #[test]
    fn a_leading_disrupter_in_every_epoch_passes() {
        let _plan = disrupter::force(disrupter::Plan {
            always_active: true,
            noise: false,
            lead: true,
            receivers: disrupter::Receivers::Both,
            join: false,
        });
        let _current = seams::current_disrupters();
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input(4, 1, 3, false, vec![]), &[]));
        for led in [LED_IN_FIRST_EPOCH, LED_IN_LATER_EPOCH] {
            assert!(
                reach::count(led) > 0,
                "{led} not reached: {:?}",
                reach::snapshot()
            );
        }
    }

    /// A live control of RF-8 on the multi-epoch runner: an honest node that
    /// blocks another honest node fails the end-of-run check.
    #[test]
    #[should_panic(expected = "RF-8 violated")]
    fn a_planted_honest_block_fails_the_multi_epoch_run() {
        let _plant = invariants::plant::block(invariants::plant::Peer::Honest);
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input(2, 1, 1, false, vec![]), &[]));
    }

    /// The other side of the multi-epoch RF-8 control: an honest node that
    /// blocks the Byzantine node passes.
    #[test]
    fn a_planted_block_of_the_byzantine_node_passes_the_multi_epoch_run() {
        let _plant = invariants::plant::block(invariants::plant::Peer::Compromised);
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input(2, 1, 1, false, vec![]), &[]));
    }

    /// Two inputs too short to leave a byte past the knobs seed different
    /// runtime tapes.
    #[test]
    fn short_inputs_seed_different_runtime_tapes() {
        let first = decode(&[1]).inner.base.raw_bytes;
        let second = decode(&[2]).inner.base.raw_bytes;
        assert_ne!(first, second);
        assert!(decode(&[]).inner.base.raw_bytes.is_empty());
    }

    /// The same input twice gives the same report and auditor state.
    #[test]
    fn runs_are_deterministic() {
        let data: Vec<u8> = (0..96u8).map(|byte| byte.wrapping_mul(37)).collect();
        let first = fuzz_marshal_standard_multi_epoch::<Mock>(decode(&data));
        let second = fuzz_marshal_standard_multi_epoch::<Mock>(decode(&data));
        assert_eq!(first, second);
    }

    /// An unpruned `Vote` run over three-view terms with a lookahead of two
    /// passes across two epoch boundaries and gives the same report when it
    /// runs again.
    #[test]
    fn a_vote_run_passes_and_repeats() {
        let _committee = committee::force(N4F1C3);
        let mut vote = input(3, 2, 2, false, vec![6; 16]);
        vote.base.handoff = Handoff::Vote(());
        vote.base.term_length = TermLength::new(NZU32!(3));
        vote.base.optimistic_views = ViewDelta::new(2);
        let run = || fuzz_marshal_standard_multi_epoch::<Mock>(envelope(vote.clone(), &[]));
        assert_eq!(run(), run());
    }

    /// The empty input and small inputs with and without pruning run without a
    /// panic.
    #[test]
    fn small_inputs_run() {
        let _committee = committee::force(N4F1C3);
        fuzz_marshal_standard_multi_epoch::<Mock>(decode(&[]));
        fuzz_marshal_standard_multi_epoch::<Mock>(decode(&[3, 2, 1, 1]));
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input(2, 3, 2, true, vec![7; 16]), &[]));
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
            input(3, 2, 3, false, vec![8; 16]),
            &[],
        ));
    }

    /// Temporary cuts of the block channels of node 1 and of every node, and
    /// persistent cuts of the vote channel of node 1 and of the block channels
    /// of node 1 and of every node, across two epoch boundaries run without a
    /// panic.
    #[test]
    fn channel_cut_runs_cross_epochs() {
        use commonware_consensus_fuzz_core::channel_cut::{
            ChannelCutMode, ChannelCutPlan, ChannelMask, Direction, Scope,
        };
        let blocks = ChannelMask::select_marshal(31);
        for (mode, channels, scope) in [
            (ChannelCutMode::Temporary, blocks, Scope::SingleHonest),
            (ChannelCutMode::Temporary, blocks, Scope::All),
            (
                ChannelCutMode::Persistent,
                ChannelMask::PENDING,
                Scope::SingleHonest,
            ),
            (ChannelCutMode::Persistent, blocks, Scope::SingleHonest),
            (ChannelCutMode::Persistent, blocks, Scope::All),
        ] {
            let plan =
                ChannelCutPlan::from_marshal_parts(mode, channels, Direction::Inbound, scope, 0);
            let _forced = channel_cut::seams::force(plan);
            let report = fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
                input(3, 2, 2, false, vec![9; 16]),
                &[],
            ));
            assert_eq!(report.compound.channel_cut, plan);
        }
    }

    /// A crash at the boundary of epoch 0 with a slow application, the same
    /// crash under pruning and a cut, and a crash of node 2 under two clogs
    /// run without a panic.
    #[test]
    fn crashes_at_boundaries_run() {
        crash::Crashed {
            inner: input(2, 2, 1, false, vec![9; 16]),
            crash: Some(boundary_crash()),
        }
        .run(run_multi_epoch::<Mock>);
        crash::Crashed {
            inner: input(2, 3, 2, true, vec![11; 16]),
            crash: Some(crash::Crash {
                node: 1,
                cut: 3,
                ..boundary_crash()
            }),
        }
        .run(run_multi_epoch::<Mock>);
        let clog = |node, start| clog::Clog {
            node,
            dir: clog::Dir::Receive,
            start: Duration::from_millis(start),
            length: Duration::from_millis(1_500),
        };
        clog::Clogged {
            inner: (),
            plan: clog::ClogPlan::new(vec![clog(0, 1_000), clog(3, 2_500)]),
        }
        .run(|()| {
            crash::Crashed {
                inner: input(2, 3, 2, false, vec![3; 16]),
                crash: Some(crash::Crash {
                    node: 2,
                    start: clog::CLOG_STEP * 15,
                    ..boundary_crash()
                }),
            }
            .run(run_multi_epoch::<Mock>)
        });
    }

    /// Every forced storage plan runs a boundary crash, with and without
    /// pruning, without a panic, and repeats.
    #[test]
    fn storage_io_multi_epoch_crash_runs_pass_and_repeat() {
        let run = |prune| {
            let outcome = crash::Crashed {
                inner: input(2, 3, 2, prune, vec![9; 16]),
                crash: Some(boundary_crash()),
            }
            .run(run_multi_epoch::<Mock>);
            (outcome.epochs, outcome.delivered, outcome.end)
        };
        for prune in [false, true] {
            for plan in super::super::storage_io::seams::plans() {
                let _forced = super::super::storage_io::seams::force(plan);
                assert_eq!(run(prune), run(prune), "prune={prune} plan={plan}");
            }
        }
    }

    /// A faulty restart whose victim passes its setup and stops later, on a
    /// failure injected into a scan, starts again, and the run passes and
    /// repeats.
    #[test]
    fn storage_io_multi_epoch_restart_that_stops_after_its_start_passes_and_repeats() {
        use super::super::storage_io::seams;
        let run = || {
            seams::plant(seams::Plant::StopAfterSetup);
            let outcome = crash::Crashed {
                inner: input(2, 3, 2, false, vec![9; 16]),
                crash: Some(boundary_crash()),
            }
            .run(run_multi_epoch::<Mock>);
            (outcome.epochs, outcome.delivered, outcome.end)
        };
        let _forced = seams::force(seams::plans()[1]);
        assert_eq!(run(), run());
    }

    /// A faulty restart whose first incarnation passes its setup and stops,
    /// and whose second recovers below its durable height with its blocks
    /// intact, fails the recovery check.
    #[test]
    fn storage_io_multi_epoch_rejects_a_regressed_retry() {
        use super::super::storage_io::seams;
        let _forced = seams::force(seams::plans()[1]);
        seams::plant(seams::Plant::StopAfterSetup);
        runner_seams::plant_crash(runner_seams::CrashPlant::RegressedRetry);
        let _planted = CrashPlanted;
        let message = failure(|| {
            crash::Crashed {
                inner: input(2, 3, 2, false, vec![9; 16]),
                crash: Some(boundary_crash()),
            }
            .run(run_multi_epoch::<Mock>);
        });
        assert!(
            message.contains("recovered height 0 is below its durable processed height"),
            "{message}"
        );
    }

    /// A panic outside the victim during the end checks' reads fails a run
    /// with a storage plan.
    #[test]
    #[should_panic(expected = "MARSHAL-STORAGE-IO violated: stray panic")]
    fn storage_io_multi_epoch_rejects_a_stray_panic_during_the_end_checks() {
        use super::super::storage_io::seams;
        seams::plant(seams::Plant::StrayInEndChecks);
        let _forced = seams::force(seams::plans()[0]);
        crash::Crashed {
            inner: input(2, 3, 2, false, vec![9; 16]),
            crash: Some(boundary_crash()),
        }
        .run(run_multi_epoch::<Mock>);
    }

    /// A boundary crash of node 1 under pruning, after it delivered a few
    /// heights.
    fn pruned_boundary_crash() -> crash::Crashed<MarshalMultiEpochInput> {
        crash::Crashed {
            inner: input(2, 3, 2, true, vec![13; 16]),
            crash: Some(crash::Crash {
                node: 1,
                start: clog::CLOG_STEP * 20,
                ..boundary_crash()
            }),
        }
    }

    /// Every engine above epoch 0 starting from a recorded boundary digest,
    /// across a crash under pruning, runs without a panic.
    #[test]
    fn boundary_digests_restart_pruned_nodes() {
        let _planted = seams::use_anchors_only();
        pruned_boundary_crash().run(run_multi_epoch::<Mock>);
    }

    /// Control of the boundary-digest fallback: the same run with every
    /// recorded digest lost fails where an engine reads one.
    #[test]
    fn lost_boundary_digests_fail_the_fallback() {
        let _planted = seams::use_anchors_only();
        let _lost = seams::lose_anchors();
        let message = failure(|| {
            pruned_boundary_crash().run(run_multi_epoch::<Mock>);
        });
        assert!(
            message.starts_with("a node records the boundary digest"),
            "{message}"
        );
    }

    /// Control of the post-GST check: an honest node cut off from the time it
    /// enters epoch 1 to the end of the run fails the run by name.
    #[test]
    fn a_node_cut_off_in_epoch_one_fails_liveness() {
        let _planted = seams::isolate(1);
        let message = failure(|| {
            fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
                input(2, 3, 2, false, vec![5; 16]),
                &[],
            ));
        });
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
    }

    /// Control of the channel cut's liveness switch: the same cut-off node
    /// fails the run by name under a temporary cut of node 1's block channels
    /// and gets no liveness verdict under a persistent one.
    #[test]
    fn only_a_persistent_cut_excuses_a_node_cut_off_in_epoch_one() {
        use commonware_consensus_fuzz_core::channel_cut::{
            ChannelCutMode, ChannelCutPlan, ChannelMask, Direction, Scope,
        };
        let _planted = seams::isolate(1);
        let run = |mode| {
            let _forced = channel_cut::seams::force(ChannelCutPlan::from_marshal_parts(
                mode,
                ChannelMask::select_marshal(31),
                Direction::Inbound,
                Scope::SingleHonest,
                0,
            ));
            fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
                input(2, 3, 2, false, vec![5; 16]),
                &[],
            ))
        };
        let message = failure(|| {
            run(ChannelCutMode::Temporary);
        });
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
        run(ChannelCutMode::Persistent);
    }

    /// A congestion plan of `mode` over `scope` from selector 0: `bandwidth`
    /// bytes per second both ways, a backlog of two messages and no burst.
    fn congestion_plan(
        mode: commonware_consensus_fuzz_core::congestion::CongestionMode,
        scope: commonware_consensus_fuzz_core::congestion::Scope,
        bandwidth: usize,
    ) -> commonware_consensus_fuzz_core::congestion::CongestionPlan {
        commonware_consensus_fuzz_core::congestion::CongestionPlan {
            mode,
            scope,
            direction: commonware_consensus_fuzz_core::congestion::Direction::Both,
            bandwidth,
            backlog: std::num::NonZeroUsize::new(2),
            peer_select: 0,
            burst: false,
        }
    }

    /// The run of a checked input across two epoch boundaries with `plan`
    /// forced and no other fault.
    fn congestion_run(plan: commonware_consensus_fuzz_core::congestion::CongestionPlan) -> Report {
        let _forced = congestion::seams::force(plan);
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input(2, 3, 2, false, vec![5; 16]), &[]))
    }

    /// Runs under temporary congestion, zero bandwidth on every honest node
    /// and 64 bytes per second on one, each with a backlog of two messages,
    /// cross two epoch boundaries with liveness checked and give the same
    /// report when they run again.
    #[test]
    fn temporary_congestion_runs_cross_epochs_and_repeat() {
        use commonware_consensus_fuzz_core::congestion::{CongestionMode, Scope};
        for (scope, bandwidth) in [(Scope::All, 0), (Scope::SingleHonest, 64)] {
            let plan = congestion_plan(CongestionMode::Temporary, scope, bandwidth);
            let report = congestion_run(plan);
            assert_eq!(report.compound.congestion, plan);
            assert!(report.checked, "{plan}");
            assert_eq!(report, congestion_run(plan), "{plan}");
        }
    }

    /// A burst-only run across two epoch boundaries releases what a clog of
    /// node 1's receive held, and repeats, with the channel cut and the
    /// settings forced off: the honest nodes send node 1 their votes in every
    /// view while the clog lasts, so the clog holds messages. The run checks
    /// liveness and skips RD-2.
    #[test]
    fn a_burst_only_run_releases_held_messages_and_repeats() {
        use commonware_consensus_fuzz_core::{
            channel_cut::ChannelCutPlan, congestion::CongestionPlan,
        };
        let burst_run = || {
            let _forced = congestion::seams::force(CongestionPlan::BURST_ONLY);
            let _cut = channel_cut::seams::force(ChannelCutPlan::OFF);
            let _settings = hetero::seams::force(hetero::Settings::OFF);
            let input = input(2, 3, 2, false, vec![5; 16]);
            let envelope = compound::tests::receive_clogged(envelope(input, &[]));
            fuzz_marshal_standard_multi_epoch::<Mock>(envelope)
        };
        let report = burst_run();
        assert_eq!(report.compound.congestion, CongestionPlan::BURST_ONLY);
        assert!(report.compound.held > 0, "{}", report.compound);
        assert!(report.checked, "{}", report.compound);
        assert_eq!(report, burst_run());
    }

    /// A run under persistent congestion, zero bandwidth on every node,
    /// checks safety only and ends without a panic, RD-2 checked as in the
    /// target.
    #[test]
    fn a_persistent_congestion_run_checks_safety_only() {
        use commonware_consensus_fuzz_core::congestion::{CongestionMode, Scope};
        let plan = congestion_plan(CongestionMode::Persistent, Scope::All, 0);
        let report = congestion_run(plan);
        assert_eq!(report.compound.congestion, plan);
        assert!(!report.checked);
        assert_eq!(report.compound.budget.phase(), BudgetPhase::SafetyOnly);
    }

    /// Control of the congestion's liveness switch: the same cut-off node
    /// fails the run by name under temporary congestion of node 1 and gets
    /// no liveness verdict under persistent congestion.
    #[test]
    fn only_persistent_congestion_excuses_a_node_cut_off_in_epoch_one() {
        use commonware_consensus_fuzz_core::congestion::{CongestionMode, Scope};
        let _planted = seams::isolate(1);
        let message = failure(|| {
            congestion_run(congestion_plan(
                CongestionMode::Temporary,
                Scope::SingleHonest,
                64,
            ));
        });
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
        congestion_run(congestion_plan(
            CongestionMode::Persistent,
            Scope::SingleHonest,
            64,
        ));
    }

    /// A run under temporary congestion whose clear the run skips stops at
    /// the heal barrier with the budget's named panic: zero bandwidth on
    /// every honest node delivers nothing before GST, so the run heals.
    #[test]
    fn unhealed_congestion_stops_the_run_at_the_barrier() {
        use commonware_consensus_fuzz_core::congestion::{CongestionMode, Scope};
        let plan = congestion_plan(CongestionMode::Temporary, Scope::All, 0);
        let _unhealed = congestion::seams::leave_unhealed(plan);
        let message = failure(|| {
            fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
                input(2, 3, 2, false, vec![5; 16]),
                &[],
            ));
        });
        assert!(
            message.starts_with("fault budget: validator 1 still congested at the heal barrier"),
            "{message}"
        );
    }

    /// Control of the pruning switch: the same cut-off node in a run that
    /// prunes completed epochs gets no liveness verdict.
    #[test]
    fn a_node_cut_off_under_pruning_passes() {
        let _planted = seams::isolate(1);
        fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input(2, 3, 2, true, vec![5; 16]), &[]));
    }

    /// Control of the epoch-certificate check: with one namespace for every
    /// epoch, a finalization verifies under the next epoch's scheme.
    #[test]
    fn one_namespace_for_every_epoch_fails_the_certificate_check() {
        let _planted = seams::share_namespace();
        let message = failure(|| {
            fuzz_marshal_standard_multi_epoch::<Mock>(decode(&[]));
        });
        assert!(
            message.contains("finalizations_belong_to_their_epoch"),
            "{message}"
        );
    }

    /// Clears a crash plant the run left unconsumed, also when the test
    /// unwinds.
    struct CrashPlanted;

    impl Drop for CrashPlanted {
        fn drop(&mut self) {
            let _ = runner_seams::take_crash_plant();
        }
    }

    /// The panic message of a boundary crash run of `input` with `plant`
    /// planted into what its crash check compares.
    fn planted_crash(input: MarshalMultiEpochInput, plant: runner_seams::CrashPlant) -> String {
        // A storage plan would change the crash the plant is checked on.
        let _off = super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        runner_seams::plant_crash(plant);
        let _planted = CrashPlanted;
        failure(|| {
            crash::Crashed {
                inner: input,
                crash: Some(boundary_crash()),
            }
            .run(run_multi_epoch::<Mock>);
        })
    }

    /// A planted control of the liveness check on the multi-epoch runner: on
    /// an honest node other than the crash victim, the Simplex engine of its
    /// first epoch ends 200 ms after it started, which ends its orchestrator,
    /// or its broadcast engine ends then; either fails the run before the
    /// crash. The same run passes unplanted ([`crashes_at_boundaries_run`]).
    #[test]
    fn actor_liveness_fails_an_ended_epoch_or_broadcast_engine_before_a_crash() {
        let _off = super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        let input = || input(2, 2, 1, false, vec![9; 16]);
        let victim = boundary_crash().plan(&input().base.partition).victim;
        let committee = committee::armed();
        let node = (committee::byzantine(committee).end..committee.n as usize)
            .find(|node| *node != victim)
            .expect("a committee holds two honest nodes");
        for actor in [plant::Actor::Epoch, plant::Actor::Broadcast] {
            let _planted = plant::end(plant::Ended {
                node,
                actor,
                after: Duration::from_millis(200),
            });
            let message = failure(|| {
                crash::Crashed {
                    inner: input(),
                    crash: Some(boundary_crash()),
                }
                .run(run_multi_epoch::<Mock>);
            });
            assert!(
                message.starts_with(super::super::runner::ACTOR_LIVENESS),
                "{actor:?}: {message}"
            );
        }
    }

    /// A planted control of the order of the orchestrator's select: on an
    /// honest node other than the crash victim, the engine of the first epoch
    /// ends once the orchestrator holds the epoch's boundary, so the end and
    /// the boundary are both ready at its next select. The orchestrator ends,
    /// and the run fails before the crash.
    #[test]
    fn actor_liveness_fails_an_epoch_engine_that_ends_beside_its_boundary() {
        let _off = super::super::storage_io::seams::force(
            commonware_consensus_fuzz_core::storage_io::StorageIoPlan::OFF,
        );
        let input = input(2, 2, 1, false, vec![9; 16]);
        let victim = boundary_crash().plan(&input.base.partition).victim;
        let committee = committee::armed();
        let node = (committee::byzantine(committee).end..committee.n as usize)
            .find(|node| *node != victim)
            .expect("a committee holds two honest nodes");
        let _planted = plant::end(plant::Ended {
            node,
            actor: plant::Actor::EpochAtBoundary,
            after: Duration::ZERO,
        });
        let message = failure(|| {
            crash::Crashed {
                inner: input,
                crash: Some(boundary_crash()),
            }
            .run(run_multi_epoch::<Mock>);
        });
        assert!(
            message.starts_with(super::super::runner::ACTOR_LIVENESS),
            "{message}"
        );
    }

    /// Control of the crash check: a delivered block missing after the restart
    /// fails the run.
    #[test]
    fn a_lost_block_fails_the_crash_check() {
        let message = planted_crash(
            input(2, 2, 1, false, vec![9; 16]),
            runner_seams::CrashPlant::LostBlock,
        );
        assert!(message.contains("lost the block it delivered"), "{message}");
    }

    /// Control of the crash check under pruning: a finalization missing above
    /// every prune after the restart fails the run.
    #[test]
    fn a_lost_finalization_fails_the_pruned_crash_check() {
        let message = planted_crash(
            input(2, 2, 1, true, vec![9; 16]),
            runner_seams::CrashPlant::LostFinalization,
        );
        assert!(
            message.contains("lost the finalization it returned"),
            "{message}"
        );
    }

    /// Control of the prune check above the prune height: a store that also
    /// loses a height above it fails the run. In this crash run a node's
    /// stores hold a height past the boundary when it prunes.
    #[test]
    fn a_height_lost_above_the_prune_fails_the_prune_check() {
        let _planted = seams::plant_prune(seams::PrunePlant::LostAbove);
        let message = failure(|| {
            crash::Crashed {
                inner: input(2, 3, 2, true, vec![13; 16]),
                crash: Some(crash::Crash {
                    node: 1,
                    start: clog::CLOG_STEP * 10,
                    ..boundary_crash()
                }),
            }
            .run(run_multi_epoch::<Mock>);
        });
        assert!(
            message.starts_with("Invariant violation: completed_epochs_are_pruned"),
            "{message}"
        );
    }

    /// The panic message of a pruned run with `plant` planted into its
    /// pruning.
    fn planted_prune(plant: seams::PrunePlant) -> String {
        let _planted = seams::plant_prune(plant);
        failure(|| {
            fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
                input(2, 3, 2, true, vec![7; 16]),
                &[],
            ));
        })
    }

    /// Controls of the prune check: a store that removes nothing, a store that
    /// removes the boundary height, a request that never reaches marshal, a
    /// prune the node never asked for, and marshal forwarding every request as
    /// height zero each fail the run.
    #[test]
    fn broken_pruning_fails_the_prune_check() {
        for plant in [
            seams::PrunePlant::NoOp,
            seams::PrunePlant::PastBoundary,
            seams::PrunePlant::Unsent,
            seams::PrunePlant::Unrequested,
            seams::PrunePlant::Zero,
        ] {
            let message = planted_prune(plant);
            assert!(
                message.starts_with("Invariant violation: completed_epochs_are_pruned"),
                "{plant:?}: {message}"
            );
        }
    }

    /// A planted control of the tracing oracle: each node also asks marshal to
    /// prune above its processed floor, which marshal ignores with a warning.
    /// The run passes its own checks, and the oracle fails it.
    #[test]
    fn a_prune_above_the_floor_fails_the_tracing_oracle() {
        let message = planted_prune(seams::PrunePlant::AboveFloor);
        assert!(
            message.starts_with(
                "MARSHAL-TRACING-ORACLE violated: forbidden tracing event [WARN] \
                 commonware_consensus::simplex::marshal::core::actor: prune height above \
                 floor, ignoring"
            ),
            "{message}"
        );
    }

    /// A crash of node 0 once it delivered a few heights, with a slow
    /// application.
    pub(super) fn boundary_crash() -> crash::Crash {
        crash::Crash {
            node: 0,
            cut: 0,
            start: clog::CLOG_STEP * 5,
            isolate: Duration::from_millis(500),
            down: Duration::from_secs(1),
            ack_delay: Duration::from_millis(300),
        }
    }

    /// Liveness-safe timers and lookahead over distinct nodes, with nodes 1
    /// and 2 verifying slowly before GST.
    fn slow_distinct_timers() -> hetero::Settings {
        hetero::Settings {
            hetero: HeteroPlan::new(
                HeteroMode::LivenessSafe,
                TIMERS | LOOKAHEAD,
                Pattern::AllDistinct,
                1,
            ),
            verify_delay: hetero::VerifyDelayPlan::slow(&[1, 2], 150, 3),
        }
    }

    /// `input` over two-view terms, where the lookahead axis applies.
    fn two_view(mut input: MarshalMultiEpochInput) -> MarshalMultiEpochInput {
        input.base.term_length = TermLength::new(NZU32!(2));
        input
    }

    /// Heterogeneous timers and lookahead and a slow pair run across the
    /// epoch boundaries, with and without a boundary crash, without a panic.
    #[test]
    fn heterogeneous_settings_cross_epoch_boundaries() {
        let settings = slow_distinct_timers();
        let long = two_view(input(2, 3, 2, false, vec![9; 16]));
        let views: BTreeSet<u64> = (1..NUM_VALIDATORS as usize)
            .map(|node| {
                settings
                    .node(node, long.base.term_length, hetero::base(&long.base))
                    .optimistic_views
                    .get()
            })
            .collect();
        assert!(views.len() > 1, "{views:?}");
        settings.run(|| run_multi_epoch::<Mock>(long));
        settings.run(|| {
            crash::Crashed {
                inner: two_view(input(2, 2, 1, false, vec![9; 16])),
                crash: Some(boundary_crash()),
            }
            .run(run_multi_epoch::<Mock>)
        });
    }

    /// Regression input: a safety-only run (a faulty application under
    /// single-view terms) whose crash cut stalls the views until GST, so it can
    /// end inside the views in which the application refuses every proposal,
    /// before any honest node decodes a broadcast block. RD-2 checks drops
    /// without an end-of-run sample.
    #[test]
    fn a_faulty_application_run_without_a_broadcast_passes_rd2() {
        let envelope = decode(&[0xdd, 0x0a, 0x7a, 0x0e]);
        assert_eq!(envelope.inner.base.application, ApplicationChoice::Faulty);
        assert_eq!(liveness(&envelope.inner), Liveness::SafetyOnly);
        let _ = fuzz_marshal_standard_multi_epoch::<Mock>(envelope);
    }

    /// Regression input: a safety-only run (it prunes completed epochs) under a
    /// temporary cut of the block relay and block backfill of every node, which
    /// can end before any honest node decodes a broadcast block. RD-2 checks
    /// drops without an end-of-run sample. The congestion plan is forced off:
    /// the input's bytes draw a burst, and a run that bursts checks no RD-2.
    #[test]
    fn a_pruning_run_under_an_all_scope_relay_cut_passes_rd2() {
        let _committee = committee::force(N4F1C3);
        let _congestion = congestion::seams::force(
            commonware_consensus_fuzz_core::congestion::CongestionPlan::OFF,
        );
        let envelope = decode(&[
            0x04, 0x09, 0x38, 0x40, 0x00, 0x00, 0x05, 0x00, 0xd3, 0x14, 0xb4, 0xa3, 0x2e, 0xaa,
            0x27, 0xa1, 0x77, 0xc9, 0x71, 0xf8, 0x94, 0x91, 0x48, 0x18, 0xc0, 0x6f, 0x16, 0xc0,
            0xdc, 0x9f, 0x7f, 0x99, 0x79, 0x51, 0xcf, 0x23, 0x38, 0xe9, 0xde, 0x0d, 0xde, 0xf0,
            0x91, 0xfd, 0xf0, 0x94, 0x7d, 0xf6, 0x96, 0x8f, 0x8c, 0x7b,
        ]);
        assert_eq!(
            envelope.inner.base.application,
            ApplicationChoice::AlwaysAccept
        );
        assert!(envelope.inner.prune_completed_epochs);
        assert_eq!(liveness(&envelope.inner), Liveness::SafetyOnly);
        let _ = fuzz_marshal_standard_multi_epoch::<Mock>(envelope);
    }

    /// Control of the blind guard: a checked run whose end-of-run RD-2 check
    /// judges no node, as a wrong node filter would, fails as blind.
    #[test]
    fn a_checked_run_that_judges_no_node_fails_rd2_blind() {
        let input = input(2, 1, 1, false, vec![5; 16]);
        assert_eq!(liveness(&input), Liveness::Checked);
        let _planted = runner_seams::plant_ingress_fault(runner_seams::IngressPlant::NoJudged);
        let message = failure(|| {
            let _ = fuzz_marshal_standard_multi_epoch::<Mock>(envelope(input, &[]));
        });
        assert!(message.starts_with("RD-2 blind"), "{message}");
    }

    /// Control of the drop check on a safety-only run: the input of
    /// `a_faulty_application_run_without_a_broadcast_passes_rd2` with a planted
    /// drop at an honest node fails RD-2.
    #[test]
    fn a_safety_only_run_with_a_dropped_message_fails_rd2() {
        let _planted = runner_seams::plant_ingress_fault(runner_seams::IngressPlant::Dropped);
        let message = failure(|| {
            let _ = fuzz_marshal_standard_multi_epoch::<Mock>(decode(&[0xdd, 0x0a, 0x7a, 0x0e]));
        });
        assert!(message.starts_with("RD-2 violated"), "{message}");
    }

    /// Control of the stretched post-GST window: under heterogeneous timers
    /// that stretch it, an honest node cut off from the time it enters epoch 1
    /// still fails the run by name.
    #[test]
    fn a_node_cut_off_under_stretched_timers_fails_liveness() {
        let settings = slow_distinct_timers();
        let cut = two_view(input(2, 3, 2, false, vec![5; 16]));
        let own = hetero::base(&cut.base);
        assert!(settings.window_scale(cut.base.term_length, own).pct() > 100);
        let _planted = seams::isolate(1);
        let message = failure(|| {
            settings.run(|| run_multi_epoch::<Mock>(cut));
        });
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
    }

    /// A safety-only run (it prunes completed epochs) whose node cut off from
    /// epoch 1 never reaches the target misses its post-GST gate, waits
    /// [`progress::SAFETY_TAIL_WINDOW`] after its heal, far below
    /// [`MARSHAL_LIVENESS_WINDOW`], and still runs its end-of-run checks. The
    /// run's setup before its fault phase takes less than a second.
    #[test]
    fn a_safety_only_post_gst_wait_ends_at_the_safety_tail() {
        let pruned = input(2, 3, 2, true, vec![5; 16]);
        assert_eq!(liveness(&pruned), Liveness::SafetyOnly);
        let _planted = seams::isolate(1);
        seams::take_gate();
        let outcome = run_multi_epoch::<Mock>(pruned);
        assert!(!outcome.checked);
        assert_eq!(seams::take_gate(), Some(false));
        assert!(
            outcome.end >= FAULT_PHASE + progress::SAFETY_TAIL_WINDOW,
            "{:?}",
            outcome.end
        );
        assert!(
            outcome.end <= FAULT_PHASE + progress::SAFETY_TAIL_WINDOW + Duration::from_secs(1),
            "{:?}",
            outcome.end
        );
        assert!(outcome.end < MARSHAL_LIVENESS_WINDOW, "{:?}", outcome.end);
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY), 1);
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_UNMEASURED), 0);
        assert_eq!(reach::count(reach::labels::oracle::SAFETY_MEASURED), 1);
    }

    /// Control of the per-node handoff switch and of the safety-only switch:
    /// the node cut off from the time it enters epoch 1 fails the run by name
    /// under a plan that gives an honest node `Vote` over the input's `Wait`,
    /// and gets no liveness verdict under an aggressive plan.
    #[test]
    fn a_node_cut_off_fails_under_vote_handoffs_and_passes_under_an_aggressive_plan() {
        let checked = input(2, 3, 2, false, vec![5; 16]);
        let own = hetero::base(&checked.base);
        let mode = Liveness::mode(own.handoff, own.optimistic_views, TermLength::ONE);
        let settings = |hetero| hetero::Settings {
            hetero,
            verify_delay: hetero::VerifyDelayPlan::OFF,
        };
        let vote = settings(HeteroPlan::new(
            HeteroMode::LivenessSafe,
            HANDOFF,
            Pattern::AllDistinct,
            0,
        ));
        let aggressive = settings(HeteroPlan::new(
            HeteroMode::Aggressive,
            TIMERS,
            Pattern::AllDistinct,
            0,
        ));
        assert_eq!(vote.liveness(mode, TermLength::ONE, own), Liveness::Checked);
        assert_eq!(
            aggressive.liveness(mode, TermLength::ONE, own),
            Liveness::SafetyOnly
        );
        let _planted = seams::isolate(1);
        let message = failure(|| {
            vote.run(|| run_multi_epoch::<Mock>(checked.clone()));
        });
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
        aggressive.run(|| run_multi_epoch::<Mock>(checked.clone()));
    }

    /// The Marshal channel cut of `mode` on node 1's block channels (the
    /// broadcast and the backfill), inbound.
    fn block_cut(
        mode: commonware_consensus_fuzz_core::channel_cut::ChannelCutMode,
    ) -> commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan {
        use commonware_consensus_fuzz_core::channel_cut::{
            ChannelCutPlan, ChannelMask, Direction, Scope,
        };
        ChannelCutPlan::from_marshal_parts(
            mode,
            ChannelMask::select_marshal(31),
            Direction::Inbound,
            Scope::SingleHonest,
            0,
        )
    }

    /// Liveness-safe timers and lookahead with a slow pair and a cut of node
    /// 1's block channels compose across two epoch boundaries, under a
    /// temporary and under a persistent cut: each run carries both plans.
    #[test]
    fn heterogeneous_settings_and_a_channel_cut_cross_epochs() {
        use commonware_consensus_fuzz_core::channel_cut::ChannelCutMode;
        let settings = slow_distinct_timers();
        let _settings = hetero::seams::force(settings);
        for mode in [ChannelCutMode::Temporary, ChannelCutMode::Persistent] {
            let plan = block_cut(mode);
            let _forced = channel_cut::seams::force(plan);
            let report = fuzz_marshal_standard_multi_epoch::<Mock>(envelope(
                two_view(input(3, 2, 2, false, vec![9; 16])),
                &[],
            ));
            assert_eq!(report.compound.channel_cut, plan, "{}", report.compound);
            assert_eq!(
                (report.compound.hetero, report.compound.verify_delay),
                (settings.hetero, settings.verify_delay),
                "{}",
                report.compound
            );
        }
    }

    /// Control of the composed liveness switch: the node cut off from the
    /// time it enters epoch 1 fails the run by name under `Stage` handoffs
    /// and a temporary cut of its block channels, and gets no liveness
    /// verdict under `Stage` handoffs and a persistent cut or under an
    /// aggressive plan and a temporary cut.
    #[test]
    fn a_node_cut_off_under_settings_and_a_cut_fails_only_when_both_check_progress() {
        use commonware_consensus_fuzz_core::channel_cut::ChannelCutMode;
        let checked = input(2, 3, 2, false, vec![5; 16]);
        let own = hetero::base(&checked.base);
        let mode = Liveness::mode(own.handoff, own.optimistic_views, TermLength::ONE);
        let settings = |hetero| hetero::Settings {
            hetero,
            verify_delay: hetero::VerifyDelayPlan::OFF,
        };
        let stage = settings(HeteroPlan::new(
            HeteroMode::LivenessSafe,
            HANDOFF,
            Pattern::SplitHalf,
            0,
        ));
        let aggressive = settings(HeteroPlan::new(
            HeteroMode::Aggressive,
            TIMERS,
            Pattern::AllDistinct,
            0,
        ));
        assert_eq!(
            stage.liveness(mode, TermLength::ONE, own),
            Liveness::Checked
        );
        assert_eq!(
            aggressive.liveness(mode, TermLength::ONE, own),
            Liveness::SafetyOnly
        );
        let _planted = seams::isolate(1);
        let run = |settings, mode| {
            let _settings = hetero::seams::force(settings);
            let _forced = channel_cut::seams::force(block_cut(mode));
            fuzz_marshal_standard_multi_epoch::<Mock>(envelope(checked.clone(), &[]))
        };
        let message = failure(|| {
            run(stage, ChannelCutMode::Temporary);
        });
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
        run(stage, ChannelCutMode::Persistent);
        run(aggressive, ChannelCutMode::Temporary);
    }
}
