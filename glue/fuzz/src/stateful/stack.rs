//! Construction of one engine: channels, dissemination, archives, marshal, the
//! stateful actor, QMDB, and the Simplex engine.
//!
//! An engine is spawned as a single supervised task. Every actor it starts is a
//! descendant of that task, so aborting the task crashes the whole node at
//! once, and rebuilding it on the same storage partitions is a restart. The
//! task ends when the marshal actor, the stateful actor, the Simplex engine,
//! the database resolver, the block dissemination engine or the probe ends,
//! as one of the first four does when it stops on a storage failure, so the
//! whole node stops with it.
//!
//! Every part that owns storage runs under [`storage_io::wrap`], and the task
//! and the database resolver, which reads the databases, under
//! [`storage_io::task`]: the storage faults of a run's plan reach the victim
//! node there and nowhere else.
//!
//! The marshal variant selects dissemination, the marshal actor's block type,
//! and the wrapper Simplex drives; the stateful actor's mailbox is erased
//! before it reaches that wrapper, so everything above the stateful actor is
//! monomorphized once per variant rather than once per backend.
//!
//! An engine may request peer state sync at startup. The startup plan decides
//! whether that request is honoured: a fresh node discovers a finalized floor
//! through its probe and syncs from it, an interrupted sync resumes from its
//! persisted floor, and a node whose sync completed ignores the request and
//! recovers through marshal instead. Every engine serves floors to probing
//! peers once its marshal is attached.
//!
//! An engine runs one Simplex engine in epoch zero, or, in the multi-epoch
//! target, an epoch orchestrator that runs one Simplex engine per epoch over a
//! marshal that holds a scheme for each epoch.

use super::{
    Ctx, Digest, EPOCH_LENGTH, IO_BUFFER_SIZE, PAGE_SIZE, PublicKey, QMDB_PAGE_SIZE, Scheme,
    app::Block,
    backend::{Backend, Databases, Runtime},
    invariants::{EngineObservations, ObservingReporter, Startup},
    knobs::{EngineKnobs, NodeSettings},
    marshal::{ErasedApplication, ErasedReporter, FuzzEpocher, Marshal},
    sizes, storage_io,
};
use commonware_codec::{FixedSize as _, Read};
use commonware_consensus::{
    Handoff,
    simplex::{
        self, elector,
        elector::RoundRobin,
        marshal::{
            self,
            ancestry::BlockProvider,
            core::{Actor as MarshalActor, Mailbox as MarshalMailbox},
            resolver::p2p as marshal_resolver,
        },
    },
    types::{Epoch, FixedEpocher, TermLength, ViewDelta},
};
use commonware_cryptography::{
    Sha256,
    certificate::{ConstantProvider, Provider, Scoped, Verifier},
};
use commonware_glue::stateful::{
    Application, Config as StatefulConfig, PruneConfig, Stateful as StatefulActor, SyncPlan,
    db::{Publisher, SyncEngineConfig, p2p as qmdb_resolver},
    probe::{Config as ProbeConfig, Probe},
};
use commonware_macros::select;
use commonware_p2p::{
    Receiver as ReceiverTrait, Sender as SenderTrait,
    simulated::{Oracle, Sender},
};
use commonware_parallel::Sequential;
use commonware_runtime::{Handle, Quota, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{archive::prunable, mmr, translator::TwoCap};
use commonware_utils::{FuzzRng, NZDuration, NZU32, NZU64, NZUsize, NonZeroDuration};
use rand::RngExt as _;
use std::{fmt, future::pending, num::NonZeroU64, ops::RangeInclusive, sync::Arc, time::Duration};

/// Per-peer rate whose burst also sizes every simulated channel's receiver capacity.
pub(crate) const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

/// Channel ids. Each identity registers all seven; the compromised identity's
/// are split before they reach an engine.
pub(super) const CHANNEL_VOTE: u64 = 0;
pub(super) const CHANNEL_CERTIFICATE: u64 = 1;
pub(super) const CHANNEL_SIMPLEX_RESOLVER: u64 = 2;
pub(super) const CHANNEL_BACKFILL: u64 = 3;
pub(super) const CHANNEL_BROADCAST: u64 = 4;
pub(super) const CHANNEL_DATABASE: u64 = 5;
pub(super) const CHANNEL_PROBE: u64 = 6;

pub(super) const LEADER_TIMEOUT: Duration = Duration::from_millis(250);
pub(super) const CERTIFICATION_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const TIMEOUT_RETRY: Duration = Duration::from_millis(250);
pub(super) const FETCH_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const SKIP_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const RESOLVER_TIMEOUT: Duration = Duration::from_millis(500);
pub(super) const RESOLVER_RETRY: Duration = Duration::from_millis(100);
pub(super) const PROBE_RETRY: Duration = Duration::from_millis(500);
pub(super) const VIEW_RETENTION: ViewDelta = ViewDelta::new(10);

/// How long a stable leader may stall before its term is abandoned.
pub(super) const TERM_STALL_TIMEOUT: Duration = Duration::from_secs(3);

/// Operations the database resolver serves per request.
const MAX_SERVE_OPS: NonZeroU64 = NZU64!(16);

/// Mixed into every byte of the stream the pipeline configuration is drawn
/// from, so the pipeline stream, the runtime's seed, and other tagged streams
/// do not read the same bytes alike.
pub(super) const PIPELINE_TAG: u8 = 0x5c;

/// The handoff decisions a cluster run may sample for `Application::prepare`.
pub(super) const HANDOFF_DECISIONS: [Handoff<()>; 3] =
    [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())];

/// Extra optimistic lookahead sampled beyond `term_length` to exercise
/// consensus capping while staying inside the coding shard engine's record
/// window (`2 * (max(1, optimistic_views) + 2)`).
pub(super) const LOOKAHEAD_OVERHANG: u64 = 2;

/// Draws of [`BRANCH_KEY_DRAWS`] that arm the branch key: three in four.
const BRANCH_KEY_ARMED: u8 = 3;

/// Outcomes of the branch-key draw.
const BRANCH_KEY_DRAWS: u8 = 4;

/// Per-run settings shared by every correct node, drawn from one tagged
/// stream: the early handoff decision returned by `Application::prepare` and
/// the optimistic intra-term lookahead configured on the elector (P1), and
/// whether the workload writes the branch key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Early handoff decision returned by `Application::prepare`.
    pub handoff: Handoff<()>,
    /// Optimistic intra-term lookahead. Always zero for single-view terms.
    pub optimistic_views: ViewDelta,
    /// Whether every block's execution also records a tag of the block's
    /// parent and view, so two siblings at one height leave different
    /// database states. Without it, siblings on the same parent leave the
    /// same state, the case `Stateful`'s ancestry check alone guards.
    pub branch_key: bool,
}

impl PipelineConfig {
    /// Draws a deterministic per-run pipeline configuration from the run's
    /// decoded structured `knobs` followed by its `tape`, each byte XORed with
    /// the pipeline tag, for a cluster running `term_length`.
    pub fn draw(knobs: &[u8], tape: &[u8], term_length: TermLength) -> Self {
        let seed: Vec<u8> = knobs
            .iter()
            .chain(tape.iter())
            .map(|byte| byte ^ PIPELINE_TAG)
            .collect();
        let mut stream = FuzzRng::new(seed);
        let handoff = HANDOFF_DECISIONS[stream.random_range(0..HANDOFF_DECISIONS.len())];
        let optimistic_views = if term_length.get() == 1 {
            ViewDelta::zero()
        } else {
            let max = term_length.get() + LOOKAHEAD_OVERHANG;
            ViewDelta::new(stream.random_range(0..=max))
        };
        // Drawn after the pipelining settings, so it leaves them unchanged.
        let branch_key = stream.random_range(0..BRANCH_KEY_DRAWS) < BRANCH_KEY_ARMED;
        Self {
            handoff,
            optimistic_views,
            branch_key,
        }
    }

    /// Short label for `handoff`, suitable for reports.
    pub const fn handoff_label(self) -> &'static str {
        match self.handoff {
            Handoff::Wait => "wait",
            Handoff::Stage(()) => "stage",
            Handoff::Vote(()) => "vote",
        }
    }
}

impl fmt::Display for PipelineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "handoff={} lookahead={} branch_key={}",
            self.handoff_label(),
            self.optimistic_views.get(),
            if self.branch_key { "on" } else { "off" },
        )
    }
}

/// What an engine needs of a leader-election configuration.
pub(super) trait ElectorConfig: elector::Config<Scheme> + Sync {}

impl<T> ElectorConfig for T where T: elector::Config<Scheme> + Sync {}

/// The fallback elector, built for the run's term length and optimistic
/// lookahead so that the elector and the channel split agree on where each
/// term begins.
pub(super) fn round_robin(
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> RoundRobin<Sha256> {
    round_robin_stalling(term_length, optimistic_views, TERM_STALL_TIMEOUT)
}

/// The fallback elector of a node with settings `node`: its own lookahead and
/// term stall timeout over the run's term length.
pub(super) fn node_elector(term_length: TermLength, node: &NodeSettings) -> RoundRobin<Sha256> {
    round_robin_stalling(
        term_length,
        node.optimistic_views,
        node.knobs.term_stall_timeout(),
    )
}

fn round_robin_stalling(
    term_length: TermLength,
    optimistic_views: ViewDelta,
    stall_timeout: Duration,
) -> RoundRobin<Sha256> {
    if term_length.get() == 1 {
        RoundRobin::default()
    } else {
        RoundRobin::default().with_term(
            term_length,
            NonZeroDuration::new_panic(stall_timeout),
            optimistic_views,
        )
    }
}

/// Default state-sync tuning: used as-is by drivers whose nodes never attach a
/// finalized floor, and as the concurrency baseline (`max_outstanding_requests`)
/// by the state-sync driver, which overrides the batch sizes from its input.
pub(super) const SYNC_CONFIG: SyncEngineConfig = SyncEngineConfig {
    fetch_batch_size: NZU64!(16),
    apply_batch_size: NZU64!(64),
    max_outstanding_requests: NZUsize!(8),
};

/// The names of marshal's finalization and block archives ([`archive_config`]).
const ARCHIVES: [&str; 2] = ["finalizations", FINALIZED_BLOCKS];

/// The name of marshal's finalized-block archive, whose key and value
/// partitions no flip lands in ([`storage_io::Partition::unflipped`]).
const FINALIZED_BLOCKS: &str = "blocks";

/// The archives of marshal's cache of one epoch.
const CACHE_ARCHIVES: [&str; 5] = [
    "verified",
    "notarized",
    "certified",
    "notarizations",
    "finalizations",
];

/// The partitions of one archive named `name` under `prefix`.
const ARCHIVE_PARTITIONS: [&str; 3] = ["metadata", "key", "value"];

/// Every storage partition of the engine whose partitions start with
/// `prefix`, over backend `B`, in epoch zero, with what a flip may land in
/// among its blobs: the Simplex voter journal and the keys of marshal's
/// finalization archive and its epoch cache, sliced by the physical page of
/// [`PAGE_SIZE`], the page size they are opened with, and the values of those
/// archives, framed blobs without pages, sliced at the same stride; the
/// metadata stores of marshal's archives, its application and epoch cache,
/// and the startup plan, which only a flip of both copies lands in
/// ([`storage_io::Partition::metadata`]); the keys and values of marshal's
/// finalized-block archive, which no flip lands in
/// ([`storage_io::Partition::unflipped`]); and the database's partitions as
/// [`Backend::partitions`] gives them under [`QMDB_PAGE_SIZE`], the page size
/// of the database's page cache.
///
/// The list names every partition of the engine, those no flip lands in
/// too: a release fixture captures a node's storage from these partitions,
/// and its restart refuses a partition outside them.
pub(super) fn partitions<B: Backend>(prefix: &str) -> Vec<storage_io::Partition> {
    node_partitions::<B>(prefix, [format!("{prefix}-simplex")], 0..=0)
}

/// Every storage partition of the multi-epoch engine whose partitions start
/// with `prefix`, over backend `B`: as [`partitions`], with the voter journal
/// of each epoch `0..=max_epoch` (`{prefix}-simplex-e{epoch}`) in place of the
/// one Simplex journal, and marshal's epoch cache of each of those epochs.
#[cfg(feature = "stateful-cert-mock-multi-epoch")]
pub(super) fn epoch_partitions<B: Backend>(
    prefix: &str,
    max_epoch: u64,
) -> Vec<storage_io::Partition> {
    node_partitions::<B>(
        prefix,
        (0..=max_epoch).map(|epoch| format!("{prefix}-simplex-e{epoch}")),
        0..=max_epoch,
    )
}

/// The partitions of [`partitions`], with the voter journals `journals` and
/// marshal's epoch cache of each epoch of `epochs`.
fn node_partitions<B: Backend>(
    prefix: &str,
    journals: impl IntoIterator<Item = String>,
    epochs: RangeInclusive<u64>,
) -> Vec<storage_io::Partition> {
    let archive = |archive: &str, name: String, kind: &str| {
        if kind == "metadata" {
            storage_io::Partition::metadata(name)
        } else if archive == FINALIZED_BLOCKS {
            storage_io::Partition::unflipped(name)
        } else {
            storage_io::Partition::sliced(name, PAGE_SIZE)
        }
    };
    let mut partitions: Vec<_> = journals
        .into_iter()
        .map(|journal| storage_io::Partition::sliced(journal, PAGE_SIZE))
        .collect();
    partitions.extend([
        storage_io::Partition::metadata(format!("{prefix}-application-metadata")),
        storage_io::Partition::metadata(format!("{prefix}-cache-metadata")),
        storage_io::Partition::metadata(format!("{prefix}-state_sync_metadata")),
    ]);
    for name in ARCHIVES {
        for kind in ARCHIVE_PARTITIONS {
            partitions.push(archive(name, format!("{prefix}-{name}-{kind}"), kind));
        }
    }
    for epoch in epochs {
        for name in CACHE_ARCHIVES {
            for kind in ARCHIVE_PARTITIONS {
                partitions.push(archive(
                    name,
                    format!("{prefix}-cache-cache-{epoch}-{name}-{kind}"),
                    kind,
                ));
            }
        }
    }
    partitions.extend(B::partitions(prefix, QMDB_PAGE_SIZE));
    partitions
}

/// Prunable archive configuration for marshal's finalization and block stores.
pub(crate) fn archive_config<C>(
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
        items_per_section: sizes::section_items(),
        key_write_buffer: IO_BUFFER_SIZE,
        value_write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

/// The receiving end of a simulated channel: behind the clogs of the run when
/// the clogged database-adapter target is built, a plain forwarder whenever
/// no clog is armed.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub(super) type ChannelReceiver = commonware_consensus_fuzz_core::clog::Receiver<PublicKey>;
/// The receiving end of a simulated channel.
#[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
pub(super) type ChannelReceiver = commonware_p2p::simulated::Receiver<PublicKey>;

/// An unsplit simulated channel endpoint.
type Endpoint = (Sender<PublicKey, deterministic::Context>, ChannelReceiver);

/// The channels a correct identity's single engine owns, none of them split.
pub(super) type WholeChannels = EngineChannels<
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
    Sender<PublicKey, deterministic::Context>,
>;

/// The channel endpoints one engine owns. An engine without a probe channel
/// neither discovers nor serves finalized floors.
pub(super) struct EngineChannels<VS, CS, RS, BS, FS> {
    pub(super) vote: (VS, ChannelReceiver),
    pub(super) certificate: (CS, ChannelReceiver),
    pub(super) simplex_resolver: (RS, ChannelReceiver),
    pub(super) broadcast: (BS, ChannelReceiver),
    pub(super) backfill: (FS, ChannelReceiver),
    pub(super) database: Endpoint,
    pub(super) probe: Option<Endpoint>,
}

/// Everything one engine needs, so a restart can rebuild it unchanged.
pub(super) struct EngineConfig<M: Marshal, A, EC> {
    pub(super) identity: PublicKey,
    pub(super) scheme: Scheme,
    pub(super) elector: EC,
    pub(super) genesis: Block<M>,
    pub(super) partition_prefix: String,
    pub(super) application: A,
    pub(super) observations: EngineObservations,
    /// Periodic marshal and database pruning, or none.
    pub(super) prune: Option<PruneConfig>,
    /// Sync engine tuning.
    pub(super) sync: SyncEngineConfig,
    /// Request peer state sync at startup. Requires a probe channel.
    pub(super) state_sync: bool,
    /// The epochs of a multi-epoch run, or none for one epoch spanning the run.
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    pub(super) epochs: Option<super::multi_epoch::Epochs>,
    /// The timers, fetch, resolver, skip, retention and forwarding settings
    /// of every actor of the node.
    pub(super) knobs: EngineKnobs,
}

/// The schemes an engine's marshal verifies certificates under: one scheme for
/// every epoch, or one scheme per epoch.
#[derive(Clone)]
pub(super) enum MarshalProvider {
    /// One scheme for every epoch.
    Constant(ConstantProvider<Scheme, Epoch>),
    /// The scheme of epoch `e` at index `e`; no scheme past the last.
    PerEpoch(Arc<[Arc<Scheme>]>),
}

impl Provider for MarshalProvider {
    type Scope = Epoch;
    type Verifier = Scheme;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Scheme>> {
        match self {
            Self::Constant(provider) => provider.scoped(epoch),
            Self::PerEpoch(schemes) => schemes
                .get(usize::try_from(epoch.get()).ok()?)
                .cloned()
                .map(Scoped::full),
        }
    }

    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Scheme as Verifier>::Certificate as Read>::Cfg {
        Scheme::certificate_codec_config_unbounded()
    }
}

/// Spawn one engine as a supervised task.
///
/// The task returns only when one of the actors that own the node's storage,
/// its block dissemination engine or its probe ends, so the whole node stays
/// alive until the handle is aborted or such an actor stops; either takes
/// every descendant actor down with it.
pub(super) fn spawn_engine<B, M, A, EC, VS, CS, RS, BS, FS>(
    context: deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    config: EngineConfig<M, A, EC>,
    channels: EngineChannels<VS, CS, RS, BS, FS>,
) -> Handle<()>
where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    A: Application<
            Runtime,
            Verifier = Scheme,
            Context = Ctx<M>,
            Block = Block<M>,
            Databases = Databases<B>,
            Provider = (),
            Input = (),
        >,
    VS: SenderTrait<Name = PublicKey>,
    CS: SenderTrait<Name = PublicKey>,
    RS: SenderTrait<Name = PublicKey>,
    BS: SenderTrait<Name = PublicKey>,
    FS: SenderTrait<Name = PublicKey>,
    EC: ElectorConfig,
{
    let prefix = config.partition_prefix.clone();
    storage_io::spawn_root(context, &prefix, move |context| async move {
        run_engine::<B, M, _, _, _, _, _, _, _>(context, oracle, config, channels).await;
    })
}

async fn run_engine<B, M, A, EC, VS, CS, RS, BS, FS>(
    context: deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    config: EngineConfig<M, A, EC>,
    channels: EngineChannels<VS, CS, RS, BS, FS>,
) where
    B: Backend,
    M: Marshal,
    MarshalMailbox<Scheme, M::Variant>: BlockProvider<Block = Block<M>>,
    A: Application<
            Runtime,
            Verifier = Scheme,
            Context = Ctx<M>,
            Block = Block<M>,
            Databases = Databases<B>,
            Provider = (),
            Input = (),
        >,
    VS: SenderTrait<Name = PublicKey>,
    CS: SenderTrait<Name = PublicKey>,
    RS: SenderTrait<Name = PublicKey>,
    BS: SenderTrait<Name = PublicKey>,
    FS: SenderTrait<Name = PublicKey>,
    EC: ElectorConfig,
{
    let EngineConfig {
        identity,
        scheme,
        elector,
        genesis,
        partition_prefix,
        application,
        observations,
        prune,
        sync,
        state_sync,
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        epochs,
        knobs,
    } = config;
    let page_cache = CacheRef::new(PAGE_SIZE, sizes::page_cache());
    let db_config = B::config(
        &partition_prefix,
        CacheRef::new(QMDB_PAGE_SIZE, sizes::page_cache()),
    );
    let provider = ConstantProvider::new(scheme.clone());
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    let (marshal_provider, epocher) = epochs.as_ref().map_or_else(
        || {
            (
                MarshalProvider::Constant(provider.clone()),
                FuzzEpocher::Fixed(FixedEpocher::new(EPOCH_LENGTH)),
            )
        },
        |epochs| {
            (
                MarshalProvider::PerEpoch(epochs.schemes()),
                epochs.epocher(),
            )
        },
    );
    #[cfg(not(feature = "stateful-cert-mock-multi-epoch"))]
    let (marshal_provider, epocher) = (
        MarshalProvider::Constant(provider.clone()),
        FuzzEpocher::Fixed(FixedEpocher::new(EPOCH_LENGTH)),
    );

    // Marshal's backfill resolver.
    let resolver = marshal_resolver::init(
        context.child("marshal_resolver"),
        marshal_resolver::Config {
            name: identity.clone(),
            peer_provider: oracle.manager(),
            blocker: oracle.control(identity.clone()),
            mailbox_size: sizes::mailbox(),
            fetch_timeout: NonZeroDuration::new_panic(knobs.resolver_timeout()),
            fetch_retry_delay: knobs.resolver_retry(),
            priority_requests: false,
            priority_responses: false,
        },
        channels.backfill,
    );

    // Block dissemination: buffered broadcast or shards, per the variant.
    let (buffer, dissemination) = M::start_dissemination(
        context.child("broadcast"),
        &oracle,
        identity.clone(),
        provider.clone(),
        channels.broadcast,
    );
    #[cfg(test)]
    let dissemination = plant::task(
        &partition_prefix,
        plant::Actor::Dissemination,
        &observations,
        dissemination,
    );

    // Every part that owns storage syncs through the driver's suspension, under
    // the node's storage faults.
    let storage = |label| storage_io::wrap(context.child(label), &partition_prefix);

    // Marshal archives.
    let finalizations_by_height = prunable::Archive::init(
        storage("finalizations_by_height"),
        archive_config(&partition_prefix, "finalizations", page_cache.clone(), ()),
    )
    .await
    .expect("failed to initialize finalizations archive");
    let finalized_blocks = prunable::Archive::init(
        storage("finalized_blocks"),
        archive_config(&partition_prefix, "blocks", page_cache.clone(), ()),
    )
    .await
    .expect("failed to initialize blocks archive");

    // The startup plan decides between marshal reconciliation and peer state
    // sync. A node that syncs discovers its floor through its probe first.
    // The plan appends its suffix to the prefix it is given as is: the dash
    // keeps its partition among the node's (`{prefix}-...`).
    let mut plan = SyncPlan::init(
        storage("stateful_startup"),
        format!("{partition_prefix}-"),
        (),
    )
    .await;
    let resumed = plan.floor().is_some();
    let should_state_sync = plan.should_sync(state_sync);
    assert!(
        !should_state_sync || channels.probe.is_some(),
        "an engine requesting state sync must own a probe channel"
    );
    let (probe, probe_task) = channels
        .probe
        .map(|channel| {
            let (probe, mailbox) = Probe::<_, _, _, M::Variant, _, _, _>::new(ProbeConfig {
                context: context.child("probe"),
                provider: provider.clone(),
                strategy: Sequential,
                mailbox_size: sizes::mailbox(),
                blocker: oracle.control(identity.clone()),
                minimum_epoch: Epoch::zero(),
                retry_timeout: NZDuration!(PROBE_RETRY),
            });
            (mailbox, probe.start(channel))
        })
        .unzip();
    #[cfg(test)]
    let probe_task = probe_task
        .map(|task| plant::task(&partition_prefix, plant::Actor::Probe, &observations, task));
    // An engine without a probe channel runs no probe, so none ends.
    let probe_task = async move {
        match probe_task {
            Some(task) => {
                let _ = task.await;
            }
            None => pending::<()>().await,
        }
    };
    let mut floor_round = None;
    if should_state_sync {
        let floor = probe
            .as_ref()
            .expect("checked above")
            .subscribe()
            .await
            .expect("probe stopped before a floor was discovered");
        floor_round = Some(floor.round());
        plan = plan.set_floor(floor).await;
    }
    let (marshal_actor, marshal_mailbox, floor) =
        MarshalActor::<_, M::Variant, _, _, _, _, _>::init(
            storage("marshal"),
            finalizations_by_height,
            finalized_blocks,
            marshal::Config {
                provider: marshal_provider,
                epocher: epocher.clone(),
                start: plan.marshal_start(M::stored_genesis(&genesis)),
                partition_prefix: partition_prefix.clone(),
                mailbox_size: sizes::mailbox(),
                view_retention: knobs.view_retention(),
                prunable_items_per_section: sizes::section_items(),
                page_cache: page_cache.clone(),
                replay_buffer: IO_BUFFER_SIZE,
                key_write_buffer: IO_BUFFER_SIZE,
                value_write_buffer: IO_BUFFER_SIZE,
                block_codec_config: (),
                max_repair: sizes::max_repair(),
                max_pending_acks: sizes::max_pending_acks(),
                strategy: Sequential,
            },
        )
        .await;
    let startup = Startup {
        requested: state_sync,
        should_sync: should_state_sync,
        resumed,
        sync_height: plan.completed(),
        floor_round: plan.floor().map(|floor| floor.round()).or(floor_round),
        marshal_processed: floor.processed().map(|processed| processed.height()),
    };
    #[cfg(test)]
    let startup = super::backend::plant::started(startup);
    observations.note_startup(startup);

    // Database sync resolver: fetches during state sync and serves peers once
    // the stateful actor publishes database snapshots.
    let snapshot_context = context.child("snapshots");
    let (snapshot_publisher, snapshot_subscriber) = Publisher::new(&snapshot_context);
    let (database_resolver, database_sync) =
        qmdb_resolver::Actor::<_, PublicKey, _, _, mmr::Family, _, _>::new(
            storage_io::resolver(context.child("database_resolver"), &partition_prefix),
            qmdb_resolver::Config {
                peer_provider: oracle.manager(),
                blocker: oracle.control(identity.clone()),
                operation_codec_config: (),
                mailbox_size: sizes::mailbox(),
                me: Some(identity.clone()),
                fetch_timeout: NonZeroDuration::new_panic(knobs.resolver_timeout()),
                fetch_retry_delay: knobs.resolver_retry(),
                max_serve_ops: MAX_SERVE_OPS,
                priority_requests: false,
                priority_responses: false,
            },
            snapshot_subscriber,
        );

    // Every payload the resolver sends, a request or a response, must fit the
    // limit the sync actor gives for this configuration.
    let max_payload =
        qmdb_resolver::max_payload_size::<mmr::Family, Digest>(MAX_SERVE_OPS, B::Op::SIZE);
    let (database_sender, database_receiver) = channels.database;
    let sender = identity.clone();
    let (database_sender, _) = database_sender.split_with(move |_, intended, payload| {
        let len = payload.as_ref().len();
        #[cfg(test)]
        let len = super::backend::plant::payload_len(len, max_payload);
        assert!(
            len <= max_payload,
            "I12 violated: the database resolver of {sender} sent a payload of {len} bytes, \
             over its limit of {max_payload}",
        );
        Some(intended.clone())
    });
    let serving = database_resolver.start((database_sender, database_receiver));

    let (stateful_actor, stateful_mailbox) = StatefulActor::new(
        storage("stateful"),
        StatefulConfig {
            application,
            db_config,
            provider: (),
            marshal: (marshal_mailbox.clone(), floor),
            mailbox_size: sizes::mailbox(),
            plan,
            resolvers: database_sync,
            snapshot_publisher,
            sync_config: sync,
            prune_config: prune,
            strategy: Sequential,
        },
    );

    // Consensus sees the stateful mailbox only through the erased application
    // and reporter, so nothing above this point varies with the backend.
    let automaton = M::automaton(
        storage("automaton"),
        ErasedApplication::new(stateful_mailbox.clone()),
        marshal_mailbox.clone(),
        buffer.clone(),
        provider,
        epocher,
    );

    let reporter = ObservingReporter::new(observations, ErasedReporter::<M>::new(stateful_mailbox));
    // A multi-epoch node holds each boundary until its orchestrator entered
    // the next epoch.
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    let (boundary, boundaries) = epochs
        .as_ref()
        .map(super::multi_epoch::Boundary::<M>::channel)
        .unzip();
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    let reporter = commonware_consensus::Reporters::<_, super::multi_epoch::Boundary<M>>::from((
        reporter, boundary,
    ));
    let marshal = marshal_actor.start(reporter, buffer, resolver);
    // A syncing node consumed its floor above; every node serves floors from
    // here on.
    if let Some(probe) = probe {
        probe.attach(marshal_mailbox.clone());
    }
    let stateful = stateful_actor.start();

    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    if let Some(epochs) = epochs {
        let orchestrator = super::multi_epoch::orchestrate::<M, EC, _, _, _>(
            context,
            oracle,
            identity,
            epochs,
            super::multi_epoch::Consensus {
                elector,
                automaton,
                marshal: marshal_mailbox,
                boundaries: boundaries.expect("a multi-epoch node has a boundary reporter"),
                genesis: M::genesis_payload(&genesis),
                partition_prefix,
                page_cache,
                knobs,
            },
            (
                channels.vote,
                channels.certificate,
                channels.simplex_resolver,
            ),
        );
        // As below, with the orchestrator, which ends with its epoch's
        // engine, in place of the one Simplex engine.
        select! {
            _ = marshal => {},
            _ = stateful => {},
            _ = serving => {},
            _ = orchestrator => {},
            _ = dissemination => {},
            _ = probe_task => {},
        }
        return;
    }

    let simplex = start_simplex::<M, EC>(
        storage("engine"),
        &oracle,
        identity,
        SimplexConfig {
            scheme,
            elector,
            automaton,
            partition: format!("{partition_prefix}-simplex"),
            epoch: Epoch::zero(),
            floor: M::genesis_payload(&genesis),
            page_cache,
            knobs,
        },
        channels.vote,
        channels.certificate,
        channels.simplex_resolver,
    );

    // The supervised subtree stays alive until the node is crashed or one of
    // these actors ends; the database resolver ends on a storage failure while
    // it serves a peer. An end of the block dissemination engine or of the
    // probe, which own no storage, stops the node as well, so the driver sees
    // it.
    select! {
        _ = marshal => {},
        _ = stateful => {},
        _ = simplex => {},
        _ = serving => {},
        _ = dissemination => {},
        _ = probe_task => {},
    }
}

/// What differs between the Simplex engines of one node: the epoch's scheme,
/// the elector, the automaton, the journal partition, the epoch and the floor,
/// and the node's knobs.
pub(super) struct SimplexConfig<M: Marshal, EC> {
    pub(super) scheme: Scheme,
    pub(super) elector: EC,
    pub(super) automaton: M::Automaton,
    pub(super) partition: String,
    pub(super) epoch: Epoch,
    /// The payload of the block the engine starts from.
    pub(super) floor: M::Payload,
    pub(super) page_cache: CacheRef,
    /// The node's timers, fetch, skip, retention and forwarding settings.
    pub(super) knobs: EngineKnobs,
}

/// Start one Simplex engine of `identity` on the given channels, with the
/// timers and policies of its knobs.
pub(super) fn start_simplex<M, EC>(
    context: Runtime,
    oracle: &Oracle<PublicKey, deterministic::Context>,
    identity: PublicKey,
    config: SimplexConfig<M, EC>,
    vote: (
        impl SenderTrait<Name = PublicKey>,
        impl ReceiverTrait<Name = PublicKey>,
    ),
    certificate: (
        impl SenderTrait<Name = PublicKey>,
        impl ReceiverTrait<Name = PublicKey>,
    ),
    resolver: (
        impl SenderTrait<Name = PublicKey>,
        impl ReceiverTrait<Name = PublicKey>,
    ),
) -> Handle<()>
where
    M: Marshal,
    EC: ElectorConfig,
{
    let SimplexConfig {
        scheme,
        elector,
        automaton,
        partition,
        epoch,
        floor,
        page_cache,
        knobs,
    } = config;
    let engine = simplex::Engine::new(
        context,
        simplex::Config {
            scheme,
            elector,
            blocker: oracle.control(identity),
            automaton: automaton.clone(),
            relay: automaton.clone(),
            reporter: automaton,
            strategy: Sequential,
            partition,
            mailbox_size: sizes::mailbox(),
            epoch,
            floor: simplex::config::Floor::Genesis(floor),
            views_per_section: sizes::views_per_section(),
            replay_buffer: IO_BUFFER_SIZE,
            write_buffer: IO_BUFFER_SIZE,
            page_cache,
            leader_timeout: NonZeroDuration::new_panic(knobs.leader_timeout()),
            certification_timeout: knobs.certification_timeout(),
            timeout_retry: NonZeroDuration::new_panic(knobs.timeout_retry()),
            view_retention: knobs.view_retention(),
            skip: knobs.skip(),
            fetch_timeout: NonZeroDuration::new_panic(knobs.fetch_timeout()),
            fetch_retry_delay: knobs.fetch_retry_delay(),
            forward: knobs.forward().policy(),
            track_historical_votes: knobs.track_historical_votes(),
        },
    );
    engine.start(vote, certificate, resolver)
}

/// Register one identity's seven channels; with the clog feature, each
/// receiver is paced by the clock of `context`.
pub(super) async fn register_channels(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKey, deterministic::Context>,
    identity: &PublicKey,
) -> RawChannels {
    // Without the clog feature the receivers are not paced.
    #[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
    let _ = context;
    let control = oracle.control(identity.clone());
    let register = async |channel| {
        let (sender, receiver) = control
            .register(channel, TEST_QUOTA)
            .await
            .expect("channel registration failed");
        #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
        let receiver = super::net_faults::wrap(context, identity, receiver);
        (sender, receiver)
    };
    RawChannels {
        vote: register(CHANNEL_VOTE).await,
        certificate: register(CHANNEL_CERTIFICATE).await,
        simplex_resolver: register(CHANNEL_SIMPLEX_RESOLVER).await,
        backfill: register(CHANNEL_BACKFILL).await,
        broadcast: register(CHANNEL_BROADCAST).await,
        database: register(CHANNEL_DATABASE).await,
        probe: register(CHANNEL_PROBE).await,
    }
}

/// One identity's unsplit channel endpoints.
pub(super) struct RawChannels {
    pub(super) vote: Endpoint,
    pub(super) certificate: Endpoint,
    pub(super) simplex_resolver: Endpoint,
    pub(super) backfill: Endpoint,
    pub(super) broadcast: Endpoint,
    pub(super) database: Endpoint,
    pub(super) probe: Endpoint,
}

impl RawChannels {
    /// Hand a correct identity's channels to its single engine unchanged.
    pub(super) fn whole(self) -> WholeChannels {
        EngineChannels {
            vote: self.vote,
            certificate: self.certificate,
            simplex_resolver: self.simplex_resolver,
            backfill: self.backfill,
            broadcast: self.broadcast,
            database: self.database,
            probe: Some(self.probe),
        }
    }
}

/// Assert the receiver trait is in scope for both channel shapes.
const _: fn() = || {
    fn assert_receiver<R: ReceiverTrait<Name = PublicKey>>() {}
    assert_receiver::<ChannelReceiver>();
};

/// Test seams of one engine: an actor that owns no storage ends while its
/// node runs.
#[cfg(test)]
pub(super) mod plant {
    use super::EngineObservations;
    use commonware_runtime::Handle;
    use std::{cell::Cell, future::Future};

    /// An actor of an engine that owns no storage.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Actor {
        /// The block dissemination engine: buffered broadcast or shards.
        Dissemination,
        /// The probe, which serves floors once its marshal is attached.
        Probe,
    }

    /// Ends `actor` of start `start`, counted from 0, of the engine of correct
    /// identity `engine` on this thread: its task is aborted once the engine
    /// applied a height. That start spends it, so every other start runs
    /// whole.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) struct Ended {
        pub(in super::super) engine: usize,
        pub(in super::super) actor: Actor,
        pub(in super::super) start: usize,
    }

    thread_local! {
        static ENDED: Cell<Option<Ended>> = const { Cell::new(None) };
    }

    /// Plant `ended` on this thread until the returned guard drops, which
    /// restores what was planted before, also when the test unwinds.
    pub(in super::super) fn end(ended: Ended) -> Planted {
        Planted {
            previous: ENDED.replace(Some(ended)),
        }
    }

    /// Guard of [`end`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(in super::super) struct Planted {
        previous: Option<Ended>,
    }

    impl Drop for Planted {
        fn drop(&mut self) {
            ENDED.set(self.previous);
        }
    }

    /// The task of `actor` of the engine whose partitions start with
    /// `prefix`, which `observations` records: ended by the plant once the
    /// engine applied a height when it is planted for this start of that
    /// engine and actor, which spends it.
    pub(super) fn task(
        prefix: &str,
        actor: Actor,
        observations: &EngineObservations,
        task: Handle<()>,
    ) -> impl Future<Output = ()> + use<> {
        let mut planted = false;
        if let Some(ended) = ENDED.get()
            && ended.actor == actor
            && prefix == format!("engine-{}", ended.engine)
        {
            planted = ended.start == 0;
            ENDED.set(
                ended
                    .start
                    .checked_sub(1)
                    .map(|start| Ended { start, ..ended }),
            );
        }
        let mut applied = planted.then(|| observations.subscribe_applied());
        async move {
            if let Some(applied) = &mut applied {
                let _ = applied.recv().await;
                task.abort();
            }
            let _ = task.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{MAX_TERM_LENGTH, NAMESPACE, NUM_IDENTITIES};
    use commonware_runtime::Runner as _;
    use std::collections::BTreeSet;

    fn tape(seed: u8) -> Vec<u8> {
        (0..64u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn pipeline_config_draws_every_handoff_and_lookahead_value() {
        #[cfg(feature = "stateful-cert-mock-rollback-db")]
        assert_ne!(PIPELINE_TAG, crate::stateful::rollback::ROLLBACK_TAG);

        let rotating = TermLength::new(NZU32!(1));
        for seed in 0..=255u8 {
            let bytes = tape(seed);
            let drawn = PipelineConfig::draw(&[], &bytes, rotating);
            assert_eq!(drawn, PipelineConfig::draw(&[], &bytes, rotating));
            assert_eq!(drawn.optimistic_views, ViewDelta::zero());
        }

        let stable = TermLength::new(NZU32!(MAX_TERM_LENGTH));
        let mut handoffs = BTreeSet::new();
        let mut lookaheads = BTreeSet::new();
        let mut branch_keys = BTreeSet::new();
        let mut differs_from_untagged = 0usize;
        for seed in 0..=255u8 {
            let bytes = tape(seed);
            let drawn = PipelineConfig::draw(&[], &bytes, stable);
            assert_eq!(drawn, PipelineConfig::draw(&[], &bytes, stable));
            handoffs.insert(drawn.handoff_label());
            lookaheads.insert(drawn.optimistic_views.get());
            branch_keys.insert(drawn.branch_key);
            let untagged: Vec<u8> = bytes.iter().map(|b| b ^ PIPELINE_TAG).collect();
            if drawn != PipelineConfig::draw(&[], &untagged, stable) {
                differs_from_untagged += 1;
            }
        }
        assert_eq!(
            handoffs,
            BTreeSet::from(["wait", "stage", "vote"]),
            "every handoff decision must be reachable"
        );
        assert_eq!(
            lookaheads,
            (0..=u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG).collect(),
            "every optimistic lookahead up to term_length + LOOKAHEAD_OVERHANG must be reachable"
        );
        assert_eq!(
            branch_keys,
            BTreeSet::from([false, true]),
            "the branch key must be drawn both armed and unarmed"
        );
        assert!(
            differs_from_untagged > 180,
            "PIPELINE_TAG must decorrelate the stream: only {differs_from_untagged}/256 differed"
        );

        // A fixed one-byte tape `[0]` still reaches every handoff decision and
        // lookahead value across knob tuples: the knobs alone vary the stream.
        use super::super::input::{PruneControls, StatefulRestartsFuzzInput};
        let mut short_handoffs = BTreeSet::new();
        let mut short_lookaheads = BTreeSet::new();
        let prunes = [
            None,
            Some(PruneControls {
                maintenance_interval: 1,
                retained_marshal_blocks: 0,
                retained_qmdb_blocks: 0,
            }),
            Some(PruneControls {
                maintenance_interval: 2,
                retained_marshal_blocks: 1,
                retained_qmdb_blocks: 1,
            }),
        ];
        for required_heights in 1..=10u8 {
            for restarts in 1..=3u8 {
                for prune in prunes {
                    let drawn = StatefulRestartsFuzzInput {
                        required_heights,
                        term_length: stable,
                        restarts,
                        prune,
                        raw_bytes: vec![0],
                    }
                    .pipeline();
                    short_handoffs.insert(drawn.handoff_label());
                    short_lookaheads.insert(drawn.optimistic_views.get());
                }
            }
        }
        assert_eq!(
            short_handoffs,
            BTreeSet::from(["wait", "stage", "vote"]),
            "a fixed `[0]` tape must reach every handoff decision"
        );
        assert_eq!(
            short_lookaheads,
            (0..=u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG).collect(),
            "a fixed `[0]` tape must reach every optimistic lookahead value"
        );

        assert_eq!(
            PipelineConfig {
                handoff: Handoff::Stage(()),
                optimistic_views: ViewDelta::new(3),
                branch_key: true,
            }
            .to_string(),
            "handoff=stage lookahead=3 branch_key=on"
        );
    }

    #[cfg(feature = "stateful-cert-mock-twins-coding")]
    #[test]
    fn coding_shard_records_cover_max_sampled_lookahead() {
        let max_lookahead = u64::from(MAX_TERM_LENGTH) + LOOKAHEAD_OVERHANG;
        let required_records = 2 * (max_lookahead.max(1) + 2);
        assert!(
            required_records <= crate::stateful::marshal::CODING_RECORDS.get() as u64,
            "coding shard records ({}) must cover max sampled lookahead ({max_lookahead}, needs {required_records})",
            crate::stateful::marshal::CODING_RECORDS.get()
        );
    }

    #[test]
    fn round_robin_propagates_optimistic_lookahead() {
        use commonware_utils::{TryCollect as _, ordered::Set};

        deterministic::Runner::default().start(|mut context| async move {
            let fixture = commonware_consensus::simplex::mocks::scheme::fixture_with::<
                false,
                true,
                true,
                _,
            >(&mut context, NAMESPACE, NUM_IDENTITIES);
            let set: Set<PublicKey> = fixture
                .participants
                .into_iter()
                .try_collect()
                .expect("unique participants");

            let rotating = elector::Config::<Scheme>::build(
                round_robin(TermLength::new(NZU32!(1)), ViewDelta::new(2)),
                &set,
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&rotating).length(),
                TermLength::ONE
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&rotating).optimistic_views(),
                ViewDelta::zero()
            );

            let stable = elector::Config::<Scheme>::build(
                round_robin(TermLength::new(NZU32!(4)), ViewDelta::new(3)),
                &set,
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&stable).length(),
                TermLength::new(NZU32!(4))
            );
            assert_eq!(
                elector::Elector::<Scheme>::terms(&stable).optimistic_views(),
                ViewDelta::new(3)
            );

            #[cfg(any(
                feature = "stateful-cert-mock-twins",
                feature = "stateful-cert-mock-twins-coding"
            ))]
            {
                use crate::stateful::network::{Scripted, TwinsScript};

                let (_, script) =
                    TwinsScript::select(vec![1, 2, 3, 4], set.len(), Some(2), false, 0)
                        .expect("script selects");
                let scripted = elector::Config::<Scheme>::build(
                    Scripted::new(
                        round_robin(TermLength::new(NZU32!(4)), ViewDelta::new(3)),
                        script,
                    ),
                    &set,
                );
                assert_eq!(
                    elector::Elector::<Scheme>::terms(&scripted).length(),
                    TermLength::new(NZU32!(4))
                );
                assert_eq!(
                    elector::Elector::<Scheme>::terms(&scripted).optimistic_views(),
                    ViewDelta::new(3)
                );
            }
        });
    }

    /// Over any backend and in any epoch, each partition is classified by
    /// what it holds: the metadata stores of marshal's application, epoch
    /// cache and archives, of the startup plan and of the database are
    /// metadata partitions, the keys and values of marshal's finalized-block
    /// archive are unflipped, and every other partition, the voter journals,
    /// the other archives' keys and values and the database's logs and
    /// journals, is sliced. The list still names all of them.
    #[cfg(any(
        feature = "stateful-cert-mock-restarts-db",
        feature = "stateful-cert-mock-rollback-db",
        feature = "stateful-db-sync"
    ))]
    #[test]
    fn each_partition_is_classified_by_what_it_holds() {
        use crate::stateful::backend::{
            Any, Current, ImmutableCompact, ImmutableStandard, KeylessCompact, KeylessStandard,
        };
        use storage_io::PartitionKind;
        let standard = [
            "engine-2-qmdb-mmr-metadata",
            "engine-2-qmdb-log-journal-metadata",
        ];
        let standard_logs = [
            "engine-2-qmdb-log-journal",
            "engine-2-qmdb-log-journal-blobs",
        ];
        let current = [
            "engine-2-qmdb-mmr-metadata",
            "engine-2-qmdb-log-journal-metadata",
            "engine-2-qmdb-grafted-metadata",
        ];
        let compact = ["engine-2-qmdb-witness_offsets-metadata"];
        let compact_logs = [
            "engine-2-qmdb-witness_data",
            "engine-2-qmdb-witness_offsets",
            "engine-2-qmdb-witness_offsets-blobs",
        ];
        let journal = ["engine-2-simplex"];
        #[allow(unused_mut, reason = "extended by the multi-epoch feature")]
        let mut lists = vec![
            (
                partitions::<Any>("engine-2"),
                &standard[..],
                &standard_logs[..],
                &journal[..],
            ),
            (
                partitions::<Current>("engine-2"),
                &current[..],
                &standard_logs[..],
                &journal[..],
            ),
            (
                partitions::<ImmutableStandard>("engine-2"),
                &standard[..],
                &standard_logs[..],
                &journal[..],
            ),
            (
                partitions::<ImmutableCompact>("engine-2"),
                &compact[..],
                &compact_logs[..],
                &journal[..],
            ),
            (
                partitions::<KeylessStandard>("engine-2"),
                &standard[..],
                &standard_logs[..],
                &journal[..],
            ),
            (
                partitions::<KeylessCompact>("engine-2"),
                &compact[..],
                &compact_logs[..],
                &journal[..],
            ),
        ];
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        let journals = [
            "engine-2-simplex-e0",
            "engine-2-simplex-e1",
            "engine-2-simplex-e2",
        ];
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        lists.push((
            epoch_partitions::<Any>("engine-2", 2),
            &standard,
            &standard_logs,
            &journals,
        ));
        let finalized_blocks: BTreeSet<&str> = ["engine-2-blocks-key", "engine-2-blocks-value"]
            .into_iter()
            .collect();
        let stack_metadata = [
            "engine-2-application-metadata",
            "engine-2-cache-metadata",
            "engine-2-state_sync_metadata",
            "engine-2-blocks-metadata",
            "engine-2-finalizations-metadata",
            "engine-2-cache-cache-0-verified-metadata",
        ];
        for (list, database_metadata, database_logs, journals) in lists {
            let of_kind = |kind: fn(&PartitionKind) -> bool| -> BTreeSet<&str> {
                list.iter()
                    .filter(|partition| kind(&partition.kind))
                    .map(|partition| partition.name.as_str())
                    .collect()
            };
            let metadata = of_kind(|kind| *kind == PartitionKind::Metadata);
            let unflipped = of_kind(|kind| *kind == PartitionKind::Unflipped);
            let sliced = of_kind(|kind| *kind == PartitionKind::Sliced(PAGE_SIZE));
            let database_sliced = of_kind(|kind| *kind == PartitionKind::Sliced(QMDB_PAGE_SIZE));
            assert_eq!(
                metadata.len() + unflipped.len() + sliced.len() + database_sliced.len(),
                list.len()
            );
            let named: BTreeSet<&str> = list
                .iter()
                .map(|partition| partition.name.as_str())
                .filter(|name| name.ends_with("metadata"))
                .collect();
            assert_eq!(metadata, named);
            for name in stack_metadata {
                assert!(metadata.contains(name), "{name}");
            }
            let database: BTreeSet<&str> = metadata
                .iter()
                .copied()
                .filter(|name| name.starts_with("engine-2-qmdb-"))
                .collect();
            assert_eq!(database, database_metadata.iter().copied().collect());
            assert_eq!(unflipped, finalized_blocks);
            assert_eq!(database_sliced, database_logs.iter().copied().collect());
            for name in journals.iter().chain(&[
                "engine-2-finalizations-key",
                "engine-2-finalizations-value",
                "engine-2-cache-cache-0-verified-key",
                "engine-2-cache-cache-0-verified-value",
            ]) {
                assert!(sliced.contains(name), "{name}");
            }
            assert!(
                sliced.iter().all(|name| !name.contains("metadata")
                    && !name.starts_with("engine-2-blocks-")),
                "{sliced:?}"
            );
        }
    }

    /// The partitions of a multi-epoch engine are those of a one-epoch
    /// engine, in their order, with a voter journal and marshal's epoch cache
    /// for every epoch in place of the one journal and the cache of epoch
    /// zero.
    #[cfg(feature = "stateful-cert-mock-multi-epoch")]
    #[test]
    fn a_multi_epoch_engine_lists_the_journal_and_cache_of_every_epoch() {
        use crate::stateful::backend::Any;
        let names = |partitions: Vec<storage_io::Partition>| -> Vec<String> {
            partitions
                .into_iter()
                .map(|partition| partition.name)
                .collect()
        };
        let one = names(partitions::<Any>("engine-2"));
        let multi = names(epoch_partitions::<Any>("engine-2", 2));
        let caches = |names: &[String], epoch: u64| -> Vec<String> {
            let cache = format!("engine-2-cache-cache-{epoch}-");
            names
                .iter()
                .filter(|name| name.starts_with(&cache))
                .cloned()
                .collect()
        };
        let journals = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .filter(|name| storage_io::is_voter_journal("engine-2", name))
                .cloned()
                .collect()
        };
        let shared = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .filter(|name| {
                    !storage_io::is_voter_journal("engine-2", name)
                        && !name.starts_with("engine-2-cache-cache-")
                })
                .cloned()
                .collect()
        };
        assert_eq!(journals(&one), ["engine-2-simplex"]);
        assert_eq!(
            journals(&multi),
            [
                "engine-2-simplex-e0",
                "engine-2-simplex-e1",
                "engine-2-simplex-e2"
            ]
        );
        assert_eq!(shared(&multi), shared(&one));
        let first = caches(&one, 0);
        assert!(!first.is_empty());
        for epoch in 0..=2 {
            let expected: Vec<String> = first
                .iter()
                .map(|name| name.replace("cache-cache-0-", &format!("cache-cache-{epoch}-")))
                .collect();
            assert_eq!(caches(&multi, epoch), expected, "epoch {epoch}");
        }
        assert!(caches(&multi, 3).is_empty());
    }
}
