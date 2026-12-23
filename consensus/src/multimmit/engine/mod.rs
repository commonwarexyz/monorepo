//! Compose and run Multimmit's actors for one epoch.
//!
//! [`Engine::open`] checks the static configuration before touching storage. For a finite or
//! successor epoch, it also checks the node's signing history before recovery. It builds the
//! actors and their channels once recovery succeeds. [`Engine::start`] spawns the actors on the
//! four network [`Planes`] and returns a [`Running`] handle.
//!
//! The engine is ready once the journal acknowledges startup or recovery and the voter submits
//! the initial producer wake. If a required actor exits, the engine stops.
//!
//! # Stopping
//!
//! The task that finds a failure panics with its cause: a failed store, a broken invariant, or an
//! application that rejects its own block. A task that finds a dependency gone stops quietly. That
//! covers another actor, the network, the application, and a storage operation the runtime
//! interrupted. [`Running::join`] returns once every task and offloaded job of the engine has
//! dropped its state.
//!
//! Recovery checks custody of every payload still needed for signing or publication. Before
//! starting any actor, the engine waits for `Automaton::verify` to return `true` for each distinct
//! `(Context, payload digest)`. The core reissues outstanding work once the journal acknowledges
//! the new process generation.

use crate::{
    Automaton, Epochable as _, Relay, Reporter,
    multimmit::{
        actors::{
            ingress::{self, IngressLimits},
            resolver,
            util::{Tether, Tethers},
            verifier,
            voter::{self, Endpoints, VoterLimits, VoterTypes, validation_capacity},
        },
        config::{Error as ConfigError, Profile, Protocol, Role, Tuning},
        machine::Inspection,
        scheme::{Generic, Scheme, wots_c::Scheme as Refresh},
        storage::{OpenError, Recovered, RecoveryConfig, recover, valid_partition_prefix},
        types::{Activity, Request},
    },
    wots_c,
};
use commonware_cryptography::{Digest, Hasher, PublicKey};
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{
    ContextCell, Error as RuntimeError, Handle, Spawner, buffer::paged::CacheRef, spawn_cell,
    telemetry::traces::TracedExt as _,
};
use commonware_storage::Context as StorageContext;
use commonware_utils::{Array, NZU64, NonZeroDuration, channel::oneshot};
use rand_core::CryptoRng;
use std::{
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
};
use tracing::{debug, info};

/// A checkpoint is due once the journal acknowledges this many events since the last cut.
///
/// Outstanding batches drain before the cut, so recovery can replay more than one interval.
/// Rolling the journal at the cut lets the node prune whole sections once the snapshot is durable.
const CHECKPOINT_INTERVAL: NonZeroU64 = NZU64!(4096);

/// Returns the thread count a view-critical execution pool needs for a committee of
/// `participants`: one thread per eight participants, and at least two.
///
/// The floor keeps the two view-critical crypto classes, one signing job and one certificate
/// assembly, from waiting on each other.
pub fn critical_threads(participants: usize) -> NonZeroUsize {
    NonZeroUsize::new((participants / 8).max(2)).expect("the thread count must be non-zero")
}

/// Derives how many recovered payloads the application verifies concurrently at startup.
fn inflight_application<D: Digest>(profile: &Profile<D>) -> NonZeroUsize {
    NonZeroUsize::new(validation_capacity(profile))
        .expect("validated profile must have at least one producer-chain position")
}

/// Configuration for one Multimmit engine.
pub struct Config<H: Hasher, S: Scheme, A, R, F, T, C, B> {
    /// Cryptographic material for the epoch, holding the
    /// [`Parameters`](crate::multimmit::config::Parameters) the engine runs under.
    ///
    /// A signer runs the engine as the validator it holds keys for. A verifier runs it as an
    /// observer.
    pub scheme: Generic<S>,
    /// Validated starting facts, including any acquired predecessor candidates.
    pub protocol: Protocol<H::Digest>,
    /// The operator's tuning, from which every internal bound is derived.
    pub tuning: Tuning,
    /// Application commitment construction and validation.
    ///
    /// After returning a commitment from `propose`, the application must be able to verify it
    /// in the same context. The engine signs the header only after `verify` returns `true`.
    ///
    /// Returning `true` promises durable custody. The payload must be permanently valid,
    /// available locally, and recoverable with its required ancestry after a crash. Keep it
    /// until `Activity::CertificateRecorded` releases the corresponding heights.
    ///
    /// A continuing producer also retains every unplaced ordinary block through transfer. Transfer
    /// the old envelopes from `Sealed::signed_blocks` with their bodies. For carried blocks,
    /// require `Epochs::verify_carried` before granting custody. For payments, verify the named
    /// current-epoch L-QC, acquire and execute its prefix, and validate the complete chain suffix
    /// against that reference before accepting custody.
    pub automaton: A,
    /// Transaction-header dissemination notification by canonical header digest.
    pub relay: R,
    /// Authenticated activity reporting.
    ///
    /// Reporting is best effort. The application must supervise its consumer separately and handle
    /// delivery failures while the engine runs.
    pub reporter: F,
    /// Execution strategy for bulk CPU-heavy cryptography, the work a view does not wait on.
    pub strategy: T,
    /// Execution strategy for view-critical CPU-heavy cryptography.
    ///
    /// Size it with [`critical_threads`] so a view's own cryptography never queues behind bulk
    /// work.
    pub critical_strategy: C,
    /// Peer blocker for participants identified by conflicting verified claims.
    pub blocker: B,
    /// Storage partition prefix owned exclusively by this engine: ASCII alphanumerics and
    /// underscores.
    ///
    /// A Marshal instance may share the prefix because their partition names do not collide.
    pub partition_prefix: String,
    /// Page cache for the safety journal, including its logical page size and capacity.
    ///
    /// Use `paged::page_size` to select an aligned physical size. The page size must remain
    /// unchanged when reopening this partition, because changing it is a destructive
    /// storage-format change that can truncate the journal during recovery.
    pub page_cache: CacheRef,
    /// Capacity of each actor mailbox whose depth no protocol bound fixes.
    ///
    /// A small mailbox may delay work but never stops the engine.
    pub mailbox_size: NonZeroUsize,
}

/// The four network channels one engine runs over, as `(sender, receiver)` pairs.
///
/// Every participant must register the same four distinct channels.
pub struct Planes<Sn, R> {
    /// Carries transaction-block headers, data-availability votes, and data-availability
    /// certificates.
    ///
    /// Producers publish signed headers here. Validators reply with votes for the blocks they
    /// hold. This traffic scales with application throughput, so it travels separately from the
    /// messages a view waits for.
    pub data: (Sn, R),
    /// Carries leader proposals, votes, novotes, and nullify shares.
    ///
    /// The ingress actor batches these for verification before the voter tallies them.
    pub consensus: (Sn, R),
    /// Carries nullifications, V-QCs, and L-QCs.
    ///
    /// Certificates travel apart from individual votes so a node that receives a certificate can
    /// skip the votes it covers.
    pub certificates: (Sn, R),
    /// Carries requests and responses for view proofs and DA certificates.
    ///
    /// A node can ask how a view ended, request a nullification for a skipped view, or fetch
    /// a chain's latest durable DA certificate above a given height.
    pub resolver: (Sn, R),
}

/// The engine stopped before it became ready.
#[derive(Debug, thiserror::Error)]
#[error("the engine stopped before becoming ready")]
pub struct Stopped;

/// A running engine's external handle.
pub struct Running<D: Digest> {
    handle: Handle<()>,
    tethers: Tethers,
    readiness: Readiness,
    inspector: Inspector<D>,
}

enum Readiness {
    Pending(oneshot::Receiver<()>),
    Ready,
    Failed,
}

impl Readiness {
    async fn wait(&mut self) -> Result<(), Stopped> {
        match self {
            Self::Pending(receiver) => {
                let ready = receiver.await.is_ok();
                *self = if ready { Self::Ready } else { Self::Failed };
                if ready { Ok(()) } else { Err(Stopped) }
            }
            Self::Ready => Ok(()),
            Self::Failed => Err(Stopped),
        }
    }
}

/// A cloneable handle for reading a running engine's diagnostic state.
#[derive(Clone)]
pub struct Inspector<D: Digest> {
    voter: voter::Inspector<D>,
}

impl<D: Digest> Inspector<D> {
    /// Reads the machine's normalized diagnostic projection.
    pub async fn inspect(&self) -> Option<Inspection<D>> {
        self.voter.inspect().await
    }
}

impl<D: Digest> Running<D> {
    /// Resolves once startup or recovery is durable and the initial producer wake is submitted.
    ///
    /// # Errors
    ///
    /// Returns [`Stopped`] if the engine stopped before becoming ready.
    pub async fn ready(&mut self) -> Result<(), Stopped> {
        self.readiness.wait().await
    }

    /// Returns the handle for polling diagnostics independently of lifecycle ownership.
    pub const fn inspector(&self) -> &Inspector<D> {
        &self.inspector
    }

    /// Consumes the handle and waits until the engine has stopped and dropped its state.
    ///
    /// Every task and every job offloaded to a compute pool has then released its signing material
    /// and storage handles, so the caller may reopen or seal the partition.
    ///
    /// # Errors
    ///
    /// Returns the runtime's error when the engine was aborted.
    pub async fn join(self) -> Result<(), RuntimeError> {
        let stopped = self.handle.await;
        self.tethers.released().await;
        stopped
    }

    /// Requests engine shutdown. Only [`Self::join`] confirms that the engine stopped.
    pub fn abort(&self) {
        self.handle.abort();
    }
}

/// Crate-private settings tests use to force checkpoint and journal edge cases.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Overrides {
    /// Replayed journal events between machine checkpoints.
    pub(crate) checkpoint_interval: NonZeroU64,
    /// Command capacity of the voter's persistence actor, when bounded below its default.
    pub(crate) journal_capacity: Option<NonZeroUsize>,
}

impl Default for Overrides {
    fn default() -> Self {
        Self {
            checkpoint_interval: CHECKPOINT_INTERVAL,
            journal_capacity: None,
        }
    }
}

/// The settings of the actors an engine wires, derived from its profile.
///
/// Tests wire the same actors from these settings and override only what a scenario needs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ActorLimits {
    /// Buffering bounds of the ingress actor.
    pub(crate) ingress: IngressLimits,
    /// Artifacts the ingress actor may queue for the voter.
    pub(crate) observation_credits: NonZeroUsize,
    /// How long the resolver waits for a view proof before requesting it again.
    pub(crate) fetch_timeout: NonZeroDuration,
    /// Retry, heartbeat, and checkpoint policy of the voter.
    pub(crate) voter: VoterLimits,
    /// Command capacity of the voter's persistence actor, when bounded below its default.
    pub(crate) journal_capacity: Option<NonZeroUsize>,
}

impl ActorLimits {
    /// Derives every actor setting from `profile`, with `overrides` applied.
    pub(crate) fn from_profile<S: Scheme, D: Digest>(
        profile: &Profile<D>,
        overrides: Overrides,
    ) -> Self {
        let resources = profile.resources();
        Self {
            ingress: IngressLimits::from_profile::<S, D>(profile),
            observation_credits: NonZeroUsize::new(resources.max_verification_batch())
                .expect("verification batch must be non-zero"),
            // A view proof that does not arrive within one view is requested again.
            fetch_timeout: NonZeroDuration::new(profile.tuning().view_timeout)
                .expect("validated view timeout must be non-zero"),
            voter: VoterLimits::from_profile(profile, overrides.checkpoint_interval),
            journal_capacity: overrides.journal_capacity,
        }
    }
}

/// Multimmit's actors for one epoch, wired over recovered state but not yet started.
pub(crate) struct Actors<E, H, P, S, T, C, B, W>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    pub(crate) ingress: ingress::Actor<E, H, P, S, T, C>,
    pub(crate) ingress_mailbox: ingress::Mailbox,
    pub(crate) verifier: verifier::Verifier<E, H, S, T, C>,
    pub(crate) verifier_mailbox: verifier::Mailbox<S, H::Digest>,
    pub(crate) resolver: resolver::Actor<E, H, P, S, B, T>,
    pub(crate) resolver_mailbox: resolver::Mailbox<S, H::Digest>,
    pub(crate) voter: W,
    pub(crate) voter_mailbox: voter::Mailbox<P, S, H::Digest>,
}

/// Wires the ingress, verifier, resolver, and voter over `recovered` under `root`, without
/// spawning anything.
///
/// `new_voter` builds the voter from its context, the context that labels its queues, and its
/// configuration, so tests can attach hooks. Every actor keeps a clone of `tether` while it holds
/// state.
pub(crate) fn wire_actors<E, H, P, S, A, R, F, T, C, B, K>(
    root: &E,
    config: Config<H, S, A, R, F, T, C, B>,
    profile: &Profile<H::Digest>,
    recovered: Recovered<E, H, S>,
    limits: ActorLimits,
    tether: Tether,
    new_voter: impl FnOnce(
        E,
        &E,
        voter::Config<E, H, P, S, A, R, F, T, C, B>,
    ) -> (voter::Actor<K>, voter::Mailbox<P, S, H::Digest>),
) -> Actors<E, H, P, S, T, C, B, voter::Actor<K>>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Request<S, H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
    K: VoterTypes,
{
    let protocol = profile.protocol();
    let codec = protocol.codec_config();
    let (ingress, ingress_mailbox) = ingress::Actor::new(
        root.child("batcher"),
        ingress::Config {
            epoch: protocol.epoch(),
            participants: Arc::new(config.scheme.participants().clone()),
            strategy: config.strategy.clone(),
            critical_strategy: config.critical_strategy.clone(),
            codec,
            bounds: codec
                .encoded_bounds::<S, H::Digest>()
                .expect("validated profile must have encoded protocol bounds"),
            limits: limits.ingress,
            mailbox_size: config.mailbox_size,
            tether: tether.clone(),
        },
    );
    let (verifier, verifier_mailbox) = verifier::Verifier::new(
        root.child("batcher"),
        verifier::Config {
            scheme: config.scheme.clone(),
            strategy: config.strategy.clone(),
            critical_strategy: config.critical_strategy.clone(),
            mailbox_size: config.mailbox_size,
            tether: tether.clone(),
        },
    );
    let (resolver, resolver_mailbox) = resolver::Actor::new(
        root.child("resolver"),
        resolver::Config {
            scheme: config.scheme.clone(),
            blocker: config.blocker.clone(),
            strategy: config.strategy.clone(),
            fetch_timeout: limits.fetch_timeout,
            mailbox_size: config.mailbox_size,
            tether: tether.clone(),
        },
    );
    let blocked = voter::blocked_counter(root);
    let (voter, voter_mailbox) = new_voter(
        root.child("voter"),
        // Labeled under the engine so the registered backoff metric names stay stable.
        root,
        voter::Config {
            scheme: config.scheme,
            strategy: config.strategy,
            critical_strategy: config.critical_strategy,
            automaton: config.automaton,
            relay: config.relay,
            reporter: config.reporter,
            blocker: config.blocker,
            blocked,
            recovered,
            limits: limits.voter,
            mailbox_size: config.mailbox_size,
            observation_credits: limits.observation_credits,
            tether,
        },
    );
    let voter = match limits.journal_capacity {
        Some(capacity) => voter.with_journal_capacity(capacity),
        None => voter,
    };
    Actors {
        ingress,
        ingress_mailbox,
        verifier,
        verifier_mailbox,
        resolver,
        resolver_mailbox,
        voter,
        voter_mailbox,
    }
}

/// The voter the engine runs, with no test hooks.
type Voter<E, H, P, S, A, R, F, T, C, B> = voter::Actor<(E, H, P, S, A, R, F, T, C, B)>;

/// The actors the engine runs.
type EngineActors<E, H, P, S, A, R, F, T, C, B> =
    Actors<E, H, P, S, T, C, B, Voter<E, H, P, S, A, R, F, T, C, B>>;

/// Multimmit's actors for one epoch, recovered and wired but not yet running.
pub struct Engine<E, H, P, S, A, R, F, T, C, B>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Request<S, H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    context: ContextCell<E>,
    actors: EngineActors<E, H, P, S, A, R, F, T, C, B>,
    tether: Tether,
    tethers: Tethers,
}

impl<E, H, P, S, A, R, F, T, C, B> Engine<E, H, P, S, A, R, F, T, C, B>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Request<S, H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    /// Validates `config`, recovers the engine's durable state, and builds its actors.
    ///
    /// Stores open and recover before any actor exists, so nothing accepts ingress until
    /// [`Self::start`]. All three roles must be self-contained. For refreshable
    /// WOTS+C, use [`Self::open_with_refresh`] to bind the shared catalog.
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::Config`] before touching storage when a static check of the
    /// configuration fails, and another [`OpenError`] when durable state cannot be opened or
    /// recovered.
    ///
    /// A finite or successor epoch binds the partition to its signing authority right after the
    /// static checks. Any later error can leave that record behind. A retry with the same protocol
    /// finds it again.
    pub async fn open(
        context: E,
        config: Config<H, S, A, R, F, T, C, B>,
    ) -> Result<Self, OpenError> {
        if Generic::<S>::requires_external_evidence() {
            return Err(ConfigError::Refresh.into());
        }
        // Boxed so callers can await `open` without boxing a large future themselves.
        Box::pin(Self::open_with(context, config, Overrides::default())).await
    }

    /// Opens the engine with crate-private `overrides`.
    ///
    /// The returned future is large. Box it before awaiting it inside another large future.
    // Registered span name. The span covers recovery and actor construction.
    #[tracing::instrument(
        name = "multimmit.engine.start",
        level = "info",
        skip_all,
        err,
        fields(epoch = config.scheme.parameters().epoch().get().traced())
    )]
    pub(crate) async fn open_with(
        context: E,
        mut config: Config<H, S, A, R, F, T, C, B>,
        overrides: Overrides,
    ) -> Result<Self, OpenError> {
        let initial_profile = validate_static_config(&config)?;
        let mut context = ContextCell::new(context);

        // Bind the partition to this epoch's signing authority. A restart can recover imported
        // choices from that record, so validate the resulting profile before journal replay.
        let profile = if initial_profile.codec().closing_view().is_some()
            || initial_profile.codec().successor
        {
            let limits = crate::multimmit::epoch::SealLimits::from_profile(
                &initial_profile,
                &config.scheme,
            )?;
            config.protocol = crate::multimmit::epoch::seal::bind::<_, H, S>(
                context.as_present_mut().child("seal"),
                &config.partition_prefix,
                config.protocol,
                &config.scheme,
                limits,
            )
            .await?;
            derive_profile(&config)?
        } else {
            initial_profile
        };
        let limits = ActorLimits::from_profile::<S, _>(&profile, overrides);

        // Finish replay and confirm application custody before building the actors.
        let recovered = Box::pin(recover(
            context.as_present_mut(),
            RecoveryConfig {
                profile: profile.clone(),
                partition_prefix: &config.partition_prefix,
                scheme: &config.scheme,
                strategy: &config.strategy,
                page_cache: config.page_cache.clone(),
                checkpoint_interval: overrides.checkpoint_interval,
                inflight_application: inflight_application(&profile),
            },
            &config.automaton,
        ))
        .await?;
        let (tether, tethers) = Tether::new();
        let actors = wire_actors(
            context.as_ref(),
            config,
            &profile,
            recovered,
            limits,
            tether.clone(),
            voter::Actor::new,
        );
        Ok(Self {
            context,
            actors,
            tether,
            tethers,
        })
    }

    /// Returns the handle tests use to read the view proofs this engine serves to peers.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn proofs(&self) -> resolver::Server<S, H::Digest> {
        self.actors.resolver_mailbox.server()
    }

    /// Returns the handle tests use to demand durability for every journal append this engine
    /// admits.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn flusher(&self) -> voter::Flusher {
        self.actors.voter.flusher()
    }

    /// Spawns the engine's actors over its four network planes.
    ///
    /// The returned handle's [`Running::ready`] resolves after startup or recovery is durable and
    /// the initial producer wake is submitted.
    pub fn start<Sn, Rx>(self, planes: Planes<Sn, Rx>) -> Running<H::Digest>
    where
        Sn: Sender<Name = P>,
        Rx: Receiver<Name = P>,
    {
        let (ready_sender, ready_receiver) = oneshot::channel();
        let Self {
            mut context,
            actors:
                Actors {
                    ingress,
                    ingress_mailbox,
                    verifier,
                    verifier_mailbox,
                    resolver,
                    resolver_mailbox,
                    voter,
                    voter_mailbox,
                },
            tether,
            tethers,
        } = self;

        // Each producer holds only its own endpoint, so the voter observes any of them stopping.
        let Endpoints {
            resolutions,
            observations,
            completions,
            inspector,
        } = voter_mailbox.into_endpoints();
        let Planes {
            data: (data_sender, data_receiver),
            consensus: (consensus_sender, consensus_receiver),
            certificates: (certificates_sender, certificates_receiver),
            resolver: resolver_network,
        } = planes;
        let handle = spawn_cell!(
            context,
            tether.hold(async move {
                let root = context;
                let mut ingress_task = ingress.start(
                    verifier,
                    completions,
                    observations,
                    data_receiver,
                    consensus_receiver,
                    certificates_receiver,
                );
                let mut resolver_task = resolver.start(resolutions, resolver_network);
                let mut voter_task = voter.start(
                    ready_sender,
                    voter::Planes {
                        data: data_sender,
                        consensus: consensus_sender,
                        certificates: certificates_sender,
                    },
                    ingress_mailbox,
                    verifier_mailbox,
                    resolver_mailbox,
                );

                info!("engine started");
                let mut shutdown = root.stopped();
                select! {
                    _ = &mut shutdown => {
                        debug!("context shutdown, stopping engine");
                    },
                    voter = &mut voter_task => {
                        debug!(?voter, "voter stopped, shutting down engine");
                    },
                    ingress = &mut ingress_task => {
                        debug!(?ingress, "ingress or verifier stopped, shutting down engine");
                    },
                    resolver = &mut resolver_task => {
                        debug!(?resolver, "resolver stopped, shutting down engine");
                    },
                }
            })
        );
        Running {
            handle,
            tethers,
            readiness: Readiness::Pending(ready_receiver),
            inspector: Inspector { voter: inspector },
        }
    }
}

/// Validates `config`'s storage-independent invariants before touching durable authority state.
fn validate_static_config<H, P, S, A, R, F, T, C, B>(
    config: &Config<H, S, A, R, F, T, C, B>,
) -> Result<Profile<H::Digest>, ConfigError>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
{
    if !valid_partition_prefix(&config.partition_prefix) {
        return Err(ConfigError::InvalidPartitionPrefix);
    }
    let protocol = config.protocol.clone();
    if !protocol.matches_committee(&config.scheme) {
        return Err(ConfigError::EpochConfiguration);
    }
    let role = config.scheme.me().map_or(Role::Observer, Role::Validator);
    Profile::new::<S>(protocol, role, config.tuning)
}

/// Validates `config` and derives the profile it describes.
///
/// The protocol pairs the scheme's parameters with the genesis, and the role follows from the
/// scheme's key material, so the scheme, protocol, and role cannot disagree.
pub(crate) fn derive_profile<H, P, S, A, R, F, T, C, B>(
    config: &Config<H, S, A, R, F, T, C, B>,
) -> Result<Profile<H::Digest>, ConfigError>
where
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
{
    let profile = validate_static_config(config)?;
    if let Some(me) = config.scheme.me() {
        let name = config
            .scheme
            .participants()
            .get(usize::from(me))
            .ok_or(ConfigError::EpochConfiguration)?;
        profile
            .protocol()
            .transfer_for(name.as_ref())
            .map_err(|_| ConfigError::EpochConfiguration)?;
    }
    Ok(profile)
}

type RefreshConfig<H, P, G, V, A, R, F, T, C, B> = Config<H, Refresh<P, G, V>, A, R, F, T, C, B>;

impl<E, H, P, G, V, A, R, F, T, C, B> Engine<E, H, P, Refresh<P, G, V>, A, R, F, T, C, B>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: PublicKey,
    G: EpochConfig,
    V: Variant,
    A: Automaton<Context = Request<Refresh<P, G, V>, H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<Refresh<P, G, V>, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    /// Bind the engine to the refresh actor's catalog before opening storage.
    /// Start the actor first and supervise it alongside the engine. Configure
    /// Marshal backfill separately with [Generic::marshal_preflight].
    ///
    /// Returns [OpenError::Config] for an unrelated mailbox or a job reservation.
    /// Recovery errors are the same as for [Self::open].
    pub async fn open_with_refresh(
        context: E,
        config: RefreshConfig<H, P, G, V, A, R, F, T, C, B>,
        mailbox: wots_c::Mailbox<P, G, V>,
    ) -> Result<wots_c::WithRefresh<Self, wots_c::Mailbox<P, G, V>>, OpenError> {
        let role = config.scheme.ordinary();
        if role.is_reserved() || !Arc::ptr_eq(role.catalog(), mailbox.catalog()) {
            return Err(ConfigError::Refresh.into());
        }
        let engine = Box::pin(Self::open_with(context, config, Overrides::default())).await?;
        Ok(wots_c::WithRefresh { engine, mailbox })
    }
}

impl<E, H, P, G, V, A, R, F, T, C, B>
    wots_c::WithRefresh<
        Engine<E, H, P, Refresh<P, G, V>, A, R, F, T, C, B>,
        wots_c::Mailbox<P, G, V>,
    >
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: PublicKey,
    G: EpochConfig,
    V: Variant,
    A: Automaton<Context = Request<Refresh<P, G, V>, H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<Refresh<P, G, V>, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    /// Start Multimmit with manifest repair on all broadcasts and matched resolver replies.
    pub fn start<Sn: Sender<Name = P>, Rx: Receiver<Name = P>>(
        mut self,
        planes: Planes<Sn, Rx>,
    ) -> Running<H::Digest> {
        let actors = &mut self.engine.actors;
        let (evidence, preflight) = actors.resolver.scheme.repairs::<H>(&self.mailbox);
        actors.ingress.evidence = Some(evidence);
        actors.resolver.preflight = Some(preflight);
        self.engine.start(planes)
    }
}

#[cfg(test)]
mod tests;
