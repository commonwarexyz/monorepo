//! The voter actor: construction, startup, and the live loop around the core.
//!
//! [`Actor::new`] registers the voter's metrics and inbound queues. [`Actor::start`] spawns one
//! dedicated task that runs [`startup::Starting`] until the startup barrier is durable and then
//! the [`live::Live`] loop until the runtime stops or a fatal error occurs.

mod app;
mod chains;
mod crypto;
mod dispatch;
mod hooks;
mod live;
mod persist;
mod publish;
mod sources;
mod startup;
#[cfg(test)]
mod test_hooks;
#[cfg(test)]
mod tests;
mod timers;
mod verification;

use super::{
    Config,
    mailbox::{Inbox, Mailbox},
    persistence::{self, Admission, NoHooks},
    telemetry::{TraceContext, metrics::Metrics},
};
use crate::{
    Automaton, Relay, Reporter,
    multimmit::{
        actors::{
            ingress, resolver, verifier,
            voter::tasks::{TaskError, TaskPermit},
        },
        machine::{CoreError, StepError},
        scheme::{Error as SchemeError, Scheme},
        types::{Activity, Context},
        wire::Plane,
    },
};
pub(crate) use chains::ChainUpdate;
use commonware_cryptography::Hasher;
use commonware_p2p::{Blocker, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{ContextCell, Handle, Spawner};
use commonware_storage::Context as StorageContext;
use commonware_utils::{Array, channel::oneshot};
pub(crate) use hooks::{Hooks, RetentionBoundary};
use rand_core::CryptoRng;
use startup::{Parts, Starting};
use std::num::NonZeroUsize;
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
pub(crate) use test_hooks::{TestDurableAttempt, TestEvent, TestHooks};
use tracing::{Span, debug, error, info};

/// The types one voter runs over, named once so every item shares their bounds.
///
/// Implemented for the tuple of a voter's generic parameters.
pub(crate) trait VoterTypes: 'static {
    type Context: CryptoRng + Spawner + StorageContext;
    type Hasher: Hasher;
    type Name: Array;
    type Scheme: Scheme<Name = Self::Name>;
    type Automaton: Automaton<Context = Context<DigestOf<Self>>, Digest = DigestOf<Self>>;
    type Relay: Relay<Digest = DigestOf<Self>, Name = Self::Name, Plan = ()>;
    type Reporter: Reporter<Activity = Activity<Self::Scheme, DigestOf<Self>>>;

    /// Execution strategy for bulk CPU-heavy cryptography.
    type Strategy: Strategy;

    /// Execution strategy for view-critical CPU-heavy cryptography.
    type CriticalStrategy: Strategy;

    /// Peer blocker for participants the machine identifies as faulty.
    type Blocker: Blocker<Name = Self::Name>;

    /// Observes the voter's typed boundaries.
    type Hooks: Hooks<Self::Scheme, DigestOf<Self>>;
}

/// The digest type of a voter's hasher.
pub(crate) type DigestOf<T> = <<T as VoterTypes>::Hasher as Hasher>::Digest;

/// The configuration of a voter over `T`.
pub(crate) type ConfigOf<T> = Config<
    <T as VoterTypes>::Context,
    <T as VoterTypes>::Hasher,
    <T as VoterTypes>::Name,
    <T as VoterTypes>::Scheme,
    <T as VoterTypes>::Automaton,
    <T as VoterTypes>::Relay,
    <T as VoterTypes>::Reporter,
    <T as VoterTypes>::Strategy,
    <T as VoterTypes>::CriticalStrategy,
    <T as VoterTypes>::Blocker,
>;

/// The inbound queue endpoints of a voter over `T`.
pub(crate) type MailboxOf<T> =
    Mailbox<<T as VoterTypes>::Name, <T as VoterTypes>::Scheme, DigestOf<T>>;

/// A voter's generic parameters, in [`Config`] order, name its [`VoterTypes`].
impl<E, H, P, S, A, R, F, T, C, B> VoterTypes for (E, H, P, S, A, R, F, T, C, B)
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    type Context = E;
    type Hasher = H;
    type Name = P;
    type Scheme = S;
    type Automaton = A;
    type Relay = R;
    type Reporter = F;
    type Strategy = T;
    type CriticalStrategy = C;
    type Blocker = B;
    type Hooks = NoHooks;
}

/// A voter's generic parameters followed by its hooks name its [`VoterTypes`].
impl<E, H, P, S, A, R, F, T, C, B, K> VoterTypes for (E, H, P, S, A, R, F, T, C, B, K)
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
    K: Hooks<S, H::Digest>,
{
    type Context = E;
    type Hasher = H;
    type Name = P;
    type Scheme = S;
    type Automaton = A;
    type Relay = R;
    type Reporter = F;
    type Strategy = T;
    type CriticalStrategy = C;
    type Blocker = B;
    type Hooks = K;
}

/// The network planes the voter publishes on.
pub(crate) struct Planes<Sn> {
    /// Transaction blocks, DA votes, and DA certificates.
    pub(crate) data: Sn,
    /// Leader proposals, votes, novotes, and nullify shares.
    pub(crate) consensus: Sn,
    /// Nullifications, V-QCs, and L-QCs.
    pub(crate) certificates: Sn,
}

impl<Sn> Planes<Sn> {
    /// Returns the sender for `plane`.
    const fn sender(&mut self, plane: Plane) -> &mut Sn {
        match plane {
            Plane::Data => &mut self.data,
            Plane::Consensus => &mut self.consensus,
            Plane::Certificate => &mut self.certificates,
        }
    }
}

/// A finished runtime task: its capacity permit, trace context, and outcome.
pub(crate) struct Finished<O> {
    pub(crate) permit: TaskPermit,
    pub(crate) trace: TraceContext,
    pub(crate) outcome: O,
}

/// A fatal epoch error: the voter stops and the engine must tear down.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Fatal {
    /// The machine rejected a step or an effect the voter was asked to execute.
    #[error("machine step failed: {0}")]
    Step(#[from] StepError),
    /// The core's input scheduling or capacity accounting failed.
    #[error("core failed: {0}")]
    CoreState(#[from] CoreError),
    /// The core's task permit accounting failed.
    #[error("core task admission failed: {0}")]
    Task(#[from] TaskError),
    /// The persistence actor failed or closed.
    #[error("persistence failed: {0}")]
    Persistence(#[from] persistence::Error),
    /// A local signature or certificate could not be produced.
    #[error("signing or certificate assembly failed: {0}")]
    Scheme(#[source] SchemeError),
    /// The application declined or failed a mandatory build or custody check.
    #[error("the automaton failed a mandatory application operation")]
    Automaton,
    /// A worker panicked while signing, assembling, or recovering.
    #[error("a cryptographic worker panicked")]
    CryptoTaskPanicked,
    /// A mandatory peer actor or the signing service stopped.
    #[error("a dependency stopped")]
    Closed,
    /// The verifier stopped accepting verification jobs.
    #[error("the verifier closed")]
    VerificationClosed,
}

impl From<SchemeError> for Fatal {
    fn from(error: SchemeError) -> Self {
        match error {
            SchemeError::Stopped => Self::Closed,
            error => Self::Scheme(error),
        }
    }
}

impl<T> From<Admission<T>> for Fatal {
    fn from(admission: Admission<T>) -> Self {
        match admission {
            // The voter checks capacity before core work that may stage a command, so a full
            // queue here breaks a scheduler invariant.
            Admission::Full(_) => CoreError::SchedulerInvariant.into(),
            Admission::Closed(_) => persistence::Error::Closed.into(),
        }
    }
}

/// Panics unless the configured skip timeout exceeds the publication retry ceiling. A ceiling
/// derived from the profile itself exceeds the view timeout.
fn assert_skip_timeout<T: VoterTypes>(config: &ConfigOf<T>) {
    if let Some(timeout) = config.limits.skip_timeout {
        assert!(
            timeout > config.limits.retry_ceiling,
            "skip timeout must exceed the publication retry ceiling"
        );
    }
}

/// A fatal error paired with the root span of the work that failed.
pub(crate) type Failure = (Span, Fatal);

/// Records one terminal failure on the root of the work that failed.
///
/// A stopped dependency is not a failure of this voter.
pub(crate) fn record_fatal(metrics: &Metrics, root: &Span, fatal: &Fatal) {
    if matches!(fatal, Fatal::Closed) {
        root.in_scope(|| debug!("a dependency stopped, stopping voter"));
        return;
    }
    metrics.fatal.inc();
    root.in_scope(|| error!(?fatal, "voter failed"));
}

/// Attaches the root span that records a fatal error.
pub(crate) trait AtRoot<T> {
    /// Pairs an error with `root`, the span that owns the failed work.
    fn at(self, root: &Span) -> Result<T, Failure>;
}

impl<T, E: Into<Fatal>> AtRoot<T> for Result<T, E> {
    fn at(self, root: &Span) -> Result<T, Failure> {
        self.map_err(|error| (root.clone(), error.into()))
    }
}

/// The voter for one fixed epoch, before it starts.
pub(crate) struct Actor<T: VoterTypes> {
    context: ContextCell<T::Context>,
    config: ConfigOf<T>,
    inbox: Inbox<T::Name, T::Scheme, DigestOf<T>>,
    metrics: Metrics,
    hooks: T::Hooks,
    /// Overrides the persistence actor's command capacity.
    journal_capacity: Option<NonZeroUsize>,
    /// The persistence actor's flush channel, opened before the actor starts.
    flushes: persistence::Flushes,
}

impl<E, H, P, S, A, R, F, T, C, B> Actor<(E, H, P, S, A, R, F, T, C, B)>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
{
    /// Creates the voter and the typed endpoints of its inbound queues.
    ///
    /// `queues` labels the observation and completion queues.
    pub(crate) fn new(
        context: E,
        queues: &E,
        config: Config<E, H, P, S, A, R, F, T, C, B>,
    ) -> (Self, Mailbox<P, S, H::Digest>) {
        Self::build(context, queues, config, NoHooks)
    }
}

impl<E, H, P, S, A, R, F, T, C, B, K> Actor<(E, H, P, S, A, R, F, T, C, B, K)>
where
    E: CryptoRng + Spawner + StorageContext,
    H: Hasher,
    P: Array,
    S: Scheme<Name = P>,
    A: Automaton<Context = Context<H::Digest>, Digest = H::Digest>,
    R: Relay<Digest = H::Digest, Name = P, Plan = ()>,
    F: Reporter<Activity = Activity<S, H::Digest>>,
    T: Strategy,
    C: Strategy,
    B: Blocker<Name = P>,
    K: Hooks<S, H::Digest>,
{
    /// Creates the voter with `hooks` observing its typed boundaries.
    #[cfg(test)]
    pub(crate) fn new_with_hooks(
        context: E,
        queues: &E,
        config: Config<E, H, P, S, A, R, F, T, C, B>,
        hooks: K,
    ) -> (Self, Mailbox<P, S, H::Digest>) {
        Self::build(context, queues, config, hooks)
    }
}

impl<T: VoterTypes> Actor<T> {
    fn build(
        context: T::Context,
        queues: &T::Context,
        config: ConfigOf<T>,
        hooks: T::Hooks,
    ) -> (Self, MailboxOf<T>) {
        assert_skip_timeout::<T>(&config);
        let profile = config.recovered.core.machine().profile();
        let chain_count = profile.codec().chains();
        let metrics = Metrics::new(&context, chain_count);
        let (mailbox, inbox) = Mailbox::new(
            &context,
            queues,
            config.mailbox_size,
            config.observation_credits,
        );
        (
            Self {
                context: ContextCell::new(context),
                config,
                inbox,
                metrics,
                hooks,
                journal_capacity: None,
                flushes: persistence::Flushes::default(),
            },
            mailbox,
        )
    }

    /// Returns a handle that requests durability for every append the persistence actor admits.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn flusher(&self) -> persistence::Flusher {
        self.flushes.flusher()
    }

    /// Returns the recent-activity window for early leader timeouts.
    #[cfg(test)]
    pub(crate) const fn skip_timeout(&self) -> Option<Duration> {
        self.config.limits.skip_timeout
    }

    /// Bounds the persistence actor's command queue.
    pub(crate) const fn with_journal_capacity(mut self, capacity: NonZeroUsize) -> Self {
        self.journal_capacity = Some(capacity);
        self
    }

    /// Starts the voter over its peers' already-registered fixed-epoch planes.
    ///
    /// `ready` resolves after the startup or recovery durability barrier is acknowledged and one
    /// initial producer wake has been submitted. Ingress queued by the surrounding actors cannot
    /// enter the core until that point.
    pub(crate) fn start<Sn>(
        mut self,
        ready: oneshot::Sender<()>,
        planes: Planes<Sn>,
        ingress: ingress::Mailbox,
        verifier: verifier::Mailbox<T::Scheme, DigestOf<T>>,
        resolver: resolver::Mailbox<T::Scheme, DigestOf<T>>,
    ) -> Handle<()>
    where
        Sn: Sender<Name = T::Name>,
    {
        // The voter needs its own dedicated thread, and `spawn_cell!` spawns on the shared
        // executor, so the cell is taken and spawned directly.
        let context = self.context.take();
        let tether = self.config.tether.clone();
        context.dedicated().spawn(move |context| {
            tether.hold(async move {
                let Self {
                    config,
                    inbox,
                    metrics,
                    hooks,
                    journal_capacity,
                    flushes,
                    ..
                } = self;
                let failures = metrics.clone();
                let starting = Starting::<T, Sn>::new(Parts {
                    context,
                    config,
                    inbox,
                    planes,
                    ingress,
                    verifier,
                    resolver,
                    metrics,
                    hooks,
                    journal_capacity,
                    flushes,
                });
                let live = match starting.run().await {
                    Ok(live) => live,
                    Err((root, fatal)) => {
                        record_fatal(&failures, &root, &fatal);
                        return;
                    }
                };
                info!(epoch = live.epoch.get(), "voter is live");
                let _ = ready.send(());
                live.run().await;
            })
        })
    }
}
