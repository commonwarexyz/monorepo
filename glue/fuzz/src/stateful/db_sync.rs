//! The database-set driver: one-time state sync, pruning, and recovery over a
//! [`DatabaseSet`] with no consensus above it.
//!
//! A serving set applies a tape-driven history and stands in for the peers
//! a syncing node would fetch from: a [`Shared`] database is itself a
//! [`Source`]. A fresh set of the same shape then runs
//! [`StateSyncSet::sync`] against it through a [`Peer`] wrapper that
//! interleaves honest answers with delayed ones and with answers served from
//! a divergent set that applied a different workload over the same history.
//! While the sync runs, the serving set keeps advancing and the driver
//! forwards tip updates, so the coordinator has to chase a moving target.
//!
//! Once the sync converges the driver checks that the synced set landed on an
//! anchor the serving set actually reached, with that anchor's exact targets
//! and roots, and then keeps using it: it prunes to the anchor, re-executes
//! the serving set's later history on top and requires every height to
//! reproduce the serving set's targets, reopens the set at the anchor's
//! targets, which recovers that checkpoint and discards the later heights, and
//! re-executes forward again. That is the sequence a late joiner's database
//! set goes through once the stateful actor hands it over.
//!
//! The first re-execution crashes the whole runtime at a height chosen from the
//! runtime's random stream, once the height is applied and, in half the runs,
//! once its finalization has started, so the crash can land while the set's
//! syncs are in flight (the syncs of the set it lands on suspend) and the
//! storage keeps the unsynced bytes the crash plan's write fault selects. The
//! next runtime reopens the set at the last height made durable, requires that
//! height's targets and roots, and re-executes forward from there before the
//! reopen at the anchor.
//!
//! At every one of those points the synced set's members that keep history
//! are read back against their closed form (I14), each read a sweep that
//! also proves what it reads against the member's root. A keyed member, `any`
//! or `current`, holds the counter, the accounts with their opening total,
//! the pool, and every height key up to the height the set holds, and no
//! height key above it. An append-only member, immutable or keyless
//! standard, holds the write of every height it retains and no operation
//! beyond that height's commit. Compact members read nothing back.
//!
//! The set shapes cover the single-database implementation for every adapter
//! class and the tuple implementation, whose generation coordinator regroups
//! databases that reach their targets at different times.

use super::{
    Digest, PAGE_CACHE_SIZE, PAGE_SIZE, PEER_DELAY, PEER_SCHEDULE_LEN, SYNC_RUN_TIMEOUT,
    TIP_UPDATE_DELAY,
    backend::{
        Any, Backend, Current, FoldPlan, ImmutableCompact, ImmutableStandard, KeylessCompact,
        KeylessStandard, Runtime, StateFold, Transition, u64_to_digest,
    },
    input::{DatabaseKind, SetShape, StatefulDbSyncFuzzInput},
    runner::{self, Reportable},
    torn_crash::{self, Phase, TornCrash},
    yielding_sync::{self, YieldingSyncContext},
};
use commonware_consensus::types::{Epoch, Height, Round, View};
use commonware_glue::stateful::db::{
    Anchor, DatabaseSet, Shared, StateSyncDb, StateSyncSet, SyncEngineConfig, TipUpdate,
};
use commonware_macros::select;
use commonware_runtime::{
    Clock, Handle, Spawner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::qmdb::sync::{Feedback, Request, ResponseOf, Source, source};
use commonware_utils::{
    FuzzRng, NZUsize,
    channel::{mpsc, oneshot, ring},
    sync::Mutex,
};
use rand::RngExt as _;
use std::{
    fmt,
    marker::PhantomData,
    mem,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Label this driver reports under.
const TARGET: &str = "glue-stateful-db-sync";

/// The state transition the serving set applies.
const SERVED_BUMP: u64 = 1;

/// The state transition the divergent set applies instead.
const DIVERGENT_BUMP: u64 = 2;

/// What one peer answer does with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behaviour {
    /// Answer from the serving set.
    Honest,
    /// Answer from the serving set after a delay.
    Delayed,
    /// Answer from the divergent set, which shares the serving set's history
    /// only where the workloads coincide.
    Divergent,
}

/// One answer a peer gave, with the verdict the sync engine reported for it.
struct Answer {
    behaviour: Behaviour,
    /// `None` until the engine judges the answer. An answer the engine
    /// abandons because its request's target moved stays unjudged.
    verdict: Option<bool>,
}

/// The tape-driven answer policy every peer in a set follows.
#[derive(Clone)]
struct Policy {
    schedule: Arc<[Behaviour]>,
    answers: Arc<Mutex<Vec<Answer>>>,
    /// The relays carrying the engine's verdicts on outstanding requests.
    relays: Arc<Mutex<Vec<Handle<()>>>>,
    failures: Arc<AtomicUsize>,
}

impl Policy {
    /// Draw a schedule from the tape at the input's divergence and delay
    /// densities. The schedule always ends with an honest answer, so a
    /// request retried past the divergent answers is eventually served.
    fn new(rng: &mut FuzzRng, divergent: u8, delayed: u8) -> Self {
        let mut samples = [0u8; PEER_SCHEDULE_LEN];
        rng.fill(&mut samples[..]);
        let mut schedule: Vec<Behaviour> = samples
            .iter()
            .map(|sample| {
                let roll = sample % 8;
                if roll < divergent {
                    Behaviour::Divergent
                } else if roll < divergent + delayed {
                    Behaviour::Delayed
                } else {
                    Behaviour::Honest
                }
            })
            .collect();
        schedule[PEER_SCHEDULE_LEN - 1] = Behaviour::Honest;
        Self {
            schedule: schedule.into(),
            answers: Arc::new(Mutex::new(Vec::new())),
            relays: Arc::new(Mutex::new(Vec::new())),
            failures: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Record a database that could not serve a request.
    fn failed(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    fn behaviour(&self, call: usize) -> Behaviour {
        self.schedule[call % self.schedule.len()]
    }

    /// Register an answer and return the index its verdict is recorded under.
    fn answered(&self, behaviour: Behaviour) -> usize {
        let mut answers = self.answers.lock();
        answers.push(Answer {
            behaviour,
            verdict: None,
        });
        answers.len() - 1
    }

    /// Record the verdict the engine reported for the answer at `index`.
    fn judged(&self, index: usize, verdict: bool) {
        self.answers.lock()[index].verdict = Some(verdict);
    }

    /// Track a relay so [`Self::verdicts`] can wait for it.
    fn relaying(&self, relay: Handle<()>) {
        self.relays.lock().push(relay);
    }

    /// What the engine made of every answer: the number of answers, the
    /// number of divergent answers it rejected, and whether it ever rejected
    /// an honest one.
    ///
    /// Every relay has finished by the time this returns, so a verdict the
    /// engine reported before the sync ended is counted even if its relay
    /// had not run yet.
    async fn verdicts(&self) -> (usize, usize, bool) {
        let relays = mem::take(&mut *self.relays.lock());
        for relay in relays {
            let _ = relay.await;
        }
        self.tally()
    }

    /// What the engine made of every answer so far, as [`Self::verdicts`]
    /// counts it, without waiting for any relay.
    fn tally(&self) -> (usize, usize, bool) {
        let answers = self.answers.lock();
        let mut rejected_divergent = 0;
        let mut rejected_honest = false;
        for answer in answers.iter() {
            if answer.verdict != Some(false) {
                continue;
            }
            match answer.behaviour {
                Behaviour::Divergent => rejected_divergent += 1,
                Behaviour::Honest | Behaviour::Delayed => rejected_honest = true,
            }
        }
        (answers.len(), rejected_divergent, rejected_honest)
    }
}

/// A peer serving one database of the set: the serving database behind a
/// tape-driven policy, with the divergent database as the other answer.
///
/// The peer stands in for the p2p resolver, which never surfaces a peer's
/// failure to the sync engine: it retries until some peer answers. A database
/// that cannot serve a request, which a compact database cannot once it has
/// advanced past the requested size, is retried after a delay under the next
/// scheduled behaviour, until the engine either gets an answer or abandons the
/// request because its target moved. An answer the engine rejects is followed
/// by another one under the next scheduled behaviour, the way the resolver
/// moves on to the next peer, until the engine accepts one or abandons the
/// request.
struct Peer<S> {
    context: Runtime,
    databases: Databases<S>,
}

impl<S> Peer<S> {
    fn new(context: Runtime, honest: S, divergent: S, policy: Policy) -> Self {
        Self {
            context,
            databases: Databases {
                honest,
                divergent,
                policy,
                calls: Arc::new(AtomicUsize::new(0)),
            },
        }
    }
}

/// The databases a peer answers from, with the policy and the schedule
/// position it answers under. A relay shares them with the peer that spawned
/// it.
#[derive(Clone)]
struct Databases<S> {
    honest: S,
    divergent: S,
    policy: Policy,
    calls: Arc<AtomicUsize>,
}

impl<S: Source> Databases<S> {
    /// Answer `request` under the next scheduled behaviour, retrying a
    /// database that cannot serve it after a delay.
    async fn answer(
        &self,
        context: &Runtime,
        request: Request<S::Family>,
    ) -> (Behaviour, ResponseOf<S>) {
        #[cfg(test)]
        if tests::SILENT.get() {
            std::future::pending::<()>().await;
        }
        loop {
            let behaviour = self
                .policy
                .behaviour(self.calls.fetch_add(1, Ordering::Relaxed));
            let result = match behaviour {
                Behaviour::Honest => self.honest.serve(request).await,
                Behaviour::Delayed => {
                    context.sleep(PEER_DELAY).await;
                    self.honest.serve(request).await
                }
                Behaviour::Divergent => self.divergent.serve(request).await,
            };
            match result {
                Ok((response, _)) => return (behaviour, response),
                Err(_) => self.policy.failed(),
            }
            context.sleep(PEER_DELAY).await;
        }
    }

    /// Record the engine's verdicts on one request's answers, serving another
    /// candidate after each rejection until the engine settles the request.
    ///
    /// The engine settles a request by accepting an answer or by dropping its
    /// feedback, which closes `candidates`.
    async fn relay(
        self,
        context: Runtime,
        request: Request<S::Family>,
        mut index: usize,
        mut verdict: oneshot::Receiver<bool>,
        candidates: mpsc::Sender<(ResponseOf<S>, oneshot::Sender<bool>)>,
    ) {
        loop {
            let Ok(accepted) = verdict.await else {
                return;
            };
            self.policy.judged(index, accepted);
            if accepted {
                return;
            }
            let answered = select! {
                answered = self.answer(&context, request) => Some(answered),
                _ = candidates.closed() => None,
            };
            let Some((behaviour, response)) = answered else {
                return;
            };
            index = self.policy.answered(behaviour);
            let (sender, receiver) = oneshot::channel();
            if candidates.send((response, sender)).await.is_err() {
                return;
            }
            verdict = receiver;
        }
    }
}

impl<S> Source for Peer<S>
where
    S: Source<Op: Send + 'static> + Clone + 'static,
{
    type Family = S::Family;
    type Digest = S::Digest;
    type Op = S::Op;
    type Error = S::Error;

    async fn serve(&self, request: Request<Self::Family>) -> source::Result<Self> {
        let (behaviour, response) = self.databases.answer(&self.context, request).await;
        let policy = &self.databases.policy;
        let index = policy.answered(behaviour);
        let (verdict, verdict_rx) = oneshot::channel();
        let (candidates, candidate_rx) = mpsc::channel(1);
        let relay = self.context.child("relay").spawn({
            let databases = self.databases.clone();
            move |context| databases.relay(context, request, index, verdict_rx, candidates)
        });
        policy.relaying(relay);
        Ok((response, Some(Feedback::new(verdict, candidate_rx))))
    }
}

/// One shape of database set the driver can run.
trait Shape: 'static {
    /// Label this shape reports under.
    const NAME: &'static str;

    /// Whether I14 reads the state of any database of the set back.
    const READS_BACK: bool;

    /// The set.
    type Set: StateSyncSet<Runtime, Self::Sources>;

    /// The peers the set syncs from, one per database.
    type Sources: Send + 'static;

    /// The set's configuration over partitions named by `prefix`.
    fn config(prefix: &str, page_cache: CacheRef) -> <Self::Set as DatabaseSet<Runtime>>::Config;

    /// Execute one transition against every database's batch.
    fn execute(
        transition: &Transition,
        bump: u64,
        batches: <Self::Set as DatabaseSet<Runtime>>::Unmerkleized,
    ) -> impl Future<Output = <Self::Set as DatabaseSet<Runtime>>::Merkleized> + Send;

    /// The sync targets merkleized batches produce.
    fn targets(
        merkleized: &<Self::Set as DatabaseSet<Runtime>>::Merkleized,
    ) -> <Self::Set as DatabaseSet<Runtime>>::SyncTargets;

    /// Every database's canonical root.
    fn roots(set: &Self::Set) -> impl Future<Output = Vec<Digest>> + Send;

    /// The read-back of `plan` on every database whose state I14 reads
    /// back, in set order.
    fn read_back(set: &Self::Set, plan: &FoldPlan) -> impl Future<Output = Vec<StateFold>> + Send;

    /// Peers over the serving and divergent sets.
    fn peers(
        context: &Runtime,
        serving: &Self::Set,
        divergent: &Self::Set,
        policy: &Policy,
    ) -> Self::Sources;
}

/// A single database of backend `B`.
struct Single<B>(PhantomData<B>);

impl<B> Shape for Single<B>
where
    B: Backend,
    B::Db: StateSyncDb<Runtime, Peer<Shared<B::Db>>>,
{
    const NAME: &'static str = B::NAME;
    const READS_BACK: bool = B::READS_BACK;
    type Set = Shared<B::Db>;
    type Sources = Peer<Shared<B::Db>>;

    fn config(prefix: &str, page_cache: CacheRef) -> <Self::Set as DatabaseSet<Runtime>>::Config {
        B::config(prefix, page_cache)
    }

    async fn execute(
        transition: &Transition,
        bump: u64,
        batches: <Self::Set as DatabaseSet<Runtime>>::Unmerkleized,
    ) -> <Self::Set as DatabaseSet<Runtime>>::Merkleized {
        B::execute(transition.with_bump(bump), batches).await
    }

    fn targets(
        merkleized: &<Self::Set as DatabaseSet<Runtime>>::Merkleized,
    ) -> <Self::Set as DatabaseSet<Runtime>>::SyncTargets {
        B::sync_target(&B::commitment(merkleized))
    }

    async fn roots(set: &Self::Set) -> Vec<Digest> {
        vec![B::canonical_root(&*set.read().await)]
    }

    async fn read_back(set: &Self::Set, plan: &FoldPlan) -> Vec<StateFold> {
        if !B::READS_BACK {
            return Vec::new();
        }
        let db = set.read().await;
        B::read_back(&db, plan).await.into_iter().collect()
    }

    fn peers(
        context: &Runtime,
        serving: &Self::Set,
        divergent: &Self::Set,
        policy: &Policy,
    ) -> Self::Sources {
        Peer::new(
            context.child("peer"),
            serving.clone(),
            divergent.clone(),
            policy.clone(),
        )
    }
}

/// A tuple of databases, one per listed backend.
macro_rules! tuple_shape {
    ($name:ident, $label:literal, $($B:ident : $idx:tt),+) => {
        struct $name;

        impl Shape for $name {
            const NAME: &'static str = $label;
            const READS_BACK: bool = $($B::READS_BACK ||)+ false;
            type Set = ($(Shared<<$B as Backend>::Db>,)+);
            type Sources = ($(Peer<Shared<<$B as Backend>::Db>>,)+);

            fn config(
                prefix: &str,
                page_cache: CacheRef,
            ) -> <Self::Set as DatabaseSet<Runtime>>::Config {
                ($($B::config(&format!("{prefix}-{}", $idx), page_cache.clone()),)+)
            }

            async fn execute(
                transition: &Transition,
                bump: u64,
                batches: <Self::Set as DatabaseSet<Runtime>>::Unmerkleized,
            ) -> <Self::Set as DatabaseSet<Runtime>>::Merkleized {
                ($($B::execute(transition.with_bump(bump), batches.$idx).await,)+)
            }

            fn targets(
                merkleized: &<Self::Set as DatabaseSet<Runtime>>::Merkleized,
            ) -> <Self::Set as DatabaseSet<Runtime>>::SyncTargets {
                ($($B::sync_target(&$B::commitment(&merkleized.$idx)),)+)
            }

            async fn roots(set: &Self::Set) -> Vec<Digest> {
                vec![$($B::canonical_root(&*set.$idx.read().await),)+]
            }

            async fn read_back(set: &Self::Set, plan: &FoldPlan) -> Vec<StateFold> {
                let mut folds = Vec::new();
                if !Self::READS_BACK {
                    return folds;
                }
                $(if $B::READS_BACK {
                    let db = set.$idx.read().await;
                    folds.extend($B::read_back(&db, plan).await);
                })+
                folds
            }

            fn peers(
                context: &Runtime,
                serving: &Self::Set,
                divergent: &Self::Set,
                policy: &Policy,
            ) -> Self::Sources {
                ($(Peer::new(
                    context.child(concat!("peer_", stringify!($idx))),
                    serving.$idx.clone(),
                    divergent.$idx.clone(),
                    policy.clone(),
                ),)+)
            }
        }
    };
}

tuple_shape!(Pair, "pair(any,immutable-compact)", Any: 0, ImmutableCompact: 1);
tuple_shape!(
    Triple,
    "triple(current,keyless-standard,keyless-compact)",
    Current: 0,
    KeylessStandard: 1,
    KeylessCompact: 2
);

/// One height of the serving set's history.
struct Served<S: Shape> {
    anchor: Anchor<Digest>,
    transition: Transition,
    targets: <S::Set as DatabaseSet<Runtime>>::SyncTargets,
    roots: Vec<Digest>,
}

/// The serving set, the divergent set, and the history both applied.
struct History<S: Shape> {
    serving: S::Set,
    divergent: S::Set,
    heights: Vec<Served<S>>,
}

impl<S: Shape> History<S> {
    /// The transition producing height `height`.
    fn transition(height: u64) -> Transition {
        Transition {
            view: View::new(height),
            parent: u64_to_digest(height - 1),
            height: Height::new(height),
            bump: SERVED_BUMP,
        }
    }

    /// Apply the next height to both sets, make it durable on the serving
    /// set, and record what the serving set reached.
    async fn advance(&mut self) {
        let height = self.heights.len() as u64 + 1;
        let transition = Self::transition(height);

        let batches = self.divergent.new_batches().await;
        let merkleized = S::execute(&transition, DIVERGENT_BUMP, batches).await;
        self.divergent.apply(merkleized).await;
        assert!(
            self.divergent.finalize().await.durable().await,
            "divergent set must be durable"
        );

        let batches = self.serving.new_batches().await;
        let merkleized = S::execute(&transition, SERVED_BUMP, batches).await;
        let targets = S::targets(&merkleized);
        self.serving.apply(merkleized).await;
        assert!(
            self.serving.finalize().await.durable().await,
            "serving set must be durable"
        );
        assert!(
            self.serving.committed_targets().await == targets,
            "applied targets must be the committed targets"
        );

        self.heights.push(Served {
            anchor: Anchor {
                height: Height::new(height),
                round: Round::new(Epoch::zero(), View::new(height)),
                digest: u64_to_digest(height),
            },
            transition,
            targets,
            roots: S::roots(&self.serving).await,
        });
    }

    fn at(&self, height: Height) -> &Served<S> {
        &self.heights[height.get() as usize - 1]
    }

    fn tip(&self) -> &Served<S> {
        self.heights.last().expect("history is never empty")
    }
}

/// Why a run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    /// The sync converged and the synced set was used through the rest of
    /// the history.
    Converged,
}

impl fmt::Display for SyncOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Converged => f.write_str("converged"),
        }
    }
}

/// What one run observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbSyncReport {
    /// The driver that produced this run.
    pub target: &'static str,
    /// The set shape the run synced.
    pub shape: &'static str,
    /// Why the run stopped.
    pub outcome: SyncOutcome,
    /// Heights the serving set applied before the sync started.
    pub served: usize,
    /// Heights the serving set applied while the sync ran.
    pub extra: usize,
    /// Tip updates forwarded to the coordinator.
    pub tip_updates: usize,
    /// The height the sync converged on.
    pub converged: u64,
    /// Requests the peers answered.
    pub answers: usize,
    /// Requests a database could not serve, which the peer retried.
    pub peer_failures: usize,
    /// Divergent answers the engine rejected.
    pub rejected_divergent: usize,
    /// Heights re-executed on the synced set that reproduced the serving
    /// set's targets, over every pass.
    pub reproduced: usize,
    /// Heights re-executed on the set the sync returned, before any reopen.
    pub first_pass: usize,
    /// Read-backs of the synced set's state judged under I14, one per
    /// database whose state is read back at each point read, or `None` for a
    /// shape with no such database, which reads nothing.
    pub read_backs: Option<usize>,
    /// The runtime crash of the first re-execution, if there was a height to
    /// crash at.
    pub crash: Option<DbSyncCrash>,
}

/// The runtime crash of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbSyncCrash {
    /// The height applied when the runtime crashed; the set reopens at the
    /// height before, the last one made durable.
    pub at: u64,
    /// Whether that height's finalization had started.
    pub finalizing: bool,
    /// The crash plan.
    pub plan: TornCrash,
    /// The durability operations waiting out their turns at the crash, whose
    /// bytes the crash finds in flight.
    pub waiting: usize,
}

impl DbSyncReport {
    /// Whether the run synced something and used the result, and, for a
    /// shape whose state is read back, read it back under I14.
    pub const fn measured(&self) -> bool {
        self.answers > 0 && self.converged > 0 && !matches!(self.read_backs, Some(0))
    }
}

impl fmt::Display for DbSyncReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] shape={} outcome={} served={} extra={} tip_updates={} converged={} answers={} \
             peer_failures={} rejected_divergent={} reproduced={} first_pass={} read_backs={}{}{}",
            self.target,
            self.shape,
            self.outcome,
            self.served,
            self.extra,
            self.tip_updates,
            self.converged,
            self.answers,
            self.peer_failures,
            self.rejected_divergent,
            self.reproduced,
            self.first_pass,
            self.read_backs
                .map_or_else(|| "-".to_string(), |read_backs| read_backs.to_string()),
            match self.crash {
                Some(crash) => format!(
                    " crash_at={} finalizing={} torn={} mode={:?} retention={} wait={:?} \
                     waiting={}",
                    crash.at,
                    crash.finalizing,
                    crash.plan.torn,
                    crash.plan.mode,
                    crash.plan.retention,
                    crash.plan.wait,
                    crash.waiting,
                ),
                None => String::new(),
            },
            if self.measured() {
                ""
            } else if self.answers > 0 && self.converged > 0 {
                " UNMEASURED (nothing was read back)"
            } else {
                " UNMEASURED (nothing was synced)"
            },
        )
    }
}

impl Reportable for DbSyncReport {
    fn measured(&self) -> bool {
        Self::measured(self)
    }
}

/// libFuzzer entry point.
pub fn fuzz_stateful_db_sync(input: StatefulDbSyncFuzzInput) {
    let raw_bytes = input.raw_bytes.clone();
    runner::report(&raw_bytes, || run_stateful_db_sync(input));
}

/// Run one sync over the selected set shape and return what it measured.
///
/// A run is fully determined by its input bytes.
pub fn run_stateful_db_sync(input: StatefulDbSyncFuzzInput) -> DbSyncReport {
    match input.shape {
        SetShape::Single(DatabaseKind::Any) => execute::<Single<Any>>(input),
        SetShape::Single(DatabaseKind::Current) => execute::<Single<Current>>(input),
        SetShape::Single(DatabaseKind::ImmutableStandard) => {
            execute::<Single<ImmutableStandard>>(input)
        }
        SetShape::Single(DatabaseKind::ImmutableCompact) => {
            execute::<Single<ImmutableCompact>>(input)
        }
        SetShape::Single(DatabaseKind::KeylessStandard) => {
            execute::<Single<KeylessStandard>>(input)
        }
        SetShape::Single(DatabaseKind::KeylessCompact) => execute::<Single<KeylessCompact>>(input),
        SetShape::Pair => execute::<Pair>(input),
        SetShape::Triple => execute::<Triple>(input),
    }
}

fn execute<S: Shape>(input: StatefulDbSyncFuzzInput) -> DbSyncReport {
    let entropy = input.raw_bytes.clone();
    let config = deterministic::Config::new().with_rng(FuzzRng::new(entropy.clone()));
    torn_crash::run(deterministic::Runner::new(config), |context, carry| {
        run::<S>(context, input.clone(), entropy.clone(), carry)
    })
}

/// What a run carries across its runtime crash.
struct DbSyncCarry<S: Shape> {
    heights: Vec<Served<S>>,
    anchor: Height,
    crash: DbSyncCrash,
    /// The report so far.
    report: DbSyncReport,
}

/// One runtime of a run: the whole run, or the part before or after the
/// runtime crash.
async fn run<S: Shape>(
    context: deterministic::Context,
    input: StatefulDbSyncFuzzInput,
    entropy: Vec<u8>,
    carry: Option<DbSyncCarry<S>>,
) -> Phase<DbSyncCarry<S>, DbSyncReport> {
    // Every set runs under the backend runtime. Only the set the crash lands
    // on suspends its syncs, so the crash can land inside one; the others
    // complete in the poll that starts them.
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
    if let Some(carry) = carry {
        let context = YieldingSyncContext::new(context, yielding_sync::turns());
        return Phase::Done(recover::<S>(&context, page_cache, carry).await);
    }
    let mut crash_context = context.child("torn_crash");
    let crashing =
        YieldingSyncContext::new(context.child("crashing"), yielding_sync::SYNC_SUSPEND_TURNS);
    let context = YieldingSyncContext::new(context, yielding_sync::turns());
    let mut rng = FuzzRng::new(entropy);
    let sync_config = SyncEngineConfig {
        fetch_batch_size: input.sync.fetch_batch_size,
        apply_batch_size: input.sync.apply_batch_size,
        max_outstanding_requests: NZUsize!(usize::from(input.sync.max_outstanding_requests)),
    };

    // The serving set and its divergent twin apply the pre-sync history.
    let mut history = History::<S> {
        serving: S::Set::init(
            context.child("serving"),
            S::config("serving", page_cache.clone()),
            None,
        )
        .await,
        divergent: S::Set::init(
            context.child("divergent"),
            S::config("divergent", page_cache.clone()),
            None,
        )
        .await,
        heights: Vec::new(),
    };
    for _ in 0..input.served_heights {
        history.advance().await;
    }
    let served = history.heights.len();
    let start = history.tip();
    let start_anchor = start.anchor;
    let start_targets = start.targets.clone();

    // The sync chases the serving set from the pre-sync tip. The first height
    // served during the sync is announced before the sync starts, so every
    // run with a moving tip retargets at least once; the rest arrive live.
    let policy = Policy::new(&mut rng, input.peer.divergent, input.peer.delayed);
    let sources = S::peers(&context, &history.serving, &history.divergent, &policy);
    let (tip_tx, tip_rx) = ring::channel(NZUsize!(usize::from(input.sync.update_channel_size)));
    let mut tip_updates = 0;
    let mut extra = input.extra_heights;
    if extra > 0 {
        extra -= 1;
        history.advance().await;
        let tip = history.tip();
        assert!(tip_tx.send_lossy(TipUpdate::new(tip.anchor, tip.targets.clone())));
        tip_updates += 1;
    }
    let sync = context.child("syncing").spawn({
        let config = S::config("syncing", page_cache.clone());
        move |context| async move {
            S::Set::sync(
                context,
                config,
                sources,
                start_anchor,
                start_targets,
                tip_rx,
                sync_config,
            )
            .await
        }
    });

    // Meanwhile the serving set keeps advancing and the driver forwards tip
    // updates: some heights are announced, some announced twice, some not at
    // all, and a stale announcement is repeated for the coordinator to ignore.
    // The last height served is always announced, and nothing is sent after
    // it: a compact database serves only its current size, so a coordinator
    // left chasing an older target than the serving set holds would wait
    // forever on modeled unavailability rather than on a defect.
    for remaining in (0..extra).rev() {
        let mut sample = [0u8; 2];
        rng.fill(&mut sample[..]);
        history.advance().await;
        let tip = history.tip();
        if sample[1] % 8 == 3 && history.heights.len() > 1 {
            let stale = history.at(Height::new(history.heights.len() as u64 - 1));
            tip_tx.send_lossy(TipUpdate::new(stale.anchor, stale.targets.clone()));
        }
        let announcements = match sample[1] % 8 {
            0 if remaining > 0 => 0,
            1 | 2 => 2,
            _ => 1,
        };
        for _ in 0..announcements {
            if tip_tx.send_lossy(TipUpdate::new(tip.anchor, tip.targets.clone())) {
                tip_updates += 1;
            }
        }
        context
            .sleep(TIP_UPDATE_DELAY * u32::from(sample[0] % 4))
            .await;
    }
    // A closed channel and an idle one must both let the coordinator finish.
    let mut close = [0u8; 1];
    rng.fill(&mut close[..]);
    let _tip_tx = (close[0] % 2 == 0).then_some(tip_tx);

    // The coordinator must converge: every schedule answers honestly
    // eventually, the history is finite, and the timeout dwarfs the delays.
    let (synced, anchor) = select! {
        result = sync => {
            result
                .expect("sync task must not panic or be aborted")
                .unwrap_or_else(|err| panic!("state sync failed against honest-eventually peers: {err:?}"))
        },
        _ = context.sleep(SYNC_RUN_TIMEOUT) => {
            let (answers, rejected_divergent, rejected_honest) = policy.tally();
            panic!(
                "state sync did not converge within {SYNC_RUN_TIMEOUT:?} of simulated time: \
                 shape={} start_height={} served={served} extra={} tip_updates={tip_updates} \
                 peer_failures={} answers={answers} rejected_divergent={rejected_divergent} \
                 rejected_honest={rejected_honest}",
                S::NAME,
                start_anchor.height.get(),
                input.extra_heights,
                policy.failures.load(Ordering::Relaxed),
            );
        },
    };

    // The converged anchor is one the serving set reached, and the synced set
    // holds exactly that height's state.
    assert!(
        anchor.height >= start_anchor.height
            && anchor.height.get() as usize <= history.heights.len(),
        "I11 violated: sync converged on height {} outside the served history {}..={}",
        anchor.height.get(),
        start_anchor.height.get(),
        history.heights.len(),
    );
    let reached = history.at(anchor.height);
    assert_eq!(
        anchor, reached.anchor,
        "I11 violated: sync converged on an anchor the serving set never produced"
    );
    assert!(
        synced.committed_targets().await == reached.targets,
        "I11 violated: synced set committed targets differ from the serving set's at height {}",
        anchor.height.get(),
    );
    let roots = S::roots(&synced).await;
    #[cfg(test)]
    let roots = super::backend::plant::synced_roots(roots);
    assert_eq!(
        roots,
        reached.roots,
        "I11 violated: synced set roots differ from the serving set's at height {}",
        anchor.height.get(),
    );
    let (answers, rejected_divergent, rejected_honest) = policy.verdicts().await;
    assert!(
        !rejected_honest,
        "I11 violated: the sync engine rejected an answer served from the serving set"
    );
    let mut read_backs = S::READS_BACK.then_some(0);
    read_back::<S>(
        &synced,
        anchor.height,
        history.heights.len(),
        "after convergence",
        &mut read_backs,
    )
    .await;

    // Pruning to the anchor keeps the anchor's state.
    assert!(synced.finalize().await.durable().await);
    synced.prune(&reached.targets).await;
    let reached = history.at(anchor.height);
    assert!(
        synced.committed_targets().await == reached.targets,
        "I11 violated: pruning to the converged anchor changed the committed targets"
    );
    assert_eq!(
        S::roots(&synced).await,
        reached.roots,
        "I11 violated: pruning to the converged anchor changed the roots"
    );
    read_back::<S>(
        &synced,
        anchor.height,
        history.heights.len(),
        "after the prune to the anchor",
        &mut read_backs,
    )
    .await;

    // The serving set moves on after the sync, and the synced set reproduces
    // the serving set's later history, is reopened at the anchor, which
    // recovers that checkpoint and discards the later heights, and reproduces
    // the history again.
    for _ in 0..input.post_heights {
        history.advance().await;
    }
    let mut report = DbSyncReport {
        target: TARGET,
        shape: S::NAME,
        outcome: SyncOutcome::Converged,
        served,
        extra: history.heights.len() - served - usize::from(input.post_heights),
        tip_updates,
        converged: anchor.height.get(),
        answers,
        peer_failures: policy.failures.load(Ordering::Relaxed),
        rejected_divergent,
        reproduced: 0,
        first_pass: 0,
        read_backs,
        crash: None,
    };

    // The set the sync returned re-executes every later height. A tuple set
    // syncs each database in a task of its own, which aborts what its
    // databases start once the sync returns, so a run that crashes reopens
    // the set at the anchor on a context of this task whose syncs suspend,
    // arms the plan's write fault, and re-executes the heights below the
    // drawn crash height, each finalization awaited, so each is durable
    // unless its barrier reported durability early. It then applies the
    // crash height and, in half the runs, starts its finalization, and the
    // runtime crashes after the plan's wait.
    //
    // A crash before that finalization checks the barriers: a database's
    // next write waits for its previous sync, so once the crash height's
    // finalization flushes, the height before is durable whatever its
    // barrier reported. Nothing of the crash height reaches storage there
    // unless applying it filled a blob, since the writers buffer the rest.
    // A crash after the finalization starts finds the crash height's flushed
    // writes in flight, so a torn plan tears them.
    let above = history.heights.len() as u64 - anchor.height.get();
    let newest = history.heights.len();
    report.first_pass = replay::<S>(
        &synced,
        &history.heights,
        anchor.height,
        newest,
        &mut report.read_backs,
    )
    .await;
    report.reproduced = report.first_pass;
    if above == 0 {
        report.reproduced += reopen_at_anchor::<S>(
            &context,
            page_cache,
            synced,
            &history.heights,
            anchor.height,
            &mut report.read_backs,
        )
        .await;
        return Phase::Done(report);
    }
    let at = Height::new(anchor.height.get() + crash_context.random_range(1..=above));
    let finalizing = crash_context.random_range(0..2u8) == 1;
    let plan = TornCrash::draw(&mut crash_context, yielding_sync::SYNC_SUSPEND_TURNS);
    let before = Height::new(at.get() - 1);
    drop(synced);
    let reached = history.at(anchor.height);
    let synced = S::Set::init(
        crashing,
        S::config("syncing", page_cache),
        Some(reached.targets.clone()),
    )
    .await;
    assert!(
        synced.committed_targets().await == reached.targets,
        "I11 violated: reopening at the anchor {} before the crash did not restore its targets",
        anchor.height.get(),
    );
    assert_eq!(
        S::roots(&synced).await,
        reached.roots,
        "I11 violated: reopening at the anchor {} before the crash did not restore its roots",
        anchor.height.get(),
    );
    read_back::<S>(
        &synced,
        anchor.height,
        newest,
        "after the reopen at the anchor before the crash",
        &mut report.read_backs,
    )
    .await;
    plan.arm(&crash_context);
    report.reproduced += replay::<S>(
        &synced,
        &history.heights[..before.get() as usize],
        anchor.height,
        newest,
        &mut report.read_backs,
    )
    .await;
    let served = history.at(at);
    let batches = synced.new_batches().await;
    let merkleized = S::execute(&served.transition, SERVED_BUMP, batches).await;
    assert!(
        S::targets(&merkleized) == served.targets,
        "I11 violated: re-executing height {} on the synced set produced targets the serving set did not",
        at.get(),
    );
    // The plan's wait is at most one sync's suspension, so a crash after the
    // finalization starts lands while syncs it started may be in flight; the
    // set reopens at the height before, which also holds if they completed.
    synced.apply(merkleized).await;
    let barrier = if finalizing {
        Some(synced.finalize().await)
    } else {
        None
    };
    plan.wait(&context).await;
    let waiting = yielding_sync::waiting();
    drop(barrier);
    let History { heights, .. } = history;
    Phase::Crash(DbSyncCarry {
        heights,
        anchor: anchor.height,
        crash: DbSyncCrash {
            at: at.get(),
            finalizing,
            plan,
            waiting,
        },
        report,
    })
}

/// After the runtime crash: reopen the synced set at the last height made
/// durable, require that height's targets and roots, re-execute the rest of
/// the history, then reopen at the anchor.
async fn recover<S: Shape>(
    context: &Runtime,
    page_cache: CacheRef,
    carry: DbSyncCarry<S>,
) -> DbSyncReport {
    let DbSyncCarry {
        heights,
        anchor,
        crash,
        mut report,
    } = carry;
    let durable = Height::new(crash.at - 1);
    let reached = &heights[durable.get() as usize - 1];
    let synced = S::Set::init(
        context.child("recovered"),
        S::config("syncing", page_cache.clone()),
        Some(reached.targets.clone()),
    )
    .await;
    assert!(
        synced.committed_targets().await == reached.targets,
        "I11 violated: reopening at the last durable height {} after the crash at height {} \
         did not restore its targets",
        durable.get(),
        crash.at,
    );
    assert_eq!(
        S::roots(&synced).await,
        reached.roots,
        "I11 violated: reopening at the last durable height {} after the crash at height {} \
         did not restore its roots",
        durable.get(),
        crash.at,
    );
    read_back::<S>(
        &synced,
        durable,
        heights.len(),
        "after the reopen at the last durable height",
        &mut report.read_backs,
    )
    .await;
    report.reproduced += replay::<S>(
        &synced,
        &heights,
        durable,
        heights.len(),
        &mut report.read_backs,
    )
    .await;
    report.reproduced += reopen_at_anchor::<S>(
        context,
        page_cache,
        synced,
        &heights,
        anchor,
        &mut report.read_backs,
    )
    .await;
    report.crash = Some(crash);
    report
}

/// Reopen `synced`, which holds every served height, at the anchor, which
/// recovers that checkpoint and discards the later heights, and re-execute
/// them again. Returns the heights re-executed, and adds the read-backs
/// judged to `read_backs`.
async fn reopen_at_anchor<S: Shape>(
    context: &Runtime,
    page_cache: CacheRef,
    synced: S::Set,
    heights: &[Served<S>],
    anchor: Height,
    read_backs: &mut Option<usize>,
) -> usize {
    let reached = &heights[anchor.get() as usize - 1];
    drop(synced);
    let synced = S::Set::init(
        context.child("reopened"),
        S::config("syncing", page_cache),
        Some(reached.targets.clone()),
    )
    .await;
    assert!(
        synced.committed_targets().await == reached.targets,
        "I11 violated: reopening at the converged anchor did not restore its targets"
    );
    assert_eq!(
        S::roots(&synced).await,
        reached.roots,
        "I11 violated: reopening at the converged anchor did not restore its roots"
    );
    read_back::<S>(
        &synced,
        anchor,
        heights.len(),
        "after the reopen at the anchor",
        read_backs,
    )
    .await;
    replay::<S>(&synced, heights, anchor, heights.len(), read_backs).await
}

/// Re-execute the served `heights` above `from` on `set`, requiring every
/// height to reproduce the serving set's targets and roots and to pass the
/// read-back of I14, with no height key above it through `newest`. Returns
/// the heights re-executed, and adds the read-backs judged to `read_backs`.
async fn replay<S: Shape>(
    set: &S::Set,
    heights: &[Served<S>],
    from: Height,
    newest: usize,
    read_backs: &mut Option<usize>,
) -> usize {
    let mut reproduced = 0;
    for served in &heights[from.get() as usize..] {
        let batches = set.new_batches().await;
        let merkleized = S::execute(&served.transition, SERVED_BUMP, batches).await;
        assert!(
            S::targets(&merkleized) == served.targets,
            "I11 violated: re-executing height {} on the synced set produced targets the serving set did not",
            served.transition.height.get(),
        );
        set.apply(merkleized).await;
        assert!(set.finalize().await.durable().await);
        assert_eq!(
            S::roots(set).await,
            served.roots,
            "I11 violated: re-executing height {} on the synced set produced roots the serving set did not",
            served.transition.height.get(),
        );
        read_back::<S>(
            set,
            served.transition.height,
            newest,
            "after re-executing a height",
            read_backs,
        )
        .await;
        reproduced += 1;
    }
    reproduced
}

/// I14: every database of `set` whose state is read back holds its closed
/// form at `height`, every height key or write from 1 through `height` read
/// and proven, and no height key above it through `newest`, the newest
/// height the serving set applied. `point` names where in the run the set is
/// read. Adds the read-backs judged to `read_backs`; a shape of compact
/// databases reads nothing.
async fn read_back<S: Shape>(
    set: &S::Set,
    height: Height,
    newest: usize,
    point: &str,
    read_backs: &mut Option<usize>,
) {
    if !S::READS_BACK {
        return;
    }
    let plan = FoldPlan::new(height.get(), newest as u64, true);
    let folds = S::read_back(set, &plan).await;
    for fold in &folds {
        if let Some(mismatch) = &fold.mismatch {
            panic!(
                "I14 violated: the synced {} set {point}, at height {}: {mismatch}",
                S::NAME,
                height.get()
            );
        }
    }
    *read_backs.get_or_insert(0) += folds.len();
}

/// Thousands of delayed answers and every tape-driven pause between served
/// heights together stay far below the timeout, so a run that times out did
/// not converge rather than merely ran slowly.
const _: () = assert!(
    PEER_DELAY.as_millis() * 4096 + TIP_UPDATE_DELAY.as_millis() * 4 * 64
        < SYNC_RUN_TIMEOUT.as_millis()
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::input::{PeerControls, SyncControls};
    use commonware_utils::NZU64;
    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    thread_local! {
        /// Whether every peer of the runs on this thread never answers.
        pub(super) static SILENT: Cell<bool> = const { Cell::new(false) };
    }

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn input(
        shape: SetShape,
        served_heights: u8,
        extra_heights: u8,
        batch: u64,
        divergent: u8,
        delayed: u8,
        seed: u8,
    ) -> StatefulDbSyncFuzzInput {
        StatefulDbSyncFuzzInput {
            shape,
            served_heights,
            extra_heights,
            post_heights: 2,
            sync: SyncControls {
                fetch_batch_size: NZU64!(batch),
                apply_batch_size: NZU64!(batch),
                max_outstanding_requests: 2,
                update_channel_size: 2,
            },
            peer: PeerControls { divergent, delayed },
            raw_bytes: tape(seed),
        }
    }

    /// Runs one fixed input and asserts the checks were not vacuous.
    fn measured(input: StatefulDbSyncFuzzInput) -> DbSyncReport {
        let report = run_stateful_db_sync(input);
        println!("{report}");
        assert!(
            report.measured(),
            "run synced nothing and must not be counted as passing: {report}"
        );
        report
    }

    /// Every shape syncs a static history from honest peers.
    #[test]
    fn every_shape_syncs_a_static_history() {
        for shape in SetShape::ALL {
            measured(input(shape, 4, 0, 4, 0, 0, 1));
        }
    }

    /// Every shape re-executes every later height on the set the sync
    /// returned, crashes the runtime in a re-execution after a reopen, both
    /// before and after the crash height's finalization starts, and recovers
    /// at the height before; over a few seeds some crashes with retention
    /// armed find syncs in flight.
    #[test]
    fn every_shape_recovers_from_a_runtime_crash() {
        for shape in SetShape::ALL {
            let mut torn_in_flight = false;
            let mut points = [false; 2];
            for seed in 0..8 {
                let before = torn_crash::torn_crashes();
                let input = input(shape, 4, 0, 4, 0, 0, seed);
                let post = usize::from(input.post_heights);
                let report = measured(input);
                let later = report.served + report.extra + post - report.converged as usize;
                assert_eq!(report.first_pass, later, "{report}");
                let crash = report
                    .crash
                    .expect("post_heights leaves a height to crash at");
                assert!(crash.at > report.converged, "{report}");
                let counted = crash.plan.torn && crash.plan.retention > 0;
                assert_eq!(
                    torn_crash::torn_crashes(),
                    before + u64::from(counted),
                    "{report}"
                );
                torn_in_flight |= counted && crash.waiting > 0;
                points[usize::from(crash.finalizing)] = true;
            }
            assert!(
                torn_in_flight,
                "{shape:?}: no crash with retention armed found a sync in flight"
            );
            assert!(
                points == [true; 2],
                "{shape:?}: crashes before and after the finalization starts"
            );
        }
    }

    /// Every shape chases a moving tip in the smallest batches, with half
    /// the answers delayed so the tip moves while requests are in flight.
    #[test]
    fn every_shape_chases_a_moving_tip() {
        for shape in SetShape::ALL {
            let report = measured(input(shape, 2, 4, 1, 0, 4, 2));
            assert!(report.tip_updates > 0, "{report}");
            assert!(
                report.converged > report.served as u64,
                "{shape:?}: the sync never retargeted: {report}"
            );
        }
    }

    /// With almost every answer served from the divergent set, every shape
    /// rejects divergent answers and still converges on the serving set's
    /// state.
    #[test]
    fn divergent_answers_are_rejected() {
        for shape in SetShape::ALL {
            let report = measured(input(shape, 4, 2, 1, 7, 0, 3));
            assert!(
                report.rejected_divergent > 0,
                "{shape:?}: no divergent answer was rejected: {report}"
            );
        }
    }

    /// A compact source serves only its current size, so a served height that
    /// is never announced leaves the coordinator waiting on a target no peer
    /// can answer. The driver therefore always announces the last height it
    /// serves during the sync. This input, once a 12-byte fuzzer finding, ends
    /// its live heights with an unannounced one under the old rule.
    #[test]
    fn terminal_tip_is_announced() {
        let report = measured(terminal_tip());
        assert_eq!(report.converged, 11, "{report}");
    }

    /// The input of [`terminal_tip_is_announced`].
    fn terminal_tip() -> StatefulDbSyncFuzzInput {
        StatefulDbSyncFuzzInput {
            shape: SetShape::Pair,
            served_heights: 6,
            extra_heights: 5,
            post_heights: 0,
            sync: SyncControls {
                fetch_batch_size: NZU64!(1),
                apply_batch_size: NZU64!(1),
                max_outstanding_requests: 1,
                update_channel_size: 1,
            },
            peer: PeerControls {
                divergent: 0,
                delayed: 4,
            },
            raw_bytes: vec![0x27],
        }
    }

    /// Peers that never answer leave the coordinator waiting: the run fails at
    /// its timeout, naming the shape, the history it chased and the answers
    /// so far.
    #[test]
    fn a_stalled_sync_names_its_state() {
        SILENT.set(true);
        let payload = catch_unwind(AssertUnwindSafe(|| {
            run_stateful_db_sync(input(SetShape::Pair, 4, 2, 1, 0, 0, 1))
        }))
        .expect_err("a sync without answers must time out");
        SILENT.set(false);
        let message = payload.downcast_ref::<String>().expect("a formatted panic");
        assert_eq!(
            message,
            &format!(
                "state sync did not converge within {SYNC_RUN_TIMEOUT:?} of simulated time: \
                 shape={} start_height=4 served=4 extra=2 tip_updates=2 peer_failures=0 \
                 answers=0 rejected_divergent=0 rejected_honest=false",
                Pair::NAME,
            )
        );
    }

    /// I6: a replayed input fails, or passes, identically.
    #[test]
    fn replay_is_reproducible() {
        let first = run_stateful_db_sync(input(SetShape::Triple, 3, 3, 2, 3, 3, 5));
        let second = run_stateful_db_sync(input(SetShape::Triple, 3, 3, 2, 3, 3, 5));
        assert_eq!(first, second, "replaying an input changed what it measured");
    }

    /// What a run measured, in the report's order, without the count of
    /// applied-state reads: reading the state back must leave every other
    /// count as it was.
    fn pinned(report: &DbSyncReport) -> String {
        let crash = report.crash.map_or_else(String::new, |crash| {
            format!(
                " crash {} {} {} {:?} {} {:?} {}",
                crash.at,
                crash.finalizing,
                crash.plan.torn,
                crash.plan.mode,
                crash.plan.retention,
                crash.plan.wait,
                crash.waiting,
            )
        });
        format!(
            "{} {} {} {} {} {} {} {} {} {}{crash}",
            report.outcome,
            report.served,
            report.extra,
            report.tip_updates,
            report.converged,
            report.answers,
            report.peer_failures,
            report.rejected_divergent,
            report.reproduced,
            report.first_pass,
        )
    }

    /// Every fixed input of this driver measures what it is pinned to
    /// measure: per shape, the crash seeds (seed 1 is also the static
    /// history), the moving tip and the divergent answers; then the terminal
    /// tip, the replayed input and the report the integration test reads.
    #[test]
    fn fixed_inputs_measure_as_pinned() {
        let mut inputs = Vec::new();
        for shape in SetShape::ALL {
            inputs.extend((0..8).map(|seed| input(shape, 4, 0, 4, 0, 0, seed)));
            inputs.push(input(shape, 2, 4, 1, 0, 4, 2));
            inputs.push(input(shape, 4, 2, 1, 7, 0, 3));
        }
        inputs.push(terminal_tip());
        inputs.push(input(SetShape::Triple, 3, 3, 2, 3, 3, 5));
        inputs.push(StatefulDbSyncFuzzInput {
            raw_bytes: vec![7; 64],
            ..input(SetShape::Single(DatabaseKind::Any), 4, 0, 4, 0, 0, 0)
        });
        let measured: Vec<String> = inputs
            .into_iter()
            .map(|input| pinned(&run_stateful_db_sync(input)))
            .collect();
        runner::pins::assert_pinned(
            &measured,
            &[
                "converged 4 0 0 4 5 0 0 6 2 crash 6 false true Prefix 47 10ms 1",
                "converged 4 0 0 4 5 0 0 6 2 crash 6 true false Prefix 35 11ms 3",
                "converged 4 0 0 4 5 0 0 6 2 crash 5 true true Prefix 61 4ms 2",
                "converged 4 0 0 4 5 0 0 6 2 crash 5 false false Prefix 14 6ms 1",
                "converged 4 0 0 4 5 0 0 6 2 crash 6 true true Prefix 56 14ms 3",
                "converged 4 0 0 4 5 0 0 6 2 crash 6 true true Prefix 30 6ms 3",
                "converged 4 0 0 4 5 0 0 6 2 crash 6 true true Subset 30 8ms 3",
                "converged 4 0 0 4 5 0 0 6 2 crash 5 true true Subset 52 2ms 2",
                "converged 2 4 5 6 28 0 0 6 2 crash 8 true true Prefix 85 7ms 3",
                "converged 4 2 2 6 128 0 110 6 2 crash 8 false true Prefix 73 13ms 1",
                "converged 4 0 0 4 11 0 0 6 2 crash 5 false true Subset 28 15ms 1",
                "converged 4 0 0 4 11 0 0 6 2 crash 6 false true Prefix 71 11ms 1",
                "converged 4 0 0 4 11 0 0 6 2 crash 5 true false Subset 25 14ms 2",
                "converged 4 0 0 4 11 0 0 6 2 crash 5 false false Prefix 14 6ms 1",
                "converged 4 0 0 4 11 0 0 6 2 crash 6 true true Prefix 56 14ms 3",
                "converged 4 0 0 4 11 0 0 6 2 crash 5 true false Prefix 38 1ms 0",
                "converged 4 0 0 4 11 0 0 6 2 crash 6 true true Prefix 48 11ms 3",
                "converged 4 0 0 4 11 0 0 6 2 crash 5 false true Subset 12 2ms 1",
                "converged 2 4 5 6 66 0 0 6 2 crash 7 true true Prefix 52 15ms 2",
                "converged 4 2 2 6 530 0 464 6 2 crash 7 false true Subset 19 7ms 1",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 false true Prefix 47 10ms 0",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true false Prefix 35 11ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 5 true true Prefix 61 4ms 1",
                "converged 4 0 0 4 3 0 0 6 2 crash 5 false false Prefix 14 6ms 0",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true true Prefix 56 14ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true true Prefix 30 6ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true true Subset 30 8ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 5 true true Subset 52 2ms 1",
                "converged 2 4 4 5 11 0 0 9 3 crash 6 false true Subset 67 15ms 0",
                "converged 4 2 2 6 103 0 90 6 2 crash 7 true true Subset 88 6ms 2",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 false true Prefix 47 10ms 0",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true false Prefix 35 11ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 5 true true Prefix 61 4ms 2",
                "converged 4 0 0 4 1 0 0 6 2 crash 5 false false Prefix 14 6ms 0",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true true Prefix 56 14ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true true Prefix 30 6ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true true Subset 30 8ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 5 true true Subset 52 2ms 2",
                "converged 2 4 2 4 1 0 0 12 4 crash 6 true false Subset 25 14ms 3",
                "converged 4 2 2 6 7 0 5 6 2 crash 7 false true Prefix 24 16ms 0",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 false true Prefix 47 10ms 0",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true false Prefix 35 11ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 5 true true Prefix 61 4ms 1",
                "converged 4 0 0 4 3 0 0 6 2 crash 5 false false Prefix 14 6ms 0",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true true Prefix 56 14ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true true Prefix 30 6ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 6 true true Subset 30 8ms 2",
                "converged 4 0 0 4 3 0 0 6 2 crash 5 true true Subset 52 2ms 1",
                "converged 2 4 4 5 11 0 0 9 3 crash 6 false true Subset 67 15ms 0",
                "converged 4 2 2 6 103 0 90 6 2 crash 7 true true Subset 88 6ms 2",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 false true Prefix 47 10ms 0",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true false Prefix 35 11ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 5 true true Prefix 61 4ms 2",
                "converged 4 0 0 4 1 0 0 6 2 crash 5 false false Prefix 14 6ms 0",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true true Prefix 56 14ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true true Prefix 30 6ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 6 true true Subset 30 8ms 3",
                "converged 4 0 0 4 1 0 0 6 2 crash 5 true true Subset 52 2ms 2",
                "converged 2 4 2 4 1 0 0 12 4 crash 6 true false Subset 25 14ms 3",
                "converged 4 2 2 6 7 0 5 6 2 crash 7 false true Prefix 24 16ms 0",
                "converged 4 0 0 4 6 0 0 6 2 crash 6 true true Subset 61 8ms 6",
                "converged 4 0 0 4 6 0 0 6 2 crash 5 true true Subset 2 14ms 4",
                "converged 4 0 0 4 6 0 0 6 2 crash 5 true true Subset 56 2ms 4",
                "converged 4 0 0 4 6 0 0 6 2 crash 5 false false Prefix 95 7ms 1",
                "converged 4 0 0 4 6 0 0 6 2 crash 6 false false Subset 8 4ms 1",
                "converged 4 0 0 4 6 0 0 6 2 crash 5 false true Subset 98 7ms 1",
                "converged 4 0 0 4 6 0 0 6 2 crash 5 true true Prefix 9 10ms 4",
                "converged 4 0 0 4 6 0 0 6 2 crash 6 false true Subset 3 7ms 1",
                "converged 2 4 5 6 29 0 0 6 2 crash 7 true false Subset 94 0ns 0",
                "converged 4 2 2 6 135 0 115 6 2 crash 7 false false Prefix 15 0ns 0",
                "converged 4 0 0 4 15 0 0 6 2 crash 5 true false Subset 70 14ms 5",
                "converged 4 0 0 4 15 0 0 6 2 crash 6 true true Subset 49 16ms 8",
                "converged 4 0 0 4 15 0 0 6 2 crash 5 true false Subset 42 9ms 5",
                "converged 4 0 0 4 15 0 0 6 2 crash 5 false true Subset 31 6ms 1",
                "converged 4 0 0 4 15 0 0 6 2 crash 6 true true Prefix 58 13ms 8",
                "converged 4 0 0 4 15 0 0 6 2 crash 6 false false Subset 77 14ms 1",
                "converged 4 0 0 4 15 0 0 6 2 crash 6 false true Subset 73 10ms 1",
                "converged 4 0 0 4 15 0 0 6 2 crash 6 false true Subset 81 4ms 1",
                "converged 2 4 5 6 81 0 0 6 2 crash 7 false true Subset 60 4ms 2",
                "converged 4 2 2 6 640 0 560 6 2 crash 7 true false Subset 45 9ms 6",
                "converged 6 5 6 11 43 0 0 0 0",
                "converged 3 3 3 6 58 0 16 6 2 crash 7 true true Prefix 94 14ms 6",
                "converged 4 0 0 4 5 0 0 6 2 crash 6 true true Prefix 85 16ms 3",
            ],
        );
    }

    /// Whether a shape holds a database that keeps the keyed workload.
    const fn keyed(shape: SetShape) -> bool {
        matches!(
            shape,
            SetShape::Single(DatabaseKind::Any | DatabaseKind::Current)
                | SetShape::Pair
                | SetShape::Triple
        )
    }

    /// The name of a shape, which its I14 failures carry.
    fn shape_name(shape: SetShape) -> &'static str {
        match shape {
            SetShape::Single(DatabaseKind::Any) => <Single<Any> as Shape>::NAME,
            SetShape::Single(DatabaseKind::Current) => <Single<Current> as Shape>::NAME,
            SetShape::Single(DatabaseKind::ImmutableStandard) => {
                <Single<ImmutableStandard> as Shape>::NAME
            }
            SetShape::Single(DatabaseKind::ImmutableCompact) => {
                <Single<ImmutableCompact> as Shape>::NAME
            }
            SetShape::Single(DatabaseKind::KeylessStandard) => {
                <Single<KeylessStandard> as Shape>::NAME
            }
            SetShape::Single(DatabaseKind::KeylessCompact) => {
                <Single<KeylessCompact> as Shape>::NAME
            }
            SetShape::Pair => Pair::NAME,
            SetShape::Triple => Triple::NAME,
        }
    }

    /// The databases of the synced set whose state is read back, every one
    /// but the compact ones.
    const fn read_back_members(shape: SetShape) -> usize {
        match shape {
            SetShape::Single(DatabaseKind::ImmutableCompact | DatabaseKind::KeylessCompact) => 0,
            SetShape::Triple => 2,
            _ => 1,
        }
    }

    /// Every database of the synced set that keeps history is read back at
    /// every point of the run (I14): after convergence, after the prune,
    /// after the reopen at the anchor before the crash, after the reopen at
    /// the last durable height, after the final reopen at the anchor, and
    /// after every re-executed height. The compact shapes read nothing.
    #[test]
    fn the_synced_set_is_read_back() {
        for shape in SetShape::ALL {
            let report = measured(input(shape, 4, 0, 4, 0, 0, 1));
            assert!(report.crash.is_some(), "{report}");
            match read_back_members(shape) {
                0 => assert_eq!(report.read_backs, None, "{report}"),
                members => assert_eq!(
                    report.read_backs,
                    Some(members * (report.reproduced + 5)),
                    "{report}"
                ),
            }
        }
    }

    /// A run over a shape whose state is read back is unmeasured without a
    /// read-back; a run over a compact shape is not held to it.
    #[test]
    fn a_keyed_run_without_read_backs_is_unmeasured() {
        let report = |read_backs| DbSyncReport {
            target: TARGET,
            shape: "test",
            outcome: SyncOutcome::Converged,
            served: 4,
            extra: 0,
            tip_updates: 0,
            converged: 4,
            answers: 1,
            peer_failures: 0,
            rejected_divergent: 0,
            reproduced: 0,
            first_pass: 0,
            read_backs,
            crash: None,
        };
        assert!(!report(Some(0)).measured());
        assert!(
            report(Some(0))
                .to_string()
                .ends_with(" UNMEASURED (nothing was read back)")
        );
        assert!(report(Some(1)).measured());
        assert!(report(None).measured());
        assert!(report(None).to_string().ends_with(" read_backs=-"));
    }

    /// The negative controls of I14 in this driver: the shared workload, at
    /// one height in every set, writes the counter one above its value, skips
    /// the height key, debits a transfer without crediting it, keeps a pool
    /// key it should delete, skips a pool key's re-insert, or writes an
    /// append-only value one above the correct one. The serving and synced
    /// sets then agree, so I11 passes, and every shape holding a database the
    /// fault reaches fails its first read-back, at convergence; the other
    /// shapes pass.
    #[test]
    fn a_wrong_workload_fails_the_fold_of_every_shape_it_reaches() {
        use crate::stateful::backend::plant;
        let appended = |shape| {
            matches!(
                shape,
                SetShape::Single(DatabaseKind::ImmutableStandard | DatabaseKind::KeylessStandard)
                    | SetShape::Triple
            )
        };
        let keyed: fn(SetShape) -> bool = keyed;
        for (planted, served, departure, reached) in [
            (
                plant::Workload::CounterAbove(2),
                4,
                "the counter key held 5, expected 4",
                keyed,
            ),
            (
                plant::Workload::SkipHeightKey(2),
                4,
                "the height key of 2 held nothing, expected 2",
                keyed,
            ),
            (
                plant::Workload::DebitOnly(2),
                4,
                "the accounts held 3999997 together, expected 4000000",
                keyed,
            ),
            (
                plant::Workload::KeepPooled(4),
                4,
                "the key of pool slot 0 held 1, expected nothing",
                keyed,
            ),
            (
                plant::Workload::SkipReinsert(7),
                7,
                "the key of pool slot 0 held nothing, expected 7",
                keyed,
            ),
            (
                plant::Workload::ValueAbove(2),
                4,
                "the write of height 2 held 4, expected 3",
                appended,
            ),
        ] {
            let _planted = plant::arm(planted);
            for shape in SetShape::ALL {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    run_stateful_db_sync(input(shape, served, 0, 4, 0, 0, 1))
                }));
                if reached(shape) {
                    let payload = result.expect_err("a reached shape must fail I14");
                    assert_eq!(
                        payload.downcast_ref::<String>().map(String::as_str),
                        Some(
                            format!(
                                "I14 violated: the synced {} set after convergence, at height \
                                 {served}: {departure}",
                                shape_name(shape)
                            )
                            .as_str()
                        ),
                        "{planted:?} {shape:?}"
                    );
                } else {
                    let report = result.expect("a shape the fault does not reach passes");
                    assert!(report.measured(), "{report}");
                }
            }
        }
    }

    /// A live control of I11: the roots of the converged synced set are
    /// read with one bit of the first flipped. The anchor and the committed
    /// targets match, so the checks before it pass, and I14 comes after.
    #[test]
    fn a_synced_root_flipped_after_convergence_fails_fidelity() {
        use crate::stateful::backend::plant;
        for shape in SetShape::ALL {
            let _planted = plant::report(plant::Reported::SyncedRoot);
            let message = runner::failure(|| run_stateful_db_sync(input(shape, 4, 0, 4, 0, 0, 1)));
            assert!(
                message.starts_with(
                    "I11 violated: synced set roots differ from the serving set's at height 4"
                ),
                "{shape:?}: {message}"
            );
        }
    }

    /// P5: the byte tape never reaches `Debug` output; its length may.
    #[test]
    fn debug_elides_the_tape() {
        let mut input = input(SetShape::Pair, 1, 1, 1, 0, 0, 0);
        input.raw_bytes = vec![0xAB; 1024];
        let rendered = format!("{input:?}");
        assert!(rendered.contains("raw_bytes_len: 1024"));
        assert!(!rendered.contains("171"));
    }
}
