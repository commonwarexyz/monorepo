//! Storage faults of the Marshal crash runs: storage I/O errors and a bit flip
//! in a closed blob, on the storage of the crash victim.
//!
//! Every run with a crash plan draws one [`StorageIoPlan`] ([`plan_of`]) over
//! the raw bytes of its disrupter input, each XOR [`MARSHAL_STORAGE_IO_TAG`];
//! a run without a crash plan, and an input without bytes, draw none. The
//! runner arms the plan on its thread for the run ([`arm`]), and with a plan
//! that is not off it catches task panics and builds one [`Faults`] for the
//! crash victim. Its controller's victim partitions are the Marshal partitions
//! under `validator-{public key}` and the victim's Simplex voter journals
//! (the prefixes [`standard_prefixes`], [`coding_prefixes`] and
//! [`multi_epoch_prefixes`] name). Each storage-owning part of every honest
//! node runs on [`storage_io::wrap_context`]; only the victim's match.
//!
//! - An I/O error plan arms the controller once when the victim first starts
//!   ([`Faults::started`]): the first failure drawn at the plan's rate on its
//!   operations is the only one, and once it reaches an operation it must
//!   stop the victim within [`STOP_WINDOW`] of the poll that sees it, at most
//!   [`STOP_POLL`] after it. A failed sync reaches the victim only when its
//!   handle is awaited, so a handle dropped unawaited owes no stop. A panic that carries the failure counts as that stop: the
//!   actor hands the syncs of verified and certified blocks to the Marshal
//!   application wrapper, whose panic is the node's stop on them. The plan stops injecting at the crash, which waits for
//!   that verdict and fails the run with [`LIVE_FAILURE_SWALLOWED`] on a late
//!   or missing stop ([`Faults::before_crash`]). The crash then aborts the
//!   victim, and it restarts without faults.
//! - A restart plan runs three incarnations of the victim from its crash
//!   ([`Faults::restart`]). It reads the voter journals the crashed victim
//!   opened as the ground truth ([`storage_io::read_raw_journal`]), then
//!   makes the restart faulty: the first open, read or scan its draw hits
//!   fails. The part of the restart that runs in the runner's task runs as a
//!   victim poll ([`storage_io::victim_poll`]), so the victim may stop there
//!   or in its tasks; when a failure was injected it must stop within
//!   [`STOP_WINDOW`] of the restart, or the run fails with
//!   [`RESTART_FAILURE_SWALLOWED`]. At the end of the window the victim is
//!   aborted, stopped or not. A read of its journals after the abort that
//!   fails leaves it down for good, and the run checks safety only; every
//!   read that returns records must keep the ground truth: only appended
//!   records and pruned oldest sections may differ
//!   ([`judge_journal_readback`], or [`READBACK_DIVERGED`]). The victim then
//!   restarts without faults, with no panic excused, and the crash checks
//!   judge that incarnation's archives against what the crashed one
//!   delivered and returned.
//! - A bit flip plan flips one bit in a non-final page of one closed blob of a
//!   partition the victim opened, after its crash ([`Faults::flip`]). A flip
//!   in a voter journal keeps the victim down: a journal that recovers by
//!   dropping synced votes would let it vote twice in a view, a second
//!   faulty node in a cluster that tolerates one. Where a fallible reader of
//!   the journal exists (on every stack), its replay must then fail or return
//!   the records it held before the flip as the journal recovers them: in
//!   order, the flipped section a prefix of what it held, every other section
//!   unchanged ([`judge_journal_replay`] under
//!   [`VOTER_JOURNAL_FLIP_POLICY`], or [`FLIP_DIVERGED`]). A flip
//!   in a Marshal partition
//!   restarts the victim on the corrupted storage, with every panic of its
//!   tasks that holds one of the [`CORRUPTION_ERRORS`] or is one of the
//!   [`CORRUPTION_STOPS`] accepted for the rest of the run: it may stop at the restart or later, when it reads the
//!   corruption, and then stays down. A run whose flip changed a blob checks
//!   safety only.
//!
//! No plan fails a scan of a Marshal epoch-cache partition
//! ([`EPOCH_CACHE`]).
//!
//! An injected failure, and the corruption of a flip, excuse a stop of the
//! victim only: the controller's hook lets a panic unwind in the victim poll
//! that received an injected failure; in a later poll or another task, it
//! lets a panic unwind that carries the exact error of a failure that was not
//! swallowed and reached the victim in its incarnation, and, in a corrupted
//! incarnation, a victim task's panic that holds one of the
//! [`CORRUPTION_ERRORS`] or is one of the [`CORRUPTION_STOPS`]. Any other panic, such as a failed assertion of a
//! victim task, is stray and fails the run at its next check with
//! [`STRAY_PANIC`]. A storage-owning task of the victim that ends without such
//! a panic fails it with [`UNEXPECTED_EXIT`]. The run checks for both before
//! the crash, after the restart and at its end ([`Faults::check`]), and the
//! tasks of every incarnation are judged until it ends: the crash's, or the
//! run's.

use super::{crash, runner::node_task};
use commonware_consensus_fuzz_core::{
    FAULT_PHASE, FUZZ_LOG_ENV, JOURNAL_RELEASE_PASSES, JournalRecord,
    fault_budget::{self, Phase},
    storage_io::{
        self, Ops, RESTART_OPS, StorageFaultController, StorageIoExt, StorageIoMode, StorageIoPlan,
        VOTER_JOURNAL_FLIP_POLICY, flip_closed_blob_in, judge_journal_readback,
        judge_journal_replay,
    },
};
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Supervisor as _, deterministic, reschedule,
};
use commonware_utils::{FuzzRng, sync::Mutex};
use futures::FutureExt as _;
use rand::RngExt as _;
use std::{
    cell::Cell,
    collections::BTreeMap,
    future::Future,
    panic::AssertUnwindSafe,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

/// Mixed into every byte of the stream the plan is drawn from.
pub const MARSHAL_STORAGE_IO_TAG: u8 = 0x4e;

/// How long the victim may take to stop after a failure was injected into it.
pub(crate) const STOP_WINDOW: Duration = Duration::from_secs(1);

/// The interval at which a run polls the victim during [`STOP_WINDOW`], and
/// the wait after a faulty restart's window for a failure injected at its end.
pub(crate) const STOP_POLL: Duration = Duration::from_millis(10);

/// The simulated time a plan adds to a crash schedule at most: one stop window
/// and two polls. A plan waits for one stop at most.
pub(crate) const STORAGE_IO_EXTRA: Duration =
    Duration::from_millis(STOP_WINDOW.as_millis() as u64 + 2 * STOP_POLL.as_millis() as u64);

// The crash schedule with a plan's waits ends before GST.
const _: () = assert!(
    crash::MAX_START.as_millis()
        + crash::MAX_ISOLATE.as_millis()
        + crash::MAX_DOWN.as_millis()
        + STORAGE_IO_EXTRA.as_millis()
        + crash::MIN_CUT_AFTER_RESTART.as_millis()
        <= FAULT_PHASE.as_millis()
);

/// The prefix of the failure of a run whose victim kept running after an
/// injected failure.
pub(crate) const LIVE_FAILURE_SWALLOWED: &str =
    "MARSHAL-STORAGE-IO violated: live failure swallowed";

/// The prefix of the failure of a faulty restart whose victim kept running.
pub(crate) const RESTART_FAILURE_SWALLOWED: &str =
    "MARSHAL-STORAGE-IO violated: restart failure swallowed";

/// The prefix of the failure of a panic the controller's hook did not let
/// unwind.
pub(crate) const STRAY_PANIC: &str = "MARSHAL-STORAGE-IO violated: stray panic";

/// The errors that the victim's stack reports when it reads a Marshal blob a
/// flip corrupted, each as an exact fragment of how the stack renders it,
/// displayed and debug-formatted: a journal's checksum mismatch, a journal's
/// corruption, a page that fails its checksum, an archive record that fails
/// its check, an ordinal record that fails its check, and a freezer whose
/// stored data does not match its checkpoint. A victim task's panic in a
/// corrupted incarnation is a stop when it holds one of them.
pub(crate) const CORRUPTION_ERRORS: &[&str] = &[
    "checksum mismatch: expected=",
    "Journal(ChecksumMismatch(",
    "corruption detected: ",
    "Journal(Corruption(",
    "invalid or missing checksum",
    "Runtime(InvalidChecksum)",
    "record corrupted",
    "RecordCorrupted",
    "invalid record: ",
    "InvalidRecord(",
    "checkpoint does not match stored data",
    "CheckpointMismatch",
];

/// The whole panic messages of the epoch cache that fails to initialize one of
/// its archives, a site that drops the storage error: a victim task's panic in
/// a corrupted incarnation is a stop when it equals one of them.
pub(crate) const CORRUPTION_STOPS: &[&str] = &[
    "failed to initialize verified archive",
    "failed to initialize notarized archive",
    "failed to initialize certified archive",
    "failed to initialize notarizations archive",
    "failed to initialize finalizations archive",
];

/// The prefix of the failure of a victim task that returned without a panic
/// the hook accepted.
pub(crate) const UNEXPECTED_EXIT: &str = "MARSHAL-STORAGE-IO violated: unexpected exit";

/// The prefix of the failure of a flipped voter journal whose replay is not
/// one its recovery allows.
pub(crate) const FLIP_DIVERGED: &str = "MARSHAL-STORAGE-IO violated: flip diverged";

/// The prefix of the failure of a read-back of a voter journal of the
/// victim, after the faulty incarnation of a restart plan was aborted, that
/// does not keep the records the journal held before that incarnation.
pub(crate) const READBACK_DIVERGED: &str = "MARSHAL-STORAGE-IO violated: read-back diverged";

thread_local! {
    static ARMED: Cell<StorageIoPlan> = const { Cell::new(StorageIoPlan::OFF) };
}

/// The plan of a run over a disrupter input of `raw_bytes`: off without a
/// crash plan or without bytes, else the plan of two bytes drawn from
/// `raw_bytes`, each XOR [`MARSHAL_STORAGE_IO_TAG`].
pub(crate) fn plan_of(has_crash: bool, raw_bytes: &[u8]) -> StorageIoPlan {
    #[cfg(test)]
    if let Some(plan) = seams::FORCED.get() {
        return if has_crash { plan } else { StorageIoPlan::OFF };
    }
    if !has_crash || raw_bytes.is_empty() {
        return StorageIoPlan::OFF;
    }
    let mut stream = FuzzRng::new(
        raw_bytes
            .iter()
            .map(|byte| byte ^ MARSHAL_STORAGE_IO_TAG)
            .collect(),
    );
    StorageIoExt {
        raw: [stream.random::<u8>(), stream.random::<u8>()],
    }
    .resolve()
}

/// Arms the plan of a run over a disrupter input of `raw_bytes` on this
/// thread, for the life of the guard: [`plan_of`], with the crash armed on
/// this thread.
pub(crate) fn arm(raw_bytes: &[u8]) -> Armed {
    let plan = plan_of(crash::armed().is_some(), raw_bytes);
    if !plan.is_mild() && std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal storage_io: {plan}");
    }
    ARMED.set(plan);
    Armed
}

/// Guard of [`arm`]: disarms the plan on drop.
#[must_use = "the plan is armed until the guard drops"]
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(StorageIoPlan::OFF);
    }
}

/// The plan armed on this thread.
pub(crate) fn armed() -> StorageIoPlan {
    ARMED.get()
}

/// The fragment that names a Marshal epoch-cache partition,
/// `{prefix}-cache-cache-{epoch}-...`: no plan fails a scan of one.
pub(crate) const EPOCH_CACHE: &str = "-cache-cache-";

/// The controller of a victim whose partitions are under `prefixes`, drawing
/// from `tape`, with scans of its epoch-cache partitions exempt. After a
/// failure reached the victim, a panic of its tasks that carries the failure's
/// exact error is accepted until its incarnation ends: Marshal's archives and
/// metadata cache a failed sync, and a later poll that reads it stops the
/// victim on the same error. So is a panic of any task that carries it: the
/// victim's Marshal application wrapper runs outside its storage stack and
/// awaits the syncs of its writes. In a corrupted incarnation, a panic of its
/// tasks is accepted when it holds one of the [`CORRUPTION_ERRORS`] or is one
/// of the [`CORRUPTION_STOPS`].
fn controller(prefixes: Vec<String>, tape: &[u8]) -> StorageFaultController {
    let controller = StorageFaultController::new_prefixes(prefixes, tape);
    controller.exempt(Ops::SCAN, EPOCH_CACHE);
    controller.set_accept_after_delivery(true);
    controller.set_accept_carried_failures(true);
    controller.set_corruption_errors(CORRUPTION_ERRORS);
    controller.set_corruption_stops(CORRUPTION_STOPS);
    controller
}

/// The partition prefix of the Marshal storage of the validator `key`.
pub(crate) fn marshal_prefix(key: &impl std::fmt::Display) -> String {
    format!("validator-{key}")
}

/// The partition prefix of the Marshal storage a crash victim, the validator
/// `key`, runs from genesis on before a floor or anchor start. No victim
/// prefix covers it, so no storage plan reaches it.
pub(crate) fn bootstrap_prefix(key: &impl std::fmt::Display) -> String {
    format!("bootstrap-{key}")
}

/// The victim prefixes of node `idx`, validator `key`, of a standard run: its
/// Marshal storage and its voter journal.
pub(crate) fn standard_prefixes(key: &impl std::fmt::Display, idx: usize) -> Vec<String> {
    vec![marshal_prefix(key), standard_journal(idx)]
}

/// The voter journal partition of node `idx` of a standard run.
pub(crate) fn standard_journal(idx: usize) -> String {
    format!("marshal-liveness-{idx}")
}

/// The victim prefixes of validator `key` of a coding run: its Marshal storage
/// and its voter journal.
pub(crate) fn coding_prefixes(key: &impl std::fmt::Display) -> Vec<String> {
    vec![marshal_prefix(key), coding_journal(key)]
}

/// The voter journal partition of validator `key` of a coding run.
pub(crate) fn coding_journal(key: &impl std::fmt::Display) -> String {
    format!("engine-{key}")
}

/// The victim prefixes of node `idx`, validator `key`, of a multi-epoch run:
/// its Marshal storage and the voter journals of every epoch.
pub(crate) fn multi_epoch_prefixes(key: &impl std::fmt::Display, idx: usize) -> Vec<String> {
    vec![marshal_prefix(key), multi_epoch_journals(idx)]
}

/// The prefix of the voter journal partitions of node `idx` of a multi-epoch
/// run, one per epoch.
pub(crate) fn multi_epoch_journals(idx: usize) -> String {
    format!("marshal-multi-epoch-{idx}-simplex")
}

/// Whether `partition` is a voter journal under the journal prefix
/// `journals` by its name: the journal of a single-epoch stack, `journals`
/// itself, or that of epoch `n` of a multi-epoch stack, `{journals}-e{n}`.
fn is_voter_journal(journals: &str, partition: &str) -> bool {
    partition.strip_prefix(journals).is_some_and(|rest| {
        rest.is_empty()
            || rest.strip_prefix("-e").is_some_and(|epoch| {
                !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

/// The storage-owning tasks of one incarnation of the victim, whose ends the
/// run judges.
#[derive(Default)]
pub(crate) struct Tasks {
    handles: Vec<Handle<()>>,
    finished: bool,
}

impl Tasks {
    /// The tasks of `handles`.
    pub(crate) fn new(handles: impl IntoIterator<Item = Handle<()>>) -> Self {
        Self {
            handles: handles.into_iter().collect(),
            finished: false,
        }
    }

    /// Adds the task of `handle`.
    #[cfg(test)]
    fn push(&mut self, handle: Handle<()>) {
        self.handles.push(handle);
    }

    /// How the first task, the Marshal actor on every stack, ended, once it
    /// ended while every task ran: whether it panicked. Polls the actor once
    /// and never waits; once it ended, [`Self::finished`] holds without
    /// polling again.
    #[cfg(test)]
    fn actor_end(&mut self) -> Option<bool> {
        if self.finished {
            return None;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let actor = self
            .handles
            .first_mut()
            .expect("an incarnation runs its actor");
        let Poll::Ready(result) = actor.poll_sync(&mut cx) else {
            return None;
        };
        self.finished = true;
        Some(matches!(result, Err(commonware_runtime::Error::Exited)))
    }

    /// Whether one of the tasks ended, by a panic or a return. Polls each once
    /// and never waits.
    fn finished(&mut self) -> bool {
        if !self.finished {
            let mut cx = Context::from_waker(Waker::noop());
            self.finished = self
                .handles
                .iter_mut()
                .any(|handle| matches!(handle.poll_sync(&mut cx), Poll::Ready(_)));
        }
        self.finished
    }
}

/// What a flip changed ([`Faults::flip`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flipped {
    /// No victim blob holds two pages; nothing changed.
    Nothing,
    /// A voter journal: the victim stays down.
    Journal,
    /// A Marshal partition: the victim restarts on the corrupted storage.
    Marshal,
}

/// How a restart ended ([`Faults::restart`]).
pub(crate) enum Restarted<T> {
    /// The victim runs: what its start returned.
    Up(T),
    /// The victim stopped on its corrupted storage and was aborted; it stays
    /// down.
    Down,
}

/// The storage faults of one crash run on its victim (see the module
/// documentation).
pub(crate) struct Faults {
    plan: StorageIoPlan,
    controller: Arc<StorageFaultController>,
    victim: usize,
    journals: String,
    #[cfg(test)]
    marshal: String,
    flipped: Flipped,
    down: Arc<AtomicBool>,
    /// The storage-owning tasks of the victim's running incarnation.
    tasks: Arc<Mutex<Option<Tasks>>>,
    /// Whether the victim stopped within [`STOP_WINDOW`] of the first live
    /// failure injected into it, once the live watch decided.
    live: Arc<Mutex<Option<bool>>>,
    /// When the live watch first saw an injected failure.
    first_failure: Arc<Mutex<Option<SystemTime>>>,
    /// The live watch of an I/O error plan.
    live_watch: Mutex<Option<Handle<()>>>,
    /// The watch of a corrupted incarnation that came up.
    corrupted_watch: Mutex<Option<Handle<()>>>,
    /// The failure the watch of a corrupted incarnation found.
    verdict: Arc<Mutex<Option<String>>>,
    _scope: storage_io::Scope,
}

impl Faults {
    /// The faults of the armed plan on node `victim`, whose storage is under
    /// `prefixes`, and whose voter journals are under the last of them; the
    /// controller draws from `tape`. `None` for an off plan.
    pub(crate) fn start(victim: usize, prefixes: Vec<String>, tape: &[u8]) -> Option<Self> {
        let plan = armed();
        if plan.is_mild() {
            return None;
        }
        let journals = prefixes.last().cloned().expect("a victim has partitions");
        #[cfg(test)]
        let marshal = prefixes[0].clone();
        let controller = Arc::new(controller(prefixes, tape));
        let scope = storage_io::scope(controller.clone());
        Some(Self {
            plan,
            controller,
            victim,
            journals,
            #[cfg(test)]
            marshal,
            flipped: Flipped::Nothing,
            down: Arc::default(),
            tasks: Arc::default(),
            live: Arc::default(),
            first_failure: Arc::default(),
            live_watch: Mutex::new(None),
            corrupted_watch: Mutex::new(None),
            verdict: Arc::default(),
            _scope: scope,
        })
    }

    /// Whether the run checks safety only: a flip changed a victim blob, or
    /// the victim stays down.
    pub(crate) fn safety_only(&self) -> bool {
        self.flipped != Flipped::Nothing || self.down()
    }

    /// Whether the victim stopped for good: after a flip in its voter
    /// journal, on its corrupted storage, or after a read-back of its voter
    /// journals failed.
    pub(crate) fn down(&self) -> bool {
        self.flipped == Flipped::Journal || self.down.load(Ordering::Relaxed)
    }

    /// Whether the crash checks of the restart apply: no flip changed the
    /// victim's storage, whose recovery may then lose what the checks claim.
    pub(crate) fn checks_restart(&self) -> bool {
        self.flipped == Flipped::Nothing
    }

    /// Takes the storage-owning `tasks` of the victim's first incarnation.
    /// An I/O error plan arms once and watches the victim: once a failure
    /// reached one of its operations, it must stop within [`STOP_WINDOW`] of
    /// the first poll that sees the failure, at most [`STOP_POLL`] after it.
    pub(crate) fn started(&self, context: &deterministic::Context, tasks: Tasks) {
        *self.tasks.lock() = Some(tasks);
        if self.plan.mode != StorageIoMode::IoError {
            return;
        }
        #[cfg(test)]
        let dropped_sync = self.plant_dropped_sync(context);
        #[cfg(not(test))]
        let dropped_sync = false;
        if !dropped_sync {
            self.controller.arm_once(self.plan.ops, self.plan.rate);
        }
        #[cfg(test)]
        self.plant_live(context);
        #[cfg(test)]
        if seams::take(seams::Plant::UnrelatedAfterFailure) {
            self.plant_unrelated(context, true);
        }
        note(format!(
            "arm node={} {} on {:?}",
            self.victim,
            self.plan,
            self.controller.opened_partitions()
        ));
        let (controller, tasks, live, first_failure) = (
            self.controller.clone(),
            self.tasks.clone(),
            self.live.clone(),
            self.first_failure.clone(),
        );
        let watch = context
            .child("storage_io_live")
            .spawn(move |context| async move {
                while controller.injected() == 0 {
                    context.sleep(STOP_POLL).await;
                }
                *first_failure.lock() = Some(context.current());
                // A failed sync reaches the victim only when its handle is
                // awaited; a dropped handle owes no stop.
                while controller.observed() == 0 {
                    context.sleep(STOP_POLL).await;
                }
                let deadline = context.current() + STOP_WINDOW;
                loop {
                    let stopped = stopped(&controller, &tasks);
                    if stopped || context.current() >= deadline {
                        *live.lock() = Some(stopped);
                        return;
                    }
                    context.sleep(STOP_POLL).await;
                }
            });
        *self.live_watch.lock() = Some(watch);
    }

    /// Prepares the victim's crash: the plan stops injecting, and a failure
    /// injected into the running victim must have stopped it within
    /// [`STOP_WINDOW`] ([`Self::started`]). Then judges the incarnation
    /// ([`Self::check`]) and begins the next.
    pub(crate) async fn before_crash(&self, context: &deterministic::Context) {
        self.controller.disarm();
        let injected = self.controller.injected();
        if self.controller.observed() > 0 {
            // The watch decides at most a poll and a window after the
            // failure reached the victim.
            let stopped = loop {
                if let Some(stopped) = *self.live.lock() {
                    break stopped;
                }
                context.sleep(STOP_POLL).await;
            };
            self.check_stray_panic();
            assert!(
                stopped,
                "{LIVE_FAILURE_SWALLOWED}: node{} did not stop within {STOP_WINDOW:?} of its \
                 first injected failure, of {}",
                self.victim,
                self.controller.failed_ops(),
            );
        }
        if let Some(watch) = self.live_watch.lock().take() {
            watch.abort();
        }
        self.check();
        note(format!(
            "crash node={} injected={injected} observed={} accepted={} carried={}",
            self.victim,
            self.controller.observed(),
            self.controller.accepted_panics(),
            self.controller.carried_panics()
        ));
        *self.tasks.lock() = None;
        self.controller.set_swallow(false);
        self.controller.begin_incarnation();
    }

    /// The time up to which the crash at `crashed` may claim the syncs the
    /// victim started as finished: before the live watch saw the first
    /// injected failure, a poll earlier and one more for a failure in the
    /// same instant, since a failed sync never finishes.
    pub(crate) fn claims_until(&self, crashed: SystemTime) -> SystemTime {
        claims_until(*self.first_failure.lock(), crashed)
    }

    /// Fails the run on a stray panic ([`Self::check_stray_panic`]), on a
    /// failure the watch of a corrupted incarnation found, and on an end of a
    /// task of the victim's running incarnation without a panic the hook
    /// accepted in it.
    pub(crate) fn check(&self) {
        self.check_stray_panic();
        if let Some(verdict) = self.verdict.lock().take() {
            panic!("{verdict}");
        }
        if let Some(tasks) = self.tasks.lock().as_mut() {
            self.judge(tasks);
        }
    }

    /// Fails the run on an end of one of `tasks` without a panic the hook
    /// accepted in this incarnation.
    fn judge(&self, tasks: &mut Tasks) {
        if let Some(verdict) = exit_verdict(&self.controller, tasks, self.victim) {
            panic!("{verdict}");
        }
    }

    /// Fails the run on a panic the controller's hook did not let unwind
    /// ([`storage_io::take_stray_panic`]).
    fn check_stray_panic(&self) {
        if let Some(stray) = storage_io::take_stray_panic() {
            panic!("{STRAY_PANIC}: {stray}");
        }
    }

    /// Flips a bit of a bit flip plan in one closed blob of a partition the
    /// crashed victim opened, once its tasks were aborted; nothing for another
    /// plan. A flip in a voter journal is judged by `read`, the fallible
    /// replay of a voter journal partition in a numbered read, when it has
    /// one for that partition ([`judge_journal_replay`]).
    pub(crate) async fn flip<R>(&mut self, context: &deterministic::Context, read: R) -> Flipped
    where
        R: AsyncFn(&str, u64) -> Option<Result<Vec<JournalRecord>, String>>,
    {
        if self.plan.mode != StorageIoMode::Bitflip {
            return Flipped::Nothing;
        }
        let partitions = self.controller.opened_partitions();
        #[cfg(test)]
        let partitions: Vec<_> = if seams::take(seams::Plant::FlipJournal) {
            partitions
                .into_iter()
                .filter(|p| self.is_journal(p))
                .collect()
        } else if seams::take(seams::Plant::FlipMarshal) {
            partitions
                .into_iter()
                .filter(|p| !self.is_journal(p))
                .collect()
        } else if seams::take(seams::Plant::FlipPlanted) {
            vec![seams::planted_flip_blob(context, &self.marshal).await]
        } else {
            partitions
        };
        let mut before = BTreeMap::new();
        for partition in partitions.iter().filter(|p| self.is_journal(p)) {
            if let Some(read) = read(partition, 1).await {
                let records = read.unwrap_or_else(|error| {
                    panic!(
                        "storage_io: the voter journal {partition} of node{} does not replay \
                         before the flip: {error}",
                        self.victim
                    )
                });
                before.insert(partition.clone(), records);
            }
        }
        let Some((partition, flip)) =
            flip_closed_blob_in(context, &partitions, &self.controller, self.plan.bit).await
        else {
            note(format!("flip node={} none", self.victim));
            return Flipped::Nothing;
        };
        self.flipped = if self.is_journal(&partition) {
            Flipped::Journal
        } else {
            Flipped::Marshal
        };
        let mut outcome = String::from("unread");
        if let Some(held) = before.get_mut(&partition) {
            let section = flip
                .journal_section()
                .expect("a voter journal blob is named by its section");
            #[cfg(test)]
            if seams::take(seams::Plant::FlipLosesUnflippedRecord) {
                let later = held
                    .iter()
                    .map(|(held_section, _, _)| *held_section)
                    .fold(section, u64::max)
                    + 1;
                held.push((later, 0, Vec::new()));
            }
            let replay = read(&partition, 2)
                .await
                .expect("the journal was read before");
            outcome = judge_journal_replay(held, section, replay, VOTER_JOURNAL_FLIP_POLICY)
            .unwrap_or_else(|divergence| {
                panic!(
                    "{FLIP_DIVERGED}: node{}, partition {partition}, section {section}, flipped \
                     offset {} mask {:#04x}: {divergence}",
                    self.victim, flip.offset, flip.mask,
                )
            })
            .to_string();
        }
        note(format!(
            "flip node={} partition={partition} blob={:02x?} offset={} mask={:#04x} replay={outcome}",
            self.victim, flip.name, flip.offset, flip.mask,
        ));
        self.flipped
    }

    /// Whether `partition` is one of the victim's voter journals.
    fn is_journal(&self, partition: &str) -> bool {
        partition
            .strip_prefix(self.journals.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    }

    /// The records of every voter journal the crashed victim opened, by
    /// partition, as the ground truth of a restart plan
    /// ([`storage_io::read_raw_journal`]).
    ///
    /// # Panics
    ///
    /// Panics when a journal does not replay: the victim's storage met no
    /// fault before this read.
    async fn read_journals(
        &self,
        context: &deterministic::Context,
    ) -> BTreeMap<String, Vec<JournalRecord>> {
        let mut truth = BTreeMap::new();
        for partition in self.controller.opened_partitions() {
            if !is_voter_journal(&self.journals, &partition) {
                continue;
            }
            let records = storage_io::read_raw_journal(context, &partition, 0)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "storage_io: the voter journal {partition} of node{} does not replay \
                         after its crash: {error:?}",
                        self.victim
                    )
                });
            truth.insert(partition, records);
        }
        truth
    }

    /// Reads back every voter journal of `truth` after the faulty
    /// incarnation of a restart plan was aborted. A read that fails leaves
    /// the victim down for good, and the call returns `false`; every read that
    /// returns records must keep the ground truth of its journal
    /// ([`judge_journal_readback`], else [`READBACK_DIVERGED`]).
    async fn read_back(
        &self,
        context: &deterministic::Context,
        truth: &BTreeMap<String, Vec<JournalRecord>>,
    ) -> bool {
        for (partition, held) in truth {
            #[cfg(test)]
            if seams::take(seams::Plant::ReadbackLosesJournal) {
                use commonware_runtime::Storage as _;
                context
                    .remove(partition, None)
                    .await
                    .expect("the planted removal of the journal succeeds");
            }
            #[allow(unused_mut, reason = "planted into by tests")]
            let mut after = storage_io::read_raw_journal(context, partition, 1)
                .await
                .map_err(|error| format!("{error:?}"));
            #[cfg(test)]
            if seams::take(seams::Plant::ReadbackFails) {
                after = Err("a planted read failure".to_string());
            }
            #[cfg(test)]
            if let Ok(after) = &mut after
                && seams::take(seams::Plant::ReadbackChangesRecord)
            {
                let kept = after
                    .iter_mut()
                    .find(|(section, offset, _)| {
                        held.iter()
                            .any(|(at_section, at, _)| at_section == section && at == offset)
                    })
                    .expect("the read-back keeps a record of the ground truth");
                kept.2[0] ^= 1;
            }
            let after = match after {
                Ok(after) => after,
                Err(error) => {
                    #[cfg(test)]
                    seams::record_readback(format!("{partition} failed: {error}"));
                    note(format!(
                        "readback node={} partition={partition} failed: {error}",
                        self.victim
                    ));
                    self.down.store(true, Ordering::Relaxed);
                    return false;
                }
            };
            let readback = judge_journal_readback(held, &after).unwrap_or_else(|divergence| {
                panic!(
                    "{READBACK_DIVERGED}: node{}, partition {partition}: {divergence}",
                    self.victim
                )
            });
            #[cfg(test)]
            seams::record_readback(format!("{partition} {readback}"));
            note(format!(
                "readback node={} partition={partition} {readback}",
                self.victim
            ));
        }
        true
    }

    /// Restarts the crashed victim with `start`, which builds it under the
    /// context it is given and returns what the runner keeps of it, with its
    /// storage-owning tasks; the tasks of the incarnation that runs on are
    /// judged at every later [`Self::check`]. A restart plan reads the
    /// victim's voter journals as the ground truth ([`Self::read_journals`]),
    /// makes the first start faulty, aborts it at the end of [`STOP_WINDOW`]
    /// (when a failure was injected, the victim must have stopped by then),
    /// reads the journals back ([`Self::read_back`]) and, unless a read
    /// failed and the victim stays down, starts it again without faults and
    /// with no panic excused; a flip in a Marshal partition starts it on the
    /// corrupted storage, and a victim that stops there is aborted and stays
    /// down. Any other restart starts it once. Call it after [`Self::flip`];
    /// never for a victim that is down.
    pub(crate) async fn restart<T>(
        &self,
        context: &deterministic::Context,
        mut start: impl AsyncFnMut(&deterministic::Context) -> (T, Tasks),
    ) -> Restarted<T> {
        match (self.plan.mode, self.flipped) {
            (StorageIoMode::IoErrorOnRestart, _) => {
                let truth = self.read_journals(context).await;
                #[cfg(test)]
                let after_setup = seams::take(seams::Plant::StopAfterSetup);
                #[cfg(test)]
                let carried_after_setup = seams::take(seams::Plant::CarriedAfterSetup);
                #[cfg(test)]
                let held = seams::take(seams::Plant::HeldAcksAfterActorStop);
                #[cfg(test)]
                let after_setup = after_setup || carried_after_setup || held;
                #[cfg(test)]
                let gate = held.then(seams::close_ack_gate);
                #[cfg(not(test))]
                let after_setup = false;
                #[cfg(test)]
                let unarmed = after_setup || seams::take(seams::Plant::NoRestartFailure);
                #[cfg(not(test))]
                let unarmed = after_setup;
                if !unarmed {
                    self.controller.arm_once(RESTART_OPS, self.plan.rate);
                }
                #[cfg(test)]
                if seams::take(seams::Plant::SwallowRestart) {
                    self.controller.set_swallow(true);
                }
                let (node, parent) = node_task(context).await;
                let mut started = start_victim(start(&parent)).await;
                #[cfg(test)]
                if seams::take(seams::Plant::UnrelatedInFaultyWindow) {
                    self.plant_unrelated(&parent, false);
                }
                #[cfg(test)]
                if seams::take(seams::Plant::UnrelatedAfterRestartFailure) {
                    self.plant_unrelated(&parent, true);
                }
                #[cfg(test)]
                if after_setup && started.is_some() {
                    if carried_after_setup {
                        self.plant_carried(&parent);
                    } else {
                        self.plant_stop(&parent, true, gate.as_ref().map(seams::AckGate::fail));
                    }
                }
                if let Some((_, tasks)) = &mut started {
                    self.await_stop(context, tasks).await;
                }
                #[cfg(test)]
                if let (Some(gate), Some((_, tasks))) = (gate, &mut started) {
                    seams::end_actor_before_release(context, gate, tasks).await;
                }
                self.controller.disarm();
                self.controller.set_swallow(false);
                // A failure injected at the end of the window stops the victim
                // within this poll.
                context.sleep(STOP_POLL).await;
                let stopped = started
                    .as_mut()
                    .is_none_or(|(_, tasks)| self.stopped_now(tasks));
                self.check_stray_panic();
                let injected = self.controller.injected();
                note(format!(
                    "restart node={} ops={} injected={injected} stopped={stopped} carried={}",
                    self.victim,
                    self.controller.failed_ops(),
                    self.controller.carried_panics(),
                ));
                assert!(
                    injected == 0 || stopped,
                    "{RESTART_FAILURE_SWALLOWED}: node{} kept running {STOP_WINDOW:?} after \
                     {injected} injected failures of its opens, reads and scans",
                    self.victim,
                );
                assert!(
                    injected > 0 || started.is_some(),
                    "a start without a failure returns"
                );
                if let Some((_, mut tasks)) = started {
                    self.judge(&mut tasks);
                }
                abort(node).await;
                self.controller.begin_incarnation();
                if !self.read_back(context, &truth).await {
                    return Restarted::Down;
                }
                let (_node, parent) = node_task(context).await;
                let (value, tasks) = start(&parent).await;
                self.run_on(&parent, value, tasks)
            }
            (_, Flipped::Marshal) => {
                self.controller.set_accept_victim_panics(true);
                let (node, parent) = node_task(context).await;
                let started = start_victim(start(&parent)).await;
                self.check_stray_panic();
                let Some((value, tasks)) = started else {
                    self.stays_down(node, "start").await;
                    return Restarted::Down;
                };
                #[cfg(test)]
                if seams::take(seams::Plant::StopInWindow) {
                    self.plant_stop(&parent, false, None);
                }
                #[cfg(test)]
                if seams::take(seams::Plant::UnrelatedInWindow) {
                    self.plant_unrelated(&parent, false);
                }
                #[cfg(test)]
                let tasks = seams::exit_in_window(&parent, tasks);
                let mut tasks = tasks;
                if self.await_stop(context, &mut tasks).await {
                    self.check_stray_panic();
                    self.judge(&mut tasks);
                    self.stays_down(node, "window").await;
                    return Restarted::Down;
                }
                note(format!("corrupted node={} up", self.victim));
                let restarted = self.run_on(&parent, value, tasks);
                self.watch(context, node);
                restarted
            }
            _ => {
                let (_node, parent) = node_task(context).await;
                let (value, tasks) = start(&parent).await;
                self.run_on(&parent, value, tasks)
            }
        }
    }

    /// Keeps `tasks` as the victim's running incarnation under `parent`,
    /// which runs on with `value`.
    #[cfg_attr(not(test), allow(unused_variables))]
    fn run_on<T>(&self, parent: &deterministic::Context, value: T, tasks: Tasks) -> Restarted<T> {
        #[cfg(test)]
        let tasks = seams::late_exit(parent, tasks);
        #[cfg(test)]
        if seams::take(seams::Plant::CarriedPanic) {
            self.plant_carried(parent);
        }
        *self.tasks.lock() = Some(tasks);
        Restarted::Up(value)
    }

    /// Waits up to [`STOP_WINDOW`] for the victim to stop, and reports whether
    /// it did.
    async fn await_stop(&self, context: &deterministic::Context, tasks: &mut Tasks) -> bool {
        let deadline = context.current() + STOP_WINDOW;
        while !self.stopped_now(tasks) && context.current() < deadline {
            context.sleep(STOP_POLL).await;
        }
        self.stopped_now(tasks)
    }

    /// Whether the restarted victim stopped in its current incarnation: the
    /// hook accepted a panic of one of its tasks, or one of its `tasks` ended.
    /// A panic that only carries a delivered failure does not count.
    fn stopped_now(&self, tasks: &mut Tasks) -> bool {
        self.controller.accepted_panics() > 0 || tasks.finished()
    }

    /// Aborts the victim's `node` after it stopped at `at` on its corrupted
    /// storage; it stays down.
    async fn stays_down(&self, node: Handle<()>, at: &str) {
        note(format!(
            "corrupted node={} down at {at} accepted={}",
            self.victim,
            self.controller.accepted_panics()
        ));
        self.down.store(true, Ordering::Relaxed);
        abort(node).await;
    }

    /// Watches the corrupted incarnation of the victim under `node`: once it
    /// stops on its storage, aborts it, and it stays down; a task of it that
    /// ends without a stop leaves its failure for the next [`Self::check`].
    fn watch(&self, context: &deterministic::Context, node: Handle<()>) {
        let (controller, tasks, down, verdict, victim) = (
            self.controller.clone(),
            self.tasks.clone(),
            self.down.clone(),
            self.verdict.clone(),
            self.victim,
        );
        let watch = context
            .child("storage_io_watch")
            .spawn(move |context| async move {
                loop {
                    if controller.accepted_panics() > 0 {
                        *tasks.lock() = None;
                        down.store(true, Ordering::Relaxed);
                        abort(node).await;
                        return;
                    }
                    if let Some(found) = tasks
                        .lock()
                        .as_mut()
                        .and_then(|tasks| exit_verdict(&controller, tasks, victim))
                    {
                        *verdict.lock() = Some(found);
                        return;
                    }
                    context.sleep(STOP_POLL).await;
                }
            });
        *self.corrupted_watch.lock() = Some(watch);
    }

    /// Settles the watch of a corrupted incarnation before end checks read
    /// [`Self::down`]: a victim that stopped is aborted and down, and one that
    /// did not stays up and watched, so a stop in a later read is recorded.
    pub(crate) async fn settle(&self) {
        if self.controller.accepted_panics() == 0 {
            return;
        }
        let watch = self.corrupted_watch.lock().take();
        if let Some(watch) = watch {
            let _ = watch.await;
        }
    }

    /// Ends the watch of a corrupted incarnation after the run's last read of
    /// the victim: [`Self::settle`], then a victim still up stays up
    /// unwatched.
    pub(crate) async fn end(&self) {
        self.settle().await;
        let watch = self.corrupted_watch.lock().take();
        if let Some(watch) = watch {
            watch.abort();
        }
    }

    /// Moves a run whose flip changed a blob to safety only: its budget, when
    /// one is armed and still before GST, enters [`Phase::SafetyOnly`].
    pub(crate) fn enter_safety_only(&self) {
        if self.safety_only()
            && fault_budget::peek().is_some_and(|budget| budget.phase() == Phase::PreGst)
        {
            fault_budget::enter(Phase::SafetyOnly);
        }
    }

    /// Plants a stop of the restarted victim under `parent` half a window
    /// after it started: on a failure injected into a scan of its Marshal
    /// storage when `inject` is set, else on a checksum mismatch of its
    /// corrupted storage. The injected failure's error goes to `carry`, the
    /// read that fails after it, when there is one.
    #[cfg(test)]
    fn plant_stop(
        &self,
        parent: &deterministic::Context,
        inject: bool,
        carry: Option<seams::FailedRead>,
    ) {
        use commonware_runtime::Storage as _;
        let controller = self.controller.clone();
        let marshal = self.marshal.clone();
        storage_io::wrap_context(parent.child("planted_stop"), &self.marshal).spawn(
            move |context| async move {
                context.sleep(STOP_WINDOW / 2).await;
                if inject {
                    controller.arm_once(Ops::SCAN, 100);
                    let scanned = context.scan(&marshal).await;
                    if let (Err(error), Some(carry)) = (&scanned, &carry) {
                        carry.carry(error);
                    }
                    scanned.expect("a planted scan");
                }
                panic!("a planted stop of the victim: {}", seams::corruption());
            },
        );
    }

    /// Plants a panic on an unrelated assertion in a task of the victim under
    /// `parent`: once a failure reached the victim when `after_failure` is
    /// set, else half a window after it started.
    #[cfg(test)]
    fn plant_unrelated(&self, parent: &deterministic::Context, after_failure: bool) {
        let controller = self.controller.clone();
        storage_io::wrap_context(parent.child("planted_unrelated"), &self.marshal).spawn(
            move |context| async move {
                if after_failure {
                    while controller.observed() == 0 {
                        context.sleep(STOP_POLL).await;
                    }
                } else {
                    context.sleep(STOP_WINDOW / 2).await;
                }
                let holds = std::hint::black_box(false);
                assert!(holds, "{}", seams::UNRELATED_ASSERTION);
            },
        );
    }

    /// Plants, for [`seams::Plant::DroppedSync`], a sync of a victim blob
    /// whose failure is drawn and whose handle is dropped unawaited, as a
    /// receipt whose receiver closed would be; it takes the plan's one shot.
    #[cfg(test)]
    fn plant_dropped_sync(&self, context: &deterministic::Context) -> bool {
        use commonware_runtime::{Blob as _, Storage as _};
        if !seams::take(seams::Plant::DroppedSync) {
            return false;
        }
        let controller = self.controller.clone();
        let partition = format!("{}-planted", self.marshal);
        storage_io::wrap_context(context.child("planted_sync"), &self.marshal).spawn(
            move |context| async move {
                let (blob, _) = context
                    .open(&partition, b"receipt")
                    .await
                    .expect("a planted blob");
                controller.arm_once(Ops::SYNC, 100);
                drop(blob.start_sync().await);
            },
        );
        true
    }

    /// Plants a failure delivered to a task of the victim under `parent` a
    /// quarter window later, which keeps running, and a panic that carries the
    /// failure in a task outside the victim, as a wrapper on a plain context
    /// would.
    #[cfg(test)]
    fn plant_carried(&self, parent: &deterministic::Context) {
        use commonware_runtime::Storage as _;
        let controller = self.controller.clone();
        let marshal = self.marshal.clone();
        let wrapper = parent.child("planted_wrapper");
        storage_io::wrap_context(parent.child("planted_owner"), &self.marshal).spawn(
            move |context| async move {
                context.sleep(STOP_WINDOW / 4).await;
                controller.arm_once(Ops::SCAN, 100);
                let error = context.scan(&marshal).await.expect_err("a planted failure");
                wrapper.spawn(move |_| async move {
                    panic!("a planted wrapper stop: {error}");
                });
            },
        );
    }

    /// Plants a live failure the victim swallows, for [`seams::Plant::SwallowLive`],
    /// and one it stops on late, for [`seams::Plant::LateLiveStop`].
    #[cfg(test)]
    fn plant_live(&self, context: &deterministic::Context) {
        let late = seams::take(seams::Plant::LateLiveStop);
        if !(seams::take(seams::Plant::SwallowLive) || late) {
            return;
        }
        self.controller.set_swallow(true);
        if late {
            let controller = self.controller.clone();
            storage_io::wrap_context(context.child("late_stop"), &self.marshal).spawn(
                move |context| async move {
                    while controller.injected() == 0 {
                        context.sleep(STOP_POLL).await;
                    }
                    context.sleep(STOP_WINDOW + STOP_WINDOW / 2).await;
                    controller.set_accept_victim_panics(true);
                    panic!("a planted late stop of the victim: {}", seams::corruption());
                },
            );
        }
    }
}

/// Whether the running victim stopped on a live failure: the hook accepted a
/// panic of one of its tasks, or of a task that carries a failure delivered to
/// it (its Marshal application wrapper, which awaits the syncs of the writes
/// the actor hands it), or one of the tasks of its running incarnation ended.
fn stopped(controller: &StorageFaultController, tasks: &Mutex<Option<Tasks>>) -> bool {
    controller.accepted_panics() > 0
        || controller.carried_panics() > 0
        || tasks.lock().as_mut().is_some_and(Tasks::finished)
}

/// The time up to which a crash at `crashed` may claim started syncs as
/// finished, when a live failure was first seen at `first_failure`: two polls
/// before it.
fn claims_until(first_failure: Option<SystemTime>, crashed: SystemTime) -> SystemTime {
    first_failure.map_or(crashed, |seen| {
        crashed.min(
            seen.checked_sub(STOP_POLL * 2)
                .unwrap_or(SystemTime::UNIX_EPOCH),
        )
    })
}

/// The failure of an end of one of `tasks`, of node `victim`, without a panic
/// the hook accepted in this incarnation.
fn exit_verdict(
    controller: &StorageFaultController,
    tasks: &mut Tasks,
    victim: usize,
) -> Option<String> {
    (tasks.finished() && controller.accepted_panics() == 0).then(|| {
        format!("{UNEXPECTED_EXIT}: a task of node{victim} ended without a storage failure")
    })
}

/// Awaits `start`, the part of a victim's start that runs in the caller's
/// task, as a victim poll; `None` when it panicked.
async fn start_victim<T>(start: impl Future<Output = T>) -> Option<T> {
    AssertUnwindSafe(storage_io::victim_poll(start))
        .catch_unwind()
        .await
        .ok()
}

/// Aborts `node` and waits until the executor dropped every task under it, so
/// its storage is free again.
async fn abort(node: Handle<()>) {
    node.abort();
    let _ = node.await;
    for _ in 0..JOURNAL_RELEASE_PASSES {
        reschedule().await;
    }
}

/// Prints `line` with the fuzz log on.
fn note(line: String) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal storage_io: {line}");
    }
}

/// Faults the planted controls of the plan put into runs on this thread.
#[cfg(test)]
pub(crate) mod seams {
    use super::*;
    use commonware_codec::Read;
    use commonware_consensus::{
        simplex::types::Artifact,
        types::{Epoch, Height, Round, View},
    };
    use commonware_consensus_fuzz_core::{PAGE_CACHE_SIZE, PAGE_SIZE};
    use commonware_cryptography::{
        Digest,
        certificate::{Attester as CertificateScheme, ScopeCfg},
    };
    use commonware_runtime::{Metrics as _, ReadOptions, buffer::paged::CacheRef};
    use commonware_storage::journal::segmented::variable::{Config as JournalConfig, Journal};
    use commonware_utils::{NZUsize, channel::oneshot};
    use std::cell::RefCell;

    /// A fault planted into a run with a plan.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Plant {
        /// The victim swallows every live failure.
        SwallowLive,
        /// The victim swallows every live failure and stops half a window
        /// after the window of the first.
        LateLiveStop,
        /// A storage-owning task of the restarted victim returns a window
        /// after the restart.
        LateExit,
        /// The victim swallows every failure of its faulty restart.
        SwallowRestart,
        /// The faulty restart's setup passes, and the victim stops on a
        /// failure injected half a window later.
        StopAfterSetup,
        /// A victim restarted on a flipped Marshal blob stops half a window
        /// after it started.
        StopInWindow,
        /// A storage-owning task of a victim restarted on a flipped Marshal
        /// blob returns half a window after it started.
        ExitInWindow,
        /// The faulty restart's setup passes, and a failure delivered a
        /// quarter window later stops only a task outside the victim.
        CarriedAfterSetup,
        /// A failure delivered to the restarted victim a quarter window after
        /// it started stops only a task outside the victim.
        CarriedPanic,
        /// The flip draws its blob from the voter journals only, and
        /// [`pad_journal`] first appends a section of more than one page to
        /// the victim's journal.
        FlipJournal,
        /// The flip draws its blob from the Marshal partitions only.
        FlipMarshal,
        /// At a flip in a voter journal, the read before the flip holds one
        /// more record, in a section after every section it held and the
        /// flipped one, so the replay after the flip lacks a record of a
        /// section the flip did not change.
        FlipLosesUnflippedRecord,
        /// The I/O error plan's one failure fails a sync whose handle is
        /// dropped unawaited.
        DroppedSync,
        /// A task outside the victim panics during the multi-epoch or coding
        /// end checks' reads.
        StrayInEndChecks,
        /// A task outside the victim panics before the crash.
        StrayPanic,
        /// The faulty restart's setup passes and its sink holds every
        /// delivery; the victim stops on a failure injected half a window
        /// later. Its sink then takes what the crash left and the oldest
        /// delivery of the restart, its actor panics on the read of that
        /// height's finalization with the error of that failure, and the sink
        /// takes the rest after the actor ended, before the abort.
        HeldAcksAfterActorStop,
        /// A task of the victim panics on an unrelated assertion once the I/O
        /// error plan's failure reached the victim.
        UnrelatedAfterFailure,
        /// A task of a victim restarted on a flipped Marshal blob panics on an
        /// unrelated assertion half a window after it started.
        UnrelatedInWindow,
        /// The flip draws its blob from one blob of three pages that
        /// [`planted_flip_blob`] writes into a Marshal partition of the victim
        /// that its stack never reads.
        FlipPlanted,
        /// The faulty restart's controller is never armed, so its incarnation
        /// meets no failure and runs until its abort.
        NoRestartFailure,
        /// A task of the victim panics on an unrelated assertion half a
        /// window after the faulty restart started.
        UnrelatedInFaultyWindow,
        /// Every blob of the victim's voter journal is removed after the
        /// faulty incarnation's abort, before the read-back.
        ReadbackLosesJournal,
        /// The read-back after the faulty incarnation's abort returns a
        /// record of the ground truth with one bit of its first byte flipped.
        ReadbackChangesRecord,
        /// The read-back after the faulty incarnation's abort fails.
        ReadbackFails,
        /// A task of the victim panics on an unrelated assertion once the
        /// faulty restart's failure reached it.
        UnrelatedAfterRestartFailure,
    }

    /// The message of the unrelated assertion of [`Plant::UnrelatedAfterFailure`],
    /// [`Plant::UnrelatedInWindow`], [`Plant::UnrelatedInFaultyWindow`] and
    /// [`Plant::UnrelatedAfterRestartFailure`].
    pub(crate) const UNRELATED_ASSERTION: &str = "a planted unrelated assertion of the victim";

    /// The corruption error a planted stop on corrupted storage reports.
    pub(super) fn corruption() -> commonware_storage::journal::Error {
        commonware_storage::journal::Error::ChecksumMismatch(0, 1)
    }

    /// Writes, through the runtime's own storage, one blob of three physical
    /// pages into the partition `{marshal}-planted-flip` and returns the
    /// partition, so a flip of [`Plant::FlipPlanted`] lands in a Marshal
    /// partition however little the run wrote.
    pub(super) async fn planted_flip_blob(
        context: &deterministic::Context,
        marshal: &str,
    ) -> String {
        use commonware_runtime::{Blob as _, Storage as _, WriteOptions};
        let partition = format!("{marshal}-planted-flip");
        let (blob, _) = context
            .open(&partition, b"planted")
            .await
            .expect("a planted blob opens");
        let len = usize::try_from(3 * storage_io::PHYSICAL_PAGE_SIZE).expect("three pages fit");
        blob.write_at(0, vec![0u8; len], WriteOptions::default())
            .await
            .expect("a planted blob is written");
        blob.sync().await.expect("a planted blob syncs");
        partition
    }

    /// What the sink of a [`Plant::HeldAcksAfterActorStop`] incarnation held
    /// when its gate first opened, the heights it took after, and how its
    /// actor ended.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Released {
        pub(crate) held: usize,
        /// How many of `held` the crash left unacknowledged.
        pub(crate) stale: usize,
        pub(crate) taken: Vec<Height>,
        /// How many of `taken` the sink took before the actor ended, once it
        /// ended before the second opening.
        pub(crate) before_end: Option<usize>,
        /// Whether the actor ended by a panic.
        pub(crate) panicked: bool,
        /// Whether the actor's processed-height gauge left the registry when
        /// the actor ended.
        pub(crate) gauge_left: bool,
    }

    /// The gate of a [`Plant::HeldAcksAfterActorStop`] incarnation: its first
    /// opening lets the sink take one delivery, its second the rest.
    pub(super) struct AckGate {
        first: oneshot::Sender<()>,
        rest: oneshot::Sender<()>,
        fail: FailedRead,
    }

    impl AckGate {
        /// The read the incarnation's actor fails.
        pub(super) fn fail(&self) -> FailedRead {
            self.fail.clone()
        }
    }

    /// The acknowledger's side of an [`AckGate`], with the read its actor
    /// fails.
    pub(crate) struct ClosedGate {
        pub(crate) first: oneshot::Receiver<()>,
        pub(crate) rest: oneshot::Receiver<()>,
        pub(crate) fail: FailedRead,
    }

    /// The height whose finalization read of the gated incarnation's actor
    /// panics, once the sink took that height's delivery, and the error of
    /// the failure the plan delivered to that incarnation.
    #[derive(Clone, Default)]
    pub(crate) struct FailedRead {
        height: Arc<Mutex<Option<Height>>>,
        error: Arc<Mutex<Option<String>>>,
    }

    impl FailedRead {
        /// Makes the read of the finalization at `height` panic.
        pub(crate) fn arm(&self, height: Height) {
            *self.height.lock() = Some(height);
        }

        /// Records `error`, the failure the plan delivered to the incarnation.
        pub(super) fn carry(&self, error: &commonware_runtime::Error) {
            *self.error.lock() = Some(error.to_string());
        }

        /// Panics when the read of the finalization at `index` is the armed
        /// one: a storage failure the actor meets in its own task, with the
        /// recorded error, as a store that cached a failure reports it on a
        /// later read.
        pub(crate) fn check(&self, index: u64) {
            let armed = *self.height.lock();
            if armed.is_some_and(|height| height.get() == index) {
                let error = self
                    .error
                    .lock()
                    .clone()
                    .expect("the plan delivered a failure before the read");
                panic!("planted read failure of the finalization at height {index}: {error}");
            }
        }
    }

    /// Processed-height gauges in the run's registry.
    fn processed_gauges(context: &deterministic::Context) -> usize {
        context
            .encode()
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains("_processed_height"))
            .count()
    }

    /// Scheduler passes [`end_actor_before_release`] waits for the actor to
    /// end.
    const ACTOR_END_PASSES: usize = 64;

    thread_local! {
        pub(super) static FORCED: Cell<Option<StorageIoPlan>> = const { Cell::new(None) };
        static PLANTS: RefCell<Vec<Plant>> = const { RefCell::new(Vec::new()) };
        static READBACKS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static ACK_GATE: RefCell<Option<ClosedGate>> = const { RefCell::new(None) };
        static FAILED_READ: RefCell<Option<FailedRead>> = const { RefCell::new(None) };
        static RELEASED: RefCell<Released> = const {
            RefCell::new(Released {
                held: 0,
                stale: 0,
                taken: Vec::new(),
                before_end: None,
                panicked: false,
                gauge_left: false,
            })
        };
    }

    /// The guard of [`force`]: on drop, it lifts the forced plan and every
    /// plant.
    #[must_use = "the seam resets when the guard drops"]
    pub(crate) struct Seam;

    impl Drop for Seam {
        fn drop(&mut self) {
            FORCED.set(None);
            PLANTS.with(|plants| plants.borrow_mut().clear());
            READBACKS.with(|readbacks| readbacks.borrow_mut().clear());
            ACK_GATE.with(|gate| *gate.borrow_mut() = None);
            FAILED_READ.with(|read| *read.borrow_mut() = None);
        }
    }

    /// The plans the storage tests force: an I/O error on every operation, a
    /// faulty restart and a bit flip, each at its highest rate.
    pub(crate) fn plans() -> [StorageIoPlan; 3] {
        let plan = |mode, ops, rate| StorageIoPlan {
            mode,
            ops,
            rate,
            ..StorageIoPlan::OFF
        };
        [
            plan(StorageIoMode::IoError, Ops::ALL, 100),
            plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS, 100),
            plan(StorageIoMode::Bitflip, Ops::NONE, 0),
        ]
    }

    /// Makes every crash run draw `plan` for the life of the guard.
    pub(crate) fn force(plan: StorageIoPlan) -> Seam {
        FORCED.set(Some(plan));
        Seam
    }

    /// Plants `plant` into the next run that reaches it.
    pub(crate) fn plant(plant: Plant) {
        PLANTS.with(|plants| plants.borrow_mut().push(plant));
    }

    /// Records the outcome of the read-back of one voter journal of a
    /// restart plan: its partition and what [`judge_journal_readback`]
    /// accepted, or the error of the read.
    pub(super) fn record_readback(outcome: String) {
        READBACKS.with(|readbacks| readbacks.borrow_mut().push(outcome));
    }

    /// Takes the read-back outcomes recorded on this thread so far.
    pub(crate) fn take_readbacks() -> Vec<String> {
        READBACKS.with(|readbacks| std::mem::take(&mut *readbacks.borrow_mut()))
    }

    /// Takes `plant` if it is planted.
    pub(crate) fn take(plant: Plant) -> bool {
        PLANTS.with(|plants| {
            let mut plants = plants.borrow_mut();
            let found = plants.iter().position(|planted| *planted == plant);
            found.map(|at| plants.remove(at)).is_some()
        })
    }

    /// Whether `plant` is planted, without taking it.
    fn planted(plant: Plant) -> bool {
        PLANTS.with(|plants| plants.borrow().contains(&plant))
    }

    /// The certification records [`pad_journal`] appends: a few bytes each,
    /// together more than two pages.
    const PADDED_RECORDS: u64 = 512;

    /// Appends, when [`Plant::FlipJournal`] is planted into the bit flip plan
    /// of `faults`, one section of [`PADDED_RECORDS`] certification records
    /// after every section of the voter journal in `partition`, whose
    /// artifacts carry certificates of `scheme` and payloads of type `D`. The
    /// flip that plant draws from the voter journals then finds a blob of more
    /// than one page however little the run wrote. Call it once the victim's
    /// tasks were aborted and the journal was read, before [`Faults::flip`].
    pub(crate) async fn pad_journal<S, D>(
        faults: &Faults,
        context: &deterministic::Context,
        scheme: &S,
        partition: &str,
    ) where
        S: CertificateScheme<Certificate: Read<Cfg: ScopeCfg<Epoch>>>,
        D: Digest,
    {
        if faults.plan.mode != StorageIoMode::Bitflip || !planted(Plant::FlipJournal) {
            return;
        }
        let mut recovery = Journal::<_, Artifact<S, D>>::init(
            context.child("pad_journal"),
            JournalConfig {
                partition: partition.to_string(),
                compression: None,
                codec_config: scheme.certificate_codec_config(),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            ReadOptions::DONT_CACHE,
        )
        .await
        .unwrap_or_else(|error| panic!("unable to open the voter journal {partition}: {error:?}"));
        while let Some(item) = recovery.next().await {
            item.unwrap_or_else(|error| {
                panic!("unable to replay the voter journal {partition}: {error:?}")
            });
        }
        let mut journal = recovery
            .finish()
            .unwrap_or_else(|error| panic!("unable to recover {partition}: {error:?}"));
        let section = journal.newest_section().map_or(0, |newest| newest + 1);
        for view in 0..PADDED_RECORDS {
            let round = Round::new(Epoch::zero(), View::new(view));
            journal = journal
                .append(section, &Artifact::Certification(round, true))
                .await
                .unwrap_or_else(|error| panic!("unable to append to {partition}: {error:?}"))
                .0;
        }
        journal
            .sync_all()
            .await
            .unwrap_or_else(|error| panic!("unable to sync {partition}: {error:?}"));
    }

    /// Closes the gate of the next acknowledger that starts, whose finalization
    /// store is the next one built, and returns the senders that open it.
    /// Clears what an earlier gated sink took.
    pub(super) fn close_ack_gate() -> AckGate {
        take_released();
        let (first, first_gate) = oneshot::channel();
        let (rest, rest_gate) = oneshot::channel();
        let fail = FailedRead::default();
        FAILED_READ.with(|read| *read.borrow_mut() = Some(fail.clone()));
        ACK_GATE.with(|closed| {
            *closed.borrow_mut() = Some(ClosedGate {
                first: first_gate,
                rest: rest_gate,
                fail: fail.clone(),
            })
        });
        AckGate { first, rest, fail }
    }

    /// The gate [`close_ack_gate`] closed, once: its acknowledger takes
    /// nothing until the gate opens.
    pub(crate) fn take_ack_gate() -> Option<ClosedGate> {
        ACK_GATE.with(|gate| gate.borrow_mut().take())
    }

    /// The read [`close_ack_gate`] fails, once: the finalization store built
    /// next panics on it.
    pub(crate) fn take_failed_read() -> Option<FailedRead> {
        FAILED_READ.with(|read| read.borrow_mut().take())
    }

    /// Lets the sink of the gated incarnation take what the crash left and its
    /// oldest delivery, whose finalization read then ends the actor, waits up to
    /// [`ACTOR_END_PASSES`] passes for the actor to end, records how it ended,
    /// and lets the sink take the rest.
    pub(super) async fn end_actor_before_release(
        context: &deterministic::Context,
        gate: AckGate,
        tasks: &mut Tasks,
    ) {
        let gauges = processed_gauges(context);
        let _ = gate.first.send(());
        for _ in 0..ACTOR_END_PASSES {
            reschedule().await;
            if let Some(panicked) = tasks.actor_end() {
                let gauge_left = processed_gauges(context) + 1 == gauges;
                RELEASED.with(|released| {
                    let mut released = released.borrow_mut();
                    released.before_end = Some(released.taken.len());
                    released.panicked = panicked;
                    released.gauge_left = gauge_left;
                });
                break;
            }
        }
        let _ = gate.rest.send(());
        reschedule().await;
    }

    /// Records that the gated sink held `held` deliveries when its gate first
    /// opened, of which the crash left `stale`.
    pub(crate) fn note_held(held: usize, stale: usize) {
        RELEASED.with(|released| {
            let mut released = released.borrow_mut();
            released.held = held;
            released.stale = stale;
        });
    }

    /// Records that the gated sink took the delivery at `height`.
    pub(crate) fn note_taken(height: Height) {
        RELEASED.with(|released| released.borrow_mut().taken.push(height));
    }

    /// Takes what the gated sink held and took so far.
    pub(crate) fn take_released() -> Released {
        RELEASED.with(|released| std::mem::take(&mut *released.borrow_mut()))
    }

    /// `tasks`, with a task under `parent` that returns [`STOP_WINDOW`] after
    /// it starts when [`Plant::LateExit`] is planted.
    pub(super) fn late_exit(parent: &deterministic::Context, mut tasks: Tasks) -> Tasks {
        if take(Plant::LateExit) {
            tasks.push(parent.child("late_exit").spawn(|context| async move {
                context.sleep(STOP_WINDOW).await;
            }));
        }
        tasks
    }

    /// `tasks`, with a task under `parent` that returns half a window after it
    /// starts when [`Plant::ExitInWindow`] is planted.
    pub(super) fn exit_in_window(parent: &deterministic::Context, mut tasks: Tasks) -> Tasks {
        if take(Plant::ExitInWindow) {
            tasks.push(parent.child("exit_in_window").spawn(|context| async move {
                context.sleep(STOP_WINDOW / 2).await;
            }));
        }
        tasks
    }

    /// Spawns a task outside the victim that panics, when
    /// [`Plant::StrayPanic`] is planted.
    pub(crate) async fn stray_panic(context: &deterministic::Context) {
        stray_panic_for(context, Plant::StrayPanic).await;
    }

    /// Spawns a task outside the victim that panics, when `plant` is planted.
    pub(crate) async fn stray_panic_for(context: &deterministic::Context, plant: Plant) {
        if !take(plant) {
            return;
        }
        let planted = context.child("stray").spawn(|_| async move {
            panic!("a planted panic outside the victim");
        });
        assert!(
            planted.await.is_err(),
            "the runtime catches the planted panic"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Error, Runner as _, Storage as _};
    use std::collections::BTreeSet;

    /// The plan of `raw_bytes` with a crash.
    fn drawn(raw_bytes: &[u8]) -> StorageIoPlan {
        plan_of(true, raw_bytes)
    }

    /// Each corruption error holds the storage error it names as the victim's
    /// stack renders it, and none holds an unrelated assertion, an index out
    /// of bounds, a teardown or a planted stop without a storage error.
    #[test]
    fn each_corruption_error_holds_the_storage_error_it_names() {
        use commonware_runtime::Error as RuntimeError;
        use commonware_storage::{archive, freezer, journal, ordinal};
        let checksum = || journal::Error::ChecksumMismatch(1, 2);
        let corruption = || journal::Error::Corruption("a torn section".into());
        let page = || {
            archive::Error::Freezer(freezer::Error::Journal(journal::Error::Runtime(
                RuntimeError::InvalidChecksum,
            )))
        };
        let rendered = [
            format!(
                "failed to get block: freezer error: journal error: {}",
                checksum()
            ),
            format!(
                "failed to get cached block: {:?}",
                archive::Error::Journal(checksum())
            ),
            format!(
                "failed to get block: {}",
                archive::Error::Journal(corruption())
            ),
            format!(
                "failed to initialize finalizations by height archive: {:?}",
                archive::Error::Freezer(freezer::Error::Journal(corruption()))
            ),
            format!("failed to get finalization: {}", page()),
            format!(
                "failed to initialize finalized blocks archive: {:?}",
                page()
            ),
            format!("failed to get block: {}", archive::Error::RecordCorrupted),
            format!(
                "failed to initialize verified archive: {:?}",
                archive::Error::RecordCorrupted
            ),
            format!(
                "failed to get finalization: {}",
                archive::Error::Ordinal(ordinal::Error::InvalidRecord(4))
            ),
            format!(
                "failed to initialize finalizations by height archive: {:?}",
                archive::Error::Ordinal(ordinal::Error::InvalidRecord(4))
            ),
            format!(
                "failed to get block: {}",
                archive::Error::Freezer(freezer::Error::CheckpointMismatch)
            ),
            format!(
                "failed to initialize finalized blocks archive: {:?}",
                archive::Error::Freezer(freezer::Error::CheckpointMismatch)
            ),
        ];
        assert_eq!(CORRUPTION_ERRORS.len(), rendered.len());
        for (error, message) in CORRUPTION_ERRORS.iter().zip(&rendered) {
            assert!(message.contains(error), "{error} in {message}");
        }
        let planted = format!("a planted stop of the victim: {}", seams::corruption());
        assert!(
            CORRUPTION_ERRORS
                .iter()
                .any(|error| planted.contains(error))
        );
        for unrelated in [
            seams::UNRELATED_ASSERTION,
            "index out of bounds: the len is 2 but the index is 3",
            "mailbox closed",
            "a planted stop of the victim",
        ] {
            assert!(
                !CORRUPTION_ERRORS
                    .iter()
                    .any(|error| unrelated.contains(error)),
                "{unrelated}"
            );
            assert!(!CORRUPTION_STOPS.contains(&unrelated), "{unrelated}");
        }
    }

    /// The corruption stops are the messages of the epoch cache that fails to
    /// initialize one of its five archives, and a stop of the stack's own
    /// archive whose message starts with the same text and debug-formats an
    /// injected failure is none of them.
    #[test]
    fn the_corruption_stops_are_the_epoch_cache_archives_that_fail_to_initialize() {
        let archives = [
            "verified",
            "notarized",
            "certified",
            "notarizations",
            "finalizations",
        ];
        let messages: Vec<String> = archives
            .iter()
            .map(|name| format!("failed to initialize {name} archive"))
            .collect();
        assert_eq!(CORRUPTION_STOPS, messages);
        let injected = "failed to initialize finalizations archive: Journal(Runtime(Io(Custom { \
            kind: Other, error: \"storage_io: injected read failure\" })))";
        assert!(!CORRUPTION_STOPS.contains(&injected));
    }

    #[test]
    fn a_run_without_a_crash_or_without_bytes_draws_no_plan() {
        for len in [0, 1, 2, 64] {
            for byte in [0u8, 0x4e, 0xff] {
                let raw = vec![byte; len];
                assert_eq!(plan_of(false, &raw), StorageIoPlan::OFF, "{len} {byte}");
            }
        }
        assert_eq!(drawn(&[]), StorageIoPlan::OFF);
    }

    #[test]
    fn the_plan_is_a_function_of_the_bytes() {
        for seed in 0u8..64 {
            let raw: Vec<u8> = (0..32).map(|i| seed.wrapping_mul(31) ^ i).collect();
            assert_eq!(drawn(&raw), drawn(&raw));
        }
    }

    #[test]
    fn the_plan_is_drawn_from_the_tagged_bytes() {
        for seed in 0u8..64 {
            let raw: Vec<u8> = (0..32).map(|i| seed.wrapping_mul(17) ^ i).collect();
            let mut stream = FuzzRng::new(raw.iter().map(|b| b ^ MARSHAL_STORAGE_IO_TAG).collect());
            let expected = StorageIoExt {
                raw: [stream.random::<u8>(), stream.random::<u8>()],
            }
            .resolve();
            assert_eq!(drawn(&raw), expected);
        }
    }

    #[test]
    fn every_mode_is_reachable() {
        let mut modes = BTreeSet::new();
        for a in 0u8..=255 {
            let plan = drawn(&[a, a.wrapping_mul(7), 3]);
            modes.insert(format!("{:?}", plan.mode));
        }
        for mode in [
            StorageIoMode::Off,
            StorageIoMode::IoError,
            StorageIoMode::Bitflip,
            StorageIoMode::IoErrorOnRestart,
        ] {
            assert!(modes.contains(&format!("{mode:?}")), "{mode:?}: {modes:?}");
        }
    }

    #[test]
    fn the_armed_plan_follows_the_crash_and_the_guard() {
        assert_eq!(armed(), StorageIoPlan::OFF);
        let raw: Vec<u8> = (0..=255).collect();
        let plan = crash::Crashed {
            inner: (),
            crash: crash::Crash::draw(&[1; 16]),
        }
        .run(|()| {
            let _armed = arm(&raw);
            armed()
        });
        assert_eq!(plan, drawn(&raw));
        assert_eq!(armed(), StorageIoPlan::OFF);
        let _armed = arm(&raw);
        assert_eq!(armed(), StorageIoPlan::OFF);
    }

    /// A crash claims started syncs up to its own time, and after a live
    /// failure only up to two polls before the watch saw it.
    #[test]
    fn a_live_failure_bounds_the_syncs_a_crash_claims() {
        let at = |ms| SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        assert_eq!(claims_until(None, at(5000)), at(5000));
        assert_eq!(claims_until(Some(at(3000)), at(5000)), at(2980));
        assert_eq!(claims_until(Some(at(6000)), at(5000)), at(5000));
    }

    /// Every plan's controller fails scans of the victim's partitions but
    /// those of its epoch caches.
    #[test]
    fn scans_of_the_epoch_caches_never_fail() {
        let prefix = marshal_prefix(&"k");
        let controller = Arc::new(controller(vec![prefix.clone()], &[]));
        controller.arm(Ops::SCAN.union(Ops::OPEN), 100);
        let _scope = storage_io::scope(controller.clone());
        deterministic::Runner::default().start(|context| async move {
            let victim = storage_io::wrap_context(context.child("victim"), &prefix);
            let cache = format!("{prefix}-cache-cache-0-verified-metadata");
            assert!(matches!(
                victim.scan(&cache).await,
                Err(Error::PartitionMissing(_))
            ));
            assert!(matches!(
                victim.scan(&format!("{prefix}-cache-metadata")).await,
                Err(Error::Io(_))
            ));
            assert!(matches!(victim.open(&cache, b"a").await, Err(Error::Io(_))));
        });
        assert_eq!(controller.injected(), 2);
    }

    #[test]
    fn the_victim_prefixes_name_the_marshal_storage_and_the_voter_journals() {
        assert_eq!(
            standard_prefixes(&"k1", 2),
            ["validator-k1", "marshal-liveness-2"]
        );
        assert_eq!(coding_prefixes(&"k1"), ["validator-k1", "engine-k1"]);
        assert_eq!(
            multi_epoch_prefixes(&"k1", 2),
            ["validator-k1", "marshal-multi-epoch-2-simplex"]
        );
        let controller = StorageFaultController::new_prefixes(multi_epoch_prefixes(&"k1", 2), &[]);
        for partition in [
            "validator-k1-finalized-blocks-key",
            "marshal-multi-epoch-2-simplex-e0",
            "marshal-multi-epoch-2-simplex-e3",
        ] {
            assert!(controller.matches_partition(partition), "{partition}");
        }
        for partition in [
            "validator-k10-finalized-blocks-key",
            "marshal-multi-epoch-1-simplex-e0",
            "marshal-liveness-2",
        ] {
            assert!(!controller.matches_partition(partition), "{partition}");
        }
    }

    /// A crash run of the standard stack, or of the coding stack when
    /// `coding`, under the forced restart plan with `plants` planted: the
    /// delivery logs of its honest nodes and the read-back outcomes it
    /// recorded.
    fn restart_run(
        coding: bool,
        plants: &[seams::Plant],
    ) -> (Vec<Vec<commonware_consensus::types::Height>>, Vec<String>) {
        use super::super::{
            crash::{Crash, Crashed},
            input::MarshalDisrupterExt,
            runner,
        };
        use commonware_consensus::types::Height;
        use commonware_consensus_fuzz_core::SimplexCertificateMock;
        let _forced = seams::force(seams::plans()[1]);
        runner::seams::reset();
        for plant in plants {
            seams::plant(*plant);
        }
        let mut input = MarshalDisrupterExt::default().into_disrupter_input(vec![0]);
        input.required_containers = 3;
        let crash = Crash {
            node: 0,
            cut: 0,
            start: Duration::from_secs(2),
            isolate: Duration::from_secs(1),
            down: Duration::from_secs(2),
            ack_delay: Duration::ZERO,
        };
        let heights =
            |delivered: Vec<(Height, _)>| delivered.into_iter().map(|(height, _)| height).collect();
        let delivered = Crashed {
            inner: input,
            crash: Some(crash),
        }
        .run(|input| {
            if coding {
                runner::run_coding_disrupter_observed::<SimplexCertificateMock>(input, false, None)
                    .delivered
                    .into_iter()
                    .map(|(_, delivered)| heights(delivered))
                    .collect()
            } else {
                runner::run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
                    .2
                    .into_iter()
                    .map(|(_, application)| heights(application.delivered()))
                    .collect()
            }
        });
        (delivered, seams::take_readbacks())
    }

    /// The message of the panic of `run`.
    fn failure(run: impl FnOnce()) -> String {
        let payload =
            std::panic::catch_unwind(AssertUnwindSafe(run)).expect_err("the planted run fails");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|message| message.to_string())
            })
            .unwrap_or_default()
    }

    /// A restart plan's run reads the victim's voter journal back once after
    /// the faulty incarnation's abort, keeps a ground truth that holds
    /// records, passes and repeats, on the standard and the coding stack,
    /// with the faulty incarnation stopped by a failure or meeting none.
    #[test]
    fn restart_plans_read_the_journal_back_and_repeat() {
        for coding in [false, true] {
            for plants in [&[][..], &[seams::Plant::NoRestartFailure]] {
                let (delivered, readbacks) = restart_run(coding, plants);
                assert!(
                    readbacks.len() == 1
                        && !readbacks[0].contains(" failed: ")
                        && !readbacks[0].contains(" held=0 "),
                    "coding={coding} {plants:?}: {readbacks:?}"
                );
                assert_eq!(
                    (delivered, readbacks),
                    restart_run(coding, plants),
                    "coding={coding} {plants:?}"
                );
            }
        }
    }

    /// A read-back that fails after the faulty incarnation's abort leaves the
    /// victim down, and the run checks safety only, passes and repeats, on
    /// the standard and coding stacks.
    #[test]
    fn a_failed_readback_leaves_the_victim_down() {
        for coding in [false, true] {
            let run = || restart_run(coding, &[seams::Plant::ReadbackFails]);
            let (delivered, readbacks) = run();
            assert!(
                readbacks.len() == 1 && readbacks[0].ends_with(" failed: a planted read failure"),
                "coding={coding}: {readbacks:?}"
            );
            assert_eq!((delivered, readbacks), run(), "coding={coding}");
        }
    }

    /// The message of the run of [`restart_run`] on the coding stack when
    /// `coding` with `plants`, which must fail.
    fn restart_failure(coding: bool, plants: &[seams::Plant]) -> String {
        failure(|| {
            restart_run(coding, plants);
        })
    }

    /// The control of the read-back check: a record of the ground truth that
    /// returns changed fails the run, on the standard and coding stacks.
    #[test]
    fn a_readback_that_changes_a_held_record_fails_the_run() {
        for coding in [false, true] {
            let message = restart_failure(coding, &[seams::Plant::ReadbackChangesRecord]);
            assert!(
                message.starts_with(READBACK_DIVERGED),
                "coding={coding}: {message}"
            );
        }
    }

    /// The control of the read-back check on storage: a voter journal whose
    /// blobs are all removed after the faulty incarnation's abort reads back
    /// as empty, and the run fails, on the standard and coding stacks.
    #[test]
    fn a_readback_of_a_removed_journal_fails_the_run() {
        for coding in [false, true] {
            let message = restart_failure(coding, &[seams::Plant::ReadbackLosesJournal]);
            assert!(
                message.starts_with(READBACK_DIVERGED),
                "coding={coding}: {message}"
            );
        }
    }

    /// The control of the panic filter in the faulty incarnation: a task of
    /// the victim that panics on an unrelated assertion inside the restart
    /// window fails the run, with no failure injected and once the restart's
    /// failure reached the victim, on the standard and coding stacks.
    #[test]
    fn an_unrelated_victim_panic_in_the_faulty_window_fails_the_run() {
        for coding in [false, true] {
            for plants in [
                &[
                    seams::Plant::NoRestartFailure,
                    seams::Plant::UnrelatedInFaultyWindow,
                ][..],
                &[seams::Plant::UnrelatedAfterRestartFailure],
            ] {
                let message = restart_failure(coding, plants);
                assert!(
                    message.starts_with(STRAY_PANIC)
                        && message.contains(seams::UNRELATED_ASSERTION),
                    "coding={coding} {plants:?}: {message}"
                );
            }
        }
    }

    /// A voter journal is the stack's journal or an epoch's journal of a
    /// multi-epoch stack, by name; no other partition under the journal
    /// prefix is one.
    #[test]
    fn a_voter_journal_is_the_journal_or_an_epoch_journal() {
        for partition in ["engine-k1", "engine-k1-e0", "engine-k1-e12"] {
            assert!(is_voter_journal("engine-k1", partition), "{partition}");
        }
        for partition in [
            "engine-k1-secondary",
            "engine-k1-e",
            "engine-k1-e1a",
            "engine-k10",
            "engine-k1-e-1",
            "engine-k",
            "validator-k1",
        ] {
            assert!(!is_voter_journal("engine-k1", partition), "{partition}");
        }
    }
}
