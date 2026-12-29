//! The storage faults of a Standard or audited Standard run ([`StorageIoPlan`]),
//! on the voter journals of correct validators that run beside the Byzantine
//! ones.
//!
//! A run executes its plan when it is armed ([`armed`]): the plan is not off,
//! the run is not a trusted continuation, its configuration is valid and it has
//! at least one Byzantine participant. The plan's victim is a correct
//! validator ([`StorageIoPlan::victim`]); a committee of seven with two
//! Byzantine validators may draw a second one with a plan of its own
//! ([`StorageIoPlan::draw_second`]). Each victim has its own controller, in
//! force for the whole run ([`storage_io::scope_many`]), so the panic hook
//! judges each panic against the controller of the victim it belongs to. An
//! armed run has a fault phase even without a network fault.
//!
//! Each victim acts once, at its trigger, `trigger_step` eighths of the fault
//! phase after its onset, independently of the other victim:
//!
//! - An I/O error plan arms the controller once ([`StorageFaultController::arm_once`])
//!   until GST. A failure it injects must stop the victim's engine within
//!   [`STOP_WINDOW`] after the failure is first seen, or the run fails with
//!   [`LIVE_FAILURE_SWALLOWED`]. The stopped victim restarts on its durable
//!   storage with the restart's durability checks
//!   ([`check_durable_restart`]).
//! - A restart plan stops the victim, reads its voter journal as the ground
//!   truth ([`read_raw_journal`]) and restarts it with its opens, reads and
//!   scans failing at the plan's rate. A failure injected then must stop the
//!   engine within [`STOP_WINDOW`], or the run fails with
//!   [`RESTART_FAILURE_SWALLOWED`], naming the victim. The faulty incarnation
//!   is then stopped and the journal read again: a read that fails leaves the
//!   victim down for the rest of the run, one that returns records must keep
//!   the ground truth ([`judge_journal_readback`], else [`READBACK_DIVERGED`]),
//!   and the victim restarts without faults.
//! - A bit flip plan stops the victim and flips one bit in a non-final page of
//!   one of its closed journal blobs ([`flip_closed_blob`]). A read of the
//!   journal must then fail or replay what its recovery may
//!   ([`judge_journal_replay`] under [`JournalFlipPolicy::AllowFlippedPrefix`],
//!   else [`FLIP_DIVERGED`]), and the victim stays down for the rest of the
//!   run. With no blob to flip it restarts at once.
//!
//! Every stop and restart begins a new incarnation of the victim's controller
//! ([`StorageFaultController::begin_incarnation`]). A victim's engine return is
//! excused only after the hook accepted a panic of that victim in the same
//! incarnation; any other return fails the run with the engine-running check,
//! and any panic the hook did not let unwind fails it with [`STRAY_PANIC`]. GST
//! waits for the last stop and restart, so every victim that is not down runs
//! again when the network heals. The run checks progress only while its
//! Byzantine validators and the victims down for good number at most
//! [`max_faults`] of the committee, and the fault budget armed on the run's
//! thread, if any, grants each victim down for good as a persistent crash;
//! otherwise that budget enters [`Phase::SafetyOnly`] with the run.

#[cfg(test)]
use crate::chaos::storage::UNRELATED_ASSERTION;
use crate::{
    AuditedRecorder,
    chaos::{
        runner::check_durable_restart,
        storage::{
            FLIP_DIVERGED, LIVE_FAILURE_SWALLOWED, READBACK_DIVERGED, RESTART_FAILURE_SWALLOWED,
            STOP_POLL, STOP_WINDOW, STORAGE_IO_EXTRA, STRAY_PANIC,
        },
    },
    invariants,
    mallory::lifecycle,
};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV, FuzzInput, JournalRecord, ManagedValidator, NAMESPACE, NetworkChannels,
    PublicKeyOf,
    bounds::max_faults,
    fault_budget::{self, Decision, Fault, Lifetime, Phase},
    simplex::Simplex,
    storage_io::{
        self, JournalFlipPolicy, RESTART_OPS, STORAGE_IO_SECOND_TAG, StorageFaultController,
        StorageIoMode, StorageIoPlan, flip_closed_blob, judge_journal_readback,
        judge_journal_replay, read_raw_journal,
    },
    try_journaled_votes, utils,
};
use commonware_p2p::simulated::Oracle;
#[cfg(test)]
use commonware_runtime::Spawner as _;
use commonware_runtime::{Clock as _, Supervisor as _, deterministic};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

/// The number of parts a victim's trigger step divides the fault phase into:
/// a victim acts `trigger_step` parts after the onset, before GST.
const TRIGGER_PARTS: u32 = 8;

/// Whether a run of `input` executes its storage plan: the plan is not off, the
/// run is not a trusted continuation (`trusted`), its configuration is valid
/// and it has at least one Byzantine participant.
pub(crate) fn armed(input: &FuzzInput, trusted: bool) -> bool {
    !trusted
        && !input.storage_io.is_mild()
        && input.configuration.is_valid()
        && input.configuration.faults > 0
}

/// Turns off the storage plan of `input` when its run does not execute it
/// ([`armed`]), so the run's modes record no storage fault, and returns whether
/// it executes it.
pub(crate) fn admit(input: &mut FuzzInput, trusted: bool) -> bool {
    let armed = armed(input, trusted);
    if !armed {
        input.storage_io = StorageIoPlan::OFF;
    }
    armed
}

/// The victims of the storage plan of `input`, as validator index and plan: the
/// plan's victim and, when the plan draws one, the second
/// ([`StorageIoPlan::draw_second`]).
pub(crate) fn victims(input: &FuzzInput) -> Vec<(usize, StorageIoPlan)> {
    let plan = input.storage_io;
    let n = input.configuration.n as usize;
    let faults = input.configuration.faults as usize;
    let mut victims = vec![(plan.victim(n, faults), plan)];
    victims.extend(plan.draw_second(n, faults, input.runtime_tape()));
    victims
}

/// The simulated time the storage faults of an armed run of `input` add at
/// most: [`STORAGE_IO_EXTRA`] for each victim.
pub(crate) fn extra(input: &FuzzInput) -> Duration {
    STORAGE_IO_EXTRA * victims(input).len() as u32
}

/// Whether a run of `faults` Byzantine validators in a committee of `n` still
/// checks progress with the validators `down` for good: they and the Byzantine
/// validators number at most [`max_faults`] of `n`, and the fault budget armed
/// on this thread, if any, grants each of them as a persistent crash
/// ([`fault_budget::request`]). When the run does not, that budget, if it is
/// still before GST, enters [`Phase::SafetyOnly`].
pub(crate) fn keeps_progress(n: u32, faults: u32, down: &[usize]) -> bool {
    let keeps = faults as usize + down.len() <= max_faults(n) as usize
        && down.iter().all(|idx| {
            fault_budget::request(*idx, Fault::Crashed, Lifetime::Persistent) == Decision::Granted
        });
    if !keeps && fault_budget::peek().is_some_and(|budget| budget.phase() == Phase::PreGst) {
        fault_budget::enter(Phase::SafetyOnly);
    }
    keeps
}

/// What a [`Builder`] builds an incarnation of a victim from.
pub(crate) struct Rebuild<P: Simplex, R> {
    /// The victim's index in the participants.
    pub(crate) idx: usize,
    /// Channels the network registered for this incarnation.
    pub(crate) channels: NetworkChannels<PublicKeyOf<P>>,
    /// The reporter the victim keeps across incarnations; `None` for the
    /// first one.
    pub(crate) reporter: Option<R>,
    /// The signing scheme of the incarnation.
    pub(crate) scheme: P::Scheme,
}

/// Builds an incarnation of a victim on its durable partition, on a context
/// of the run.
pub(crate) type Builder<'a, P, R> =
    Box<dyn Fn(&deterministic::Context, Rebuild<P, R>) -> ManagedValidator<P, R> + 'a>;

/// One victim of a run's storage faults.
struct Victim<P: Simplex, R> {
    /// The victim's place in the plans: 0 for the plan's victim, 1 for the
    /// second one.
    order: usize,
    mv: ManagedValidator<P, R>,
    controller: Arc<StorageFaultController>,
    plan: StorageIoPlan,
    /// Whether the victim was stopped at least once.
    stopped: bool,
    /// Whether the victim stays down for the rest of the run.
    down: bool,
}

/// The storage faults of one armed run (see the module documentation).
pub(crate) struct StorageFaults<'a, P: Simplex, R> {
    plans: Vec<(usize, StorageIoPlan)>,
    controllers: Vec<Arc<StorageFaultController>>,
    victims: Vec<Victim<P, R>>,
    builder: Builder<'a, P, R>,
    oracle: Oracle<PublicKeyOf<P>, deterministic::Context>,
    recording: fn(&R) -> &AuditedRecorder<P>,
    _scope: storage_io::Scope,
}

impl<'a, P, R> StorageFaults<'a, P, R>
where
    P: Simplex,
    R: Clone,
{
    /// The storage faults of the armed run of `input` on `participants`, and the
    /// scope that keeps the victims' controllers in force while they live.
    /// `builder` builds each incarnation of a victim; `recording` gives the
    /// recording reporter of a victim's reporter.
    pub(crate) fn arm(
        input: &FuzzInput,
        participants: &[PublicKeyOf<P>],
        oracle: &Oracle<PublicKeyOf<P>, deterministic::Context>,
        builder: Builder<'a, P, R>,
        recording: fn(&R) -> &AuditedRecorder<P>,
    ) -> Self {
        let plans = victims(input);
        let second_tape: Vec<u8> = input
            .runtime_tape()
            .iter()
            .map(|byte| byte ^ STORAGE_IO_SECOND_TAG)
            .collect();
        let controllers: Vec<_> = plans
            .iter()
            .enumerate()
            .map(|(order, (idx, _))| {
                let tape = if order == 0 {
                    input.runtime_tape()
                } else {
                    &second_tape
                };
                Arc::new(StorageFaultController::new(
                    participants[*idx].to_string(),
                    tape,
                ))
            })
            .collect();
        let scope = storage_io::scope_many(controllers.clone());
        Self {
            plans,
            controllers,
            victims: Vec::new(),
            builder,
            oracle: oracle.clone(),
            recording,
            _scope: scope,
        }
    }

    /// Whether validator `idx` is a victim.
    pub(crate) fn is_victim(&self, idx: usize) -> bool {
        self.plans.iter().any(|(victim, _)| *victim == idx)
    }

    /// Builds the first incarnation of victim `idx` on `channels` with
    /// `scheme`, and returns its reporter.
    ///
    /// # Panics
    ///
    /// Panics if `idx` is not a victim or already has one.
    pub(crate) fn spawn(
        &mut self,
        context: &deterministic::Context,
        idx: usize,
        channels: NetworkChannels<PublicKeyOf<P>>,
        scheme: P::Scheme,
    ) -> R {
        let order = self
            .plans
            .iter()
            .position(|(victim, _)| *victim == idx)
            .expect("storage faults: only a victim is spawned here");
        assert!(
            self.victims.iter().all(|victim| victim.mv.idx() != idx),
            "storage faults: victim {idx} spawned twice"
        );
        let mv = (self.builder)(
            context,
            Rebuild {
                idx,
                channels,
                reporter: None,
                scheme,
            },
        );
        let reporter = mv.reporter();
        self.victims.push(Victim {
            order,
            mv,
            controller: self.controllers[order].clone(),
            plan: self.plans[order].1,
            stopped: false,
            down: false,
        });
        reporter
    }

    /// Runs every victim's faults in the fault phase that starts at `onset`
    /// and lasts `duration`, concurrently, and returns once each one ended:
    /// no controller is armed then, and every victim that is not down runs.
    pub(crate) async fn run(
        &mut self,
        context: &deterministic::Context,
        onset: SystemTime,
        duration: Duration,
    ) {
        let Self {
            #[cfg(test)]
            controllers,
            victims,
            builder,
            oracle,
            recording,
            ..
        } = self;
        let shared = Shared {
            context,
            #[cfg(test)]
            controllers: controllers.as_slice(),
            builder: &*builder,
            oracle: &*oracle,
            recording: *recording,
            gst: onset + duration,
        };
        let shared = &shared;
        // Each victim's future is boxed: unboxed, its nested state machines
        // overflow the layout query depth of the crates that instantiate the
        // runners (the fuzz targets and examples).
        futures::future::join_all(victims.iter_mut().map(|victim| {
            let trigger = onset + duration * u32::from(victim.plan.trigger_step) / TRIGGER_PARTS;
            Box::pin(shared.act(victim, trigger))
        }))
        .await;
        check_stray_panic();
    }

    /// The victims down for the rest of the run.
    pub(crate) fn down(&self) -> Vec<usize> {
        self.victims
            .iter()
            .filter(|victim| victim.down)
            .map(|victim| victim.mv.idx())
            .collect()
    }

    /// The victims stopped at least once, whose engines did not run for the
    /// whole run.
    pub(crate) fn stopped(&self) -> Vec<usize> {
        self.victims
            .iter()
            .filter(|victim| victim.stopped)
            .map(|victim| victim.mv.idx())
            .collect()
    }

    /// The end-of-run checks of the victims: no panic the hook did not let
    /// unwind, and every engine of a victim that is not down still runs.
    pub(crate) fn finish(&mut self) {
        check_stray_panic();
        crate::check_managed_engines(
            self.victims
                .iter_mut()
                .filter(|victim| !victim.down)
                .map(|victim| &mut victim.mv),
        );
    }
}

/// What every victim's faults share in one fault phase.
struct Shared<'s, 'a, P: Simplex, R> {
    context: &'s deterministic::Context,
    #[cfg(test)]
    controllers: &'s [Arc<StorageFaultController>],
    builder: &'s Builder<'a, P, R>,
    oracle: &'s Oracle<PublicKeyOf<P>, deterministic::Context>,
    recording: fn(&R) -> &AuditedRecorder<P>,
    gst: SystemTime,
}

impl<P, R> Shared<'_, '_, P, R>
where
    P: Simplex,
    R: Clone,
{
    /// Runs the faults of `victim` from `trigger`.
    async fn act(&self, victim: &mut Victim<P, R>, trigger: SystemTime) {
        self.context.sleep_until(trigger).await;
        match victim.plan.mode {
            StorageIoMode::Off => {}
            StorageIoMode::IoError => self.live_failure(victim).await,
            StorageIoMode::IoErrorOnRestart => self.faulty_restart(victim).await,
            StorageIoMode::Bitflip => self.flip(victim).await,
        }
    }

    /// The I/O error plan of `victim`: armed once until GST; a failure it
    /// injects must stop the engine within [`STOP_WINDOW`] after the failure is
    /// first seen, and the engine then restarts.
    async fn live_failure(&self, victim: &mut Victim<P, R>) {
        let order = victim.order;
        let controller = victim.controller.clone();
        controller.arm_once(victim.plan.ops, victim.plan.rate);
        #[cfg(test)]
        if order == 0 && seams::take(seams::Plant::SwallowFirstVictimLiveFailure) {
            controller.set_swallow(true);
        }
        #[cfg(test)]
        if order == 0 && seams::take(seams::Plant::LateFirstVictimLiveStop) {
            self.plant_late_stop(&controller, victim.plan);
        }
        note(format!(
            "storage_io arm victim={order} node={} {}",
            victim.mv.idx(),
            victim.plan
        ));
        // The window starts when a poll first sees an injected failure, so it
        // ends at most one poll late; a failure seen at GST or later still
        // gets a whole window.
        let mut deadline = None;
        while !victim.mv.engine_returned() {
            let now = self.context.current();
            if deadline.is_none() && controller.injected() > 0 {
                deadline = Some(now + STOP_WINDOW);
            }
            if deadline.map_or(now >= self.gst, |deadline| now >= deadline) {
                break;
            }
            self.context.sleep(STOP_POLL).await;
        }
        controller.disarm();
        let injected = controller.injected();
        if injected > 0 && !victim.mv.engine_returned() {
            let deadline = deadline.unwrap_or_else(|| self.context.current() + STOP_WINDOW);
            while !victim.mv.engine_returned() && self.context.current() < deadline {
                self.context.sleep(STOP_POLL).await;
            }
            check_stray_panic();
            assert!(
                victim.mv.engine_returned(),
                "{LIVE_FAILURE_SWALLOWED}: validator {} kept running {STOP_WINDOW:?} after \
                 {injected} injected failures of {}",
                victim.mv.idx(),
                controller.failed_ops(),
            );
        }
        controller.set_swallow(false);
        #[cfg(test)]
        if order == 0 && injected > 0 {
            self.plant_stray_on_second().await;
        }
        if !judge_return(victim) {
            return;
        }
        self.stop(victim).await;
        controller.begin_incarnation();
        self.restart(victim).await;
    }

    /// The restart plan of `victim`: three incarnations, from the stop that
    /// reads the ground truth to the restart without faults.
    async fn faulty_restart(&self, victim: &mut Victim<P, R>) {
        let order = victim.order;
        let controller = victim.controller.clone();
        let idx = victim.mv.idx();
        self.stop(victim).await;
        judge_return(victim);
        let context = self.victim_context(victim);
        let truth = read_raw_journal(&context, victim.mv.partition(), 0)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "storage_io: the voter journal of validator {idx} does not replay after its \
                     stop: {error:?}"
                )
            });
        controller.begin_incarnation();
        controller.arm_once(RESTART_OPS, victim.plan.rate);
        #[cfg(test)]
        if order == 1 && seams::take(seams::Plant::SwallowSecondVictimRestartRead) {
            controller.set_swallow(true);
        }
        self.restart(victim).await;
        let deadline = self.context.current() + STOP_WINDOW;
        while !victim.mv.engine_returned() && self.context.current() < deadline {
            self.context.sleep(STOP_POLL).await;
        }
        controller.disarm();
        controller.set_swallow(false);
        self.context.sleep(STOP_POLL).await;
        check_stray_panic();
        let returned = victim.mv.engine_returned();
        let injected = controller.injected();
        note(format!(
            "storage_io restart victim={order} node={idx} ops={} injected={injected} \
             returned={returned}",
            controller.failed_ops(),
        ));
        assert!(
            injected == 0 || returned,
            "{RESTART_FAILURE_SWALLOWED}: validator {idx} kept running {STOP_WINDOW:?} after \
             {injected} injected failures of its opens, reads and scans",
        );
        judge_return(victim);
        self.stop(victim).await;
        controller.begin_incarnation();
        let after = read_raw_journal(&context, victim.mv.partition(), 1).await;
        let after = match after {
            Ok(after) => after,
            Err(error) => {
                note(format!("storage_io readback node={idx} failed: {error:?}"));
                victim.mv.mark_crashed();
                victim.down = true;
                return;
            }
        };
        let readback = judge_journal_readback(&truth, &after).unwrap_or_else(|divergence| {
            panic!("{READBACK_DIVERGED}: validator {idx}: {divergence}")
        });
        note(format!("storage_io readback node={idx} {readback}"));
        self.restart(victim).await;
    }

    /// The bit flip plan of `victim`: stops it and flips a bit of one of its
    /// closed journal blobs, after which it stays down; restarts it when no
    /// blob could be flipped.
    async fn flip(&self, victim: &mut Victim<P, R>) {
        let controller = victim.controller.clone();
        let idx = victim.mv.idx();
        self.stop(victim).await;
        judge_return(victim);
        controller.begin_incarnation();
        let before = self.read_journal(victim, 0).await.unwrap_or_else(|error| {
            panic!(
                "storage_io: the voter journal of validator {idx} does not replay before the \
                 flip: {error}"
            )
        });
        let Some(flip) = flip_closed_blob(
            self.context,
            victim.mv.partition(),
            &controller,
            victim.plan.bit,
        )
        .await
        else {
            note(format!("storage_io flip node={idx} none"));
            self.restart(victim).await;
            return;
        };
        let section = flip
            .journal_section()
            .expect("a voter journal blob is named by its section");
        let replay = judge_journal_replay(
            &before,
            section,
            self.read_journal(victim, 1).await,
            JournalFlipPolicy::AllowFlippedPrefix,
        )
        .unwrap_or_else(|divergence| {
            panic!(
                "{FLIP_DIVERGED}: validator {idx}, blob {:02x?}, flipped offset {} mask {:#04x}: \
                 {divergence}",
                flip.name, flip.offset, flip.mask,
            )
        });
        note(format!(
            "storage_io flip node={idx} blob={:02x?} section={section} offset={} mask={:#04x} \
             replay={replay}",
            flip.name, flip.offset, flip.mask,
        ));
        victim.mv.mark_crashed();
        victim.down = true;
    }

    /// Aborts both handles of `victim` and awaits them.
    async fn stop(&self, victim: &mut Victim<P, R>) {
        victim.stopped = true;
        lifecycle::abort_tasks(&mut victim.mv).await;
    }

    /// Restarts the stopped `victim` on its durable storage: the restart's
    /// durability checks, fresh channels and a new incarnation that keeps its
    /// reporter.
    async fn restart(&self, victim: &mut Victim<P, R>) {
        let mv = &mut victim.mv;
        lifecycle::abort_tasks(mv).await;
        let reporter = mv.reporter();
        check_durable_restart(mv, (self.recording)(&reporter).inner(), self.context).await;
        let validator = mv.validator().clone();
        let mut oracle = self.oracle.clone();
        let mut fresh =
            utils::register(self.context, &mut oracle, std::slice::from_ref(&validator)).await;
        let channels = fresh
            .remove(&validator)
            .expect("storage faults: re-registration returned no channels");
        let rebuilt = (self.builder)(
            self.context,
            Rebuild {
                idx: mv.idx(),
                channels,
                reporter: Some(reporter.clone()),
                scheme: P::restart_scheme(mv.scheme(), NAMESPACE),
            },
        );
        mv.adopt(rebuilt);
        (self.recording)(&reporter).set_generation(mv.generation());
    }

    /// A context of the run for the journal reads of `victim`.
    fn victim_context(&self, victim: &Victim<P, R>) -> deterministic::Context {
        self.context
            .child("storage_io")
            .with_attribute("public_key", victim.mv.validator())
    }

    /// The records of the voter journal of the stopped `victim`, in read
    /// `read` of its flip, or the error that stopped the read.
    async fn read_journal(
        &self,
        victim: &Victim<P, R>,
        read: u64,
    ) -> Result<Vec<JournalRecord>, String> {
        try_journaled_votes::<P>(
            self.victim_context(victim),
            victim.mv.scheme(),
            victim.mv.partition(),
            read,
        )
        .await
        .map_err(|error| format!("{error:?}"))
    }

    /// Makes the victim of `controller` stop late, for
    /// [`seams::Plant::LateFirstVictimLiveStop`]: it swallows the first failure
    /// the plan injects, and a failure it does not swallow is armed again
    /// half a window after the stop window of the first, before GST.
    #[cfg(test)]
    fn plant_late_stop(&self, controller: &Arc<StorageFaultController>, plan: StorageIoPlan) {
        controller.swallow_next();
        let controller = controller.clone();
        let gst = self.gst;
        self.context
            .child("late_stop")
            .spawn(move |context| async move {
                while controller.injected() == 0 && context.current() < gst {
                    context.sleep(STOP_POLL).await;
                }
                context.sleep(STOP_WINDOW + STOP_WINDOW / 2).await;
                if context.current() < gst {
                    controller.arm_once(plan.ops, plan.rate);
                }
            });
    }

    /// Spawns a task of the second victim that panics on an unrelated
    /// assertion when [`seams::Plant::StrayOnSecondVictim`] is planted.
    #[cfg(test)]
    async fn plant_stray_on_second(&self) {
        let Some(second) = self.controllers.get(1) else {
            return;
        };
        if !seams::take(seams::Plant::StrayOnSecondVictim) {
            return;
        }
        let task = storage_io::StorageFaultContext::new(
            self.context.child("unrelated"),
            Some(second.clone()),
        );
        let planted = task.spawn(|_| async move {
            panic!("{UNRELATED_ASSERTION}");
        });
        assert!(
            planted.await.is_err(),
            "the runtime catches the planted panic"
        );
    }
}

/// Judges a return of `victim`'s engine, if it returned, and reports whether
/// it did. A panic the hook did not accept fails the run first, so a return it
/// caused is reported as that panic. Only a return after a panic the hook
/// accepted in the victim's current incarnation is excused; any other return
/// fails the run.
fn judge_return<P: Simplex, R: Clone>(victim: &mut Victim<P, R>) -> bool {
    if !victim.mv.engine_returned() {
        return false;
    }
    check_stray_panic();
    let idx = victim.mv.idx();
    let accepted = victim.controller.accepted_panics();
    if accepted == 0 {
        invariants::check_engines_running(&[idx]);
    }
    note(format!(
        "storage_io stop node={idx} ops={} injected={} accepted={accepted}",
        victim.controller.failed_ops(),
        victim.controller.injected(),
    ));
    victim.controller.disarm();
    victim.mv.excuse_engine_return();
    true
}

/// Fails the run on a panic the hook did not let unwind
/// ([`storage_io::take_stray_panic`]).
fn check_stray_panic() {
    if let Some(stray) = storage_io::take_stray_panic() {
        panic!("{STRAY_PANIC}: {stray}");
    }
}

/// Writes `line` to standard error when the fuzz log is on; tests also read
/// it (`seams::take_notes`).
fn note(line: String) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("standard storage: {line}");
    }
    #[cfg(test)]
    seams::NOTES.with_borrow_mut(|notes| notes.push(line));
}

/// Test-only faults planted in the storage faults of a run. Nothing on a
/// normal run or in a fuzz binary reads them.
#[cfg(test)]
pub(crate) mod seams {
    use std::cell::{Cell, RefCell};

    /// One planted fault, spent by the first place that applies it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Plant {
        /// The I/O error plan of the run's first victim swallows the failures
        /// it injects: they are counted and the operations go on.
        SwallowFirstVictimLiveFailure,
        /// The faulty restart of the run's second victim swallows the
        /// failures it injects into its opens, reads and scans.
        SwallowSecondVictimRestartRead,
        /// Once the I/O error plan of the run's first victim injected a
        /// failure, a task of the second victim panics on an unrelated
        /// assertion.
        StrayOnSecondVictim,
        /// The run's first victim stops on a failure of its I/O error plan
        /// later than [`super::STOP_WINDOW`] after the plan's first failure,
        /// still before GST.
        LateFirstVictimLiveStop,
        /// A task outside every victim panics on an unrelated assertion
        /// after the storage faults' first end-of-run checks, before the
        /// run's last checks.
        StrayAtEnd,
    }

    thread_local! {
        static PLANT: Cell<Option<Plant>> = const { Cell::new(None) };
        /// The notes of the storage faults run on this thread.
        pub(super) static NOTES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// The notes of the storage faults run on this thread since the last call.
    pub(crate) fn take_notes() -> Vec<String> {
        NOTES.take()
    }

    /// Guard of [`plant`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(crate) struct Planted(Option<Plant>);

    impl Drop for Planted {
        fn drop(&mut self) {
            PLANT.set(self.0);
        }
    }

    /// Plants `plant` in the runs on this thread until the guard drops.
    pub(crate) fn plant(plant: Plant) -> Planted {
        Planted(PLANT.replace(Some(plant)))
    }

    /// Whether `plant` is planted; it is then spent.
    pub(crate) fn take(plant: Plant) -> bool {
        let planted = PLANT.get() == Some(plant);
        if planted {
            PLANT.set(None);
        }
        planted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        N7AuditInput, run_audited_standard_once_with, run_standard_once,
        tests::{FAULT_DURATION, LEAD_IN, SEED, test_input},
    };
    use commonware_consensus::types::TermLength;
    use commonware_consensus_fuzz_core::{
        Configuration, N4F0C4, N4F1C3, N7F1C6, N7F2C5, SimplexCertificateMock,
        SimplexCertificateMockAttributable,
        fault_budget::FaultBudget,
        reach::{
            self,
            labels::{fault, oracle},
        },
        storage_io::Ops,
    };
    use std::{
        collections::BTreeMap,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    /// The containers each test run requires.
    const CONTAINERS: u64 = 4;

    /// A plan of `mode` on the correct validator `victim_select` selects,
    /// failing `ops` at `rate` percent from `trigger_step`, flipping `bit`.
    const fn plan(
        mode: StorageIoMode,
        ops: Ops,
        rate: u8,
        victim_select: u8,
        trigger_step: u8,
    ) -> StorageIoPlan {
        StorageIoPlan {
            mode,
            ops,
            rate,
            victim_select,
            trigger_step,
            bit: 1,
        }
    }

    /// An I/O error plan whose first write fails.
    const LIVE: StorageIoPlan = plan(StorageIoMode::IoError, Ops::WRITE, 100, 0, 2);

    /// [`LIVE`] on the last correct validator of a committee of seven with two
    /// Byzantine validators, so a second victim has a lower index.
    const LIVE_LAST: StorageIoPlan = plan(StorageIoMode::IoError, Ops::WRITE, 100, 4, 2);

    /// A restart plan whose first open, read or scan fails.
    const RESTART: StorageIoPlan = plan(StorageIoMode::IoErrorOnRestart, RESTART_OPS, 100, 1, 3);

    /// A bit flip plan that acts late in the fault phase.
    const FLIP: StorageIoPlan = plan(StorageIoMode::Bitflip, Ops::NONE, 0, 2, 7);

    /// Fixes the lead-in and the fault phase of the runs on this thread, so
    /// the victims' journals hold closed pages when their plans act.
    struct Timing;

    impl Timing {
        fn set() -> Self {
            LEAD_IN.set(Some(3));
            FAULT_DURATION.set(Some(Duration::from_secs(8)));
            Self
        }
    }

    impl Drop for Timing {
        fn drop(&mut self) {
            LEAD_IN.set(None);
            FAULT_DURATION.set(None);
        }
    }

    /// The labels and storage notes of a run.
    struct Observed {
        labels: BTreeMap<&'static str, u64>,
        notes: Vec<String>,
        /// Whether a restarted voter wrote an action to its audit history
        /// (audited runs only).
        traced_after_restart: bool,
    }

    /// The labels and the storage notes of `run`, which returns whether a
    /// restarted voter wrote an action to its audit history.
    fn observe(run: impl FnOnce() -> bool) -> Observed {
        let _timing = Timing::set();
        let _log = reach::RunLog::start();
        seams::take_notes();
        let traced_after_restart = run();
        Observed {
            labels: reach::snapshot(),
            notes: seams::take_notes(),
            traced_after_restart,
        }
    }

    /// A Standard input of `N4F1C3` with `plan`.
    fn standard(plan: StorageIoPlan) -> FuzzInput {
        FuzzInput {
            configuration: N4F1C3,
            storage_io: plan,
            ..test_input(SEED, CONTAINERS, TermLength::ONE)
        }
    }

    /// The labels and notes of a Standard run of `input`.
    fn run_standard(input: FuzzInput) -> Observed {
        observe(|| {
            run_standard_once::<SimplexCertificateMock>(input, false, false, false, None, None);
            false
        })
    }

    /// The labels and notes of an audited run of `input`.
    fn run_audited(input: FuzzInput) -> Observed {
        observe(|| {
            run_audited_standard_once_with::<SimplexCertificateMockAttributable>(input, None, None)
                .traced_after_restart
        })
    }

    /// An audited input of `N7F2C5` with `first` and the first runtime tape
    /// whose second victim and plan `second` accepts, or none when `second`
    /// is `None`.
    fn audited(
        first: StorageIoPlan,
        second: Option<fn(usize, StorageIoPlan) -> bool>,
    ) -> (FuzzInput, Option<(usize, StorageIoPlan)>) {
        let mut input = N7AuditInput::decode(&[]).into_fuzz_input();
        input.configuration = N7F2C5;
        input.required_containers = CONTAINERS;
        input.storage_io = first;
        let (tape, drawn) = (0..=u16::MAX)
            .map(|seed| seed.to_be_bytes().repeat(8))
            .map(|tape| {
                let drawn = first.draw_second(7, 2, &tape);
                (tape, drawn)
            })
            .find(|(_, drawn)| match (second, drawn) {
                (Some(accepts), Some((victim, plan))) => accepts(*victim, *plan),
                (None, None) => true,
                _ => false,
            })
            .expect("a tape draws the second plan");
        input.raw_bytes = tape;
        (input, drawn)
    }

    /// Whether `notes` hold one that starts with `prefix`.
    fn noted(notes: &[String], prefix: &str) -> bool {
        notes.iter().any(|note| note.starts_with(prefix))
    }

    /// The note prefix of the act of `plan` on validator `victim`.
    fn acted(victim: usize, plan: StorageIoPlan) -> String {
        match plan.mode {
            StorageIoMode::IoError => format!("storage_io stop node={victim} "),
            StorageIoMode::IoErrorOnRestart => format!("storage_io readback node={victim} held="),
            StorageIoMode::Bitflip => format!("storage_io flip node={victim} blob="),
            StorageIoMode::Off => unreachable!("an armed plan acts"),
        }
    }

    /// A one-fault Standard run and a two-fault seven-node audited run each
    /// execute every mode on one victim beside their Disrupters: the stop
    /// after a live failure and the faulty restart leave every correct
    /// validator up at GST and progress checked, and the audited voter's
    /// trace continues after its restart; a flip leaves its victim down, so
    /// with the Byzantine validators more than a third of the committee is
    /// faulty and the run checks safety only, after the flipped journal's
    /// replay passed.
    #[test]
    fn each_storage_mode_runs_beside_the_disrupters_on_both_runners() {
        let runs = |plan| {
            let (single, drawn) = audited(plan, None);
            assert!(drawn.is_none());
            [
                (plan.victim(4, 1), run_standard(standard(plan)), false),
                (plan.victim(7, 2), run_audited(single), true),
            ]
        };
        for plan in [LIVE, RESTART] {
            for (victim, run, audit) in runs(plan) {
                assert!(
                    noted(&run.notes, &acted(victim, plan)),
                    "{plan}: {:?}",
                    run.notes
                );
                assert!(run.labels.contains_key(fault::STORAGE_IO_ACTIVE), "{plan}");
                assert!(
                    run.labels.contains_key(oracle::LIVENESS_CHECKED),
                    "{plan}: {:?}",
                    run.labels
                );
                assert!(!audit || run.traced_after_restart, "{plan}");
            }
        }
        for (victim, run, _) in runs(FLIP) {
            assert!(noted(&run.notes, &acted(victim, FLIP)), "{:?}", run.notes);
            assert!(run.labels.contains_key(fault::STORAGE_IO_BITFLIP));
            assert!(
                run.labels.contains_key(oracle::LIVENESS_SAFETY_ONLY),
                "{:?}",
                run.labels
            );
            assert!(
                !run.labels.contains_key(oracle::LIVENESS_CHECKED),
                "{:?}",
                run.labels
            );
        }
    }

    /// A seven-node audited run with two Byzantine validators executes two
    /// victims with plans and triggers of their own: each acts, both are up
    /// again at GST, and the run checks progress.
    #[test]
    fn two_victims_beside_two_disrupters_keep_progress_checked() {
        fn live(_: usize, plan: StorageIoPlan) -> bool {
            plan.mode == StorageIoMode::IoError
                && plan.rate >= 50
                && [Ops::WRITE, Ops::SYNC, Ops::ALL].contains(&plan.ops)
        }
        fn restart(_: usize, plan: StorageIoPlan) -> bool {
            plan.mode == StorageIoMode::IoErrorOnRestart && plan.rate == 100
        }
        for (first, second) in [
            (LIVE, restart as fn(usize, StorageIoPlan) -> bool),
            (LIVE, live),
            (RESTART, restart),
        ] {
            let (input, drawn) = audited(first, Some(second));
            let (victim, plan) = drawn.expect("a second victim");
            let run = run_audited(input);
            assert!(
                noted(&run.notes, &acted(first.victim(7, 2), first)),
                "{:?}",
                run.notes
            );
            assert!(
                noted(&run.notes, &acted(victim, plan)),
                "{plan}: {:?}",
                run.notes
            );
            assert!(run.labels.contains_key(fault::STORAGE_IO_ACTIVE));
            assert!(run.labels.contains_key(fault::STORAGE_IO_TWO_VICTIMS));
            assert!(
                run.labels.contains_key(oracle::LIVENESS_CHECKED),
                "{:?}",
                run.labels
            );
            assert!(run.traced_after_restart);
        }
    }

    /// A bit flip on a committee of seven with one Byzantine validator leaves
    /// one victim down for good, within the committee's fault bound, so the
    /// run still checks progress.
    #[test]
    fn a_flip_within_the_fault_bound_keeps_progress_checked() {
        let run = run_audited(audited_one_fault(FLIP));
        assert!(run.labels.contains_key(fault::STORAGE_IO_BITFLIP));
        assert!(
            run.labels.contains_key(oracle::LIVENESS_CHECKED),
            "{:?}",
            run.labels
        );
    }

    /// A run executes its plan only when the plan is on, the run is not a
    /// trusted continuation, its configuration is valid and it has a
    /// Byzantine validator; admission turns off the plan of every other run.
    #[test]
    fn only_an_untrusted_valid_byzantine_run_executes_its_plan() {
        let with = |configuration| FuzzInput {
            configuration,
            ..standard(LIVE)
        };
        for (mut input, trusted) in [
            (standard(StorageIoPlan::OFF), false),
            (standard(LIVE), true),
            (with(N4F0C4), false),
            (with(Configuration::new(4, 2, 2)), false),
        ] {
            assert!(!admit(&mut input, trusted));
            assert_eq!(input.storage_io, StorageIoPlan::OFF);
        }
        let mut input = standard(LIVE);
        assert!(admit(&mut input, false));
        assert_eq!(input.storage_io, LIVE);
    }

    /// Victims down for good keep progress checked only within the fault
    /// bound and when the armed budget grants each as a persistent crash;
    /// otherwise the budget enters safety only without a refusal for a crash
    /// past the bound.
    #[test]
    fn victims_down_for_good_keep_progress_within_the_bound_and_the_budget() {
        assert!(keeps_progress(4, 1, &[]));
        assert!(!keeps_progress(4, 1, &[2]));
        assert!(keeps_progress(7, 1, &[3]));
        assert!(!keeps_progress(7, 2, &[3]));

        let budget = |n, f| {
            let mut budget = FaultBudget::new(n, f);
            assert_eq!(
                budget.request(0, Fault::Byzantine, Lifetime::Persistent),
                Decision::Granted
            );
            fault_budget::arm(budget)
        };
        let ledger = || {
            let budget = fault_budget::peek().expect("a budget is armed");
            (budget.granted(), budget.refused(), budget.phase())
        };
        {
            let _armed = budget(7, 2);
            assert!(keeps_progress(7, 1, &[3]));
            assert_eq!(ledger(), (2, 0, Phase::PreGst));
        }
        {
            let _armed = budget(4, 1);
            assert!(!keeps_progress(4, 1, &[2]));
            assert_eq!(ledger(), (1, 0, Phase::SafetyOnly));
        }
        {
            let _armed = budget(7, 1);
            assert!(!keeps_progress(7, 1, &[3]));
            assert_eq!(ledger(), (1, 1, Phase::SafetyOnly));
        }
    }

    /// An audited input of `N7F1C6` with `plan`, which has no second victim.
    fn audited_one_fault(plan: StorageIoPlan) -> FuzzInput {
        let (mut input, _) = audited(plan, None);
        input.configuration = N7F1C6;
        assert!(victims(&input).len() == 1);
        input
    }

    /// The message of the panic of `run`.
    fn panic_of(run: impl FnOnce()) -> String {
        let payload = catch_unwind(AssertUnwindSafe(run)).expect_err("the run fails");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|message| message.to_string())
            })
            .expect("a message")
    }

    /// The control of the faulty-restart check of the second victim: when
    /// only its faulty restart swallows the failures it injects, a two-victim
    /// run fails and names it, whether its index is above or below the first
    /// victim's, and the runs with one victim, which that plant never reaches,
    /// pass.
    #[test]
    fn a_second_victim_that_swallows_its_restart_failure_fails_the_run() {
        fn restart(plan: StorageIoPlan) -> bool {
            plan.mode == StorageIoMode::IoErrorOnRestart && plan.rate == 100
        }
        fn above(victim: usize, plan: StorageIoPlan) -> bool {
            restart(plan) && victim > RESTART.victim(7, 2)
        }
        fn below(victim: usize, plan: StorageIoPlan) -> bool {
            restart(plan) && victim < RESTART.victim(7, 2)
        }
        for second in [above, below] {
            let _planted = seams::plant(seams::Plant::SwallowSecondVictimRestartRead);
            let (input, drawn) = audited(RESTART, Some(second));
            let (victim, _) = drawn.expect("a second victim");
            let message = panic_of(|| {
                let _ = run_audited(input);
            });
            assert!(
                message.starts_with(RESTART_FAILURE_SWALLOWED)
                    && message.contains(&format!("validator {victim} ")),
                "{message}"
            );
        }

        let _planted = seams::plant(seams::Plant::SwallowSecondVictimRestartRead);
        let (single, drawn) = audited(RESTART, None);
        assert!(drawn.is_none());
        let run = run_audited(single);
        assert!(
            noted(&run.notes, &acted(RESTART.victim(7, 2), RESTART)),
            "{:?}",
            run.notes
        );
        let run = run_standard(standard(RESTART));
        assert!(
            noted(&run.notes, &acted(RESTART.victim(4, 1), RESTART)),
            "{:?}",
            run.notes
        );
    }

    /// A second victim below the last correct validator, with a plan other
    /// than an I/O error plan.
    fn below_last(victim: usize, plan: StorageIoPlan) -> bool {
        plan.mode != StorageIoMode::IoError && victim < LIVE_LAST.victim(7, 2)
    }

    /// The inputs of the live-failure controls: a Standard and an audited
    /// input with one victim, and an audited one whose second victim has the
    /// lower index.
    fn live_inputs() -> [(FuzzInput, bool); 3] {
        let (below, drawn) = audited(LIVE_LAST, Some(below_last));
        assert!(drawn.is_some());
        [
            (standard(LIVE), false),
            (audited(LIVE, None).0, true),
            (below, true),
        ]
    }

    /// The control of the live-failure check: when the first victim swallows
    /// the failure its I/O error plan injects, a Standard and an audited run
    /// each fail, also beside a second victim with a lower index.
    #[test]
    fn a_first_victim_that_swallows_its_live_failure_fails_the_run() {
        for (input, audit) in live_inputs() {
            let _planted = seams::plant(seams::Plant::SwallowFirstVictimLiveFailure);
            let message = panic_of(|| {
                let _ = if audit {
                    run_audited(input)
                } else {
                    run_standard(input)
                };
            });
            assert!(message.starts_with(LIVE_FAILURE_SWALLOWED), "{message}");
        }
    }

    /// The control of the live-failure window: a first victim that stops on
    /// a failure of its I/O error plan, but later than the window after the
    /// plan's first failure, fails the run, though it stops before GST.
    #[test]
    fn a_first_victim_that_stops_late_on_its_live_failure_fails_the_run() {
        for (input, audit) in live_inputs() {
            let _planted = seams::plant(seams::Plant::LateFirstVictimLiveStop);
            let message = panic_of(|| {
                let _ = if audit {
                    run_audited(input)
                } else {
                    run_standard(input)
                };
            });
            assert!(message.starts_with(LIVE_FAILURE_SWALLOWED), "{message}");
        }
    }

    /// The control of the last storage check: a panic of a task outside
    /// every victim after the storage faults' first end-of-run checks fails
    /// the run.
    #[test]
    fn a_stray_panic_after_the_first_end_of_run_checks_fails_the_run() {
        for (input, audit) in live_inputs() {
            let _planted = seams::plant(seams::Plant::StrayAtEnd);
            let message = panic_of(|| {
                let _ = if audit {
                    run_audited(input)
                } else {
                    run_standard(input)
                };
            });
            assert!(
                message.starts_with(STRAY_PANIC) && message.contains(UNRELATED_ASSERTION),
                "{message}"
            );
        }
    }

    /// The control of the panic hook's isolation: a panic of the second
    /// victim while the first one's injected failure is still to be judged is
    /// not excused by it and fails the run, whether the second victim's index
    /// is above or below the first victim's.
    #[test]
    fn a_stray_panic_of_the_second_victim_fails_the_run() {
        fn any(_: usize, _: StorageIoPlan) -> bool {
            true
        }
        for (first, second) in [
            (LIVE, any as fn(usize, StorageIoPlan) -> bool),
            (LIVE_LAST, below_last),
        ] {
            let _planted = seams::plant(seams::Plant::StrayOnSecondVictim);
            let (input, drawn) = audited(first, Some(second));
            assert!(drawn.is_some());
            let message = panic_of(|| {
                let _ = run_audited(input);
            });
            assert!(
                message.starts_with(STRAY_PANIC) && message.contains(UNRELATED_ASSERTION),
                "{message}"
            );
        }
    }
}
