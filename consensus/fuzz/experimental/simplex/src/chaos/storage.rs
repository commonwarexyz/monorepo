//! The storage faults of a chaos episode ([`StorageIoPlan`]), on the voter
//! journal of one victim validator.
//!
//! The episode routes Kill, Start and Reload through [`StorageFaults`], which
//! hands them to the episode's [`Crashes`] backend and adds the plan's faults:
//!
//! - An I/O error plan arms the controller once from its trigger step on
//!   ([`StorageFaultController::arm_once`]): the first failure drawn is the
//!   only one, so a victim that swallows or retries it meets no other that
//!   would stop it. That failure must stop the running victim's engine: at each
//!   step boundary the episode waits up to [`STOP_WINDOW`] for the engine to
//!   return, and fails if it does not. Once it returns, the episode treats it
//!   as a crash: the plan is spent and disarmed, the victim's tasks are
//!   aborted and, unless the schedule has it killed, it restarts on its
//!   durable storage with the restart's durability checks.
//! - A restart plan turns the victim's first restart from its trigger step on
//!   into three incarnations. The episode reads the crashed victim's voter
//!   journal as the ground truth, then restarts it faulty: the first open,
//!   read or scan its draw at the plan's rate hits fails, and then the
//!   victim's engine must return within [`STOP_WINDOW`]. At the end of the
//!   window the episode crashes it through the backend, which may tear its
//!   unsynced writes, whether or not a failure was injected. A read of the
//!   journal after that crash that fails leaves the victim down for the rest
//!   of the episode, and the terminal liveness gate judges the other
//!   validators; one that returns records must keep the ground truth: only
//!   appended records and pruned oldest sections may differ
//!   ([`judge_journal_readback`], else [`READBACK_DIVERGED`]). The victim then
//!   restarts without faults, with the restart's durability checks and no
//!   panic excused.
//! - A bit flip plan flips one bit in a non-final page of one of the victim's
//!   closed journal blobs at its first crash from the trigger step on. A read
//!   of the journal must then fail or replay the records it held before the
//!   flip as its recovery may: in order, the flipped section a prefix of what
//!   it held, and every other section unchanged ([`judge_journal_replay`]
//!   under [`JournalFlipPolicy::AllowFlippedPrefix`]). The victim stays down
//!   for the rest of the episode, and the terminal liveness gate judges the
//!   other validators.
//!
//! The victim's crash at a Kill or Reload and its restart begin a new
//! incarnation of the controller
//! ([`StorageFaultController::begin_incarnation`]), so nothing one
//! incarnation received excuses a panic or a return of the next. A Reload the
//! flip or the restart plan takes is a Kill and, after the downtime, a Start.
//! An engine return is excused only for the victim, after the controller's
//! hook accepted, in that incarnation, a panic in the poll of a victim task
//! that received an injected failure. The episode judges a return at the victim's crashes
//! and, for every engine, at each step boundary: any other return, and any
//! panic the hook did not let unwind ([`storage_io::take_stray_panic`]), fails
//! the episode. Before the victim's crash the plan stops injecting, and a
//! failure already injected into its running engine must stop it within
//! [`STOP_WINDOW`] first; an I/O error plan is armed again for the restart.
//! The finishing phase
//! injects nothing. An off plan changes nothing in the episode. A plan never
//! makes an episode safety-only: its knobs, congestion, heterogeneous settings,
//! channel cut and fault profile alone decide whether the terminal liveness
//! gate runs.

#[cfg(test)]
use super::runner::seams;
use super::{
    log,
    runner::{CHAOS_RESTART_DOWNTIME, ChaosValidator, Crashes},
    schedule::Condition,
};
use crate::{invariants, mallory::lifecycle};
use commonware_consensus::simplex::mocks::relay;
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV, FuzzInput, JournalRecord, PublicKeyOf,
    simplex::Simplex,
    single_node_tear,
    storage_io::{
        self, JournalFlipPolicy, RESTART_OPS, StorageFaultController, StorageIoMode, StorageIoPlan,
        flip_closed_blob, judge_journal_readback, judge_journal_replay, read_raw_journal,
    },
    try_journaled_votes,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::simulated::Oracle;
use commonware_runtime::{Clock, Supervisor, deterministic};
#[cfg(test)]
use commonware_runtime::{Spawner as _, Storage as _};
use std::{sync::Arc, time::Duration};

/// How long the victim's engine may take to return after a failure was
/// injected into it.
pub(crate) const STOP_WINDOW: Duration = Duration::from_secs(1);

/// The interval at which the episode polls the victim's engine during
/// [`STOP_WINDOW`], and the wait after a faulty restart's window for a failure
/// injected at its end.
pub(crate) const STOP_POLL: Duration = Duration::from_millis(10);

/// The simulated time a plan's faults add to an episode at most: one stop
/// window and its last wait, one restart downtime, and the tear's wait for
/// unsynced writes at the crash of a faulty restart. A plan waits for one
/// stop at most: the first stop or faulty restart spends it.
pub(crate) const STORAGE_IO_EXTRA: Duration = Duration::from_millis(
    STOP_WINDOW.as_millis() as u64
        + 2 * STOP_POLL.as_millis() as u64
        + CHAOS_RESTART_DOWNTIME.as_millis() as u64
        + single_node_tear::UNSYNCED_WAIT.as_millis() as u64,
);

/// How long [`seams::Plant::SwallowBeforeCrash`] swallows the victim's
/// failures before its crash: the bound of the tear's wait for unsynced
/// writes.
#[cfg(test)]
const SWALLOW_BEFORE_CRASH: Duration = Duration::from_millis(250);

/// The prefix of the failure of an I/O error plan whose victim kept running
/// after an injected failure.
pub(crate) const LIVE_FAILURE_SWALLOWED: &str =
    "storage_io: an injected failure did not stop the victim";

/// The prefix of the failure of a faulty restart whose victim kept running.
pub(crate) const RESTART_FAILURE_SWALLOWED: &str =
    "storage_io: an injected restart failure did not stop the victim";

/// The prefix of the failure of a flipped journal whose replay is not one its
/// recovery may return.
pub(crate) const FLIP_DIVERGED: &str =
    "storage_io: a flipped closed blob replayed records its recovery may not return";

/// The prefix of the failure of a panic the controller's hook did not let
/// unwind.
pub(crate) const STRAY_PANIC: &str = "storage_io: a panic outside the victim's storage failure";

/// The prefix of the failure of a read-back of the victim's voter journal,
/// after the faulty incarnation of a restart plan crashed, that does not keep
/// the records the journal held before that incarnation.
pub(crate) const READBACK_DIVERGED: &str =
    "storage_io: a read-back after the faulty incarnation lost durable records";

/// The message of the assertion of
/// [`seams::Plant::UnrelatedInFaultyWindow`].
#[cfg(test)]
pub(crate) const UNRELATED_ASSERTION: &str = "a planted assertion unrelated to storage";

/// The storage faults of one episode (see the module documentation).
pub(super) struct StorageFaults {
    plan: StorageIoPlan,
    controller: Option<Arc<StorageFaultController>>,
    victim: usize,
    step: usize,
    finishing: bool,
    spent: bool,
    down: bool,
}

impl StorageFaults {
    /// The faults of an off plan, or of a backend that takes none: every call
    /// forwards.
    pub(super) const fn none() -> Self {
        Self {
            plan: StorageIoPlan::OFF,
            controller: None,
            victim: 0,
            step: 0,
            finishing: false,
            spent: true,
            down: false,
        }
    }

    /// The faults of `input`'s plan on a committee of `participants`, and the
    /// scope that puts its controller in force for the engines built while it
    /// lives. An off plan has neither.
    pub(super) fn arm<K: ToString>(
        input: &FuzzInput,
        participants: &[K],
    ) -> (Self, Option<storage_io::Scope>) {
        let plan = input.storage_io;
        if plan.is_mild() {
            return (Self::none(), None);
        }
        let victim = plan.victim(participants.len(), input.configuration.faults as usize);
        let controller = Arc::new(StorageFaultController::new(
            participants[victim].to_string(),
            input.runtime_tape(),
        ));
        let scope = storage_io::scope(controller.clone());
        let faults = Self {
            plan,
            controller: Some(controller),
            victim,
            step: 0,
            finishing: false,
            spent: false,
            down: false,
        };
        (faults, Some(scope))
    }

    /// The validator that stays down for the rest of the episode, if a flip
    /// or a failed read-back of a restart plan took it.
    pub(super) fn down_for_good(&self) -> Option<usize> {
        self.down.then_some(self.victim)
    }

    /// Starts episode step `step`: an I/O error plan arms the controller from
    /// its trigger step on, until it is spent.
    pub(super) fn begin_step(&mut self, step: usize) {
        self.step = step;
        let Some(controller) = &self.controller else {
            return;
        };
        if self.plan.mode == StorageIoMode::IoError
            && !self.spent
            && !controller.is_armed()
            && step >= usize::from(self.plan.trigger_step)
        {
            controller.arm_once(self.plan.ops, self.plan.rate);
            #[cfg(test)]
            if seams::take(|plant| plant == seams::Plant::SwallowLiveFailure).is_some()
                || seams::planted(seams::Plant::ReturnAfterSwallowedFailure)
                || seams::planted(seams::Plant::SwallowBeforeCrash)
            {
                controller.set_swallow(true);
            }
            #[cfg(test)]
            if seams::take(|plant| plant == seams::Plant::SwallowFirstFailure).is_some() {
                controller.swallow_next();
            }
            note(format!("storage_io arm node={} {}", self.victim, self.plan));
        }
    }

    /// Ends the plan before the finishing phase: nothing fails from now on.
    pub(super) fn finish(&mut self) {
        self.finishing = true;
        if let Some(controller) = &self.controller {
            controller.disarm();
        }
    }

    /// Whether the plan's one-time fault of `mode` is due at a lifecycle action
    /// on validator `idx`.
    fn due(&self, idx: usize, mode: StorageIoMode) -> bool {
        self.controller.is_some()
            && self.plan.mode == mode
            && idx == self.victim
            && !self.spent
            && !self.finishing
            && self.step >= usize::from(self.plan.trigger_step)
    }

    /// Whether validator `idx` stays down, so a lifecycle action on it does
    /// nothing.
    fn skips(&self, idx: usize, action: &str) -> bool {
        if self.down_for_good() != Some(idx) {
            return false;
        }
        note(format!(
            "storage_io skip {action} node={idx}: down for good"
        ));
        true
    }

    /// The victim's controller, when `idx` is the victim of a plan.
    fn victim_controller(&self, idx: usize) -> Option<Arc<StorageFaultController>> {
        self.controller.clone().filter(|_| idx == self.victim)
    }

    /// Requires a failure injected into the current incarnation of the
    /// running victim `mv` to stop its engine within [`STOP_WINDOW`]; nothing
    /// for another validator, an engine that returned, or no injected failure.
    async fn await_stop<P: Simplex>(
        &self,
        mv: &mut ChaosValidator<P>,
        controller: &StorageFaultController,
        context: &deterministic::Context,
    ) {
        let injected = controller.injected();
        if mv.idx() != self.victim || injected == 0 || mv.engine_returned() {
            return;
        }
        let deadline = context.current() + STOP_WINDOW;
        while !mv.engine_returned() && context.current() < deadline {
            context.sleep(STOP_POLL).await;
        }
        assert!(
            mv.engine_returned(),
            "{LIVE_FAILURE_SWALLOWED}: validator {} kept running {STOP_WINDOW:?} after \
             {injected} injected failures of {}",
            mv.idx(),
            controller.failed_ops(),
        );
    }

    /// Prepares the crash of validator `mv`. For the victim, the plan stops
    /// injecting, so the backend's wait before its abort draws nothing, and a
    /// failure already injected into its running engine must stop it first
    /// ([`Self::await_stop`]): a crash never clears a failure without a
    /// verdict. Returns whether the plan was armed, for
    /// [`Self::end_incarnation`] to arm it again.
    async fn before_crash<P: Simplex>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
    ) -> bool {
        let Some(controller) = self.victim_controller(mv.idx()) else {
            return false;
        };
        #[cfg(test)]
        let planted = seams::take(|plant| plant == seams::Plant::SwallowBeforeCrash).is_some();
        #[cfg(test)]
        if planted {
            context.sleep(SWALLOW_BEFORE_CRASH).await;
        }
        let armed = controller.is_armed();
        controller.disarm();
        self.await_stop(mv, &controller, context).await;
        #[cfg(test)]
        if planted {
            controller.set_swallow(false);
        }
        armed
    }

    /// Ends the incarnation of the crashed validator `mv` when it is the
    /// victim: judges a return its engine made before the crash, begins the
    /// controller's next incarnation and, when `rearm` and the plan is not
    /// spent, arms it again for the restart.
    fn end_incarnation<P: Simplex>(&mut self, mv: &mut ChaosValidator<P>, rearm: bool) {
        let Some(controller) = self.victim_controller(mv.idx()) else {
            return;
        };
        self.judge_return(mv, &controller);
        controller.begin_incarnation();
        if rearm && !self.spent {
            controller.arm_once(self.plan.ops, self.plan.rate);
        }
    }

    /// Judges a return of `mv`'s engine, if it returned, and reports whether
    /// it did. A panic the hook did not accept fails the episode first
    /// ([`Self::check_stray_panic`]), so a return it caused is reported as
    /// that panic. Only the victim's return after a panic the hook accepted
    /// in its current incarnation is excused; it spends and disarms the plan.
    /// Any other return fails the episode.
    fn judge_return<P: Simplex>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        controller: &StorageFaultController,
    ) -> bool {
        if !mv.engine_returned() {
            return false;
        }
        self.check_stray_panic();
        let idx = mv.idx();
        let accepted = controller.accepted_panics();
        if idx != self.victim || accepted == 0 {
            invariants::check_engines_running(&[idx]);
        }
        note(format!(
            "storage_io stop node={idx} ops={} injected={} accepted={accepted}",
            controller.failed_ops(),
            controller.injected(),
        ));
        self.spent = true;
        controller.disarm();
        mv.excuse_engine_return();
        true
    }

    /// [`Crashes::kill`] of validator `mv`, then the flip of a due bit flip
    /// plan.
    pub(super) async fn kill<P: Simplex, C: Crashes<P>>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        crashes: &mut C,
    ) {
        if self.skips(mv.idx(), "kill") {
            return;
        }
        let flip = self.due(mv.idx(), StorageIoMode::Bitflip);
        let rearm = self.before_crash(mv, context).await;
        crashes.kill(mv, context).await;
        self.end_incarnation(mv, rearm);
        if flip {
            let disk = crashes.storage(mv, context).await;
            self.flip(mv, &disk).await;
            crashes.release(mv).await;
        }
    }

    /// [`Crashes::start`] of validator `mv`, or the faulty restart of a due
    /// restart plan.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start<P: Simplex, C: Crashes<P>>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
        crashes: &mut C,
    ) {
        if self.skips(mv.idx(), "start") {
            return;
        }
        if self.due(mv.idx(), StorageIoMode::IoErrorOnRestart) {
            self.faulty_restart(mv, context, oracle, participants, relay, input, crashes)
                .await;
            return;
        }
        if let Some(controller) = self.victim_controller(mv.idx()) {
            controller.begin_incarnation();
        }
        crashes
            .start(mv, context, oracle, participants, relay, input)
            .await;
        #[cfg(test)]
        self.planted_return(mv, context, oracle).await;
    }

    /// Closes the vote channel of the restarted victim `mv` when
    /// [`seams::Plant::ReturnAfterSwallowedFailure`] is planted, so its engine
    /// returns without a storage panic.
    #[cfg(test)]
    async fn planted_return<P: Simplex>(
        &self,
        mv: &ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
    ) {
        if mv.idx() == self.victim
            && seams::take(|plant| plant == seams::Plant::ReturnAfterSwallowedFailure).is_some()
        {
            crate::tests::close_vote_channel_of(context, oracle, mv.validator()).await;
        }
    }

    /// The Reload of validator `mv`: [`Crashes::reload_crash`], the end of
    /// the victim's incarnation, and [`Crashes::reload_restart`]. A due bit
    /// flip plan makes it a [`Self::kill`], which flips, and restarts it after
    /// the downtime only when no blob could be flipped; a due restart plan
    /// makes it a kill and, after the downtime, a faulty restart.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reload<P: Simplex, C: Crashes<P>>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
        crashes: &mut C,
    ) {
        let idx = mv.idx();
        if self.skips(idx, "reload") {
            return;
        }
        if self.due(idx, StorageIoMode::Bitflip) || self.due(idx, StorageIoMode::IoErrorOnRestart) {
            self.kill(mv, context, crashes).await;
            if self.down_for_good() == Some(idx) {
                return;
            }
            context.sleep(CHAOS_RESTART_DOWNTIME).await;
            self.start(mv, context, oracle, participants, relay, input, crashes)
                .await;
            return;
        }
        let rearm = self.before_crash(mv, context).await;
        crashes.reload_crash(mv, context).await;
        self.end_incarnation(mv, rearm);
        crashes
            .reload_restart(mv, context, oracle, participants, relay, input)
            .await;
        #[cfg(test)]
        self.planted_return(mv, context, oracle).await;
    }

    /// Runs the three incarnations of a due restart plan from the crashed
    /// victim `mv`. Reads its voter journal as the ground truth
    /// ([`read_raw_journal`]), then restarts it with its opens, reads and
    /// scans failing at the plan's rate and crashes it ([`Crashes::kill`]) at
    /// the end of [`STOP_WINDOW`]: when a failure was injected, its engine
    /// must have returned by then after a panic the hook accepted. A read of
    /// the journal after that crash that fails leaves the victim down for
    /// good; one that returns records must keep the ground truth
    /// ([`judge_journal_readback`], else [`READBACK_DIVERGED`]), and the
    /// victim then restarts without faults and with no panic excused.
    #[allow(clippy::too_many_arguments)]
    async fn faulty_restart<P: Simplex, C: Crashes<P>>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
        crashes: &mut C,
    ) {
        self.spent = true;
        let controller = self
            .controller
            .clone()
            .expect("a due plan has a controller");
        let disk = crashes.storage(mv, context).await;
        let truth = read_raw_journal(&disk, mv.partition(), 0)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "storage_io: the voter journal of validator {} does not replay after its \
                     crash: {error:?}",
                    mv.idx()
                )
            });
        crashes.release(mv).await;
        controller.begin_incarnation();
        controller.arm_once(RESTART_OPS, self.plan.rate);
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::SwallowRestartFailure).is_some() {
            controller.set_swallow(true);
        }
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::NoRestartFailure).is_some() {
            controller.disarm();
        }
        crashes
            .start(mv, context, oracle, participants, relay, input)
            .await;
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::UnrelatedInFaultyWindow).is_some() {
            plant_unrelated_victim_panic(context, &controller).await;
        }
        let deadline = context.current() + STOP_WINDOW;
        while !mv.engine_returned() && context.current() < deadline {
            context.sleep(STOP_POLL).await;
        }
        controller.disarm();
        controller.set_swallow(false);
        context.sleep(STOP_POLL).await;
        self.check_stray_panic();
        let returned = mv.engine_returned();
        let injected = controller.injected();
        note(format!(
            "storage_io restart node={} ops={} injected={injected} returned={returned}",
            mv.idx(),
            controller.failed_ops(),
        ));
        assert!(
            injected == 0 || returned,
            "{RESTART_FAILURE_SWALLOWED}: validator {} kept running {STOP_WINDOW:?} after \
             {injected} injected failures of its opens, reads and scans",
            mv.idx(),
        );
        self.judge_return(mv, &controller);
        crashes.kill(mv, context).await;
        controller.begin_incarnation();
        let disk = crashes.storage(mv, context).await;
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::ReadbackLosesJournal).is_some() {
            disk.remove(mv.partition(), None)
                .await
                .expect("the planted removal of the journal succeeds");
        }
        #[allow(unused_mut, reason = "planted into by tests")]
        let mut after = read_raw_journal(&disk, mv.partition(), 1)
            .await
            .map_err(|error| format!("{error:?}"));
        crashes.release(mv).await;
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::ReadbackFails).is_some() {
            after = Err("a planted read failure".to_string());
        }
        #[cfg(test)]
        if let Ok(after) = &mut after
            && seams::take(|plant| plant == seams::Plant::ReadbackChangesRecord).is_some()
        {
            let held = after
                .iter_mut()
                .find(|(section, offset, _)| {
                    truth
                        .iter()
                        .any(|(held, at, _)| held == section && at == offset)
                })
                .expect("the read-back keeps a record of the ground truth");
            held.2[0] ^= 1;
        }
        let after = match after {
            Ok(after) => after,
            Err(error) => {
                note(format!(
                    "storage_io readback node={} failed: {error}",
                    mv.idx()
                ));
                self.down = true;
                return;
            }
        };
        let readback = judge_journal_readback(&truth, &after).unwrap_or_else(|divergence| {
            panic!("{READBACK_DIVERGED}: validator {}: {divergence}", mv.idx())
        });
        note(format!("storage_io readback node={} {readback}", mv.idx()));
        crashes
            .start(mv, context, oracle, participants, relay, input)
            .await;
    }

    /// Flips one bit of a non-final page of one of the crashed victim `mv`'s
    /// closed journal blobs, on `context`, a context on its storage
    /// ([`Crashes::storage`]), and judges the journal's replay against the read
    /// before the flip ([`judge_journal_replay`]). The decision log records
    /// the replay's outcome: whether it failed or how many of the records
    /// held it kept, and whether the flipped section was the journal's last.
    /// Returns whether a blob was flipped; the victim then stays down.
    async fn flip<P: Simplex>(
        &mut self,
        mv: &mut ChaosValidator<P>,
        context: &deterministic::Context,
    ) -> bool {
        self.spent = true;
        let controller = self
            .controller
            .clone()
            .expect("a due plan has a controller");
        let before = read_journal(context, mv, 0).await.unwrap_or_else(|error| {
            panic!(
                "storage_io: the voter journal of validator {} does not replay before the flip: \
                 {error}",
                mv.idx()
            )
        });
        let Some(flip) =
            flip_closed_blob(context, mv.partition(), &controller, self.plan.bit).await
        else {
            note(format!("storage_io flip node={} none", mv.idx()));
            return false;
        };
        let section = flip
            .journal_section()
            .expect("a voter journal blob is named by its section");
        #[allow(unused_mut, reason = "planted into by tests")]
        let mut held = before;
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::FlipAddsRecord).is_some() {
            held.clear();
        }
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::FlipLosesUnflippedRecord).is_some() {
            let later = held
                .iter()
                .map(|(held_section, _, _)| *held_section)
                .fold(section, u64::max)
                + 1;
            held.push((later, 0, Vec::new()));
        }
        let replay = judge_journal_replay(
            &held,
            section,
            read_journal(context, mv, 1).await,
            JournalFlipPolicy::AllowFlippedPrefix,
        )
        .unwrap_or_else(|divergence| {
            panic!(
                "{FLIP_DIVERGED}: validator {}, blob {:02x?}, flipped offset {} mask {:#04x}: \
                 {divergence}",
                mv.idx(),
                flip.name,
                flip.offset,
                flip.mask,
            )
        });
        note(format!(
            "storage_io flip node={} blob={:02x?} section={section} offset={} mask={:#04x} \
             replay={replay}",
            mv.idx(),
            flip.name,
            flip.offset,
            flip.mask,
        ));
        self.down = true;
        true
    }

    /// Fails the episode on a panic the controller's hook did not let unwind
    /// ([`storage_io::take_stray_panic`]); nothing without a plan. The
    /// episode calls it at each step boundary ([`Self::check_engines`]) and
    /// after its last one, where the runtime still catches panics.
    pub(super) fn check_stray_panic(&self) {
        if self.controller.is_none() {
            return;
        }
        if let Some(stray) = storage_io::take_stray_panic() {
            panic!("{STRAY_PANIC}: {stray}");
        }
    }

    /// Judges the engines at a step boundary of a plan: a stray panic fails
    /// the episode, a failure injected into the running victim must stop its
    /// engine within [`STOP_WINDOW`], and every engine return is judged
    /// ([`Self::judge_return`]); the victim's excused return restarts it unless
    /// `conditions` has it killed.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn check_engines<P: Simplex, C: Crashes<P>>(
        &mut self,
        managed: &mut [ChaosValidator<P>],
        conditions: &[Condition],
        context: &deterministic::Context,
        oracle: &mut Oracle<PublicKeyOf<P>, deterministic::Context>,
        participants: &[PublicKeyOf<P>],
        relay: &Arc<relay::Relay<Sha256Digest, PublicKeyOf<P>>>,
        input: &FuzzInput,
        crashes: &mut C,
    ) {
        let Some(controller) = self.controller.clone() else {
            return;
        };
        #[cfg(test)]
        if seams::take(|plant| plant == seams::Plant::StrayPanic).is_some() {
            let planted = context.child("stray").spawn(|_| async move {
                panic!("a planted panic outside the victim");
            });
            assert!(
                planted.await.is_err(),
                "the runtime catches the planted panic"
            );
        }
        self.check_stray_panic();
        for mv in managed.iter_mut() {
            let idx = mv.idx();
            self.await_stop(mv, &controller, context).await;
            if !self.judge_return(mv, &controller) {
                continue;
            }
            lifecycle::abort_tasks(mv).await;
            controller.begin_incarnation();
            if conditions[idx] == Condition::Killed {
                mv.mark_crashed();
            } else {
                crashes
                    .start(mv, context, oracle, participants, relay, input)
                    .await;
            }
        }
    }
}

/// Spawns a task of the victim, through a context under `controller`, that
/// panics on an unrelated assertion, and waits for its end.
#[cfg(test)]
async fn plant_unrelated_victim_panic(
    context: &deterministic::Context,
    controller: &Arc<StorageFaultController>,
) {
    let victim =
        storage_io::StorageFaultContext::new(context.child("unrelated"), Some(controller.clone()));
    let planted = victim.spawn(|_| async move {
        panic!("{UNRELATED_ASSERTION}");
    });
    assert!(
        planted.await.is_err(),
        "the runtime catches the planted panic"
    );
}

/// The records of the voter journal of the crashed validator `mv`, in read
/// `read` of the flip, or the error that stopped the read.
async fn read_journal<P: Simplex>(
    context: &deterministic::Context,
    mv: &ChaosValidator<P>,
    read: u64,
) -> Result<Vec<JournalRecord>, String> {
    try_journaled_votes::<P>(
        context
            .child("storage_io")
            .with_attribute("public_key", mv.validator()),
        mv.scheme(),
        mv.partition(),
        read,
    )
    .await
    .map_err(|error| format!("{error:?}"))
}

/// Records `line` in the decision log, and on standard error with the fuzz
/// log on.
fn note(line: String) {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("chaos: {line}");
    }
    log::push(line);
}
