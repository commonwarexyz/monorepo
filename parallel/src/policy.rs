//! Adaptive execution policies for collection operations and spawned jobs.
//!
//! Entries are keyed by callsite, input-size bucket, work-size bucket, and planning parallelism so
//! a decision learned for one workload does not leak into another. Each entry keeps wall-clock
//! estimates of its paths and prefers the faster, with ties going to serial (equal wall time for
//! fewer busy workers).
//!
//! A [`Cadence`] probes the losing path on an interval that grows with how badly it lost. A stale
//! loser estimate never suppresses its probes, so an estimate skewed by transient conditions, such
//! as pool contention at startup, can recover.
//!
//! # Serial budget
//!
//! Wall time decides which path is faster, and busy time decides whether serial is affordable. A
//! parallel run's busy time is the time its threads spend executing it and approximates the cost
//! of the same run on one thread. A large serial run keeps the caller busy without help from the
//! pool, so serial is seeded or probed only while the parallel busy-time estimate fits under
//! [`SERIAL_SAMPLE_BUDGET_NS`], and preferred only while the serial estimate fits too.
//!
//! Parallel samples keep the busy-time estimate current. A shorter busy time can make serial
//! eligible again, and one at or over the budget stops a stale serial estimate from winning after
//! the input grows within its bucket. Queueing behind other work on a group lengthens a parallel run's wall
//! time but not its busy time, so contention steers callers toward serial while it stays
//! affordable.
//!
//! # Placement
//!
//! Each run entry learns its [`Placement`] as a [`Choice`]. Only threads outside the strategy's
//! pool choose. A worker keeps every placed call under the placement of the job it runs, so the
//! timing of the outermost call covers the calls nested in its work.
//!
//! A confined caller compares serial against its own placement. A caller with a choice compares
//! against the preferred one. Both keep the placement's wall and busy estimates current. When
//! workers are already searching, the separate wall estimate has its own probe cadence.
//!
//! ```text
//!     caller with a choice                         confined caller
//!              |                                          |
//!              v                                          |
//!    Choice: Wide or Local? --probe--> timed parallel     |
//!              |                       run on the slower  |
//!              | preferred P           placement          |
//!              v                                          |
//!    cadence of P: serial or P? <-------------------------+
//!          |                |                  (P is its placement)
//!          v                v
//!     serial body     parallel body on P
//!   (within budget)
//! ```
//!
//! # Workers looking for work
//!
//! A short parallel run can beat serial when workers are searching and lose when they
//! must wake up. Outside callers track a separate price for searchers when comparing
//! the chosen placement with serial. Probes between placements still update the
//! placement estimates so the slower placement can recover.
//!
//! ```text
//!                       workers searching          quiet pool
//!     parallel probe -> measure active cost         measure wake cost
//!                              |                          |
//!     measured saving = serial - active     wake loss = quiet - serial
//!                              |                          |
//!                              +---- saved >= loss -------+--> one timed wake
//! ```
//!
//! When a probe loses by less than the cap, the next caller with searchers can take
//! one more sample. A win keeps the active path in use while workers are searching.
//! If one interval of wins could cover the remaining cost, take up to one interval
//! of extra samples. After that, only scheduled measurements can add to the balance.
//! Count only measured savings and spend them before waking.
//! A wake needs a fresh sample with searchers before it can repeat. The cap rules out
//! extra wakes even if enough savings accumulate. All samples count toward the busy budget.
//!
//! # Spawned jobs
//!
//! A spawned job compares its estimated wall time against the overhead of offloading it. Callers
//! outside the pool share one hand-off overhead estimate and cadence. A worker's round trip is not
//! a hand-off, so workers keep their own.
//!
//! While an entry is unseeded, one in-flight call per resample interval measures the initial
//! round trip so a concurrent cold burst does not seed the overhead estimate with its own queue
//! tail. Callers outside the pool also keep a per-thread leaky inline burst budget that applies
//! while the thread already has an unpolled or unfinished spawn of its own, spilling bursts onto
//! pool workers after 1ms of inline work while keeping a floor for micro-jobs and giving
//! non-overlapping awaiters the full 1ms cap. The budget is applied after the entry has decided,
//! so it never changes when the other callers of that entry probe.
//!
//! The budget belongs to the thread, not to a task. While a thread has a spawn outstanding, every
//! outside spawn on that thread plans with the remaining allowance, including spawns made by
//! other tasks the thread runs. A drained thread therefore hands jobs above the floor to the pool
//! even when the pool is busy, where they wait behind its queue.
//!
//! An inline job that its caller awaits at once leaves nothing outstanding, so a batch of blocks
//! that each spawn and await one job runs inline until one of those jobs is offloaded.
//!
//! On a pool with several groups, an admitted external root also learns whether its descendants run
//! Local or Wide. That choice compares worker-measured job times, excluding queueing, late result
//! polling, and the consumer's later work. Overflow roots run Wide without training it, and nested
//! jobs inherit their placement.
//!
//! # Sampling
//!
//! Fallible operations record samples only on success. An early error's short wall time would drag
//! an estimate down and could unlock a serial sample of genuine work. Both paths produce identical
//! results, so a misjudged call costs only throughput.
//!
//! Updates are serialized per entry, but no lock is held while work runs. Concurrent calls may
//! therefore decide from an estimate that another in-flight call later updates, and samples apply
//! in completion order.

use dashmap::DashMap;
use std::{
    cell::{LazyCell, RefCell},
    ops::{Index, IndexMut},
    panic::Location,
    sync::Arc,
    time::{Duration, Instant},
};

/// Calls between samples of the preferred path, so its estimate does not go stale.
const PREFERRED_SAMPLE_INTERVAL: u32 = 10;

/// Calls between probes of the losing path when its estimate is within 2x of the winner's and the
/// ordering has no confirmations.
const RESAMPLE_INTERVAL: u32 = 100;

/// The most doublings of [`RESAMPLE_INTERVAL`] between probes (100 << 5 = 3,200 calls). Each
/// additional multiple of the winner's wall time and each confirmation of the ordering adds one.
///
/// The cap keeps every path discoverable while the interval amortizes the cost of a mispriced probe
/// across thousands of calls. A parallel probe pays any pool queueing in full.
const MAX_RESAMPLE_SHIFT: u32 = 5;

/// The estimated busy time of a parallel run, in nanoseconds, under which serial is seeded or
/// probed. Preferring serial also requires the serial wall-time estimate to fit.
const SERIAL_SAMPLE_BUDGET_NS: u64 = 10_000_000;

/// The estimated job time, in nanoseconds, within which a spawned job may run inline on the caller.
const SPAWN_INLINE_BUDGET_NS: u64 = 1_000_000;

/// Minimum per-thread inline budget retained after a burst drains the caller's 1ms allowance, so
/// jobs cheaper than a cross-thread wakeup remain inline.
const SPAWN_INLINE_FLOOR_NS: u64 = SPAWN_INLINE_BUDGET_NS >> 5;

/// Right-shift applied to elapsed time outside `Strategy::spawn` when refilling a caller thread's
/// inline budget (1ns refilled per 4ns outside `spawn`).
const OUTSIDE_REFILL_SHIFT: u32 = 2;

/// Weight of the previous estimate in each EWMA update. A short EWMA lets recent samples outweigh
/// old startup noise.
const EWMA_PREVIOUS_WEIGHT: u64 = 4;

/// Weight of a new sample in each EWMA update.
const EWMA_NEXT_WEIGHT: u64 = 1;

/// Sum of the EWMA weights.
const EWMA_WEIGHT: u64 = EWMA_PREVIOUS_WEIGHT + EWMA_NEXT_WEIGHT;

type RunEntries = DashMap<Key, RunEntry>;
type SpawnEntries = DashMap<Key, SpawnEntry>;

/// The path the policy chose for a call: the strategy runs the matching serial or parallel body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RunExecution {
    /// The serial body, on the calling thread.
    Serial,
    /// The parallel body. The body of `Strategy::run` runs on the calling thread and hands the
    /// strategy the work to distribute. A collection operation runs it on the workers of its
    /// placement.
    Parallel,
}

/// How the spawn policy runs a job: inline on the calling task, or handed off to a pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SpawnExecution {
    /// On the calling task, at submission.
    Inline,
    /// On a pool worker, with the result sent back to the awaiting task.
    Offload,
}

/// Where a parallel run's placed work runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Placement {
    /// Any worker of the strategy's pool. A sort from outside the pool never runs here.
    Wide,
    /// The workers of one group: the group homed in the calling thread's last-level cache domain,
    /// or a worker's own group under a Local placement. An operation that runs on one group takes
    /// the least loaded group when its caller cannot get one in its domain.
    Local,
}

// Per-placement arrays, such as the estimates and cadences, index by placement.
impl<T> Index<Placement> for [T; 2] {
    type Output = T;

    fn index(&self, placement: Placement) -> &T {
        &self[placement as usize]
    }
}

impl<T> IndexMut<Placement> for [T; 2] {
    fn index_mut(&mut self, placement: Placement) -> &mut T {
        &mut self[placement as usize]
    }
}

/// The placements a run's caller may use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Pools {
    /// Only this placement takes part in the decision.
    Fixed(Placement),
    /// An outside caller placing work on the pool's only group.
    Single,
    /// Wide or Local.
    Either,
}

/// A population of spawning callers with its own execution cadence and overhead estimate. Every
/// caller in one population compares inline against the same overhead estimate, so each probe
/// lands on a caller that can act on it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Spawner {
    /// A worker of the strategy's pool. It keeps its job under the placement of the job it runs.
    /// Its round trip is not a hand-off, so it feeds the overhead estimate kept for workers.
    Worker,
    /// A caller outside the pool. It hands its job off to the pool, and its timed round trip feeds
    /// the hand-off overhead that callers outside the pool compare inline against.
    Outside,
}

/// The decisions for one spawned job and whether the caller should time it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SpawnPlan {
    /// Whether the job runs inline or on a pool.
    pub(super) execution: SpawnExecution,
    /// The population whose overhead estimate receives an offloaded job's round-trip sample and
    /// whose cold-seed slot that job may hold. Unused for inline jobs.
    pub(super) spawner: Spawner,
    /// The descendant placement of an admitted external root on a grouped pool. Local uses the
    /// group of the worker that starts the root. `None` uses the strategy's default placement
    /// rules.
    pub(super) placement: Option<Placement>,
    /// Whether the caller times the job and reports the samples.
    pub(super) measure: bool,
    /// Whether the calling thread's inline burst budget spilled an inline choice to the pool.
    /// Descendant placement may still time the worker job, and the caller skips the round trip.
    pub(super) spilled: bool,
}

impl SpawnPlan {
    /// An untimed plan to run the job on `execution`, with no learned placement choice.
    pub(super) const fn fixed(execution: SpawnExecution) -> Self {
        Self {
            execution,
            spawner: Spawner::Outside,
            placement: None,
            measure: false,
            spilled: false,
        }
    }
}

/// Adaptive execution decisions (serial vs parallel for collection operations, inline vs
/// offload for spawned jobs), shared cheaply across [`super::Rayon`] clones.
#[derive(Clone, Debug, Default)]
pub(super) struct Policy {
    run_entries: Arc<RunEntries>,
    spawn_entries: Arc<SpawnEntries>,
}

impl Policy {
    // Most calls revisit an existing workload. Only a miss needs the insertion path.
    fn run_entry(&self, key: Key) -> dashmap::mapref::one::RefMut<'_, Key, RunEntry> {
        self.run_entries
            .get_mut(&key)
            .unwrap_or_else(|| self.run_entries.entry(key).or_default())
    }

    /// Chooses execution and placement. Only an outside caller placing work can use searchers.
    pub(super) fn choose_run(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
        pools: Pools,
        searching: impl FnOnce(Placement) -> bool,
    ) -> RunPlan {
        // A serial strategy has no placement to learn.
        if parallelism <= 1 {
            return RunPlan::new(RunExecution::Serial, Placement::Wide, false);
        }

        // Confined calls use their own placement even when another one is cheaper.
        let mut entry = self.run_entry(Key::new(caller, len, work, parallelism));
        match pools {
            Pools::Fixed(placement) => {
                let (execution, measure) = entry.choose(placement);
                return RunPlan::new(execution, placement, measure);
            }
            Pools::Single => return entry.choose_outside(Placement::Local, searching),
            Pools::Either => {}
        }

        // A placement seed or probe takes the call without advancing either run cadence.
        let preferred = entry.placement.preferred();
        let rival_ns = entry.serial_rival_ns(preferred);
        let (placement, _) = entry.placement.choose(rival_ns);
        if placement == preferred {
            return entry.choose_outside(preferred, searching);
        }

        // The first parallel sample leaves the serial comparison due.
        if entry.serial_ns.get().is_none() && entry.placement.estimate(placement).is_none() {
            entry.cadences[placement].saturate();
        }
        RunPlan::new(RunExecution::Parallel, placement, true)
    }

    /// Records a run that followed `plan`. A serial run records only its wall time.
    pub(super) fn record_run(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
        plan: RunPlan,
        sample: RunSample,
    ) {
        if parallelism <= 1 {
            return;
        }
        let mut entry = self.run_entry(Key::new(caller, len, work, parallelism));
        let wall = nanos(sample.wall);
        let placement = plan.placement;
        if plan.execution == RunExecution::Serial {
            entry.serial_ns.record(wall);
            return;
        }

        // Charge the worker time even when only a call with searchers can use the wall time.
        entry.busy_ns[placement].record(nanos(sample.busy));

        // A searcher can fall asleep before the job arrives. Keep a slow probe
        // eligible for a second measurement when workers are looking for work.
        let serial = entry.serial_rival_ns(placement);
        let won = serial.is_some_and(|cost| wall < cost);
        if plan.sample == Some(RunMeasurement::Searching)
            || (plan.sample == Some(RunMeasurement::Probe { searching: true }) && won)
        {
            // A measured parallel win breaks the streak of losses to serial.
            // Keep the delay set by the wake cost and all progress toward the next probe.
            if won {
                entry.cadences[placement].confirmations = 0;
            }
            entry.searching[placement].record(wall, serial);
            return;
        }

        // A wake spends its savings. An ordinary probe can earn the same follow-up
        // only when both the measured and smoothed loss are below the cap.
        entry.placement.record(placement, wall);
        if plan.sample == Some(RunMeasurement::Wake)
            || (matches!(plan.sample, Some(RunMeasurement::Probe { .. }))
                && entry
                    .challenger(placement)
                    .is_some_and(|s| gap_shift(s, wall) < MAX_RESAMPLE_SHIFT))
        {
            entry.searching[placement].budget = Some(SearchBudget::Trial);
        }
    }

    /// Plans a spawned job without reporting whether its entry is still unseeded.
    #[cfg(test)]
    pub(super) fn choose_spawn(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        spawner: Spawner,
    ) -> SpawnPlan {
        self.choose_spawn_with_seed(caller, len, parallelism, spawner)
            .0
    }

    /// Plans a spawned job, including whether the caller should time it and report the samples to
    /// [`Self::record_spawn_inline`], [`Self::record_spawn_job`], and
    /// [`SpawnRecorder::record_round_trip`], and whether the entry is still unseeded for `spawner`.
    /// An unseeded call that is told to measure has claimed the cold seed.
    ///
    /// A [`Spawner::Worker`] keeps its job in the strategy's pool, under the placement of the job
    /// it runs, and decides on the cadence and overhead estimate kept for workers. A
    /// [`Spawner::Outside`] decides on the hand-off overhead and its own cadence.
    pub(super) fn choose_spawn_with_seed(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        spawner: Spawner,
    ) -> (SpawnPlan, bool) {
        // A single worker cannot overlap a hand-off, so always inline (nothing to measure).
        let mut plan = SpawnPlan::fixed(SpawnExecution::Inline);
        if parallelism <= 1 {
            return (plan, false);
        }
        let key = Key::new(caller, len, len, parallelism);
        plan.spawner = spawner;
        let mut entry = self.spawn_entries.entry(key).or_default();
        let cold;
        (plan.execution, plan.measure, cold) =
            entry.choose_with_seed(plan.spawner, SPAWN_INLINE_BUDGET_NS);
        (plan, cold)
    }

    /// Plans a job spawned from outside the pool. The entry decides on the fixed cap, as for any
    /// caller. The calling thread's inline burst budget then sends an inline choice to the pool
    /// when the thread already has a spawn outstanding and the job exceeds what is left of its
    /// allowance, checking `job_ns` when the inline choice is a recovery probe. Returns the plan,
    /// whether the entry is still unseeded, the guard of an inline job that the budget tracks, and
    /// the overlap token of an offloaded job.
    pub(super) fn choose_outside_spawn(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
    ) -> (
        SpawnPlan,
        bool,
        Option<OutsideInlineGuard>,
        Option<InFlightGuard>,
    ) {
        let mut plan = SpawnPlan::fixed(SpawnExecution::Inline);
        if parallelism <= 1 {
            return (plan, false, None, None);
        }
        let key = Key::new(caller, len, len, parallelism);
        plan.spawner = Spawner::Outside;

        // The budget is applied after the entry is released. One thread's drained allowance then
        // never changes when the callers that share the entry probe, and neither the clock nor
        // the thread-local is touched under the entry's lock.
        let mut entry = self.spawn_entries.entry(key).or_default();
        let bound = entry.outside_bound();
        let cold;
        (plan.execution, plan.measure, cold) =
            entry.choose_with_seed(Spawner::Outside, SPAWN_INLINE_BUDGET_NS);
        drop(entry);

        // A micro-job that is not measured stays inline without a clock read or a token. The
        // floor that every allowance keeps always covers it.
        let micro = bound.filter(|&bound| bound <= SPAWN_INLINE_FLOOR_NS);
        if let Some(bound) = micro
            && plan.execution == SpawnExecution::Inline
            && !plan.measure
        {
            let guard = OUTSIDE_BUDGET
                .try_with(|budget| {
                    let mut budget = budget.borrow_mut();
                    budget.drain_estimated(bound);
                    budget.begin_micro()
                })
                .ok();
            return (plan, cold, guard, None);
        }

        // A thread that is destroying its thread-locals has no budget left to consult, so a spawn
        // made from another thread-local's destructor keeps the entry's plan.
        let now = Instant::now();
        OUTSIDE_BUDGET
            .try_with(|budget| {
                let mut budget = budget.borrow_mut();
                budget.advance_to(now);
                if plan.execution == SpawnExecution::Inline
                    && bound.is_some_and(|bound| budget.spills(bound))
                {
                    // The cadence asked for an inline sample, so do not record an overlapped
                    // round trip when the budget spills the call to the pool.
                    plan.execution = SpawnExecution::Offload;
                    plan.measure = false;
                    plan.spilled = true;
                }
                match plan.execution {
                    SpawnExecution::Inline => {
                        let guard = budget.begin_inline(now, micro.is_none());
                        (plan, cold, Some(guard), None)
                    }
                    SpawnExecution::Offload => (plan, cold, None, Some(budget.begin_in_flight())),
                }
            })
            .unwrap_or((plan, cold, None, None))
    }

    /// Chooses descendants' placement after a group admits an external root. Roots that overflow
    /// their group run Wide without advancing this choice or contributing placement samples.
    pub(super) fn choose_spawn_placement(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        mut plan: SpawnPlan,
    ) -> SpawnPlan {
        assert!(
            plan.execution == SpawnExecution::Offload
                && plan.spawner == Spawner::Outside
                && plan.placement.is_none(),
            "descendant placement must be chosen once, for a job offloaded from outside the pool"
        );
        let key = Key::new(caller, len, len, parallelism);
        let (placement, measure) = self
            .spawn_entries
            .entry(key)
            .or_default()
            .placement
            .choose(None);
        plan.placement = Some(placement);
        plan.measure |= measure;
        plan
    }

    /// Builds a guard that records a measured offloaded spawn's round trip. With `seed`, the call
    /// claimed the cold seed, and the guard releases that slot when the future is dropped or
    /// unwinds.
    pub(super) fn spawn_recorder(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        plan: SpawnPlan,
        seed: bool,
    ) -> SpawnRecorder {
        assert!(
            !plan.spilled,
            "a budget-spilled spawn must not record a round-trip sample"
        );
        SpawnRecorder {
            policy: self.clone(),
            caller,
            len,
            parallelism,
            spawner: plan.spawner,
            armed: seed,
        }
    }

    /// Releases an in-flight cold-seed slot when a measured spawn fails or is cancelled before its
    /// round trip is recorded.
    fn cancel_spawn_seed(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        spawner: Spawner,
    ) {
        self.record_spawn(caller, len, parallelism, |entry| {
            entry.seed_in_flight[spawner as usize] = 0;
        });
    }

    /// Records the wall time of a spawned job that ran inline on the calling task.
    pub(super) fn record_spawn_inline(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        job: Duration,
    ) {
        self.record_spawn(caller, len, parallelism, |entry| {
            entry.inline_ns.record(nanos(job));
        });
    }

    /// Records the wall time of a spawned job that ran on a pool worker.
    pub(super) fn record_spawn_job(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        plan: SpawnPlan,
        job: Duration,
    ) {
        let job = nanos(job);
        self.record_spawn(caller, len, parallelism, |entry| {
            entry.job_ns.record(job);
            if let Some(placement) = plan.placement {
                entry.placement.record_spawn(placement, job);
            }
        });
    }

    /// Records one offloaded spawn's round trip under `plan`: the elapsed time from channel setup
    /// until the awaiting future observes the result, and the job's own wall time within it.
    ///
    /// The round trip minus the job feeds the hand-off overhead estimate, or the overhead estimate
    /// kept for workers when the job stayed in the submitter's own pool.
    #[cfg(test)]
    pub(super) fn record_spawn_round_trip(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        plan: SpawnPlan,
        round_trip: Duration,
        job: Duration,
    ) {
        self.spawn_recorder(caller, len, parallelism, plan, false)
            .record_round_trip(round_trip, job);
    }

    /// Applies `record` to the spawn entry for this call site.
    fn record_spawn(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
        record: impl FnOnce(&mut SpawnEntry),
    ) {
        if parallelism <= 1 {
            return;
        }
        let key = Key::new(caller, len, len, parallelism);
        record(&mut self.spawn_entries.entry(key).or_default());
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.run_entries.len()
    }

    #[cfg(test)]
    pub(super) fn spawn_len(&self) -> usize {
        self.spawn_entries.len()
    }

    /// Whether the spawn entry for this call site has recorded a sample of an offloaded job: a
    /// hand-off overhead, a worker's own-pool overhead, or a job's wall time. An inline sample does
    /// not count, and an entry that only `choose_spawn` has touched has no estimates.
    #[cfg(test)]
    pub(super) fn spawn_recorded(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
    ) -> bool {
        let key = Key::new(caller, len, len, parallelism);
        self.spawn_entries.get(&key).is_some_and(|entry| {
            entry.overhead_ns.get().is_some()
                || entry.own_overhead_ns.get().is_some()
                || entry.job_ns.get().is_some()
        })
    }

    /// The job's wall-time estimate in nanoseconds from pool workers at this call site, or `None`
    /// until a worker has recorded a sample.
    #[cfg(test)]
    pub(super) fn spawn_job_estimate(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
    ) -> Option<u64> {
        let key = Key::new(caller, len, len, parallelism);
        self.spawn_entries
            .get(&key)
            .and_then(|entry| entry.job_ns.get())
    }

    /// The Wide and Local descendant-placement estimates, in nanoseconds, of the spawn entry for
    /// this call site, or `None` when the entry does not exist.
    #[cfg(test)]
    pub(super) fn spawn_placement_estimates(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let key = Key::new(caller, len, len, parallelism);
        self.spawn_entries.get(&key).map(|entry| {
            (
                entry.placement.wide_ns.get(),
                entry.placement.local_ns.get(),
            )
        })
    }

    /// Whether descendant placement has been consulted or sampled for this call site.
    #[cfg(test)]
    pub(super) fn spawn_placement_used(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
    ) -> bool {
        let key = Key::new(caller, len, len, parallelism);
        self.spawn_entries.get(&key).is_some_and(|entry| {
            let choice = &entry.placement;
            choice.wide_ns.get().is_some()
                || choice.local_ns.get().is_some()
                || choice.cadence.since_probe != 0
                || choice.cadence.boundary.is_some()
        })
    }

    /// The hand-off overhead and the overhead kept for workers, in nanoseconds, of the spawn entry
    /// for this call site, or `None` when the entry does not exist.
    #[cfg(test)]
    pub(super) fn spawn_overhead_estimates(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        parallelism: usize,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let key = Key::new(caller, len, len, parallelism);
        self.spawn_entries
            .get(&key)
            .map(|entry| (entry.overhead_ns.get(), entry.own_overhead_ns.get()))
    }

    /// Records the wall time of a run on `execution` for this call site.
    #[cfg(test)]
    pub(super) fn record_execution(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
        execution: RunExecution,
        elapsed: Duration,
    ) {
        let key = Key::new(caller, len, work, parallelism);
        self.run_entries
            .entry(key)
            .or_default()
            .record(execution, elapsed);
    }

    /// The Wide and Local estimates, in nanoseconds, of the run entry for this call site, or
    /// `None` when the entry does not exist.
    #[cfg(test)]
    pub(super) fn run_placement_estimates(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let key = Key::new(caller, len, work, parallelism);
        self.run_entries.get(&key).map(|entry| {
            (
                entry.placement.wide_ns.get(),
                entry.placement.local_ns.get(),
            )
        })
    }

    /// The serial and parallel estimates, in nanoseconds, of the run entry for this call site, or
    /// `None` when the entry does not exist.
    #[cfg(test)]
    pub(super) fn run_estimates(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let key = Key::new(caller, len, work, parallelism);
        self.run_entries
            .get(&key)
            .map(|e| (e.serial_ns.get(), e.parallel_ns()))
    }

    /// The Wide and Local busy-time estimates, in nanoseconds, of the run entry for this call
    /// site, or `None` when the entry does not exist. A placement's estimate is `None` until a
    /// parallel run is recorded there.
    #[cfg(test)]
    pub(super) fn run_busy_estimates(
        &self,
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
    ) -> Option<(Option<u64>, Option<u64>)> {
        let key = Key::new(caller, len, work, parallelism);
        self.run_entries.get(&key).map(|entry| {
            (
                entry.busy_ns[Placement::Wide].get(),
                entry.busy_ns[Placement::Local].get(),
            )
        })
    }
}

/// Identifies a stream of similar calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Key {
    file: &'static str,
    line: u32,
    column: u32,
    len_bucket: u8,
    work_bucket: u8,
    parallelism: usize,
}

impl Key {
    const fn new(
        caller: &'static Location<'static>,
        len: usize,
        work: usize,
        parallelism: usize,
    ) -> Self {
        Self {
            file: caller.file(),
            line: caller.line(),
            column: caller.column(),
            len_bucket: len_bucket(len),
            work_bucket: len_bucket(work),
            parallelism,
        }
    }
}

/// An empty, seeded, or live time estimate in nanoseconds.
#[derive(Clone, Copy, Debug, Default)]
enum Estimate {
    #[default]
    Empty,
    Seed(u64),
    Live(u64),
}

impl Estimate {
    const fn get(&self) -> Option<u64> {
        match *self {
            Self::Empty => None,
            Self::Seed(value) | Self::Live(value) => Some(value),
        }
    }

    /// Seeds from the first sample and replaces that seed if the second sample is lower. Other
    /// samples blend into the EWMA, moving the estimate by at most a fifth of the gap.
    fn record(&mut self, sample_ns: u64) {
        *self = match *self {
            Self::Empty => Self::Seed(sample_ns),
            Self::Seed(current) if sample_ns < current => Self::Live(sample_ns),
            Self::Seed(current) | Self::Live(current) => {
                Self::Live(update_ewma(current, sample_ns))
            }
        };
    }
}

/// Guards one measured offloaded spawn's round-trip sample. Dropping without recording releases any
/// pending cold-seed slot so the next unseeded call can measure immediately.
pub(super) struct SpawnRecorder {
    policy: Policy,
    caller: &'static Location<'static>,
    len: usize,
    parallelism: usize,
    spawner: Spawner,
    armed: bool,
}

impl SpawnRecorder {
    /// Records the completed round trip, the elapsed time from channel setup until the awaiting
    /// future observes the result, and disarms the seed cancellation guard. The round trip minus
    /// the job's own wall time feeds the hand-off overhead estimate, or the overhead estimate kept
    /// for workers when the job stayed in the submitter's own pool.
    ///
    /// A second seed claimed after an earlier one outlived its interval can arrive in either
    /// order. Once an overhead sample exists, a later seed is recorded only when it is strictly
    /// lower, while any equal or slower duplicate seed is dropped.
    pub(super) fn record_round_trip(mut self, round_trip: Duration, job: Duration) {
        let seed = core::mem::take(&mut self.armed);
        let spawner = self.spawner;
        let sample = nanos(round_trip.saturating_sub(job));
        self.policy
            .record_spawn(self.caller, self.len, self.parallelism, |entry| {
                entry.seed_in_flight[spawner as usize] = 0;
                let overhead_ns = match spawner {
                    Spawner::Worker => &mut entry.own_overhead_ns,
                    Spawner::Outside => &mut entry.overhead_ns,
                };
                if seed && overhead_ns.get().is_some_and(|current| sample >= current) {
                    return;
                }
                overhead_ns.record(sample);
            });
    }
}

impl Drop for SpawnRecorder {
    fn drop(&mut self) {
        if self.armed {
            self.policy
                .cancel_spawn_seed(self.caller, self.len, self.parallelism, self.spawner);
        }
    }
}

/// Doublings due to the cost of the losing path alone.
fn gap_shift(winner_ns: u64, loser_ns: u64) -> u32 {
    (loser_ns / winner_ns.max(1))
        .saturating_sub(1)
        .min(u64::from(MAX_RESAMPLE_SHIFT)) as u32
}

/// Paces measurement and probing for one policy entry.
///
/// Between boundaries the preferred path is measured every [`PREFERRED_SAMPLE_INTERVAL`] calls so
/// its estimate stays live. The boundary recurs every `RESAMPLE_INTERVAL << shift` calls. The shift
/// sums two counts and is capped at [`MAX_RESAMPLE_SHIFT`].
///
/// The gap adds one once the loser takes twice the winner's wall time and one more for each further
/// multiple up to the same cap. Each confirmation adds one, so repeated probes that preserve the
/// ordering lengthen the interval even when the paths have similar wall times.
///
/// A boundary confirms the ordering when the same path is preferred as at the previous boundary and
/// the gap's count is no smaller. Movement that stays within the same whole multiple of the
/// winner's wall time still confirms, so such noise does not reset the count.
///
/// Any call that finds the other path preferred, or the gap's count smaller than at the latest
/// boundary, clears the confirmations. The interval falls back at once to what the gap alone sets,
/// and only later boundaries that confirm the ordering rebuild the count. The first boundary starts
/// it at zero.
///
/// A boundary whose probe is disallowed still measures the preferred path and confirms the
/// ordering like any other boundary, so once the probe is allowed again, it comes within the
/// capped interval.
#[derive(Clone, Copy, Debug)]
struct Cadence<P> {
    /// Calls since the latest boundary.
    since_probe: u32,
    /// The preferred path and the gap's count at the latest boundary, or `None` before the first.
    boundary: Option<(P, u32)>,
    /// Consecutive boundaries that confirmed the ordering, cleared by any call that contradicts the
    /// latest one. The count stops at `MAX_RESAMPLE_SHIFT`, since more could not lengthen the
    /// interval.
    confirmations: u32,
}

impl<P> Cadence<P> {
    /// A cadence before its first boundary.
    const fn new() -> Self {
        Self {
            since_probe: 0,
            boundary: None,
            confirmations: 0,
        }
    }
}

impl<P> Default for Cadence<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Copy + PartialEq> Cadence<P> {
    /// Makes the next call a probe boundary. A freshly seeded entry can then compare paths even
    /// when its call site runs too rarely to reach a full interval.
    const fn saturate(&mut self) {
        self.since_probe = u32::MAX;
    }

    /// Arbitrates one call between a `preferred` and a `loser` path. Returns the path to run and
    /// whether the caller should time it. The loser runs at an allowed probe boundary, and a
    /// disallowed boundary still measures the preferred path. Either kind of boundary resets the
    /// counter and updates the confirmations.
    fn arbitrate(
        &mut self,
        preferred: P,
        loser: P,
        winner_ns: u64,
        loser_ns: u64,
        probe_allowed: bool,
    ) -> (P, bool) {
        let gap_shift = gap_shift(winner_ns, loser_ns);
        let confirmed = self
            .boundary
            .is_some_and(|(path, shift)| path == preferred && gap_shift >= shift);
        if !confirmed {
            self.confirmations = 0;
        }
        let interval =
            RESAMPLE_INTERVAL << (gap_shift + self.confirmations).min(MAX_RESAMPLE_SHIFT);
        self.since_probe = self.since_probe.saturating_add(1);
        if self.since_probe >= interval {
            self.since_probe = 0;
            self.boundary = Some((preferred, gap_shift));
            if confirmed {
                self.confirmations = (self.confirmations + 1).min(MAX_RESAMPLE_SHIFT);
            }
            if probe_allowed {
                return (loser, true);
            }
            return (preferred, true);
        }
        (
            preferred,
            self.since_probe.is_multiple_of(PREFERRED_SAMPLE_INTERVAL),
        )
    }
}

/// Timing state for one [`Key`].
#[derive(Clone, Copy, Debug, Default)]
struct RunEntry {
    /// The serial wall time. Every caller runs serial on its own thread, so one estimate serves
    /// callers with a choice and confined callers alike.
    serial_ns: Estimate,
    /// The parallel wall time of each placement, shared by callers with a choice and confined
    /// callers. A caller with a choice compares serial against the preferred placement alone, so a
    /// probe of the slower placement never raises the estimate it compares against. A confined
    /// caller compares serial against the placement it is confined to.
    placement: Choice,
    /// The busy-time estimate of parallel runs on each placement, indexed by placement. A caller
    /// gates serial on the busy time of the placement it would use.
    busy_ns: [Estimate; 2],
    /// The cadences on which serial is arbitrated against each placement, indexed by placement.
    /// Every caller on one cadence compares serial against the same placement, so each probe lands
    /// on a caller that can act on it.
    cadences: [Cadence<RunExecution>; 2],
    /// Parallel runs that can start while workers are looking for work.
    searching: [SearchCost; 2],
}

/// Cost of parallel work that starts while workers are already searching.
#[derive(Clone, Copy, Debug, Default)]
struct SearchCost {
    wall: Estimate,
    /// A serial probe on a ready pool must leave the quiet pool's parallel probe due.
    cadence: Cadence<RunExecution>,
    /// Without a budget, wait for an ordinary probe.
    budget: Option<SearchBudget>,
}

/// Spending the last nanosecond of savings cannot authorize a new trial.
#[derive(Clone, Copy, Debug)]
enum SearchBudget {
    Trial,
    Active { saved_ns: u64, extra: u32 },
}

impl SearchBudget {
    /// Reserve an extra measurement if one interval of wins could pay for the wake.
    fn take_extra(&mut self, loss: u64, saving: u64) -> bool {
        let Self::Active { saved_ns, extra } = self else {
            return false;
        };
        if *extra == 0
            || *saved_ns >= loss
            || loss - *saved_ns > saving.saturating_mul(u64::from(PREFERRED_SAMPLE_INTERVAL))
        {
            return false;
        }
        *extra -= 1;
        true
    }
}

impl SearchCost {
    fn record(&mut self, wall: u64, serial: Option<u64>) {
        self.wall.record(wall);
        self.budget = serial
            .filter(|&s| self.wall.get().unwrap() < s && gap_shift(s, wall) < MAX_RESAMPLE_SHIFT)
            .map(|s| {
                let (saved_ns, extra) = match self.budget {
                    Some(SearchBudget::Active { saved_ns, extra }) => (saved_ns, extra),
                    _ => (0, PREFERRED_SAMPLE_INTERVAL),
                };
                SearchBudget::Active {
                    saved_ns: saved_ns.saturating_add(s).saturating_sub(wall),
                    extra,
                }
            });
    }
}

impl RunEntry {
    /// Returns the preferred placement's wall time, or `None` until Wide is measured. A caller with
    /// a choice decides on this estimate.
    #[cfg(test)]
    const fn parallel_ns(&self) -> Option<u64> {
        self.placement.estimate(self.placement.preferred())
    }

    /// The wall-time and busy-time estimates of `placement`, or `None` until both are measured.
    fn estimates(&self, placement: Placement) -> Option<(u64, u64)> {
        match (
            self.placement.estimate(placement),
            self.busy_ns[placement].get(),
        ) {
            (Some(parallel_ns), Some(busy_ns)) => Some((parallel_ns, busy_ns)),
            _ => None,
        }
    }

    /// Prefers the path with the lower wall-time estimate, allowing serial only when its estimate
    /// and the parallel busy-time estimate fit under the budget. Ties favor serial to use fewer
    /// workers.
    const fn preferred(serial_ns: u64, parallel_ns: u64, busy_ns: u64) -> RunExecution {
        if busy_ns >= SERIAL_SAMPLE_BUDGET_NS
            || serial_ns >= SERIAL_SAMPLE_BUDGET_NS
            || parallel_ns < serial_ns
        {
            RunExecution::Parallel
        } else {
            RunExecution::Serial
        }
    }

    /// Returns the serial wall-time estimate while serial is preferred over `placement`, or `None`
    /// otherwise, since a path that is not preferred must not pace the placements' probes.
    fn serial_rival_ns(&self, placement: Placement) -> Option<u64> {
        let serial_ns = self.serial_ns.get()?;
        let (parallel_ns, busy_ns) = self.estimates(placement)?;
        (Self::preferred(serial_ns, parallel_ns, busy_ns) == RunExecution::Serial)
            .then_some(serial_ns)
    }

    /// Serial must win without the loss alone putting the placement at the probe cap.
    fn challenger(&self, placement: Placement) -> Option<u64> {
        let serial = self.serial_rival_ns(placement)?;
        let parallel = self.placement.estimate(placement)?;
        (gap_shift(serial, parallel) < MAX_RESAMPLE_SHIFT).then_some(serial)
    }

    fn choose_outside(
        &mut self,
        placement: Placement,
        searching: impl FnOnce(Placement) -> bool,
    ) -> RunPlan {
        // A probe and a follow-up must see the same pool snapshot on this call.
        let searching = LazyCell::new(|| searching(placement));
        let active = &self.searching[placement];
        if let Some(mut budget) = active.budget
            && let Some(serial) = self.serial_rival_ns(placement)
        {
            let quiet = self.placement.estimate(placement).unwrap();
            let may_wake = gap_shift(serial, quiet) < MAX_RESAMPLE_SHIFT;
            let wake_loss = quiet - serial;
            let (paid, follow_up) = match budget {
                SearchBudget::Trial => (false, *searching),
                SearchBudget::Active { saved_ns, .. } => {
                    (may_wake && saved_ns > 0 && saved_ns >= wake_loss, false)
                }
            };

            // These comparisons can have opposite winners. Alternating visits must
            // advance both comparisons even when every boundary falls on a ready call.
            if let Some(wall) = active.wall.get()
                && wall < serial
                && (*searching || paid)
            {
                let busy = self.busy_ns[placement].get().unwrap();
                let (execution, measure) = Self::choose_at(
                    self.serial_ns,
                    &mut self.searching[placement].cadence,
                    Some((wall, busy)),
                );
                if execution == RunExecution::Serial {
                    return RunPlan::new(execution, placement, measure);
                }

                // Claim each opportunity under the entry lock. Even a failed or
                // delayed extra sample spends its slot.
                let sample = if !*searching {
                    Some(RunMeasurement::Wake)
                } else if follow_up
                    || measure
                    || (may_wake && budget.take_extra(wake_loss, serial - wall))
                {
                    Some(RunMeasurement::Searching)
                } else {
                    None
                };
                self.searching[placement].budget = (*searching && !follow_up).then_some(budget);
                return RunPlan {
                    execution,
                    placement,
                    sample,
                };
            }

            // Workers may be ready only on calls due to measure serial. Take the
            // pending trial now and leave that measurement for the next ordinary call.
            if follow_up {
                self.searching[placement].budget = None;
                return RunPlan {
                    execution: RunExecution::Parallel,
                    placement,
                    sample: Some(RunMeasurement::Searching),
                };
            }
        }

        // Only an ordinary comparison can spend its scheduled probe.
        let (execution, measure) = self.choose(placement);
        let mut plan = RunPlan::new(execution, placement, measure);
        if measure
            && execution == RunExecution::Parallel
            && self.cadences[placement].since_probe == 0
            && self.challenger(placement).is_some()
        {
            self.searching[placement].budget = None;
            plan.sample = Some(RunMeasurement::Probe {
                searching: *searching,
            });
        }
        plan
    }

    /// Returns the path to run, serial or `placement`, and whether the caller should time it and
    /// record it with [`Policy::record_run`]. The decision is made on that placement's cadence.
    fn choose(&mut self, placement: Placement) -> (RunExecution, bool) {
        let estimates = self.estimates(placement);
        let choice = Self::choose_at(self.serial_ns, &mut self.cadences[placement], estimates);

        // A new ordinary measurement expires the savings. The next caller
        // with searchers can measure again before paying for another wake.
        if choice.1 && self.searching[placement].budget.is_some() {
            self.searching[placement].budget = Some(SearchBudget::Trial);
        }
        choice
    }

    fn choose_at(
        serial_ns: Estimate,
        cadence: &mut Cadence<RunExecution>,
        estimates: Option<(u64, u64)>,
    ) -> (RunExecution, bool) {
        // Seed this placement's estimate with its first call. Until serial is measured, saturating
        // the placement's cadence keeps it due for an immediate boundary. Its next call then offers
        // the serial seed as soon as the parallel estimates land (when the busy time allows).
        //
        // Once serial is measured, the seed leaves the cadence fresh, since the boundary could only
        // probe a path that is already priced.
        let Some((parallel_ns, busy_ns)) = estimates else {
            if serial_ns.get().is_none() {
                cadence.saturate();
            }
            return (RunExecution::Parallel, true);
        };

        // Serial is eligible only while the parallel busy time is below the budget. Periodic
        // parallel samples refresh it, so a shorter busy time can make serial eligible again.
        let can_sample_serial = busy_ns < SERIAL_SAMPLE_BUDGET_NS;

        // Until serial is sampled, parallel is preferred by default and each boundary doubles as
        // the seed slot. The tie adds no gap, and each boundary confirms parallel like any held
        // ordering, so the retries of a seed whose sample never lands back off to the cap.
        let (preferred, loser, winner_ns, loser_ns) = serial_ns.get().map_or(
            (
                RunExecution::Parallel,
                RunExecution::Serial,
                parallel_ns,
                parallel_ns,
            ),
            |serial_ns| match Self::preferred(serial_ns, parallel_ns, busy_ns) {
                RunExecution::Serial => (
                    RunExecution::Serial,
                    RunExecution::Parallel,
                    serial_ns,
                    parallel_ns,
                ),
                RunExecution::Parallel => (
                    RunExecution::Parallel,
                    RunExecution::Serial,
                    parallel_ns,
                    serial_ns,
                ),
            },
        );

        // Exactly one caller crosses the boundary, and a serial seed whose sample never lands is
        // offered again at the next boundary. Only an eligible serial path is seeded or probed. A
        // parallel probe is always allowed, since the capped interval amortizes its cost even when
        // it queues on the pool.
        let probe_allowed = preferred == RunExecution::Serial || can_sample_serial;
        cadence.arbitrate(preferred, loser, winner_ns, loser_ns, probe_allowed)
    }
}

/// Where to record the cost of a successful run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RunMeasurement {
    Ordinary,
    /// The caller spent measured savings to wake idle workers.
    Wake,
    /// A parallel probe scheduled by the ordinary cadence.
    Probe {
        searching: bool,
    },
    /// An outside call that found workers looking for work.
    Searching,
}

/// The decisions for one run and whether the caller should time it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RunPlan {
    /// Whether the run is serial or parallel.
    pub(super) execution: RunExecution,
    /// The placement a parallel run uses. A serial run always carries [`Placement::Wide`].
    pub(super) placement: Placement,
    /// Which cost to record on success, or `None` for an untimed call.
    pub(super) sample: Option<RunMeasurement>,
}

impl RunPlan {
    fn new(execution: RunExecution, placement: Placement, measure: bool) -> Self {
        Self {
            execution,
            placement: if execution == RunExecution::Serial {
                Placement::Wide
            } else {
                placement
            },
            sample: measure.then_some(RunMeasurement::Ordinary),
        }
    }
}

/// The timing of a measured run.
#[derive(Clone, Copy, Debug)]
pub(super) struct RunSample {
    /// The wall time of the run.
    pub(super) wall: Duration,
    /// The time the run's threads spent executing it. A serial run's busy time is its wall time.
    pub(super) busy: Duration,
}

/// A duration as a nanosecond sample, saturating at `u64::MAX`.
fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// A learned choice between the Wide and Local placements.
///
/// Runs confined to one placement record into its estimate without consulting the choice, so
/// either estimate may exist before the first consultation.
#[derive(Clone, Copy, Debug, Default)]
struct Choice {
    /// Estimated wall time of work using Wide placement.
    wide_ns: Estimate,
    /// Estimated wall time of work using Local placement.
    local_ns: Estimate,
    /// The schedule for probing the slower placement.
    cadence: Cadence<Placement>,
}

impl Choice {
    /// The faster placement once both are measured, and Wide until then or on a tie.
    const fn preferred(&self) -> Placement {
        match (self.wide_ns.get(), self.local_ns.get()) {
            (Some(wide_ns), Some(local_ns)) if local_ns < wide_ns => Placement::Local,
            _ => Placement::Wide,
        }
    }

    /// The estimate of `placement`, or `None` until it is measured.
    const fn estimate(&self, placement: Placement) -> Option<u64> {
        match placement {
            Placement::Wide => self.wide_ns.get(),
            Placement::Local => self.local_ns.get(),
        }
    }

    /// Returns the placement to use and whether to measure it.
    ///
    /// A placement without an estimate is timed first, Wide before Local. After that the placement
    /// with the lower wall-time estimate is preferred and the other is probed on this choice's
    /// [`Cadence`].
    ///
    /// The probe interval grows with the slower placement's loss to the faster of the preferred
    /// placement and `rival_ns`. A caller that could still take a path other than the placements
    /// passes that path's wall-time estimate as `rival_ns`, or `None` when it has no such path or
    /// no estimate of it.
    fn choose(&mut self, rival_ns: Option<u64>) -> (Placement, bool) {
        let (Some(wide_ns), Some(local_ns)) = (self.wide_ns.get(), self.local_ns.get()) else {
            // Saturating the cadence keeps the choice due for a boundary while it seeds, so the
            // call after the seeds probes the loser.
            self.cadence.saturate();
            let placement = if self.wide_ns.get().is_none() {
                Placement::Wide
            } else {
                Placement::Local
            };
            return (placement, true);
        };

        let (preferred, loser, winner_ns, loser_ns) = match self.preferred() {
            Placement::Local => (Placement::Local, Placement::Wide, local_ns, wide_ns),
            Placement::Wide => (Placement::Wide, Placement::Local, wide_ns, local_ns),
        };
        let winner_ns = rival_ns.map_or(winner_ns, |rival_ns| rival_ns.min(winner_ns));
        self.cadence
            .arbitrate(preferred, loser, winner_ns, loser_ns, true)
    }

    /// Folds `sample_ns`, in nanoseconds, into the estimate of `placement`.
    fn record(&mut self, placement: Placement, sample_ns: u64) {
        match placement {
            Placement::Wide => self.wide_ns.record(sample_ns),
            Placement::Local => self.local_ns.record(sample_ns),
        }
    }

    /// Records a spawned root's descendant-placement sample. Lower samples of the currently
    /// losing placement take effect immediately so its infrequent probes do not retain old delays.
    fn record_spawn(&mut self, placement: Placement, sample_ns: u64) {
        let loser = placement != self.preferred();
        let estimate = match placement {
            Placement::Wide => &mut self.wide_ns,
            Placement::Local => &mut self.local_ns,
        };
        match estimate.get() {
            Some(current) if loser && sample_ns < current => *estimate = Estimate::Live(sample_ns),
            _ => estimate.record(sample_ns),
        }
    }
}

/// Token of one spawn of an outside thread whose result is still outstanding. An offloaded job's
/// token is released when its future takes the result or is dropped, or, when the future is
/// dropped before the job finishes, when the job sends its result. An inline job holds it from
/// the end of the job until its future is first polled or dropped.
pub(super) struct InFlightGuard {
    _token: Arc<()>,
}

/// Timing state for one spawn [`Key`].
///
/// Since the policy cannot observe work the caller overlaps with an offloaded job, it prefers
/// inline only when the job's estimated wall time is no greater than both the caller's round-trip
/// overhead EWMA and [`SPAWN_INLINE_BUDGET_NS`]. The overhead includes channel setup, queueing,
/// worker wake, result send, task wake, and the observing poll.
///
/// A caller that polls late includes the delay between job completion and polling in its overhead
/// samples. That biases the decision toward inline. The budget limits the estimated cost admitted
/// onto the calling task, and a thread's [`OutsideBudget`] bounds the inline burst work admitted
/// onto a thread that already has an unfinished or unpolled spawn of its own.
///
/// The job's wall time is tracked per execution path. The worker's execution time can include the
/// cost of accessing data from another core, so the decision uses the inline wall-time estimate
/// once one exists. While offload is preferred, its probe boundary runs inline whenever the worker
/// wall-time estimate fits the budget, so an entry seeded into offload can still sample inline.
#[derive(Clone, Copy, Debug, Default)]
struct SpawnEntry {
    /// Descendant placement, chosen and trained only by admitted external roots on grouped pools.
    placement: Choice,
    /// The hand-off overhead: the time from channel setup to observed result of a job offloaded
    /// from outside the pool, minus the job's own wall time.
    overhead_ns: Estimate,
    /// The job's own wall time on a pool worker.
    job_ns: Estimate,
    /// The job's own wall time inline on the calling task.
    inline_ns: Estimate,
    /// The round-trip overhead of jobs that workers keep in their own pools. Such a worker may run
    /// the job itself while it waits, so its overhead is not a hand-off's.
    own_overhead_ns: Estimate,
    /// The cadences on which each [`Spawner`] arbitrates inline against its overhead, indexed by
    /// spawner. Workers compare against their own overhead, so their probes must not consume the
    /// slots of outside callers.
    cadences: [Cadence<SpawnExecution>; 2],
    /// Unseeded calls counted from the one that claimed the cold seed of each spawner, modulo
    /// [`RESAMPLE_INTERVAL`]. Zero when the next unseeded call should measure, which a recorded
    /// round trip or a cancelled seed also restores.
    seed_in_flight: [u32; 2],
}

impl SpawnEntry {
    /// Returns the cost checked against [`OutsideBudget`] for a caller outside the pool, or `None`
    /// until both outside offload estimates exist: the inline wall-time estimate when inline is
    /// preferred, or `job_ns` when offload is preferred and an inline choice is a recovery probe.
    fn outside_bound(&self) -> Option<u64> {
        let (Some(overhead_ns), Some(job_ns)) = (self.overhead_ns.get(), self.job_ns.get()) else {
            return None;
        };
        let bound = self.inline_ns.get().unwrap_or(job_ns);
        if bound > overhead_ns.min(SPAWN_INLINE_BUDGET_NS) {
            Some(job_ns)
        } else {
            Some(bound)
        }
    }

    /// Decides, on `spawner`'s cadence, whether its call runs inline or offloaded and whether the
    /// caller should time it.
    #[cfg(test)]
    fn choose(&mut self, spawner: Spawner, budget: u64) -> (SpawnExecution, bool) {
        let (execution, measure, _) = self.choose_with_seed(spawner, budget);
        (execution, measure)
    }

    /// Decides, on `spawner`'s cadence, whether its call runs inline or offloaded, whether the
    /// caller should time it, and whether the entry is still unseeded for `spawner`. A worker
    /// compares inline against the overhead kept for workers, and a caller outside the pool
    /// against the hand-off overhead. `budget` caps the job wall eligible for inlining.
    fn choose_with_seed(&mut self, spawner: Spawner, budget: u64) -> (SpawnExecution, bool, bool) {
        let spawner_idx = spawner as usize;
        let overhead_ns = match spawner {
            Spawner::Worker => self.own_overhead_ns,
            Spawner::Outside => self.overhead_ns,
        };
        let cadence = &mut self.cadences[spawner_idx];

        // Seed both offload estimates before ever inlining. Measure one in-flight seed per
        // resample interval so concurrent cold-start bursts do not stampede the overhead estimate.
        let (Some(overhead_ns), Some(job_ns)) = (overhead_ns.get(), self.job_ns.get()) else {
            cadence.saturate();
            let in_flight = &mut self.seed_in_flight[spawner_idx];
            let measure = *in_flight == 0;
            *in_flight = (*in_flight + 1) % RESAMPLE_INTERVAL;
            return (SpawnExecution::Offload, measure, true);
        };

        // Ties favor inline to avoid a pool wake. Inline probes use the worker's wall-time
        // estimate to check the budget, allowing an old, high inline estimate to recover.
        // Offload probes are always allowed so the job and overhead estimates stay current.
        let bound = self.inline_ns.get().unwrap_or(job_ns);
        let threshold = overhead_ns.min(budget);
        let (preferred, loser, winner_ns, loser_ns, probe_allowed) = if bound > threshold {
            (
                SpawnExecution::Offload,
                SpawnExecution::Inline,
                threshold,
                bound,
                job_ns < budget,
            )
        } else {
            (
                SpawnExecution::Inline,
                SpawnExecution::Offload,
                bound,
                threshold,
                true,
            )
        };
        let (execution, measure) =
            cadence.arbitrate(preferred, loser, winner_ns, loser_ns, probe_allowed);
        (execution, measure, false)
    }
}

/// Per-thread leaky inline burst budget and overlap tracker for callers outside the pool.
///
/// Time spent running inline spawns drains `remaining_ns` down to [`SPAWN_INLINE_FLOOR_NS`], and
/// time spent outside `Strategy::spawn` refills it up to [`SPAWN_INLINE_BUDGET_NS`]. A caller with
/// no unpolled or unfinished spawn of its own keeps the full [`SPAWN_INLINE_BUDGET_NS`] cap, while
/// a call submitted while an earlier spawn of the thread is still unpolled or unfinished must fit
/// `remaining_ns` to run inline, so bursts spill onto pool workers after ~1ms of inline work. An
/// inline micro-job at or below the floor takes no token, so its unpolled future does not count
/// as overlap for a later, larger job.
struct OutsideBudget {
    /// Remaining inline allowance in nanoseconds, clamped to `[SPAWN_INLINE_FLOOR_NS,
    /// SPAWN_INLINE_BUDGET_NS]`.
    remaining_ns: u64,
    /// Timestamp of the latest budget update or top-level offload submission on this thread.
    last_mark: Option<Instant>,
    /// Estimated nanoseconds spent in top-level clock-free micro-jobs since `last_mark`.
    unmeasured_inline_ns: u64,
    /// Nesting depth of active timed inline outside `spawn` calls on this thread.
    inline_depth: u32,
    /// Nesting depth of clock-free micro-jobs running on this thread.
    micro_depth: u32,
    /// Lazily allocated token cloned into an [`InFlightGuard`] for each offloaded spawn of this
    /// thread and for each inline spawn above the micro-job floor. Because guards only drop and
    /// never clone, `Arc::strong_count > 1` reports live overlap on this thread even when futures
    /// complete or drop on other threads.
    in_flight: Option<Arc<()>>,
}

impl OutsideBudget {
    const fn new() -> Self {
        Self {
            remaining_ns: SPAWN_INLINE_BUDGET_NS,
            last_mark: None,
            unmeasured_inline_ns: 0,
            inline_depth: 0,
            micro_depth: 0,
            in_flight: None,
        }
    }

    /// Whether this thread currently has an unpolled or unfinished spawn of its own.
    fn has_in_flight(&self) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|token| Arc::strong_count(token) > 1)
    }

    /// Whether an inline job estimated at `bound_ns` goes to the pool instead: the thread has an
    /// unpolled or unfinished spawn of its own and the job exceeds what is left of its allowance.
    fn spills(&self, bound_ns: u64) -> bool {
        self.has_in_flight() && bound_ns > self.remaining_ns
    }

    /// Clones the token for a spawn of this thread that is now unfinished or unpolled.
    fn begin_in_flight(&mut self) -> InFlightGuard {
        let token = self.in_flight.get_or_insert_with(|| Arc::new(()));
        InFlightGuard {
            _token: Arc::clone(token),
        }
    }

    /// Advances the leaky bucket to `now`, refilling for time spent outside `spawn` or draining
    /// for time spent inside an enclosing inline `spawn`.
    fn advance_to(&mut self, now: Instant) {
        let unmeasured = if self.inline_depth == 0 {
            core::mem::take(&mut self.unmeasured_inline_ns)
        } else {
            0
        };
        if let Some(prev) = self.last_mark {
            let delta = nanos(now.saturating_duration_since(prev));
            if self.inline_depth == 0 {
                let refill = delta.saturating_sub(unmeasured) >> OUTSIDE_REFILL_SHIFT;
                self.remaining_ns = self
                    .remaining_ns
                    .saturating_add(refill)
                    .min(SPAWN_INLINE_BUDGET_NS);
            } else {
                self.remaining_ns = self
                    .remaining_ns
                    .saturating_sub(delta)
                    .max(SPAWN_INLINE_FLOOR_NS);
            }
        }
        self.last_mark = Some(now);
    }

    /// Drains an estimated micro-job duration without reading the system clock. A call nested in a
    /// timed inline `spawn` is covered by `exit_inline`, and a call nested in another micro-job is
    /// covered by that job's estimate.
    fn drain_estimated(&mut self, estimated_ns: u64) {
        if self.inline_depth == 0 && self.micro_depth == 0 {
            self.remaining_ns = self
                .remaining_ns
                .saturating_sub(estimated_ns)
                .max(SPAWN_INLINE_FLOOR_NS);
            self.unmeasured_inline_ns = self.unmeasured_inline_ns.saturating_add(estimated_ns);
        }
    }

    const fn enter_inline(&mut self) {
        self.inline_depth = self.inline_depth.saturating_add(1);
    }

    /// Enters a timed inline job that arrived at `start`. With `track`, the job leaves an overlap
    /// token on its ready future when it finishes.
    const fn begin_inline(&mut self, start: Instant, track: bool) -> OutsideInlineGuard {
        self.enter_inline();
        OutsideInlineGuard {
            start: Some(start),
            track,
            finished: false,
        }
    }

    /// Enters a clock-free micro-job. Its estimate covers the micro-jobs nested in it.
    const fn begin_micro(&mut self) -> OutsideInlineGuard {
        self.micro_depth = self.micro_depth.saturating_add(1);
        OutsideInlineGuard {
            start: None,
            track: false,
            finished: false,
        }
    }

    fn exit_inline(&mut self, end: Instant) {
        self.advance_to(end);
        self.inline_depth = self.inline_depth.saturating_sub(1);
    }

    const fn end_offload_setup(&mut self, now: Instant) {
        if self.inline_depth == 0 {
            self.last_mark = Some(now);
            self.unmeasured_inline_ns = 0;
        }
    }
}

thread_local! {
    static OUTSIDE_BUDGET: RefCell<OutsideBudget> = const { RefCell::new(OutsideBudget::new()) };
}

/// Guard tracking an outside caller's inline `Strategy::spawn` execution.
pub(super) struct OutsideInlineGuard {
    /// When a timed job arrived, or `None` for a clock-free micro-job.
    start: Option<Instant>,
    /// Whether the job's ready future holds an overlap token until its first poll or drop.
    track: bool,
    finished: bool,
}

impl OutsideInlineGuard {
    /// Records normal completion of the inline job and returns its elapsed wall duration along with
    /// any overlap token to hold until the returned future is polled or dropped. The token starts
    /// here and not when the job starts, so a spawn the job makes and waits for does not count
    /// the job that is running it as overlap. A clock-free micro-job reads no clock and returns a
    /// zero duration and no token.
    pub(super) fn finish(mut self) -> (Duration, Option<InFlightGuard>) {
        self.finished = true;
        let Some(start) = self.start else {
            OUTSIDE_BUDGET.with_borrow_mut(|budget| {
                budget.micro_depth = budget.micro_depth.saturating_sub(1);
            });
            return (Duration::ZERO, None);
        };
        let end = Instant::now();
        let in_flight = OUTSIDE_BUDGET.with_borrow_mut(|budget| {
            budget.exit_inline(end);
            self.track.then(|| budget.begin_in_flight())
        });
        (end.saturating_duration_since(start), in_flight)
    }
}

impl Drop for OutsideInlineGuard {
    fn drop(&mut self) {
        if !self.finished {
            OUTSIDE_BUDGET.with_borrow_mut(|budget| match self.start {
                Some(_) => budget.exit_inline(Instant::now()),
                None => budget.micro_depth = budget.micro_depth.saturating_sub(1),
            });
        }
    }
}

/// Marks the end of offload submission setup so time spent inside `spawn` does not refill the
/// calling thread's inline budget.
pub(super) fn end_outside_offload_setup() {
    let now = Instant::now();
    OUTSIDE_BUDGET.with_borrow_mut(|budget| budget.end_offload_setup(now));
}

/// The calling thread's count of timed inline outside spawns still executing.
#[cfg(test)]
pub(super) fn outside_inline_depth() -> u32 {
    OUTSIDE_BUDGET.with_borrow(|budget| budget.inline_depth)
}

/// Whether the calling thread currently holds an unpolled or unfinished outside spawn token.
#[cfg(test)]
pub(super) fn outside_has_in_flight() -> bool {
    OUTSIDE_BUDGET.with_borrow(OutsideBudget::has_in_flight)
}

fn update_ewma(current: u64, next: u64) -> u64 {
    let weighted = u128::from(current) * u128::from(EWMA_PREVIOUS_WEIGHT)
        + u128::from(next) * u128::from(EWMA_NEXT_WEIGHT);
    (weighted / u128::from(EWMA_WEIGHT))
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Returns the power-of-two bucket of `len`. Bucketing bounds policy growth and avoids overfitting
/// to tiny input differences.
const fn len_bucket(len: usize) -> u8 {
    if len == 0 {
        0
    } else {
        (usize::BITS - len.leading_zeros()) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Cadence, Choice, MAX_RESAMPLE_SHIFT, PREFERRED_SAMPLE_INTERVAL, Placement, Policy, Pools,
        RESAMPLE_INTERVAL, RunEntry, RunExecution, RunMeasurement, RunPlan, RunSample,
        SPAWN_INLINE_BUDGET_NS, SpawnEntry, SpawnExecution, SpawnPlan, Spawner, nanos,
    };
    use commonware_utils::Widen;
    use std::{cell::Cell, panic::Location, time::Duration};

    /// The strategy parallelism the tests plan with.
    const PARALLELISM: usize = 4;

    /// The busy time of a run that keeps [`PARALLELISM`] workers busy for `wall`, whatever
    /// parallelism its key carries.
    fn perfect_busy(wall: Duration) -> Duration {
        wall * PARALLELISM as u32
    }

    impl Policy {
        /// Records a run that followed `plan` with wall time `wall`, taking a parallel run's busy
        /// time from [`perfect_busy`].
        fn record_perfect_run(
            &self,
            caller: &'static Location<'static>,
            len: usize,
            work: usize,
            parallelism: usize,
            plan: RunPlan,
            wall: Duration,
        ) {
            let sample = RunSample {
                wall,
                busy: perfect_busy(wall),
            };
            self.record_run(caller, len, work, parallelism, plan, sample);
        }
    }

    impl RunEntry {
        /// Records a serial run, or a Wide parallel run with its busy time from [`perfect_busy`].
        pub(super) fn record(&mut self, execution: RunExecution, elapsed: Duration) {
            match execution {
                RunExecution::Serial => self.serial_ns.record(nanos(elapsed)),
                RunExecution::Parallel => {
                    self.record_parallel(Placement::Wide, elapsed, perfect_busy(elapsed))
                }
            }
        }

        /// Records a parallel run on `placement` with wall time `elapsed` and busy time `busy`.
        fn record_parallel(&mut self, placement: Placement, elapsed: Duration, busy: Duration) {
            self.placement.record(placement, nanos(elapsed));
            self.busy_ns[placement].record(nanos(busy));
        }
    }

    /// The placements of a caller outside the strategy's pool.
    const EITHER: Pools = Pools::Either;

    /// The placements of a caller confined to `placement`.
    const fn confined(placement: Placement) -> Pools {
        Pools::Fixed(placement)
    }

    /// The placement other than `placement`.
    const fn other(placement: Placement) -> Placement {
        match placement {
            Placement::Wide => Placement::Local,
            Placement::Local => Placement::Wide,
        }
    }

    /// A plan that runs `execution` for `spawner` without a learned placement and is timed when
    /// `measure` holds.
    const fn spawn_plan(execution: SpawnExecution, spawner: Spawner, measure: bool) -> SpawnPlan {
        SpawnPlan {
            execution,
            spawner,
            placement: None,
            measure,
            spilled: false,
        }
    }

    /// Chooses for `entry` on its preferred placement's cadence.
    fn choose(entry: &mut RunEntry) -> (RunExecution, bool) {
        entry.choose(entry.placement.preferred())
    }

    /// The path `entry` prefers between serial and its preferred placement.
    fn preferred(entry: &RunEntry) -> RunExecution {
        RunEntry::preferred(
            entry.serial_ns.get().unwrap(),
            entry.parallel_ns().unwrap(),
            entry.busy_ns[entry.placement.preferred()].get().unwrap(),
        )
    }

    #[test]
    fn starts_parallel_then_seeds_serial_immediately() {
        let mut entry = RunEntry::default();

        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
        entry.record(RunExecution::Parallel, Duration::from_micros(100));

        // The busy time fits the budget, so the serial seed is offered on the very next
        // call rather than after a full interval.
        assert_eq!(choose(&mut entry), (RunExecution::Serial, true));
        entry.record(RunExecution::Serial, Duration::from_micros(95));

        // With both estimates seeded, the boundary resumes its normal cadence.
        for i in 1..RESAMPLE_INTERVAL {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Serial, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
    }

    #[test]
    fn defers_serial_seed_when_busy_time_exceeds_budget() {
        let mut entry = RunEntry::default();

        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
        entry.record(RunExecution::Parallel, Duration::from_millis(10));

        // The busy time (10ms on each of 4 workers) is over budget, so the immediate boundary
        // refreshes parallel instead of seeding serial and the cadence resets to a full interval.
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
        assert!(entry.serial_ns.get().is_none());
        for i in 1..RESAMPLE_INTERVAL {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
    }

    #[test]
    fn never_seeds_serial_when_busy_time_exceeds_budget() {
        // A serial pass costs about the parallel run's busy time. When that exceeds the budget,
        // the policy biases to parallel without ever paying a serial sample.
        let mut entry = RunEntry::default();

        entry.record(RunExecution::Parallel, Duration::from_millis(10));

        for i in 1..=(2 * RESAMPLE_INTERVAL) {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert!(entry.serial_ns.get().is_none());
    }

    #[test]
    fn never_runs_serial_on_big_work() {
        // A 25ms parallel run on 12 workers is busy for well over the serial budget.
        // Repeated calls at that cost must never run serial.
        let mut entry = RunEntry::default();
        let (wall, busy) = (Duration::from_millis(25), Duration::from_millis(300));
        entry.record_parallel(Placement::Wide, wall, busy);

        for _ in 0..10_000 {
            let (execution, measure) = choose(&mut entry);
            assert_eq!(execution, RunExecution::Parallel);
            if measure {
                entry.record_parallel(Placement::Wide, wall, busy);
            }
        }
        assert!(entry.serial_ns.get().is_none());
    }

    #[test]
    fn big_serial_estimate_biases_parallel() {
        // Both estimates exceed the budget and serial nominally wins the comparison, but the
        // policy only arbitrates small cases. Big work runs parallel outright, and the serial
        // probe stays suppressed because the parallel busy time is over budget too.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_millis(30));
        entry.record(RunExecution::Serial, Duration::from_millis(12));

        for _ in 0..(2 * RESAMPLE_INTERVAL) {
            let (execution, _) = choose(&mut entry);
            assert_eq!(execution, RunExecution::Parallel);
        }
    }

    #[test]
    fn busy_gates_preferred_serial() {
        // A workload grew within its bucket. Parallel takes 25ms on 12 workers (300ms busy, well
        // over budget), but a stale serial estimate from a smaller input claims 8ms. The live
        // busy-time estimate must keep serial from running.
        let mut entry = RunEntry::default();
        entry.record_parallel(
            Placement::Wide,
            Duration::from_millis(25),
            Duration::from_millis(300),
        );
        entry.record(RunExecution::Serial, Duration::from_millis(8));

        for _ in 0..(2 * RESAMPLE_INTERVAL) {
            let (execution, _) = choose(&mut entry);
            assert_eq!(execution, RunExecution::Parallel);
        }
    }

    /// Recording a serial run leaves the parallel busy-time estimate that gates serial untouched.
    #[test]
    fn serial_runs_leave_the_busy_estimate_untouched() {
        // Record runs with explicit wall and busy times, and read back the Wide busy-time estimate.
        let policy = Policy::default();
        let location = Location::caller();
        let plan = |execution| RunPlan {
            execution,
            placement: Placement::Wide,
            sample: Some(RunMeasurement::Ordinary),
        };
        let record = |execution, wall: u64, busy: u64| {
            let sample = RunSample {
                wall: Duration::from_millis(wall),
                busy: Duration::from_millis(busy),
            };
            policy.record_run(location, 10, 10, PARALLELISM, plan(execution), sample);
        };
        let busy = || {
            policy
                .run_busy_estimates(location, 10, 10, PARALLELISM)
                .and_then(|(wide, _)| wide)
        };

        // A serial run alone leaves no busy-time estimate.
        record(RunExecution::Serial, 5, 5);
        assert_eq!(busy(), None);

        // A later serial run leaves the parallel run's 3ms busy time in place, and the Wide run
        // leaves the Local estimate empty.
        record(RunExecution::Parallel, 1, 3);
        record(RunExecution::Serial, 50, 50);
        assert_eq!(busy(), Some(3_000_000));
        let local = policy
            .run_busy_estimates(location, 10, 10, PARALLELISM)
            .and_then(|(_, local)| local);
        assert_eq!(local, None);
    }

    /// Each placement gates serial on the busy time of its own runs, independently of the other
    /// placement.
    #[test]
    fn placements_gate_serial_on_their_own_busy_time() {
        // Wide runs are busy for 300ms, Local runs for 6ms, and serial beats Local's 8ms wall time.
        let mut entry = RunEntry::default();
        entry.record_parallel(
            Placement::Wide,
            Duration::from_millis(25),
            Duration::from_millis(300),
        );
        entry.record_parallel(
            Placement::Local,
            Duration::from_millis(8),
            Duration::from_millis(6),
        );
        entry.record(RunExecution::Serial, Duration::from_millis(5));

        // Serial rivals and wins against Local, while Wide's busy time keeps it out.
        assert_eq!(entry.serial_rival_ns(Placement::Local), Some(5_000_000));
        assert_eq!(entry.serial_rival_ns(Placement::Wide), None);
        assert_eq!(entry.choose(Placement::Local).0, RunExecution::Serial);
        assert_eq!(entry.choose(Placement::Wide).0, RunExecution::Parallel);
    }

    /// Queueing that lifts a parallel run's wall time to 25ms leaves its 2ms busy time within the
    /// budget, so a faster 5ms serial path is seeded at once and then preferred.
    #[test]
    fn queueing_does_not_gate_serial() {
        // Parallel seeds with a queued run, serial seeds on the next call, and serial is preferred.
        let mut entry = RunEntry::default();
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
        entry.record_parallel(
            Placement::Wide,
            Duration::from_millis(25),
            Duration::from_millis(2),
        );
        assert_eq!(choose(&mut entry), (RunExecution::Serial, true));
        entry.record(RunExecution::Serial, Duration::from_millis(5));
        assert_eq!(preferred(&entry), RunExecution::Serial);

        // Parallel is five times slower, so serial runs until the boundary `RESAMPLE_INTERVAL << 4`
        // calls later.
        for i in 1..(RESAMPLE_INTERVAL << 4) {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Serial, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
    }

    #[test]
    fn prefers_serial_when_faster() {
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(95));

        assert_eq!(choose(&mut entry), (RunExecution::Serial, false));
    }

    #[test]
    fn prefers_parallel_when_it_wins_wall_time() {
        // Serial is only 2x slower in wall time (cheaper in worker time on a 4-thread pool),
        // but the policy optimizes latency: parallel wins.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(200));

        assert_eq!(choose(&mut entry), (RunExecution::Parallel, false));
    }

    #[test]
    fn prefers_serial_on_tie() {
        // Equal wall time: serial occupies one worker instead of the whole pool.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(100));

        assert_eq!(choose(&mut entry), (RunExecution::Serial, false));
    }

    #[test]
    fn pre_seed_parallel_samples_blend() {
        // Before serial is seeded there is no loser. Parallel samples smooth into the EWMA, so a
        // single outlier (a contended call) cannot swing either estimate.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_millis(10));
        entry.record(RunExecution::Parallel, Duration::from_millis(20));

        assert_eq!(entry.parallel_ns(), Some(12_000_000));
        assert_eq!(entry.busy_ns[Placement::Wide].get(), Some(48_000_000));
    }

    #[test]
    fn blends_preferred_samples_with_integer_math() {
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_nanos(1000));
        entry.record(RunExecution::Serial, Duration::from_nanos(100));

        // Serial is preferred, so further serial samples blend 4:1.
        entry.record(RunExecution::Serial, Duration::from_nanos(200));

        assert_eq!(entry.serial_ns.get(), Some(120));
    }

    #[test]
    fn blends_preferred_parallel_samples() {
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_nanos(100));
        entry.record(RunExecution::Serial, Duration::from_nanos(1000));

        // Parallel is preferred, so further parallel samples blend 4:1.
        entry.record(RunExecution::Parallel, Duration::from_nanos(200));

        assert_eq!(entry.parallel_ns(), Some(120));
    }

    #[test]
    fn probes_blend_into_stale_estimates() {
        // One probe moves an established estimate by a fifth of the gap.
        let mut entry = RunEntry::default();
        for _ in 0..2 {
            entry.record(RunExecution::Parallel, Duration::from_millis(25));
            entry.record(RunExecution::Serial, Duration::from_millis(100));
        }

        entry.record(RunExecution::Serial, Duration::from_millis(5));

        assert_eq!(entry.serial_ns.get(), Some(81_000_000));
        assert_eq!(preferred(&entry), RunExecution::Parallel);
    }

    #[test]
    fn seeds_serial_once_busy_time_shrinks_into_budget() {
        // The busy-time estimate is live, so a key that starts over budget seeds serial at the
        // first boundary after refreshes shrink it into the budget.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_millis(10));

        for _ in 1..RESAMPLE_INTERVAL {
            let (execution, measure) = choose(&mut entry);
            assert_eq!(execution, RunExecution::Parallel);
            if measure {
                entry.record(RunExecution::Parallel, Duration::from_micros(100));
            }
        }
        assert_eq!(choose(&mut entry), (RunExecution::Serial, true));
    }

    #[test]
    fn resamples_other_execution() {
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(80));

        for i in 1..RESAMPLE_INTERVAL {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Serial, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
    }

    #[test]
    fn resamples_serial_when_parallel_wins() {
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(150));

        for i in 1..RESAMPLE_INTERVAL {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Serial, true));
    }

    #[test]
    fn resample_interval_doubles_per_slowdown_multiple() {
        // Parallel lost by 2x-3x, so the probe interval doubles once.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(250));
        entry.record(RunExecution::Serial, Duration::from_micros(100));

        for i in 1..(2 * RESAMPLE_INTERVAL) {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Serial, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
    }

    #[test]
    fn resample_interval_is_capped() {
        // Serial lost by 9x, so the interval shift is capped and the probe still happens.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(900));

        let interval = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;
        for i in 1..interval {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Serial, true));
    }

    /// A stale parallel estimate that lost to serial is probed on the cadence until the probes
    /// bring it under serial, and the preference flips.
    #[test]
    fn recovers_from_stale_estimate() {
        // An established parallel estimate of 2ms favors serial at 1ms. The 8ms busy time fits
        // the budget, so probes can discover parallel's current cost of 0.5ms.
        let mut entry = RunEntry::default();
        for _ in 0..2 {
            entry.record(RunExecution::Parallel, Duration::from_millis(2));
            entry.record(RunExecution::Serial, Duration::from_millis(1));
        }
        assert_eq!(preferred(&entry), RunExecution::Serial);

        // Keep serial at 1ms while probes measure parallel at 0.5ms, until parallel becomes
        // preferred.
        let mut probes = 0;
        let mut flipped_at = None;
        for i in 1..=2_000 {
            if preferred(&entry) == RunExecution::Parallel {
                flipped_at = Some(i - 1);
                break;
            }
            let (execution, measure) = choose(&mut entry);
            match execution {
                RunExecution::Parallel => {
                    assert!(measure);
                    probes += 1;
                    entry.record(RunExecution::Parallel, Duration::from_micros(500));
                }
                RunExecution::Serial => {
                    if measure {
                        entry.record(RunExecution::Serial, Duration::from_millis(1));
                    }
                }
            }
        }

        // The estimate converges 2 -> 1.7 -> 1.46 -> 1.268 -> 1.1144 -> 0.99152ms over five probes.
        // The first probe comes 200 calls in, since parallel trails by 2x.
        //
        // That probe brings parallel within 2x, a whole multiple closer, so the next probe comes
        // 100 calls later and resets the confirmations. Each later probe confirms that serial still
        // wins, so the intervals run 100, 200, and 400, and the flip happens at call 1,000.
        assert_eq!(probes, 5);
        assert_eq!(flipped_at, Some(1_000));
    }

    #[test]
    fn seed_offered_once_per_interval() {
        // Exactly one caller crosses the probe boundary and receives the serial seed, so
        // concurrent callers cannot herd onto serial. A seed whose sample never lands (the
        // call panicked) is offered again at the next boundary, so the key never wedges.
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(250));

        for round in 0..2 {
            for i in 1..RESAMPLE_INTERVAL {
                assert_eq!(
                    choose(&mut entry),
                    (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0),
                    "round {round}"
                );
            }
            assert_eq!(choose(&mut entry), (RunExecution::Serial, true));
        }

        // Each boundary confirms parallel, so the later retries back off to the capped interval
        // and then keep coming at it.
        let cap = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;
        let seeds: Vec<_> = (2 * RESAMPLE_INTERVAL + 1..=4 * cap)
            .filter(|_| choose(&mut entry) == (RunExecution::Serial, true))
            .collect();
        assert_eq!(seeds, [400, 800, 1_600, 3_200, 6_400, 9_600, 12_800]);

        entry.record(RunExecution::Serial, Duration::from_millis(1));
        assert_eq!(choose(&mut entry).0, RunExecution::Parallel);
    }

    /// Serial is probed at the capped interval while the parallel busy time fits the budget, even
    /// when its own estimate is over the budget, so a stale estimate can recover.
    #[test]
    fn probes_big_serial_when_busy_time_is_affordable() {
        let mut entry = RunEntry::default();
        for _ in 0..2 {
            entry.record(RunExecution::Parallel, Duration::from_micros(500));
            entry.record(RunExecution::Serial, Duration::from_millis(15));
        }
        assert_eq!(preferred(&entry), RunExecution::Parallel);

        // Slowdown 15ms / 500us = 30 caps the shift, so the probe fires at 100 << 5 calls.
        let interval = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;
        for i in 1..interval {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Serial, true));

        // The probe's sample blends into the stale estimate, closing a fifth of the gap.
        entry.record(RunExecution::Serial, Duration::from_micros(300));
        assert_eq!(entry.serial_ns.get(), Some(12_060_000));
    }

    /// Work that grows within its bucket until serial exceeds the budget, and later settles where
    /// serial is affordable and faster, has serial probed within one capped interval and preferred
    /// again by the next. No busy level recorded while the work was grown may suppress the probes.
    #[test]
    fn serial_is_rediscovered_after_growth_settles() {
        let policy = Policy::default();
        let location = Location::caller();
        let ms = Duration::from_millis;
        let us = Duration::from_micros;
        let interval = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;
        let run = |serial: Duration, parallel: Duration, busy: Duration| {
            let plan = policy.choose_run(
                location,
                10,
                10,
                PARALLELISM,
                confined(Placement::Wide),
                |_| false,
            );
            if plan.sample.is_some() {
                let sample = match plan.execution {
                    RunExecution::Serial => RunSample {
                        wall: serial,
                        busy: serial,
                    },
                    RunExecution::Parallel => RunSample {
                        wall: parallel,
                        busy,
                    },
                };
                policy.record_run(location, 10, 10, PARALLELISM, plan, sample);
            }
            plan.execution
        };

        // Serial at 5ms is preferred over parallel at 25ms wall and 2ms busy.
        for _ in 0..(2 * PREFERRED_SAMPLE_INTERVAL) {
            run(ms(5), ms(25), ms(2));
        }
        assert_eq!(run(ms(5), ms(25), ms(2)), RunExecution::Serial);

        // The work grows: serial reads 11.5ms, and the preference flips one parallel sample before
        // the next boundary, so the first probe of serial sees a busy estimate refreshed once. The
        // grown work persists through the later probes.
        for _ in 0..interval {
            run(us(11_500), ms(25), us(4_600));
        }
        assert_eq!(run(us(11_500), ms(25), us(4_600)), RunExecution::Parallel);

        // The work settles where serial takes 7ms and parallel is busy for 2.8ms.
        let settled: Vec<_> = (0..(2 * interval))
            .map(|_| run(ms(7), ms(25), us(2_800)))
            .collect();
        let probe = settled
            .iter()
            .position(|&execution| execution == RunExecution::Serial);
        assert!(
            probe.is_some_and(|call| call < interval as usize),
            "serial must be probed within one capped interval once affordable"
        );
        assert_eq!(
            settled.last(),
            Some(&RunExecution::Serial),
            "serial must be preferred again"
        );
    }

    /// The established serial estimate stays above parallel after one unusually fast sample.
    #[test]
    fn fast_sample_preserves_established_preference() {
        let mut entry = RunEntry::default();
        for _ in 0..2 {
            entry.record(RunExecution::Parallel, Duration::from_micros(800));
            entry.record(RunExecution::Serial, Duration::from_millis(3));
        }
        assert_eq!(preferred(&entry), RunExecution::Parallel);

        // One fast serial sample moves the estimate by a fifth of the gap.
        entry.record(RunExecution::Serial, Duration::from_micros(20));

        assert_eq!(entry.serial_ns.get(), Some(2_404_000));
        assert_eq!(preferred(&entry), RunExecution::Parallel);
    }

    #[test]
    fn refreshes_preferred_parallel_sample() {
        let mut entry = RunEntry::default();
        entry.record(RunExecution::Parallel, Duration::from_micros(100));
        entry.record(RunExecution::Serial, Duration::from_micros(410));

        for i in 1..PREFERRED_SAMPLE_INTERVAL {
            assert_eq!(
                choose(&mut entry),
                (RunExecution::Parallel, i % PREFERRED_SAMPLE_INTERVAL == 0)
            );
        }
        assert_eq!(choose(&mut entry), (RunExecution::Parallel, true));
    }

    /// Drives `cadence` through `calls` calls of a race that `preferred` wins in 1,000ns against
    /// the other path's `loser_ns`, and returns the calls, counted from one, that crossed a
    /// boundary. Each boundary must be timed and must run the other path exactly when
    /// `probe_allowed`.
    fn boundaries(
        cadence: &mut Cadence<RunExecution>,
        calls: u32,
        preferred: RunExecution,
        loser_ns: u64,
        probe_allowed: bool,
    ) -> Vec<u32> {
        let loser = match preferred {
            RunExecution::Serial => RunExecution::Parallel,
            RunExecution::Parallel => RunExecution::Serial,
        };
        (1..=calls)
            .filter(|call| {
                let (path, measure) =
                    cadence.arbitrate(preferred, loser, 1_000, loser_ns, probe_allowed);
                let boundary = cadence.since_probe == 0;
                assert!(
                    !boundary || measure,
                    "call {call}: a boundary must be timed"
                );
                assert_eq!(
                    path == loser,
                    boundary && probe_allowed,
                    "call {call}: the loser must run exactly at an allowed boundary"
                );
                boundary
            })
            .collect()
    }

    /// Each confirming boundary doubles the probe interval, from the base interval or from the
    /// gap's doublings, up to the cap.
    #[test]
    fn cadence_backs_off_after_confirmations() {
        // A loser within 2x of the winner starts at the base interval. The first boundary has no
        // earlier preference to confirm, and every later one confirms the one before, so each
        // interval after the second doubles until it reaches the cap.
        let mut cadence = Cadence::default();
        assert_eq!(
            boundaries(&mut cadence, 13_000, RunExecution::Serial, 1_000, true),
            [100, 200, 400, 800, 1_600, 3_200, 6_400, 9_600, 12_800]
        );

        // A loser four times slower starts three doublings up, and the confirmations add to them.
        let mut cadence = Cadence::default();
        assert_eq!(
            boundaries(&mut cadence, 13_000, RunExecution::Serial, 4_000, true),
            [800, 1_600, 3_200, 6_400, 9_600, 12_800]
        );
    }

    /// A flip between boundaries clears the confirmations at once, so the next call crosses a
    /// boundary and the intervals back off from the base interval again.
    #[test]
    fn cadence_resets_confirmations_on_flip() {
        // Serial holds through enough boundaries to reach the cap, and parallel becomes preferred
        // a thousand calls into the next capped interval.
        let mut cadence = Cadence::default();
        assert_eq!(
            boundaries(&mut cadence, 7_400, RunExecution::Serial, 1_000, true),
            [100, 200, 400, 800, 1_600, 3_200, 6_400]
        );

        // The confirmations were of serial, so they stop lengthening the interval at once, and the
        // next call is already past the base interval. That boundary finds the other path preferred
        // and restarts the count, so the intervals back off from the base as they did after the
        // first boundary.
        assert_eq!(
            boundaries(&mut cadence, 6_400, RunExecution::Parallel, 1_000, true),
            [1, 101, 301, 701, 1_501, 3_101, 6_301]
        );
    }

    /// A boundary whose probe is disallowed still times the preferred path and confirms the
    /// ordering, so later probes land where they would have without the gate.
    #[test]
    fn cadence_counts_disallowed_boundaries() {
        // The first three boundaries cannot probe the loser, so they time the preferred path. The
        // preferred path held at each, so each still counts. The probes that follow land where they
        // would have without the gate: 800, 1,600, and 3,200 calls from the start, or 400, 1,200,
        // and 2,800 calls after the gated stretch.
        let mut cadence = Cadence::default();
        assert_eq!(
            boundaries(&mut cadence, 400, RunExecution::Parallel, 1_000, false),
            [100, 200, 400]
        );
        assert_eq!(
            boundaries(&mut cadence, 2_800, RunExecution::Parallel, 1_000, true),
            [400, 1_200, 2_800]
        );
    }

    /// A loser that falls further behind keeps confirming, movement within the same multiple keeps
    /// the interval, and closing a whole multiple clears the confirmations.
    #[test]
    fn cadence_resets_when_gap_multiple_shrinks() {
        // The loser starts within 2x of the winner, and two boundaries confirm serial.
        let mut cadence = Cadence::default();
        assert_eq!(
            boundaries(&mut cadence, 400, RunExecution::Serial, 1_500, true),
            [100, 200, 400]
        );

        // The loser falls a multiple further behind. A wider gap still confirms, so its doubling
        // adds to the two confirmations: 800 calls, then 1,600, then the cap.
        assert_eq!(
            boundaries(&mut cadence, 5_600, RunExecution::Serial, 2_900, true),
            [800, 2_400, 5_600]
        );

        // The loser moves within that multiple, from 2.9x to 2.0x the winner. The gap's count is
        // unchanged, so the cadence stays at the cap.
        assert_eq!(
            boundaries(&mut cadence, 4_200, RunExecution::Serial, 2_000, true),
            [3_200]
        );

        // The loser then closes a whole multiple, to 1.5x, a thousand calls into the next capped
        // interval. The confirmations stop lengthening the interval at once and the next call is
        // past the base interval. That boundary finds the gap smaller and starts the count again,
        // so the intervals back off from the base as after a flip.
        assert_eq!(
            boundaries(&mut cadence, 3_200, RunExecution::Serial, 1_500, true),
            [1, 101, 301, 701, 1_501, 3_101]
        );
    }

    #[test]
    fn spawn_seeds_offload_then_inlines_a_sub_overhead_job() {
        let mut entry = SpawnEntry::default();

        // The first call seeds both estimates from an offloaded run.
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );

        // A 2us job behind a 50us round-trip overhead.
        entry.job_ns.record(2_000);
        entry.overhead_ns.record(50_000);

        // The seed leaves the entry due for an immediate boundary, which re-measures offload.
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );
        entry.job_ns.record(2_000);
        entry.overhead_ns.record(50_000);

        // The job costs less than the overhead and fits the budget, so it runs inline.
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Inline, false)
        );
    }

    #[test]
    fn spawn_keeps_offloading_a_job_bigger_than_the_overhead() {
        // A 50us job exceeds the 5us round-trip overhead, so the policy prefers offloading.
        let mut entry = SpawnEntry::default();
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );
        entry.job_ns.record(50_000);
        entry.overhead_ns.record(5_000);

        // The seed leaves the entry due for a boundary, which probes inline (the worker wall
        // fits the budget) to observe the inline wall.
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Inline, true)
        );
        entry.inline_ns.record(50_000);

        // The inline wall confirms the job is bigger than the overhead, so offload holds until
        // the next (backed-off) boundary.
        for _ in 0..(2 * RESAMPLE_INTERVAL) {
            match entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS) {
                (SpawnExecution::Offload, measure) => {
                    if measure {
                        entry.job_ns.record(50_000);
                        entry.overhead_ns.record(5_000);
                    }
                }
                (execution, _) => panic!("expected offload, got {execution:?}"),
            }
        }
    }

    #[test]
    fn spawn_probe_learns_the_inline_wall() {
        // The worker-measured wall (25us, migrated to another core) exceeds the 10us overhead,
        // so the entry seeds into offload. The boundary probe runs the job inline, the inline
        // wall (8us) comes in under the overhead, and the entry flips: without the probe this
        // state is unlearnable.
        let mut entry = SpawnEntry::default();
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );
        entry.job_ns.record(25_000);
        entry.overhead_ns.record(10_000);

        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Inline, true)
        );
        entry.inline_ns.record(8_000);

        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Inline, false)
        );
    }

    #[test]
    fn spawn_budget_caps_inline_when_the_overhead_is_inflated() {
        // A contended pool measured the round-trip overhead at 50ms. The 2ms job is cheaper, but its
        // EWMA exceeds the inline budget, so it remains offloaded.
        let mut entry = SpawnEntry::default();
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );
        entry.job_ns.record(2_000_000);
        entry.overhead_ns.record(50_000_000);

        for _ in 0..(2 * RESAMPLE_INTERVAL) {
            match entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS) {
                (SpawnExecution::Offload, measure) => {
                    if measure {
                        entry.job_ns.record(2_000_000);
                        entry.overhead_ns.record(50_000_000);
                    }
                }
                (execution, _) => panic!("expected offload, got {execution:?}"),
            }
        }
    }

    #[test]
    fn spawn_single_worker_always_inlines() {
        // With one worker a hand-off cannot overlap, so the policy inlines without measuring.
        let policy = Policy::default();
        let location = Location::caller();
        assert_eq!(
            policy.choose_spawn(location, 64, 1, Spawner::Outside),
            spawn_plan(SpawnExecution::Inline, Spawner::Outside, false)
        );
    }

    #[test]
    fn spawn_inline_ewma_crossing_the_overhead_revokes_inline() {
        // A converged-inline entry whose inline wall grows: the flip must come from the inline
        // EWMA while the worker wall stays low, pinning that the decision prefers the inline
        // wall once one exists.
        let mut entry = SpawnEntry::default();
        entry.job_ns.record(2_000);
        entry.overhead_ns.record(50_000);
        entry.inline_ns.record(2_000);
        assert!(matches!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Inline, _)
        ));

        // One grown sample blends the inline EWMA over the 50us overhead.
        entry.inline_ns.record(500_000);
        assert_eq!(entry.inline_ns.get(), Some(101_600));
        assert!(matches!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, _)
        ));
    }

    #[test]
    fn spawn_entries_bucket_by_len() {
        let policy = Policy::default();
        let location = Location::caller();

        let _ = policy.choose_spawn(location, 1, PARALLELISM, Spawner::Outside);
        let _ = policy.choose_spawn(location, 2, PARALLELISM, Spawner::Outside);
        let _ = policy.choose_spawn(location, 3, PARALLELISM, Spawner::Outside);

        assert_eq!(policy.spawn_len(), 2);
    }

    #[test]
    fn spawn_records_feed_choose() {
        // Policy-level wiring for the three spawn record paths: the worker and future samples
        // seed the entry, and the probe's inline sample drives the flip.
        let policy = Policy::default();
        let location = Location::caller();

        assert_eq!(
            policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside),
            spawn_plan(SpawnExecution::Offload, Spawner::Outside, true)
        );
        policy.record_spawn_job(
            location,
            64,
            PARALLELISM,
            spawn_plan(SpawnExecution::Offload, Spawner::Outside, true),
            Duration::from_micros(25),
        );
        policy.record_spawn_round_trip(
            location,
            64,
            PARALLELISM,
            spawn_plan(SpawnExecution::Offload, Spawner::Outside, true),
            Duration::from_micros(10),
            Duration::ZERO,
        );

        // The boundary probes inline (the worker wall fits the budget).
        assert_eq!(
            policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside),
            spawn_plan(SpawnExecution::Inline, Spawner::Outside, true)
        );

        // The probe's inline wall beats the overhead, so the entry flips inline: recording it
        // anywhere but the inline estimate would leave the entry offloaded.
        policy.record_spawn_inline(location, 64, PARALLELISM, Duration::from_micros(8));
        assert_eq!(
            policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside),
            spawn_plan(SpawnExecution::Inline, Spawner::Outside, false)
        );
    }

    /// Admitted external roots seed the Wide and then the Local descendant placement from their job
    /// samples, a worker's own spawn trains neither, and the choice then prefers the faster one.
    #[test]
    fn spawn_placement_learns_external_job_times() {
        let policy = Policy::default();
        let location = Location::caller();
        let key = super::Key::new(location, 64, 64, PARALLELISM);
        let next = || {
            let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
            policy.choose_spawn_placement(location, 64, PARALLELISM, plan)
        };

        // Two admitted roots seed Wide and then Local.
        for (placement, millis) in [(Placement::Wide, 8), (Placement::Local, 2)] {
            let plan = next();
            assert_eq!(plan.execution, SpawnExecution::Offload);
            assert_eq!(plan.placement, Some(placement));
            assert!(plan.measure);

            // A result can be dropped before it is observed. Only the worker's successful job
            // sample is needed to seed the descendant placement.
            policy.record_spawn_job(
                location,
                64,
                PARALLELISM,
                plan,
                Duration::from_millis(millis),
            );
        }

        // A worker's spawn carries no placement and leaves both estimates as seeded.
        let worker = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Worker);
        assert_eq!(worker.spawner, Spawner::Worker);
        assert_eq!(worker.placement, None);
        policy.record_spawn_job(location, 64, PARALLELISM, worker, Duration::from_millis(30));
        let entry = policy.spawn_entries.get(&key).unwrap();
        assert_eq!(entry.placement.estimate(Placement::Wide), Some(8_000_000));
        assert_eq!(entry.placement.estimate(Placement::Local), Some(2_000_000));
        drop(entry);

        // The first boundary probes the loser, then the preferred placement resumes.
        assert_eq!(next().placement, Some(Placement::Wide));
        assert_eq!(next().placement, Some(Placement::Local));
    }

    /// Drives `calls` admitted external roots of one call site as the strategy does, and returns
    /// each root's placement and whether it was measured. A measured root reports `wall` of its
    /// placement as its job wall time, with a small hand-off overhead on top.
    fn drive_roots(
        policy: &Policy,
        location: &'static Location<'static>,
        calls: usize,
        mut wall: impl FnMut(Placement) -> Duration,
    ) -> Vec<(Placement, bool)> {
        (0..calls)
            .map(|_| {
                let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
                let plan = policy.choose_spawn_placement(location, 64, PARALLELISM, plan);
                let placement = plan.placement.unwrap();
                if plan.measure {
                    let job = wall(placement);
                    let round_trip = job + Duration::from_micros(50);
                    policy.record_spawn_job(location, 64, PARALLELISM, plan, job);
                    policy.record_spawn_round_trip(
                        location,
                        64,
                        PARALLELISM,
                        plan,
                        round_trip,
                        job,
                    );
                }
                (placement, plan.measure)
            })
            .collect()
    }

    /// The indices of the runs placed Wide.
    fn wide_roots(runs: &[(Placement, bool)]) -> Vec<usize> {
        runs.iter()
            .enumerate()
            .filter_map(|(index, &(placement, _))| (placement == Placement::Wide).then_some(index))
            .collect()
    }

    /// Wide's seed and first probe ran cold, so Local leads. Wide's next probe beats Local, and
    /// Wide takes the lead at once.
    #[test]
    fn spawn_placement_recovers_cold_loser() {
        let policy = Policy::default();
        let mut cold = [10_000, 5_600].into_iter();
        let runs = drive_roots(
            &policy,
            Location::caller(),
            2 * Widen::widen(RESAMPLE_INTERVAL),
            |placement| {
                Duration::from_micros(match placement {
                    Placement::Wide => cold.next().unwrap_or(4_700),
                    Placement::Local => 5_200,
                })
            },
        );
        let probe = wide_roots(&runs)[2];
        assert!(
            runs[probe + 1..]
                .iter()
                .all(|&(placement, _)| placement == Placement::Wide)
        );
    }

    /// One slow sample of the leading Wide placement hands the lead to Local. Wide is then sampled
    /// only at probes, and its first probe restores the lead.
    #[test]
    fn spawn_placement_recovers_after_spike() {
        let policy = Policy::default();
        let mut measured = 0;

        // Wide is the faster placement except for one spike on its second measured run.
        let runs = drive_roots(
            &policy,
            Location::caller(),
            2 * Widen::widen(RESAMPLE_INTERVAL),
            |placement| {
                Duration::from_micros(match placement {
                    Placement::Wide => {
                        measured += 1;
                        if measured == 2 { 12_300 } else { 4_660 }
                    }
                    Placement::Local => 5_250,
                })
            },
        );

        // Find the spike and the first Wide probe after it.
        let spike = runs
            .iter()
            .enumerate()
            .filter(|&(_, &(placement, measured))| placement == Placement::Wide && measured)
            .nth(1)
            .unwrap()
            .0;
        let probe = wide_roots(&runs)
            .into_iter()
            .find(|&index| index > spike)
            .unwrap();

        // Local led after the spike, and the faster probe gives Wide the lead back for good.
        assert!(probe > spike + 1, "the spike must hand the lead to Local");
        assert!(
            runs[probe + 1..]
                .iter()
                .all(|&(placement, _)| placement == Placement::Wide)
        );
    }

    /// A slow probe of the losing placement blends into its estimate, so the next probe follows
    /// the usual backoff instead of the long one that the outlier alone would set.
    #[test]
    fn spawn_placement_slow_probe_stays_damped() {
        let policy = Policy::default();
        let mut probes = 0;
        let runs = drive_roots(
            &policy,
            Location::caller(),
            6 * Widen::widen(RESAMPLE_INTERVAL),
            |placement| {
                Duration::from_micros(match placement {
                    Placement::Wide => {
                        probes += 1;
                        if probes == 3 { 30_000 } else { 5_500 }
                    }
                    Placement::Local => 5_200,
                })
            },
        );
        let wide = wide_roots(&runs);
        assert!(wide[3] - wide[2] <= Widen::widen(RESAMPLE_INTERVAL << 2));
    }

    /// A lucky probe can hand the lead to the slower Wide placement. Wide is then measured as the
    /// preferred placement, and its true wall time returns the lead to Local within two samples.
    #[test]
    fn spawn_placement_reverts_lucky_probe() {
        let policy = Policy::default();
        let mut probes = 0;

        // Local is faster, but Wide's second probe, its third measured run, is unusually fast.
        let runs = drive_roots(
            &policy,
            Location::caller(),
            2 * Widen::widen(RESAMPLE_INTERVAL),
            |placement| {
                Duration::from_micros(match placement {
                    Placement::Wide => {
                        probes += 1;
                        if probes == 3 { 4_500 } else { 5_200 }
                    }
                    Placement::Local => 4_700,
                })
            },
        );

        // The lucky probe hands Wide the lead.
        let lucky = wide_roots(&runs)[2];
        let back = lucky
            + runs[lucky..]
                .iter()
                .position(|&(placement, _)| placement == Placement::Local)
                .unwrap();
        assert!(back > lucky + 1, "the lucky probe must make Wide preferred");

        // Local leads again after at most two measured runs.
        let measured = runs[lucky + 1..back]
            .iter()
            .filter(|&&(_, measured)| measured)
            .count();
        assert!(measured <= 2);
    }

    /// A root's round trip records only the hand-off overhead, so a placement whose job sample
    /// never arrives stays unseeded and is offered again.
    #[test]
    fn spawn_round_trip_skips_placement() {
        let policy = Policy::default();
        let location = Location::caller();
        let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
        let plan = policy.choose_spawn_placement(location, 64, PARALLELISM, plan);
        assert_eq!(plan.placement, Some(Placement::Wide));

        // The round trip arrives without a job sample.
        policy.record_spawn_round_trip(
            location,
            64,
            PARALLELISM,
            plan,
            Duration::from_secs(1),
            Duration::from_millis(2),
        );

        // Neither placement was seeded, so the next admitted root is offered Wide again.
        let key = super::Key::new(location, 64, 64, PARALLELISM);
        let entry = policy.spawn_entries.get(&key).unwrap();
        assert_eq!(entry.placement.estimate(Placement::Wide), None);
        assert_eq!(entry.placement.estimate(Placement::Local), None);
        drop(entry);
        let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
        assert_eq!(
            policy
                .choose_spawn_placement(location, 64, PARALLELISM, plan)
                .placement,
            Some(Placement::Wide)
        );
    }

    /// Overflow roots run without a placement and their job samples train only the job estimate,
    /// so the placement seeds and the loser probe wait for admitted roots.
    #[test]
    fn spawn_overflow_leaves_seeds_untouched() {
        let policy = Policy::default();
        let location = Location::caller();
        let key = super::Key::new(location, 64, 64, PARALLELISM);

        // A stretch of overflow roots, offloaded without a placement.
        let overflow = || {
            for _ in 0..(2 * RESAMPLE_INTERVAL) {
                let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
                assert_eq!(plan.execution, SpawnExecution::Offload);
                assert_eq!(plan.placement, None);
                if plan.measure {
                    policy.record_spawn_job(
                        location,
                        64,
                        PARALLELISM,
                        plan,
                        Duration::from_millis(8),
                    );
                }
            }
        };

        // Overflow alone seeds no placement.
        overflow();
        {
            let entry = policy.spawn_entries.get(&key).unwrap();
            assert_eq!(entry.placement.estimate(Placement::Wide), None);
            assert_eq!(entry.placement.estimate(Placement::Local), None);
        }

        // Only admitted roots advance the seed sequence and the immediate loser probe.
        for (expected, millis) in [
            (Placement::Wide, 8),
            (Placement::Local, 2),
            (Placement::Wide, 8),
            (Placement::Local, 2),
        ] {
            overflow();
            let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
            let plan = policy.choose_spawn_placement(location, 64, PARALLELISM, plan);
            assert_eq!(plan.placement, Some(expected));
            policy.record_spawn_job(
                location,
                64,
                PARALLELISM,
                plan,
                Duration::from_millis(millis),
            );
        }
    }

    /// A choice seeds Wide and then Local, probes the loser at once, and then prefers the faster
    /// placement until the loser's interval passes.
    #[test]
    fn choice_seeds_then_prefers_faster_placement() {
        let mut choice = Choice::default();

        // Each placement is seeded once, in order, and the seeds leave the choice due for an
        // immediate boundary that probes the loser.
        assert_eq!(choice.choose(None).0, Placement::Wide);
        choice.record(Placement::Wide, 100_000);
        assert_eq!(choice.choose(None).0, Placement::Local);
        choice.record(Placement::Local, 50_000);
        assert_eq!(choice.choose(None).0, Placement::Wide);
        choice.record(Placement::Wide, 100_000);

        // The loser is twice as slow, so it is probed at double the base interval.
        let interval = RESAMPLE_INTERVAL << 1;
        for _ in 1..interval {
            assert_eq!(choice.choose(None).0, Placement::Local);
        }
        assert_eq!(choice.choose(None).0, Placement::Wide);
    }

    /// Equal estimates leave Wide preferred.
    #[test]
    fn choice_ties_prefer_wide() {
        let mut choice = Choice::default();

        // With equal estimates and the cadence between boundaries, the call uses Wide.
        choice.record(Placement::Wide, 50_000);
        choice.record(Placement::Local, 50_000);
        choice.cadence.since_probe = 1;

        assert_eq!(choice.choose(None).0, Placement::Wide);
    }

    /// A seed slower than its placement's second sample, as on the first call of a cold pool, is
    /// replaced by that sample, so the placement can win before its next probe. Later samples,
    /// and a second sample slower than the seed, blend as usual.
    #[test]
    fn choice_second_sample_replaces_slow_seed() {
        let mut choice = Choice::default();
        assert_eq!(choice.choose(None), (Placement::Wide, true));
        choice.record(Placement::Wide, 6_000_000);
        assert_eq!(choice.choose(None), (Placement::Local, true));
        choice.record(Placement::Local, 5_200_000);

        // The boundary after the seeds probes the loser, which beats the winner.
        assert_eq!(choice.choose(None), (Placement::Wide, true));
        choice.record(Placement::Wide, 4_800_000);
        assert_eq!(choice.estimate(Placement::Wide), Some(4_800_000));
        assert_eq!(choice.preferred(), Placement::Wide);
        assert_eq!(choice.choose(None), (Placement::Wide, false));

        choice.record(Placement::Wide, 5_500_000);
        assert_eq!(choice.estimate(Placement::Wide), Some(4_940_000));

        let mut slower = Choice::default();
        slower.record(Placement::Wide, 5_000_000);
        slower.record(Placement::Wide, 6_000_000);
        assert_eq!(slower.estimate(Placement::Wide), Some(5_200_000));
    }

    /// A caller with a choice of placements whose Local seed fails, and whose Wide seed was slow,
    /// still moves to Wide once Wide's probe beats Local. A failed call records nothing.
    #[test]
    fn choice_recovers_after_failed_local_seed() {
        let policy = Policy::default();
        let location = Location::caller();
        let plan = |placement| RunPlan {
            execution: RunExecution::Parallel,
            placement,
            sample: Some(RunMeasurement::Ordinary),
        };
        let call = || policy.choose_run(location, 10, 10, PARALLELISM, EITHER, |_| false);
        let record = |plan, millis| {
            policy.record_perfect_run(
                location,
                10,
                10,
                PARALLELISM,
                plan,
                Duration::from_millis(millis),
            );
        };

        // The parallel busy time exceeds the serial budget, so no call offers serial.
        let seed = call();
        assert_eq!(seed, plan(Placement::Wide));
        record(seed, 8);
        assert_eq!(call(), plan(Placement::Local));
        let seed = call();
        assert_eq!(seed, plan(Placement::Local));
        record(seed, 6);
        let probe = call();
        assert_eq!(probe, plan(Placement::Wide));
        record(probe, 5);
        assert_eq!(call(), plan(Placement::Wide));
    }

    /// Drives one call through the run policy and returns its execution path and placement.
    /// `pools` are the placements the caller may use. `wall` gives the time each path and
    /// placement takes, and the call records it only when its plan is measured.
    fn run_call(
        policy: &Policy,
        location: &'static Location<'static>,
        pools: Pools,
        wall: impl Fn(RunExecution, Placement) -> Duration,
    ) -> (RunExecution, Placement) {
        let plan = policy.choose_run(location, 10, 10, PARALLELISM, pools, |_| false);
        if plan.sample.is_some() {
            policy.record_perfect_run(
                location,
                10,
                10,
                PARALLELISM,
                plan,
                wall(plan.execution, plan.placement),
            );
        }
        (plan.execution, plan.placement)
    }

    /// A caller with a choice seeds Wide, seeds Local, probes the loser, and then takes the serial
    /// seed that the Local seed left due.
    #[test]
    fn choice_local_seed_keeps_serial_due() {
        let policy = Policy::default();
        let location = Location::caller();
        let wall = walls(Placement::Local, 50, 100, 200);

        // Four calls at one site: the two placement seeds, the loser probe, and the serial seed.
        let plans: Vec<_> = (0..4)
            .map(|_| run_call(&policy, location, EITHER, wall))
            .collect();
        assert_eq!(
            plans,
            [
                (RunExecution::Parallel, Placement::Wide),
                (RunExecution::Parallel, Placement::Local),
                (RunExecution::Parallel, Placement::Wide),
                (RunExecution::Serial, Placement::Wide),
            ]
        );

        // Serial and the preferred placement both have estimates afterwards.
        assert_eq!(
            policy.run_estimates(location, 10, 10, PARALLELISM),
            Some((Some(50_000), Some(100_000)))
        );
    }

    /// Workers of a local group seed Local and then serial. Serial wins. A caller confined to Wide
    /// then seeds it, twice as slow as serial. Serial already has an estimate, so the seed leaves
    /// no boundary due. The caller runs serial from its next call on and probes Wide once the
    /// interval its loss sets has passed.
    #[test]
    fn confined_seed_preserves_cadence_after_serial() {
        let policy = Policy::default();
        let location = Location::caller();
        let wall = walls(Placement::Wide, 50, 100, 80);
        let local = confined(Placement::Local);
        assert_eq!(
            run_call(&policy, location, local, wall),
            (RunExecution::Parallel, Placement::Local)
        );
        assert_eq!(
            run_call(&policy, location, local, wall),
            (RunExecution::Serial, Placement::Wide)
        );

        // The Wide seed arrives after serial is priced, so it leaves no boundary due.
        let shared = confined(Placement::Wide);
        assert_eq!(
            run_call(&policy, location, shared, wall),
            (RunExecution::Parallel, Placement::Wide)
        );

        // Wide is twice as slow as serial, so its first probe comes after double the base interval.
        let probes: Vec<u32> = (1..=2 * RESAMPLE_INTERVAL)
            .filter(|_| run_call(&policy, location, shared, wall).0 == RunExecution::Parallel)
            .collect();
        assert_eq!(probes, [2 * RESAMPLE_INTERVAL]);
    }

    /// With parallel established as the preferred path, its Wide samples already measure Wide, so
    /// the first caller with a choice seeds Local at once. Once the seed boundary has probed the
    /// loser, the faster placement is preferred, and a caller confined to Wide keeps it.
    #[test]
    fn confined_wide_leaves_local_seed_due() {
        let policy = Policy::default();
        let location = Location::caller();

        // A Wide sample and a far slower serial sample make parallel the preferred path.
        policy.record_execution(
            location,
            10,
            10,
            PARALLELISM,
            RunExecution::Parallel,
            Duration::from_millis(1),
        );
        policy.record_execution(
            location,
            10,
            10,
            PARALLELISM,
            RunExecution::Serial,
            Duration::from_millis(100),
        );
        let wall = |_, placement| match placement {
            Placement::Wide => Duration::from_millis(2),
            Placement::Local => Duration::from_micros(500),
        };

        // A confined caller keeps Wide, the first caller with a choice seeds Local and the next
        // probes Wide, then Local is preferred while a confined caller still keeps Wide.
        let shared = confined(Placement::Wide);
        let seen: Vec<_> = [shared, EITHER, EITHER, EITHER, EITHER, shared]
            .into_iter()
            .map(|pools| run_call(&policy, location, pools, wall))
            .collect();
        assert_eq!(
            seen,
            [
                (RunExecution::Parallel, Placement::Wide),
                (RunExecution::Parallel, Placement::Local),
                (RunExecution::Parallel, Placement::Wide),
                (RunExecution::Parallel, Placement::Local),
                (RunExecution::Parallel, Placement::Local),
                (RunExecution::Parallel, Placement::Wide),
            ]
        );
    }

    /// Once Local is preferred, a probe of the slower Wide placement must not make parallel look
    /// slower than serial. Serial sits between the two placements, so an estimate that blended both
    /// would hand the site to serial after every probe of Wide.
    #[test]
    fn choice_parallel_estimate_tracks_preferred_placement() {
        let policy = Policy::default();
        let location = Location::caller();
        let wall = |execution, placement| match (execution, placement) {
            (RunExecution::Serial, _) => Duration::from_micros(100),
            (RunExecution::Parallel, Placement::Local) => Duration::from_micros(80),
            (RunExecution::Parallel, Placement::Wide) => Duration::from_micros(900),
        };

        // Seed Wide, Local, and serial, with Local the fastest and serial between the two.
        for (execution, placement) in [
            (RunExecution::Parallel, Placement::Wide),
            (RunExecution::Parallel, Placement::Local),
            (RunExecution::Serial, Placement::Wide),
        ] {
            let plan = RunPlan {
                execution,
                placement,
                sample: Some(RunMeasurement::Ordinary),
            };
            policy.record_perfect_run(
                location,
                10,
                10,
                PARALLELISM,
                plan,
                wall(execution, placement),
            );
        }

        // Wide is more than ten times slower than Local, so the placement probes it at the capped
        // interval. Each probe records its slow sample and must leave the Local preference
        // untouched.
        //
        // Serial is probed on its own cadence and never becomes preferred. It is within 2x of
        // Local, and every probe confirms Local, so its probes back off from the base interval.
        let calls = (RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT) * 2 + RESAMPLE_INTERVAL * 3;
        let mut parallel_local = 0;
        let mut wide_probes = 0;
        let mut serial_runs = 0;
        for _ in 0..calls {
            match run_call(&policy, location, EITHER, wall) {
                (RunExecution::Parallel, Placement::Local) => parallel_local += 1,
                (RunExecution::Parallel, Placement::Wide) => wide_probes += 1,
                (RunExecution::Serial, _) => serial_runs += 1,
            }
        }

        // The parallel estimate reports the preferred placement, Wide keeps being probed, and
        // serial only ever runs as a probe.
        let (serial_ns, parallel_ns) = policy.run_estimates(location, 10, 10, PARALLELISM).unwrap();
        assert_eq!(parallel_ns, Some(80_000));
        assert_eq!(serial_ns, Some(100_000));
        assert!(
            wide_probes >= 2,
            "Wide must keep being probed, probed {wide_probes} times"
        );
        assert!(
            serial_runs <= steady_probes(calls, 0),
            "serial must only ever be probed, ran {serial_runs}"
        );
        assert_eq!(parallel_local, calls - wide_probes - serial_runs);
    }

    /// The serial budget applies to busy time whatever the strategy's parallelism, so a 200us Local
    /// run busy for 800us lets serial be sampled under a 64-worker strategy. A faster serial path
    /// must also slow the Wide probes.
    #[test]
    fn busy_budget_ignores_strategy_parallelism() {
        for pools in [EITHER, confined(Placement::Local)] {
            let policy = Policy::default();
            let location = Location::caller();
            let parallelism = 64;
            let mut serial_runs = 0;
            let mut wide_runs = 0;

            // Run with serial fastest, Local next, and Wide slowest, recording every run, timed or
            // not.
            for _ in 0..(RESAMPLE_INTERVAL * 4) {
                let plan = policy.choose_run(location, 10, 10, parallelism, pools, |_| false);
                let wall = match (plan.execution, plan.placement) {
                    (RunExecution::Serial, _) => Duration::from_micros(15),
                    (RunExecution::Parallel, Placement::Local) => Duration::from_micros(200),
                    (RunExecution::Parallel, Placement::Wide) => Duration::from_micros(300),
                };
                policy.record_perfect_run(location, 10, 10, parallelism, plan, wall);
                if plan.execution == RunExecution::Serial {
                    serial_runs += 1;
                } else if plan.placement == Placement::Wide {
                    wide_runs += 1;
                }
            }
            assert!(
                serial_runs > 0,
                "{pools:?}: serial must be sampled once the busy time fits"
            );
            assert!(
                wide_runs <= 2,
                "{pools:?}: the fast serial path must delay further wide probes"
            );
        }
    }

    /// Expensive Local runs keep the busy time over budget. When the same work becomes cheaper,
    /// timed parallel runs must bring the busy-time estimate down and permit a serial sample.
    #[test]
    fn local_busy_time_tracks_recent_runs() {
        let policy = Policy::default();
        let location = Location::caller();
        let pools = confined(Placement::Local);

        // Expensive Local runs keep the busy time over the budget.
        for _ in 0..4 * RESAMPLE_INTERVAL {
            let plan = policy.choose_run(location, 10, 10, PARALLELISM, pools, |_| false);
            assert_eq!(
                plan.execution,
                RunExecution::Parallel,
                "serial must not run while the busy time exceeds the budget"
            );
            if plan.sample.is_some() {
                policy.record_perfect_run(
                    location,
                    10,
                    10,
                    PARALLELISM,
                    plan,
                    Duration::from_millis(8),
                );
            }
        }

        // Once the same work turns cheap, the timed runs lower the busy-time estimate and serial
        // gets sampled.
        let mut serial_runs = 0;
        for _ in 0..4 * RESAMPLE_INTERVAL {
            let plan = policy.choose_run(location, 10, 10, PARALLELISM, pools, |_| false);
            if plan.sample.is_some() {
                let wall = match plan.execution {
                    RunExecution::Serial => Duration::from_micros(150),
                    RunExecution::Parallel => Duration::from_micros(200),
                };
                policy.record_perfect_run(location, 10, 10, PARALLELISM, plan, wall);
            }
            serial_runs += usize::from(plan.execution == RunExecution::Serial);
        }
        assert!(
            serial_runs > 0,
            "serial must be sampled once the busy time fits the budget"
        );
    }

    /// Records one timed run per sample: its execution, the placement of a parallel run, and its
    /// wall time in microseconds.
    fn record_samples(
        policy: &Policy,
        location: &'static Location<'static>,
        samples: &[(RunExecution, Placement, u64)],
    ) {
        for &(execution, placement, wall) in samples {
            let plan = RunPlan {
                execution,
                placement,
                sample: Some(RunMeasurement::Ordinary),
            };
            policy.record_perfect_run(
                location,
                10,
                10,
                PARALLELISM,
                plan,
                Duration::from_micros(wall),
            );
        }
    }

    /// Seeds one run entry with serial between the two placements. `preferred` beats serial, and
    /// the other placement is nine times slower than serial.
    fn seed_preferred(policy: &Policy, location: &'static Location<'static>, preferred: Placement) {
        record_samples(
            policy,
            location,
            &[
                (RunExecution::Parallel, other(preferred), 900),
                (RunExecution::Parallel, preferred, 80),
                (RunExecution::Serial, Placement::Wide, 100),
            ],
        );
        let (serial_ns, parallel_ns) = policy.run_estimates(location, 10, 10, PARALLELISM).unwrap();
        assert_eq!((serial_ns, parallel_ns), (Some(100_000), Some(80_000)));
    }

    /// Wall times in microseconds of serial, of a parallel run on `pool`, and of one on the other
    /// placement.
    fn walls(
        pool: Placement,
        serial: u64,
        own: u64,
        other: u64,
    ) -> impl Fn(RunExecution, Placement) -> Duration + Copy {
        move |execution, placement| {
            Duration::from_micros(match execution {
                RunExecution::Serial => serial,
                RunExecution::Parallel if placement == pool => own,
                RunExecution::Parallel => other,
            })
        }
    }

    /// The most probes of a losing path over `calls` calls when that path is at least
    /// `MAX_RESAMPLE_SHIFT + 1` times slower than the winner. Its probe interval is then capped,
    /// whatever the confirmations, and a cadence advances at most once per call, so it gets at most
    /// one probe per capped interval.
    const fn capped_probes(calls: u32) -> u32 {
        calls / (RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT)
    }

    /// The boundaries a fresh cadence crosses over `calls` calls while one path stays preferred
    /// and the loser trails it by `gap_shift` doublings. The first two intervals take
    /// `RESAMPLE_INTERVAL << gap_shift` calls, since the first boundary has no earlier preference
    /// to confirm, and each later boundary doubles the next interval up to the cap.
    ///
    /// A cadence that starts such a race at a boundary with confirmations already counted, or whose
    /// gap only grows from `gap_shift`, has intervals at least as long, so this bounds its
    /// boundaries too.
    const fn steady_probes(calls: u32, gap_shift: u32) -> u32 {
        let mut boundaries: u32 = 0;
        let mut elapsed = 0;
        loop {
            let shift = gap_shift + boundaries.saturating_sub(1);
            let shift = if shift < MAX_RESAMPLE_SHIFT {
                shift
            } else {
                MAX_RESAMPLE_SHIFT
            };
            elapsed += RESAMPLE_INTERVAL << shift;
            if elapsed > calls {
                return boundaries;
            }
            boundaries += 1;
        }
    }

    /// Calls within which probes rediscover a placement that is remembered as nine times slower
    /// than serial but has since become faster, and the cadence backs off to the cap again.
    ///
    /// Each probe closes a fifth of the gap, so the placement overtakes serial at the thirteenth
    /// probe when it runs at half of serial's wall and at the fourteenth at six tenths.
    ///
    /// A probe that brings the placement a whole multiple of serial's wall closer resets the
    /// confirmations, so the intervals follow the gap. Only probes that leave the gap's count
    /// unchanged back off.
    ///
    /// At six tenths the gap's count before each probe runs 5, 5, 4, 3, 3, 2, 1, 1, 1, and then 0
    /// five times, so the probes come 3,200, 3,200, 1,600, 800, 800, 400, 200, 200, 400, 100, 100,
    /// 200, 400, and 800 calls apart, 12,400 calls in all. At half of serial's wall the thirteen
    /// probes take 11,600 calls.
    ///
    /// The flip restarts the confirmations. The placement keeps gaining on serial afterwards, so
    /// the gap never shrinks while the count climbs back.
    ///
    /// With a gap of `g` doublings the intervals run `RESAMPLE_INTERVAL << g` twice and then double
    /// up to half the cap, so those below the cap sum to at most one capped interval. Five capped
    /// intervals cover the 15,600 calls this takes at six tenths.
    const DISCOVERY: u32 = 5 * (RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT);

    /// Calls in which a cadence at the cap crosses exactly one boundary.
    const SETTLED: u32 = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;

    /// Drives a caller confined to `pool` through [`DISCOVERY`] calls, then returns how many of
    /// the next [`SETTLED`] run on that placement.
    fn settled_parallel_runs(
        policy: &Policy,
        location: &'static Location<'static>,
        pool: Placement,
        wall: impl Fn(RunExecution, Placement) -> Duration + Copy,
    ) -> u32 {
        for _ in 0..DISCOVERY {
            run_call(policy, location, confined(pool), wall);
        }
        let runs = (0..SETTLED)
            .filter(|_| {
                run_call(policy, location, confined(pool), wall) == (RunExecution::Parallel, pool)
            })
            .count();
        u32::try_from(runs).unwrap()
    }

    /// The entry prefers the other placement over serial, and the caller's placement is nine times
    /// slower than serial. A confined caller must run serial except for its own cadence's probes of
    /// that placement, and must leave both placement estimates intact so a caller with a choice
    /// uses the preferred placement at once.
    #[test]
    fn confined_calls_compare_own_placement() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();
            seed_preferred(&policy, location, other(pool));
            let wall = walls(pool, 100, 900, 80);
            let calls = 20_000;
            let mut serial_runs = 0;
            let mut pool_runs = 0;

            // Run enough confined calls to distinguish sustained use of the slower placement from
            // its occasional probes.
            for _ in 0..calls {
                match run_call(&policy, location, confined(pool), wall) {
                    (RunExecution::Serial, _) => serial_runs += 1,
                    (RunExecution::Parallel, placement) => {
                        assert_eq!(
                            placement, pool,
                            "a confined caller must stay in its placement"
                        );
                        pool_runs += 1;
                    }
                }
            }

            // Only the cadence's probes went to the placement, serial and the preferred placement
            // kept their estimates, and a caller with a choice takes the preferred placement at
            // once.
            assert!(
                pool_runs <= capped_probes(calls),
                "{pool:?}: the caller must use its placement only for probes, ran {pool_runs} \
                 there and {serial_runs} serial"
            );
            assert_eq!(serial_runs + pool_runs, calls);
            let (serial_ns, parallel_ns) =
                policy.run_estimates(location, 10, 10, PARALLELISM).unwrap();
            assert_eq!((serial_ns, parallel_ns), (Some(100_000), Some(80_000)));
            assert_eq!(
                run_call(&policy, location, EITHER, wall),
                (RunExecution::Parallel, other(pool))
            );
        }
    }

    /// Callers with a choice and callers confined to Wide share the entry. Each must get the
    /// decision that is right for it, with no relearning in between, each paying only its own
    /// cadences' probes.
    #[test]
    fn interleaved_callers_choose_fastest_paths() {
        let wall = walls(Placement::Wide, 100, 900, 80);
        let calls = 20_000;
        for parity in 0..2 {
            let policy = Policy::default();
            let location = Location::caller();
            seed_preferred(&policy, location, Placement::Local);
            let mut with_pool_local = 0;
            let mut with_pool_other = 0;
            let mut without_pool_serial = 0;
            let mut without_pool_wide = 0;

            // Alternate the two kinds of caller and count where each went.
            for call in 0..calls {
                if call % 2 == parity {
                    match run_call(&policy, location, EITHER, wall) {
                        (RunExecution::Parallel, Placement::Local) => with_pool_local += 1,
                        _ => with_pool_other += 1,
                    }
                } else {
                    match run_call(&policy, location, confined(Placement::Wide), wall) {
                        (RunExecution::Serial, _) => without_pool_serial += 1,
                        _ => without_pool_wide += 1,
                    }
                }
            }

            // Only the caller with a choice advances Local's run cadence and the placement choice,
            // so it pays their probes of serial and of Wide over its own calls. Serial is within 2x
            // of Local and every probe confirms Local, so its probes back off from the base
            // interval. Wide loses by more than the capped margin.
            assert!(
                with_pool_other <= steady_probes(calls / 2, 0) + capped_probes(calls / 2),
                "parity {parity}: the caller with a choice must leave Local only for probes, ran \
                 {with_pool_local} local and {with_pool_other} elsewhere"
            );

            // The confined caller runs serial apart from its own cadence's probes.
            assert!(
                without_pool_wide <= capped_probes(calls / 2),
                "parity {parity}: the confined caller must run serial apart from its probes, \
                 ran {without_pool_serial} serial and {without_pool_wide} wide"
            );
        }
    }

    /// The entry prefers the other placement and remembers the caller's placement as nine times
    /// slower than serial, but the caller's placement actually beats serial. A confined caller must
    /// find that out through its own cadence's probes and then run there.
    #[test]
    fn confined_calls_rediscover_faster_placement() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();
            seed_preferred(&policy, location, other(pool));
            let pool_runs =
                settled_parallel_runs(&policy, location, pool, walls(pool, 100, 50, 80));
            assert!(
                pool_runs >= SETTLED - 1,
                "{pool:?}: the caller must settle on its placement, ran {pool_runs} of {SETTLED} \
                 there"
            );
        }
    }

    /// A confined caller refreshes serial and its own placement on its own cadence. When serial
    /// rises from 100us to 200us and that placement falls from 900us to 150us, the caller moves
    /// to its placement even though the other placement remains faster.
    #[test]
    fn confined_calls_notice_serial_slowdown() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();
            seed_preferred(&policy, location, other(pool));
            let pool_runs =
                settled_parallel_runs(&policy, location, pool, walls(pool, 200, 150, 80));
            assert!(
                pool_runs >= SETTLED - 1,
                "{pool:?}: the caller must settle on its placement, ran {pool_runs} of {SETTLED} \
                 there"
            );
        }
    }

    /// As remembered, serial beats the other placement and the other placement beats the caller's,
    /// so the run cadence prefers serial. A confined caller decides on its own cadence. Its probes
    /// find that its placement has become faster than serial, and the caller moves to it.
    #[test]
    fn confined_calls_probe_while_serial_wins() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();

            // Seed the remembered ordering.
            record_samples(
                &policy,
                location,
                &[
                    (RunExecution::Parallel, pool, 900),
                    (RunExecution::Parallel, other(pool), 120),
                    (RunExecution::Serial, Placement::Wide, 100),
                ],
            );

            // The placement now runs at half of serial's wall.
            let pool_runs =
                settled_parallel_runs(&policy, location, pool, walls(pool, 100, 50, 120));
            assert!(
                pool_runs >= SETTLED - 1,
                "{pool:?}: the caller must settle on its placement, ran {pool_runs} of {SETTLED} \
                 there"
            );
        }
    }

    /// Serial beats the preferred placement, so the run cadence keeps a caller with a choice on
    /// serial. The other placement is remembered as nine times slower than serial but is actually
    /// the fastest path.
    ///
    /// The placement choice probes it on its own interval, and twelve probes bring it past the
    /// preferred placement. One more probe on that placement's run cadence brings it past serial.
    /// Both stages fit within the `DISCOVERY` calls a confined caller needs to rediscover its
    /// placement and back off.
    ///
    /// Once there, it leaves that placement only for the run cadence's probes of serial and the
    /// choice's probes of the placement it preferred before. Both cadences are back at the cap, so
    /// over `SETTLED` calls the choice probes exactly once. The run cadence skips that call and
    /// probes serial at most once.
    #[test]
    fn choice_rediscovers_placement_while_serial_wins() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();

            // Record the remembered ordering twice, so the estimates are live rather than seeds.
            for _ in 0..2 {
                record_samples(
                    &policy,
                    location,
                    &[
                        (RunExecution::Parallel, pool, 900),
                        (RunExecution::Parallel, other(pool), 120),
                        (RunExecution::Serial, Placement::Wide, 100),
                    ],
                );
            }
            let wall = walls(pool, 100, 50, 120);

            // Let the choice and the run cadence rediscover the placement.
            for _ in 0..DISCOVERY {
                run_call(&policy, location, EITHER, wall);
            }

            // Once settled, count the calls that stay on the placement.
            let pool_runs = (0..SETTLED)
                .filter(|_| {
                    run_call(&policy, location, EITHER, wall) == (RunExecution::Parallel, pool)
                })
                .count();
            let pool_runs = u32::try_from(pool_runs).unwrap();
            assert!(
                pool_runs >= SETTLED - 2,
                "{pool:?}: the caller must settle on its placement, ran {pool_runs} of {SETTLED} \
                 there"
            );
        }
    }

    // Seed an idle pool where serial beats a parallel call that must wake workers.
    fn probe_against_serial(
        policy: &Policy,
        caller: &'static Location<'static>,
        pools: Pools,
        searching: bool,
    ) -> RunPlan {
        let placement = if pools == Pools::Single {
            Placement::Local
        } else {
            Placement::Wide
        };
        record_samples(
            policy,
            caller,
            &[
                (RunExecution::Parallel, placement, 38),
                (RunExecution::Parallel, other(placement), 500),
                (RunExecution::Serial, Placement::Wide, 25),
            ],
        );

        // Advance to the placement's first parallel probe.
        for _ in 1..RESAMPLE_INTERVAL {
            let (execution, _) = run_call(policy, caller, pools, walls(placement, 25, 38, 500));
            assert_eq!(execution, RunExecution::Serial);
        }
        let probe = policy.choose_run(caller, 10, 10, PARALLELISM, pools, |selected| {
            assert_eq!(selected, placement);
            searching
        });
        assert_eq!(probe.execution, RunExecution::Parallel);
        assert_eq!(probe.placement, placement);
        assert_eq!(probe.sample, Some(RunMeasurement::Probe { searching }));
        probe
    }

    #[test]
    fn ready_calls_cannot_postpone_quiet_probes() {
        for ready_first in [false, true] {
            let policy = Policy::default();
            let caller = Location::caller();
            let choose =
                |ready| policy.choose_run(caller, 10, 10, PARALLELISM, Pools::Single, |_| ready);
            let finish = |plan: RunPlan, micros| {
                if plan.sample.is_some() {
                    policy.record_perfect_run(
                        caller,
                        10,
                        10,
                        PARALLELISM,
                        plan,
                        Duration::from_micros(micros),
                    );
                }
            };

            // One slow wake puts the quiet pool at the cap. Ready workers still win.
            let probe = probe_against_serial(&policy, caller, Pools::Single, true);
            finish(probe, 11);
            let wake = choose(false);
            assert_eq!(wake.sample, Some(RunMeasurement::Wake));
            finish(wake, 630);
            let ready = choose(true);
            assert_eq!(ready.sample, Some(RunMeasurement::Searching));
            finish(ready, 11);

            // The quiet cost falls below serial. Every other visit has ready workers.
            //
            //    quiet   serial   -> ... -> probe parallel
            //    ready   parallel -> ... -> probe serial
            let cap = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;
            let mut retried = false;
            let mut recovered = 0;
            for i in 0..4 * cap {
                for searching in [ready_first, !ready_first] {
                    let plan = choose(searching);
                    if plan.execution == RunExecution::Serial {
                        finish(plan, 25);
                    } else if searching {
                        finish(plan, 11);
                    } else {
                        retried |= i < cap && plan.sample.is_some();
                        recovered += u32::from(i >= 3 * cap);
                        finish(plan, 15);
                    }
                }
            }

            // The first retry must arrive by the cap and later calls must adapt.
            assert!(
                retried,
                "no quiet parallel probe within the capped interval"
            );
            assert!(recovered > cap / 2, "quiet calls still prefer serial");
        }
    }

    #[test]
    fn measured_parallel_win_breaks_the_serial_streak() {
        for active in [24, 11, 38] {
            let policy = Policy::default();
            let caller = Location::caller();
            let quiet = || {
                run_call(
                    &policy,
                    caller,
                    Pools::Single,
                    walls(Placement::Local, 25, 38, 500),
                )
                .0
            };

            // Repeated losses lengthen the wait for a quiet parallel probe.
            let probe = probe_against_serial(&policy, caller, Pools::Single, false);
            let finish = |plan, us| {
                policy.record_perfect_run(
                    caller,
                    10,
                    10,
                    PARALLELISM,
                    plan,
                    Duration::from_micros(us),
                )
            };
            finish(probe, 38);
            for _ in 1..RESAMPLE_INTERVAL {
                assert_eq!(quiet(), RunExecution::Serial);
            }
            assert_eq!(quiet(), RunExecution::Parallel);

            // Both 11 and 24 us beat serial. Only 11 us covers the 13 us wake loss.
            let ready = policy.choose_run(caller, 10, 10, PARALLELISM, Pools::Single, |_| true);
            assert_eq!(ready.sample, Some(RunMeasurement::Searching));
            finish(ready, active);
            assert_eq!(quiet() == RunExecution::Parallel, active == 11);

            // If workers go back to sleep, the next ordinary probe can restart a burst.
            let retries = (0..RESAMPLE_INTERVAL)
                .filter(|_| quiet() == RunExecution::Parallel)
                .count();
            assert_eq!(
                retries,
                usize::from(active < 25),
                "ready call took {active} us"
            );
        }
    }

    #[test]
    fn small_savings_keep_the_normal_sampling_interval() {
        let policy = Policy::default();
        let caller = Location::caller();
        let choose =
            |ready| policy.choose_run(caller, 10, 10, PARALLELISM, Pools::Single, |_| ready);
        let finish = |plan, nanos| {
            policy.record_perfect_run(
                caller,
                10,
                10,
                PARALLELISM,
                plan,
                Duration::from_nanos(nanos),
            );
        };

        // Saving 100 ns per call cannot pay the 13 us wake cost in one interval.
        let probe = probe_against_serial(&policy, caller, Pools::Single, true);
        finish(probe, 24_900);
        for visit in 1..RESAMPLE_INTERVAL {
            let plan = choose(true);
            assert_eq!(plan.execution, RunExecution::Parallel);
            assert_eq!(
                plan.sample,
                visit
                    .is_multiple_of(PREFERRED_SAMPLE_INTERVAL)
                    .then_some(RunMeasurement::Searching)
            );
            if plan.sample.is_some() {
                finish(plan, 24_900);
            }
        }

        // Ready calls must still probe serial and notice a slower parallel run.
        let serial = choose(true);
        assert_eq!(serial.execution, RunExecution::Serial);
        assert_eq!(serial.sample, Some(RunMeasurement::Ordinary));
        finish(serial, 25_000);
        for _ in 1..PREFERRED_SAMPLE_INTERVAL {
            assert_eq!(choose(true).sample, None);
        }
        let delayed = choose(true);
        assert_eq!(delayed.sample, Some(RunMeasurement::Searching));
        finish(delayed, 40_000);
        assert_eq!(choose(true).execution, RunExecution::Serial);
        assert_eq!(choose(false).execution, RunExecution::Serial);
    }

    #[test]
    fn ready_measurements_are_bounded_when_savings_stall() {
        for (first, next) in [(24_999, 25_001), (12_001, 25_000)] {
            let policy = Policy::default();
            let caller = Location::caller();
            let choose =
                |ready| policy.choose_run(caller, 10, 10, PARALLELISM, Pools::Single, |_| ready);
            let finish = |plan, nanos| {
                policy.record_perfect_run(
                    caller,
                    10,
                    10,
                    PARALLELISM,
                    plan,
                    Duration::from_nanos(nanos),
                );
            };

            // Against 25,000 ns serial, the first case spends its last nanosecond.
            // The second stays one nanosecond short of paying for a wake.
            let probe = probe_against_serial(&policy, caller, Pools::Single, true);
            finish(probe, first);

            // The rounded estimate still favors ready workers. Extra samples must
            // stop even if every measured call ties or loses by a nanosecond.
            let mut timed = 0;
            let mut serial = 0;
            let calls = 4 * RESAMPLE_INTERVAL;
            for _ in 0..calls {
                let plan = choose(true);
                if plan.sample.is_some() {
                    timed += 1;
                    if plan.execution == RunExecution::Serial {
                        serial += 1;
                        finish(plan, 25_000);
                    } else {
                        finish(plan, next);
                    }
                }
            }
            let scheduled = calls / PREFERRED_SAMPLE_INTERVAL;
            assert!(
                timed <= scheduled + PREFERRED_SAMPLE_INTERVAL,
                "timed {timed} calls"
            );
            assert!(serial > 0 && serial < scheduled);
            assert_eq!(choose(false).execution, RunExecution::Serial);

            // A later scheduled win pays for one wake even after extra sampling stops.
            for _ in 1..PREFERRED_SAMPLE_INTERVAL {
                assert_eq!(choose(true).sample, None);
            }
            let ready = choose(true);
            assert_eq!(ready.sample, Some(RunMeasurement::Searching));
            finish(ready, 11_000);
            assert_eq!(choose(false).sample, Some(RunMeasurement::Wake));
            assert_eq!(choose(false).execution, RunExecution::Serial);
        }
    }

    #[test]
    fn a_wake_must_fit_measured_savings() {
        let policy = Policy::default();
        let caller = Location::caller();
        let choose =
            |searching| policy.choose_run(caller, 10, 10, PARALLELISM, EITHER, |_| searching);
        let finish = |plan, micros| {
            policy.record_perfect_run(
                caller,
                10,
                10,
                PARALLELISM,
                plan,
                Duration::from_micros(micros),
            )
        };

        // Quiet costs 38 us against 25 us serial. The first 10 us saved fall short.
        let probe = probe_against_serial(&policy, caller, EITHER, true);
        finish(probe, 15);
        assert_eq!(choose(false).execution, RunExecution::Serial);

        // Neither an in-flight measurement nor an error contributes any savings.
        let lost = choose(true);
        assert_eq!(lost.sample, Some(RunMeasurement::Searching));
        assert_eq!(choose(false).execution, RunExecution::Serial);
        let second = choose(true);
        assert_eq!(second.sample, Some(RunMeasurement::Searching));
        assert_eq!(choose(false).execution, RunExecution::Serial);

        // The next successful run saves the remaining 3 us. Only one caller can use them.
        finish(second, 22);
        let wake = choose(false);
        assert_eq!(wake.execution, RunExecution::Parallel);
        assert!(wake.sample.is_some());
        assert_eq!(choose(false).execution, RunExecution::Serial);
    }

    #[test]
    fn a_measured_win_can_wake_the_pool_once() {
        for pools in [Pools::Single, EITHER] {
            for result in [None, Some(11), Some(27)] {
                let policy = Policy::default();
                let caller = Location::caller();
                let choose = |searching| {
                    policy.choose_run(caller, 10, 10, PARALLELISM, pools, |_| searching)
                };
                let finish = |plan, micros| {
                    policy.record_perfect_run(
                        caller,
                        10,
                        10,
                        PARALLELISM,
                        plan,
                        Duration::from_micros(micros),
                    );
                };

                // The pool goes quiet after a successful run with workers already awake.
                let probe = probe_against_serial(&policy, caller, pools, true);
                finish(probe, 11);
                let wake = choose(false);
                assert_eq!(wake.execution, RunExecution::Parallel);
                assert_eq!(wake.placement, probe.placement);
                assert_eq!(wake.sample, Some(RunMeasurement::Wake));

                // An in-flight wake or one that returns an error grants no second attempt.
                assert_eq!(choose(false).execution, RunExecution::Serial);
                assert_eq!(choose(true).execution, RunExecution::Serial);
                let Some(micros) = result else { continue };
                finish(wake, 38);

                // A fresh win can pay for another wake. A loss must not spend the old
                // saving twice, even when smoothing keeps the estimate below 25 us.
                assert_eq!(choose(false).execution, RunExecution::Serial);
                let active = choose(true);
                assert_eq!(active.sample, Some(RunMeasurement::Searching));
                finish(active, micros);
                assert_eq!(
                    choose(false).execution == RunExecution::Parallel,
                    micros < 25
                );
            }
        }
    }

    #[test]
    fn a_probe_with_searchers_cannot_set_the_idle_price() {
        for elapsed in [11, 38] {
            // The pool has a searcher at the regular probe and goes quiet before the next call.
            let policy = Policy::default();
            let caller = Location::caller();
            let probe = probe_against_serial(&policy, caller, EITHER, true);
            policy.record_perfect_run(
                caller,
                10,
                10,
                PARALLELISM,
                probe,
                Duration::from_micros(elapsed),
            );

            // A fast probe authorizes one timed wake without repricing the idle pool.
            let choose =
                |searching| policy.choose_run(caller, 10, 10, PARALLELISM, EITHER, |_| searching);
            let first = choose(false);
            assert_eq!(
                first.sample,
                (elapsed == 11).then_some(RunMeasurement::Wake)
            );
            assert_eq!(choose(false).execution, RunExecution::Serial);

            // A slow probe instead lets the next caller with searchers measure once.
            let active = choose(true);
            assert_eq!(
                active.sample,
                (elapsed == 38).then_some(RunMeasurement::Searching)
            );
        }
    }

    #[test]
    fn ready_trial_preserves_due_serial_sample() {
        for visit in [PREFERRED_SAMPLE_INTERVAL, PREFERRED_SAMPLE_INTERVAL - 1] {
            let policy = Policy::default();
            let caller = Location::caller();
            let choose =
                |ready| policy.choose_run(caller, 10, 10, PARALLELISM, Pools::Single, |_| ready);
            let finish = |plan, micros| {
                policy.record_perfect_run(
                    caller,
                    10,
                    10,
                    PARALLELISM,
                    plan,
                    Duration::from_micros(micros),
                );
            };

            // The pool first becomes ready just before or on the serial measurement.
            let probe = probe_against_serial(&policy, caller, Pools::Single, false);
            finish(probe, 38);
            for _ in 1..visit {
                assert_eq!(choose(false).sample, None);
            }
            let trial = choose(true);
            assert_eq!(trial.execution, RunExecution::Parallel);
            assert_eq!(trial.sample, Some(RunMeasurement::Searching));

            // The trial is still in flight. Other calls keep the ordinary cadence.
            for _ in visit..PREFERRED_SAMPLE_INTERVAL {
                assert_eq!(choose(true).sample, None);
            }
            let serial = choose(true);
            assert_eq!(serial.execution, RunExecution::Serial);
            assert_eq!(serial.sample, Some(RunMeasurement::Ordinary));
            finish(serial, 25);

            // A successful trial makes the next ready call eligible for parallel work.
            finish(trial, 11);
            assert_eq!(choose(true).execution, RunExecution::Parallel);
        }
    }

    #[test]
    fn sample_searching_workers_after_a_slow_probe() {
        for pools in [Pools::Single, EITHER] {
            let policy = Policy::default();
            let caller = Location::caller();
            let choose =
                |searching| policy.choose_run(caller, 10, 10, PARALLELISM, pools, |_| searching);
            let finish = |plan, micros| {
                policy.record_perfect_run(
                    caller,
                    10,
                    10,
                    PARALLELISM,
                    plan,
                    Duration::from_micros(micros),
                );
            };

            // Another operation can leave workers searching between visits.
            let probe = probe_against_serial(&policy, caller, pools, false);
            finish(probe, 38);
            assert_eq!(choose(false).execution, RunExecution::Serial);
            let active = choose(true);
            assert_eq!(active.execution, RunExecution::Parallel);
            assert_eq!(active.placement, probe.placement);
            assert_eq!(active.sample, Some(RunMeasurement::Searching));

            // A concurrent caller cannot spend the same opportunity.
            assert_eq!(choose(true).execution, RunExecution::Serial);
            finish(active, 11);
            assert_eq!(choose(true).execution, RunExecution::Parallel);

            // Only the two serial decisions advanced the ordinary cadence.
            // Confined calls continue from the same counter.
            for visit in 3..=PREFERRED_SAMPLE_INTERVAL {
                let fixed = policy.choose_run(
                    caller,
                    10,
                    10,
                    PARALLELISM,
                    confined(probe.placement),
                    |_| unreachable!(),
                );
                assert_eq!(fixed.execution, RunExecution::Serial);
                if visit == PREFERRED_SAMPLE_INTERVAL {
                    assert_eq!(fixed.sample, Some(RunMeasurement::Ordinary));
                    finish(fixed, 25);
                } else {
                    assert_eq!(fixed.sample, None);
                }
            }

            // The next caller with searchers must replace the missed sample.
            assert_eq!(choose(false).execution, RunExecution::Serial);
            assert_eq!(choose(true).sample, Some(RunMeasurement::Searching));
            assert_eq!(choose(true).execution, RunExecution::Serial);
        }
    }

    #[test]
    fn searching_workers_need_a_successful_uncapped_probe() {
        for elapsed in [
            None,
            Some(25 * (u64::from(MAX_RESAMPLE_SHIFT) + 1)),
            Some(38),
        ] {
            let policy = Policy::default();
            let caller = Location::caller();
            let probe = probe_against_serial(&policy, caller, EITHER, false);

            // An error records nothing. A single large loss can reach the cap even when
            // the smoothed estimate stays well below it.
            if let Some(micros) = elapsed {
                policy.record_perfect_run(
                    caller,
                    10,
                    10,
                    PARALLELISM,
                    probe,
                    Duration::from_micros(micros),
                );
            }

            // A failed follow-up cannot unlock another one or reprice ordinary traffic.
            let choose = || policy.choose_run(caller, 10, 10, PARALLELISM, EITHER, |_| true);
            let next = choose();
            assert_eq!(
                next.sample == Some(RunMeasurement::Searching),
                elapsed == Some(38)
            );
            assert_eq!(choose().execution, RunExecution::Serial);
        }
    }

    /// Serial is ten times faster than the preferred placement, and the other placement is only
    /// half again slower than that. Both placements lose to serial by more than the capped margin,
    /// so a caller with a choice probes each of them once per capped interval at most, however
    /// close the placements are to each other.
    #[test]
    fn choice_caps_probes_while_serial_wins() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();

            // Seed both placements and the much faster serial.
            record_samples(
                &policy,
                location,
                &[
                    (RunExecution::Parallel, other(pool), 150),
                    (RunExecution::Parallel, pool, 100),
                    (RunExecution::Serial, Placement::Wide, 10),
                ],
            );
            let wall = walls(pool, 10, 100, 150);
            let calls = 20_000;

            // Count every parallel run over many capped intervals.
            let parallel_runs = (0..calls)
                .filter(|_| run_call(&policy, location, EITHER, wall).0 == RunExecution::Parallel)
                .count();
            assert!(
                parallel_runs <= 2 * Widen::widen(capped_probes(calls)),
                "{pool:?}: each placement must be probed at most once per capped interval, ran \
                 {parallel_runs} parallel"
            );
        }
    }

    /// Serial is at least sixty times faster than either placement, but the parallel busy time
    /// exceeds the budget. Serial therefore never runs, and the preferred placement is the only
    /// path the other placement races.
    ///
    /// The placements are within a whole multiple of each other, so the other placement's first
    /// probe comes after one plain resample interval, and later ones back off only with
    /// confirmations. Serial's wall time must not stretch that interval to the cap.
    #[test]
    fn choice_ignores_ineligible_serial_when_pacing() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();

            // Seed the placements close together and serial far below them.
            record_samples(
                &policy,
                location,
                &[
                    (RunExecution::Parallel, other(pool), 6_100),
                    (RunExecution::Parallel, pool, 6_000),
                    (RunExecution::Serial, Placement::Wide, 100),
                ],
            );
            let wall = walls(pool, 100, 6_000, 6_100);
            let calls = 20_000;

            // Record the calls on which the other placement was probed.
            let other_runs: Vec<u32> = (0..calls)
                .filter(|_| {
                    run_call(&policy, location, EITHER, wall)
                        == (RunExecution::Parallel, other(pool))
                })
                .collect();
            assert_eq!(
                other_runs.first().map(|call| call + 1),
                Some(RESAMPLE_INTERVAL),
                "{pool:?}: the other placement's first probe must come after one resample interval"
            );
            assert!(
                other_runs.len() <= Widen::widen(steady_probes(calls, 0)),
                "{pool:?}: the other placement must back off only with confirmations, probed {} \
                 times",
                other_runs.len()
            );
        }
    }

    /// A confined caller whose placement is busy past the budget stays parallel and never samples
    /// serial, even when serial is faster and the preferred other placement fits the budget.
    #[test]
    fn confined_calls_keep_big_work_parallel() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();

            // Seed the ordering with the caller's placement busy past the budget and the other
            // placement within it.
            record_samples(
                &policy,
                location,
                &[
                    (RunExecution::Parallel, pool, 6_000),
                    (RunExecution::Parallel, other(pool), 1_000),
                    (RunExecution::Serial, Placement::Wide, 2_000),
                ],
            );
            let wall = walls(pool, 2_000, 6_000, 1_000);

            // Serial never runs for the confined caller.
            let serial_runs = (0..2_000)
                .filter(|_| {
                    run_call(&policy, location, confined(pool), wall).0 == RunExecution::Serial
                })
                .count();
            assert_eq!(serial_runs, 0, "{pool:?}: serial must never run");
        }
    }

    /// A confined caller decides on its own cadence however the placement choice stands, and pays
    /// exactly that cadence's probes. Its placement is remembered as nine times slower than serial
    /// but is actually faster, so its probes find that out, and afterwards serial is probed on that
    /// cadence alone.
    #[test]
    fn confined_calls_pay_only_own_probes() {
        for pool in [Placement::Wide, Placement::Local] {
            let policy = Policy::default();
            let location = Location::caller();

            // The first call seeds the caller's placement, and the boundary it leaves due seeds
            // serial.
            let remembered = walls(pool, 100, 900, 900);
            assert_eq!(
                run_call(&policy, location, confined(pool), remembered),
                (RunExecution::Parallel, pool)
            );
            assert_eq!(
                run_call(&policy, location, confined(pool), remembered),
                (RunExecution::Serial, Placement::Wide)
            );
            let (serial_ns, _) = policy.run_estimates(location, 10, 10, PARALLELISM).unwrap();
            assert_eq!(serial_ns, Some(100_000));
            let seeded = match pool {
                Placement::Wide => (Some(900_000), None),
                Placement::Local => (None, Some(900_000)),
            };
            assert_eq!(
                policy.run_placement_estimates(location, 10, 10, PARALLELISM),
                Some(seeded)
            );

            // With the placement actually faster, the caller settles there and leaves it for
            // exactly one serial probe per settled window.
            let pool_runs =
                settled_parallel_runs(&policy, location, pool, walls(pool, 100, 60, 60));
            assert_eq!(
                pool_runs,
                SETTLED - 1,
                "{pool:?}: the caller must pay exactly its own cadence's probes"
            );
        }
    }

    /// A worker confined to a local group uses only Local for parallel runs, although a caller with
    /// a choice would seed Wide first. Its parallel samples train only the Local estimate, so the
    /// first caller with a choice still seeds Wide.
    #[test]
    fn confined_calls_leave_choice_untouched() {
        let policy = Policy::default();
        let location = Location::caller();
        let local = confined(Placement::Local);

        // The worker's first run seeds Local, not Wide.
        let plan = policy.choose_run(location, 10, 10, PARALLELISM, local, |_| false);
        assert_eq!(
            plan,
            RunPlan {
                execution: RunExecution::Parallel,
                placement: Placement::Local,
                sample: Some(RunMeasurement::Ordinary),
            }
        );
        policy.record_perfect_run(
            location,
            10,
            10,
            PARALLELISM,
            plan,
            Duration::from_micros(80),
        );

        // Its next call seeds serial, and no later call probes Wide.
        let wall = walls(Placement::Local, 100, 80, 900);
        assert_eq!(
            run_call(&policy, location, local, wall),
            (RunExecution::Serial, Placement::Wide)
        );
        for _ in 0..RESAMPLE_INTERVAL {
            assert_ne!(
                run_call(&policy, location, local, wall),
                (RunExecution::Parallel, Placement::Wide)
            );
        }

        // Only Local has a placement estimate, so a caller with a choice still seeds Wide.
        assert_eq!(
            policy.run_placement_estimates(location, 10, 10, PARALLELISM),
            Some((None, Some(80_000)))
        );
        assert_eq!(
            run_call(&policy, location, EITHER, wall),
            (RunExecution::Parallel, Placement::Wide)
        );
    }

    /// Callers with a choice and callers confined to Wide share one entry, and the callers with a
    /// choice prefer Local. With steady wall times the estimates never move, so each population
    /// must make the same decisions, probes and samples included, as when it calls alone. A caller
    /// never advances the cadence of a placement it does not decide on.
    #[test]
    fn interleaved_callers_keep_independent_cadences() {
        let wall = |execution, placement| {
            Duration::from_micros(match (execution, placement) {
                (RunExecution::Serial, _) => 100,
                (RunExecution::Parallel, Placement::Local) => 80,
                (RunExecution::Parallel, Placement::Wide) => 120,
            })
        };
        let location = Location::caller();
        let seeded = || {
            let policy = Policy::default();
            record_samples(
                &policy,
                location,
                &[
                    (RunExecution::Serial, Placement::Wide, 100),
                    (RunExecution::Parallel, Placement::Local, 80),
                    (RunExecution::Parallel, Placement::Wide, 120),
                ],
            );
            policy
        };
        let decide = |policy: &Policy, pools: Pools| {
            let plan = policy.choose_run(location, 10, 10, PARALLELISM, pools, |_| false);
            if plan.sample.is_some() {
                let elapsed = wall(plan.execution, plan.placement);
                policy.record_perfect_run(location, 10, 10, PARALLELISM, plan, elapsed);
            }
            plan
        };
        let populations = [EITHER, confined(Placement::Wide)];
        let calls = 10 * RESAMPLE_INTERVAL;

        // Each population's decisions when it calls alone.
        let alone: Vec<Vec<RunPlan>> = populations
            .iter()
            .map(|&pools| {
                let policy = seeded();
                (0..calls).map(|_| decide(&policy, pools)).collect()
            })
            .collect();

        // The same decisions when the populations interleave on one entry.
        let policy = seeded();
        let mut together = vec![Vec::new(); populations.len()];
        for _ in 0..calls {
            for (plans, &pools) in together.iter_mut().zip(&populations) {
                plans.push(decide(&policy, pools));
            }
        }
        assert_eq!(together, alone);
    }

    /// Workers of a local group time their runs on their own cadence, into the Local estimate that
    /// a caller with a choice decides on. When Local slows past Wide, that caller moves to Wide on
    /// its next call without timing Local itself.
    #[test]
    fn confined_local_samples_update_shared_choice() {
        let policy = Policy::default();
        let location = Location::caller();

        // Seed with Local preferred.
        record_samples(
            &policy,
            location,
            &[
                (RunExecution::Parallel, Placement::Wide, 120),
                (RunExecution::Parallel, Placement::Local, 80),
                (RunExecution::Serial, Placement::Wide, 1_000),
            ],
        );

        // Workers time Local slowing past Wide.
        let slow = walls(Placement::Local, 1_000, 300, 120);
        for _ in 0..RESAMPLE_INTERVAL {
            run_call(&policy, location, confined(Placement::Local), slow);
        }

        // The caller with a choice moves to Wide at once.
        assert_eq!(
            run_call(&policy, location, EITHER, slow),
            (RunExecution::Parallel, Placement::Wide)
        );
    }

    /// A caller with a choice on an entry that prefers Wide advances Wide's run cadence at most
    /// once per call, so over a settled window it pays only that cadence's serial probes and the
    /// placement choice's probes of Local.
    ///
    /// Each cadence starts fresh, with serial and Local both within 2x of Wide. Wide stays
    /// preferred, so each cadence probes 100, 200, 400, and 800 calls into its own count. The run
    /// cadence skips the choice's four probes, so its boundaries slip by at most four calls and
    /// both sets land within the window.
    #[test]
    fn choice_advances_run_cadence_once() {
        let policy = Policy::default();
        let location = Location::caller();

        // Seed Wide fastest, then Local, then serial.
        for (execution, placement, wall) in [
            (RunExecution::Parallel, Placement::Wide, 60),
            (RunExecution::Parallel, Placement::Local, 80),
            (RunExecution::Serial, Placement::Wide, 100),
        ] {
            let plan = RunPlan {
                execution,
                placement,
                sample: Some(RunMeasurement::Ordinary),
            };
            policy.record_perfect_run(
                location,
                10,
                10,
                PARALLELISM,
                plan,
                Duration::from_micros(wall),
            );
        }
        let wall = |execution, placement| match (execution, placement) {
            (RunExecution::Serial, _) => Duration::from_micros(100),
            (RunExecution::Parallel, Placement::Local) => Duration::from_micros(80),
            (RunExecution::Parallel, Placement::Wide) => Duration::from_micros(60),
        };
        let settled = 1_000;

        // Count the calls that leave Wide over one settled window.
        let other = (0..settled)
            .filter(|_| {
                run_call(&policy, location, EITHER, wall)
                    != (RunExecution::Parallel, Placement::Wide)
            })
            .count();
        let other = u32::try_from(other).unwrap();
        assert_eq!(
            other,
            2 * steady_probes(settled, 0),
            "the caller must leave Wide for exactly its probes, ran {other} of \
             {settled} elsewhere"
        );
    }

    /// The busy time exceeds the budget, so every call is parallel and advances a cadence. Whatever
    /// rhythm confined callers keep with the caller that has a choice, Local's cadence must keep
    /// timing that caller's Local runs, so the Local estimate follows Local when it slows down.
    #[test]
    fn interleaved_callers_refresh_local_estimate() {
        let wall = |slow: bool| {
            move |execution, placement| match (execution, placement) {
                (RunExecution::Serial, _) => {
                    panic!("the parallel busy time must fit the budget before serial runs")
                }
                (RunExecution::Parallel, Placement::Local) => {
                    Duration::from_micros(if slow { 8_000 } else { 6_000 })
                }
                (RunExecution::Parallel, Placement::Wide) => Duration::from_micros(9_000),
            }
        };

        // Every phase of a strict alternation and of one call in ten by the caller with a choice.
        let rhythms = [2, 10]
            .into_iter()
            .flat_map(|period| (0..period).map(move |phase| (period, phase)));
        for (period, phase) in rhythms {
            let policy = Policy::default();
            let location = Location::caller();

            // Seed both placements with Local faster.
            for (placement, wall) in [(Placement::Wide, 9_000), (Placement::Local, 6_000)] {
                let plan = RunPlan {
                    execution: RunExecution::Parallel,
                    placement,
                    sample: Some(RunMeasurement::Ordinary),
                };
                policy.record_perfect_run(
                    location,
                    10,
                    10,
                    PARALLELISM,
                    plan,
                    Duration::from_micros(wall),
                );
            }

            // Run the rhythm and count the Local runs, with Local slowing down halfway through.
            let calls = 5_000;
            let local_runs = (0..calls)
                .filter(|&call| {
                    let pools = if call % period == phase {
                        EITHER
                    } else {
                        confined(Placement::Wide)
                    };
                    run_call(&policy, location, pools, wall(call >= calls / 2))
                        == (RunExecution::Parallel, Placement::Local)
                })
                .count();
            let local_runs = u32::try_from(local_runs).unwrap();

            // The caller with a choice runs on Local apart from the choice's probes of Wide. Wide
            // is within 2x of Local, and every probe confirms Local, so those probes back off from
            // the base interval over that caller's calls.
            let with_pool = calls / period;
            assert!(
                local_runs >= with_pool - steady_probes(with_pool, 0),
                "period {period} phase {phase}: the caller must keep Local, ran \
                 {local_runs} local"
            );
            let (_, parallel_ns) = policy.run_estimates(location, 10, 10, PARALLELISM).unwrap();
            assert!(
                parallel_ns.unwrap() >= 7_900_000,
                "period {period} phase {phase}: the local estimate must follow Local as it slows, \
                 {parallel_ns:?}"
            );
        }
    }

    /// Serial and Local both speed up. Between probes, confined callers sample serial every tenth
    /// call of their cadence. When the caller with a choice makes one call in ten, serial overtakes
    /// the Local estimate before that caller has refreshed it, and the run cadence prefers serial.
    ///
    /// That caller's probes of parallel must keep landing on it at whatever phase of the others'
    /// calls it runs, so Local is timed again and preferred once more. In a strict alternation both
    /// estimates refresh apace, and the caller with a choice must keep Local.
    #[test]
    fn interleaved_callers_rediscover_faster_local_placement() {
        let wall = |execution, placement| match (execution, placement) {
            (RunExecution::Serial, _) => Duration::from_micros(60),
            (RunExecution::Parallel, Placement::Local) => Duration::from_micros(30),
            (RunExecution::Parallel, Placement::Wide) => Duration::from_micros(900),
        };

        // Every phase of a strict alternation and of one call in ten by the caller with a choice.
        let rhythms = [2, 10]
            .into_iter()
            .flat_map(|period| (0..period).map(move |phase| (period, phase)));
        for (period, phase) in rhythms {
            let policy = Policy::default();
            let location = Location::caller();
            seed_preferred(&policy, location, Placement::Local);

            // Count the Local runs of the caller with a choice over the settled second half.
            let calls = 20_000;
            let settled = calls / 2;
            let (mut with_pool, mut local_runs) = (0, 0);
            for call in 0..calls {
                let chooser = call % period == phase;
                let pools = if chooser {
                    EITHER
                } else {
                    confined(Placement::Wide)
                };
                let run = run_call(&policy, location, pools, wall);
                if call >= settled && chooser {
                    with_pool += 1;
                    local_runs += u32::from(run == (RunExecution::Parallel, Placement::Local));
                }
            }

            // By the settled half the run cadence prefers Local over serial, and the placement
            // choice prefers it over Wide by more than the capped margin. Both gaps only grow as
            // the Local estimate falls, so neither count resets.
            //
            // After its first boundary in the window, such a cadence has intervals no shorter than
            // a fresh cadence's from the second on. It therefore crosses at most one boundary more
            // than a fresh cadence over as many calls.
            assert!(
                local_runs
                    >= with_pool
                        - (steady_probes(with_pool, 0) + 1)
                        - (capped_probes(with_pool) + 1),
                "period {period} phase {phase}: the caller must keep Local, ran \
                 {local_runs} of {with_pool} local"
            );
        }
    }

    /// A stable close race backs its probes off to the cap. When a sample flips the preferred path,
    /// the confirmations reset and probing resumes from the interval the new gap sets.
    ///
    /// Serial beats Wide by a sixth of Wide's wall. The race is within 2x, so the gap alone would
    /// re-check it every `RESAMPLE_INTERVAL` calls. A caller confined to Wide decides it on Wide's
    /// fresh cadence.
    #[test]
    fn confined_races_back_off_until_flip() {
        let policy = Policy::default();
        let location = Location::caller();

        // Seed Wide and serial close together.
        record_samples(
            &policy,
            location,
            &[
                (RunExecution::Parallel, Placement::Wide, 120),
                (RunExecution::Serial, Placement::Wide, 100),
            ],
        );
        let pools = confined(Placement::Wide);
        let runs_of = |execution, calls: u32, serial: u64| -> Vec<u32> {
            let wall = walls(Placement::Wide, serial, 120, 120);
            (1..=calls)
                .filter(|_| run_call(&policy, location, pools, wall).0 == execution)
                .collect()
        };

        // Every probe confirms that serial wins, so each interval after the second doubles until it
        // reaches the cap. That gives eleven probes over 20,000 calls, where the gap alone would
        // take 200.
        let calls = 20_000;
        let probes = runs_of(RunExecution::Parallel, calls, 100);
        assert_eq!(
            probes,
            [
                100, 200, 400, 800, 1_600, 3_200, 6_400, 9_600, 12_800, 16_000, 19_200
            ]
        );
        assert_eq!(
            u32::try_from(probes.len()).unwrap(),
            steady_probes(calls, 0)
        );

        // Serial then slows to twice Wide's wall. It stays preferred for ten calls, until its next
        // sample flips the preference to Wide. The confirmations were of serial, and the call after
        // the flip is long past the base interval, so it probes serial at once.
        //
        // The intervals then back off from the base again, so serial is probed six times over the
        // next capped interval of calls, where keeping serial's confirmations would allow one.
        let serial_runs = runs_of(
            RunExecution::Serial,
            RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT,
            240,
        );
        assert_eq!(
            serial_runs,
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 111, 311, 711, 1_511, 3_111
            ]
        );
    }

    /// Preference flips between probe boundaries clear the confirmations even when the original
    /// winner returns, so the next probe follows the base interval instead of the capped one.
    ///
    /// Serial beats Wide by a sixth, and a steady race backs a caller confined to Wide off to the
    /// cap. The last of its 6,400 calls is a boundary with five confirmations.
    #[test]
    fn confined_flips_reset_confirmations_between_boundaries() {
        let policy = Policy::default();
        let location = Location::caller();

        // Seed Wide and serial close together.
        record_samples(
            &policy,
            location,
            &[
                (RunExecution::Parallel, Placement::Wide, 120),
                (RunExecution::Serial, Placement::Wide, 100),
            ],
        );
        let pools = confined(Placement::Wide);
        let run = |serial, pool| {
            run_call(
                &policy,
                location,
                pools,
                walls(Placement::Wide, serial, pool, pool),
            )
            .0
        };

        // Back the cadence off to the cap.
        for _ in 0..6_400 {
            run(100, 120);
        }

        // Serial's next sample, ten calls in, raises its estimate to 140us and flips the
        // preference to Wide. Wide's next sample, ten calls later, raises its estimate to
        // 146us and flips it back. Both flips land before the base interval ends.
        assert!((0..10).all(|_| run(300, 120) == RunExecution::Serial));
        assert!((0..10).all(|_| run(300, 250) == RunExecution::Parallel));

        // The flips cleared the confirmations, so Wide is probed when the base interval ends.
        let probes: Vec<_> = (21..=RESAMPLE_INTERVAL)
            .filter(|_| run(140, 146) == RunExecution::Parallel)
            .collect();
        assert_eq!(probes, [RESAMPLE_INTERVAL]);
    }

    /// Wide's established wall-time estimate is nine times serial's, but Wide currently takes half
    /// of serial's wall time. Each probe closes a fifth of the gap, so Wide overtakes serial at the
    /// thirteenth, and the caller settles on Wide the call after, 11,601 calls in.
    ///
    /// While Wide trails by several multiples of serial's wall, most probes bring it a multiple
    /// closer and reset the confirmations, so the intervals follow the gap. Inside the last
    /// multiple the remaining probes confirm and back off from the base interval. Following the gap
    /// alone would settle 10,501 calls in.
    #[test]
    fn confined_noisy_races_rediscover_stale_placement() {
        let pools = confined(Placement::Wide);
        let policy = Policy::default();
        let location = Location::caller();

        // Record the stale ordering twice, so the estimates are live rather than seeds.
        for _ in 0..2 {
            record_samples(
                &policy,
                location,
                &[
                    (RunExecution::Parallel, Placement::Wide, 900),
                    (RunExecution::Serial, Placement::Wide, 100),
                ],
            );
        }

        // Wide now runs at half of serial's wall. Find the call on which the caller settles there.
        let faster = walls(Placement::Wide, 100, 50, 50);
        let mut pool_runs = Vec::new();
        let settled = (1..=DISCOVERY).find(|&call| {
            let on_pool = run_call(&policy, location, pools, faster).0 == RunExecution::Parallel;
            let settled = on_pool && pool_runs.last() == Some(&(call - 1));
            if on_pool {
                pool_runs.push(call);
            }
            settled
        });
        assert_eq!(
            settled,
            Some(11_601),
            "the caller must rediscover Wide within {DISCOVERY} calls"
        );
        assert_eq!(
            pool_runs,
            [
                3_200, 6_400, 8_000, 8_800, 9_200, 9_600, 9_800, 10_000, 10_100, 10_200, 10_400,
                10_800, 11_600, 11_601
            ]
        );

        // A close race whose loser moves within one multiple still backs off. Serial wins in 100us
        // and Wide's probes alternate between 110 and 190us. Every probe moves Wide's
        // estimate, half of them toward serial, but the estimate stays within 2x of serial. Every
        // probe therefore confirms, and the probes back off to the cap as in a steady race.
        let policy = Policy::default();
        record_samples(
            &policy,
            location,
            &[
                (RunExecution::Parallel, Placement::Wide, 150),
                (RunExecution::Serial, Placement::Wide, 100),
            ],
        );
        let samples = Cell::new(0);
        let noisy = |execution, _| {
            Duration::from_micros(match execution {
                RunExecution::Serial => 100,
                RunExecution::Parallel => {
                    samples.set(samples.get() + 1);
                    if samples.get() % 2 == 1 { 110 } else { 190 }
                }
            })
        };
        let probes: Vec<u32> = (1..=20_000)
            .filter(|_| run_call(&policy, location, pools, noisy).0 == RunExecution::Parallel)
            .collect();
        assert_eq!(
            probes,
            [
                100, 200, 400, 800, 1_600, 3_200, 6_400, 9_600, 12_800, 16_000, 19_200
            ]
        );
        assert_eq!(samples.get(), 11, "every probe must be timed");
    }

    /// Makes one spawn call at `location` from a worker or from outside the pool, records `job` as
    /// the job time and `job + overhead` as the round trip when the plan measures, and returns the
    /// plan.
    fn spawn_call(
        policy: &Policy,
        location: &'static Location<'static>,
        worker: bool,
        job: Duration,
        overhead: Duration,
    ) -> SpawnPlan {
        let spawner = if worker {
            Spawner::Worker
        } else {
            Spawner::Outside
        };
        let plan = policy.choose_spawn(location, 64, PARALLELISM, spawner);
        if plan.measure {
            match plan.execution {
                SpawnExecution::Inline => {
                    policy.record_spawn_inline(location, 64, PARALLELISM, job);
                }
                SpawnExecution::Offload => {
                    policy.record_spawn_job(location, 64, PARALLELISM, plan, job);
                    policy.record_spawn_round_trip(
                        location,
                        64,
                        PARALLELISM,
                        plan,
                        job + overhead,
                        job,
                    );
                }
            }
        }
        plan
    }

    /// Worker submissions have less overhead than outside submissions in this fixture. However
    /// often workers call, outside callers must keep comparing inline execution against their own
    /// overhead estimate.
    #[test]
    fn spawn_workers_preserve_outside_inline_preference() {
        for pattern in [
            &[false][..],
            &[false, true, true],
            &[false, true, true, true, true, true, true],
        ] {
            let policy = Policy::default();
            let location = Location::caller();
            let job = Duration::from_micros(15);
            let (mut calls, mut offloads) = (0, 0);

            // Interleave worker and outside calls in the pattern and count the outside offloads.
            for i in 0..30_000 {
                let worker = pattern[i % pattern.len()];
                let overhead = Duration::from_micros(if worker { 1 } else { 30 });
                let plan = spawn_call(&policy, location, worker, job, overhead);
                if !worker {
                    calls += 1;
                    offloads += usize::from(plan.execution == SpawnExecution::Offload);
                }
            }
            assert!(
                offloads * 50 <= calls,
                "outside callers must keep inlining ({pattern:?}): offloaded {offloads} of {calls}"
            );
        }
    }

    /// A call site used only by workers learns from their round trips. A 1us job against a 3us
    /// own-pool overhead settles inline.
    #[test]
    fn spawn_workers_learn_inline_preference() {
        let policy = Policy::default();
        let location = Location::caller();
        let job = Duration::from_micros(1);
        let overhead = Duration::from_micros(3);
        let mut inline = 0;
        for _ in 0..1_000 {
            let plan = spawn_call(&policy, location, true, job, overhead);
            inline += usize::from(plan.execution == SpawnExecution::Inline);
        }
        assert!(
            inline > 900,
            "a worker-only site must settle inline: inlined {inline} of 1000"
        );
    }

    /// Workers and outside callers share one entry. Every job takes 20us wherever it runs, and
    /// each round trip adds the same overhead on every call: 15us in a worker's own pool and 30us
    /// for a hand-off.
    ///
    /// The estimates therefore never move, and each population must make the same decisions, probes
    /// and samples included, as when it calls alone. Neither population advances the other's
    /// cadence.
    #[test]
    fn spawn_populations_keep_independent_cadences() {
        let job = Duration::from_micros(20);
        let overhead = |worker: bool| Duration::from_micros(if worker { 15 } else { 30 });
        let location = Location::caller();
        let seeded = || {
            let policy = Policy::default();
            policy.record_spawn_inline(location, 64, PARALLELISM, job);
            policy.record_spawn_job(
                location,
                64,
                PARALLELISM,
                spawn_plan(SpawnExecution::Offload, Spawner::Outside, true),
                job,
            );
            for (spawner, worker) in [(Spawner::Worker, true), (Spawner::Outside, false)] {
                policy.record_spawn_round_trip(
                    location,
                    64,
                    PARALLELISM,
                    spawn_plan(SpawnExecution::Offload, spawner, true),
                    job + overhead(worker),
                    job,
                );
            }
            policy
        };

        // Inline loses to the overhead kept for workers and beats the hand-off, so each population
        // probes a different losing path.
        let populations = [("workers", true), ("outside callers", false)];
        let calls = 10 * RESAMPLE_INTERVAL;

        // Each population's decisions when it calls alone.
        let alone: Vec<Vec<SpawnPlan>> = populations
            .iter()
            .map(|&(_, worker)| {
                let policy = seeded();
                (0..calls)
                    .map(|_| spawn_call(&policy, location, worker, job, overhead(worker)))
                    .collect()
            })
            .collect();
        for (plans, (population, _)) in alone.iter().zip(&populations) {
            assert!(
                plans
                    .iter()
                    .any(|plan| plan.execution != plans[0].execution),
                "{population} must probe their losing path within {calls} calls"
            );
        }

        // The populations then call in turn on one entry.
        let policy = seeded();
        let mut together = vec![Vec::new(); populations.len()];
        for _ in 0..calls {
            for (plans, &(_, worker)) in together.iter_mut().zip(&populations) {
                plans.push(spawn_call(&policy, location, worker, job, overhead(worker)));
            }
        }
        for ((together, alone), (population, _)) in together.iter().zip(&alone).zip(&populations) {
            let diverged = together
                .iter()
                .zip(alone)
                .position(|(call, own)| call != own);
            assert_eq!(diverged, None, "{population} must decide as they do alone");
        }
    }

    /// A worker's round trip can be recorded before its job sample. That record marks the entry as
    /// recorded and trains only the overhead kept for workers.
    #[test]
    fn spawn_recorded_accepts_worker_round_trip() {
        let policy = Policy::default();
        let location = Location::caller();

        // A worker's first spawn offloads and is timed, with nothing recorded yet.
        let plan = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Worker);
        assert_eq!(
            plan,
            spawn_plan(SpawnExecution::Offload, Spawner::Worker, true)
        );
        assert!(!policy.spawn_recorded(location, 64, PARALLELISM));

        // The awaiting future can record the round trip before the worker records its job. The
        // round trip is not a hand-off, so it trains only the overhead kept for workers.
        policy.record_spawn_round_trip(
            location,
            64,
            PARALLELISM,
            plan,
            Duration::from_micros(30),
            Duration::from_micros(10),
        );
        assert!(policy.spawn_recorded(location, 64, PARALLELISM));
        assert_eq!(
            policy.spawn_overhead_estimates(location, 64, PARALLELISM),
            Some((None, Some(20_000)))
        );
    }

    #[test]
    fn spawn_uses_job_ewma() {
        // A converged-inline entry: cheap job, expensive round trip.
        let mut entry = SpawnEntry::default();
        entry.job_ns.record(2_000);
        entry.overhead_ns.record(50_000);
        entry.inline_ns.record(2_000);

        // The latest inline sample exceeds the overhead, but the EWMA remains below it.
        entry.inline_ns.record(100_000);
        assert_eq!(entry.inline_ns.get(), Some(21_600));
        assert!(matches!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Inline, _)
        ));
    }

    /// An established inline estimate can outlive the contention it measured. Boundary probes are
    /// gated on the live worker wall, so samples bring the inline estimate down until inline
    /// execution returns.
    ///
    /// Each probe closes a fifth of the gap between the 15ms estimate and the 2us wall, so the
    /// estimate first falls under the 50us overhead at the 26th probe (2us plus 14,998us x
    /// 0.8^26, about 47us). Through the 17th probe the estimate stays at least six times the
    /// overhead, so the first eighteen intervals are the cap.
    ///
    /// From there most probes bring the estimate a multiple of the overhead closer and reset the
    /// confirmations, so the intervals follow the gap: 1,600 (five times the overhead), 800 (four),
    /// 400 (three), 200 and 200 (two), and then 100, 100, and 200 inside the last multiple as the
    /// count climbs again. Recovery takes 61,200 calls.
    #[test]
    fn spawn_recovers_stale_inline_estimate() {
        // An entry with a live 15ms inline estimate, a 2us job wall, and a 50us overhead.
        let mut entry = SpawnEntry::default();
        for _ in 0..2 {
            entry.job_ns.record(2_000);
            entry.overhead_ns.record(50_000);
            entry.inline_ns.record(15_000_000);
        }

        // Run until the inline estimate falls to the overhead, timing every call the policy asks to
        // measure.
        let limit = 18 * (RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT) + 3_600;
        let mut calls: u32 = 0;
        loop {
            calls += 1;
            assert!(
                calls <= limit,
                "inline execution must recover within {limit} calls"
            );
            match entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS) {
                (SpawnExecution::Inline, measure) => {
                    if measure {
                        entry.inline_ns.record(2_000);
                    }
                    if entry.inline_ns.get().unwrap() <= 50_000 {
                        break;
                    }
                }
                (SpawnExecution::Offload, measure) => {
                    if measure {
                        entry.job_ns.record(2_000);
                        entry.overhead_ns.record(50_000);
                    }
                }
            }
        }
        assert_eq!(calls, limit, "recovery must follow the derived schedule");
    }

    #[test]
    fn spawn_inline_records_on_cadence_and_probes_offload() {
        // The overhead is within 2x of the job, so the cadence probes at its base interval.
        let mut entry = SpawnEntry::default();
        entry.job_ns.record(30_000);
        entry.overhead_ns.record(50_000);

        for i in 1..RESAMPLE_INTERVAL {
            assert_eq!(
                entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
                (
                    SpawnExecution::Inline,
                    i.is_multiple_of(PREFERRED_SAMPLE_INTERVAL)
                ),
                "call {i}"
            );
        }
        // The boundary hands one call back to the pool so the overhead estimate stays live.
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );
    }

    #[test]
    fn spawn_probe_interval_is_capped() {
        // Inline wins by 25x, so the offload probe backs off to the capped interval while the
        // measure cadence continues, matching the serial-vs-parallel entries.
        let mut entry = SpawnEntry::default();
        entry.job_ns.record(2_000);
        entry.overhead_ns.record(50_000);

        let interval = RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT;
        for i in 1..interval {
            assert_eq!(
                entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
                (
                    SpawnExecution::Inline,
                    i.is_multiple_of(PREFERRED_SAMPLE_INTERVAL)
                ),
                "call {i}"
            );
        }
        assert_eq!(
            entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS),
            (SpawnExecution::Offload, true)
        );
    }

    /// A tight unpolled burst of 300us jobs with 3us inter-call gaps holds its lead token on the
    /// unpolled future, drains the 1ms per-thread inline budget across three inline calls (`1000
    /// -> 700 -> 400 -> 100us < 300us`), offloads the remaining 30 jobs while retaining at least
    /// the micro-job floor, and refills once 4ms pass outside `spawn`.
    #[test]
    fn outside_budget_drains_on_tight_burst_and_refills_outside_spawn() {
        let mut budget = super::OutsideBudget::new();
        let mut entry = SpawnEntry::default();
        entry.job_ns.record(300_000);
        entry.overhead_ns.record(4_000_000);
        let _ = entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS);
        let mut now = std::time::Instant::now();
        let job = Duration::from_micros(300);
        let gap = Duration::from_micros(3);
        let offload_setup = Duration::from_micros(4);

        let mut inline_runs = 0usize;
        let mut offload_runs = 0usize;
        let mut guards = Vec::new();
        for _ in 0..33 {
            budget.advance_to(now);
            let (mut execution, _) = entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS);
            if execution == SpawnExecution::Inline && budget.spills(300_000) {
                execution = SpawnExecution::Offload;
            }
            let guard = budget.begin_in_flight();
            match execution {
                SpawnExecution::Inline => {
                    inline_runs += 1;
                    budget.enter_inline();
                    now += job;
                    budget.exit_inline(now);
                }
                SpawnExecution::Offload => {
                    offload_runs += 1;
                    now += offload_setup;
                    budget.end_offload_setup(now);
                }
            }
            guards.push(guard);
            now += gap;
        }
        assert_eq!(
            inline_runs, 3,
            "exactly 3 x 300us jobs fit the 1ms burst budget"
        );
        assert_eq!(offload_runs, 30, "remaining 30 burst jobs must offload");
        assert!(
            budget.remaining_ns >= super::SPAWN_INLINE_FLOOR_NS,
            "drained budget must retain at least the micro-job floor"
        );
        drop(guards);
        assert!(!budget.has_in_flight());

        // After 4ms outside spawn (at 0.25x refill), the full 1ms budget is available again.
        now += Duration::from_millis(4);
        budget.advance_to(now);
        assert_eq!(budget.remaining_ns, SPAWN_INLINE_BUDGET_NS);
    }

    /// A caller that takes each spawn's result before submitting the next keeps the full 1ms cap
    /// however far its sequential inline work drains the thread's allowance, and
    /// another thread holding a token at the same call site does not throttle it even then.
    #[test]
    fn outside_budget_preserves_sequential_awaiter_and_isolates_threads() {
        let mut budget = super::OutsideBudget::new();
        let mut now = std::time::Instant::now();

        // 40 sequential 50us inline jobs drain the allowance to the floor. Each call drops its
        // token before the next one arrives, so no call spills a job that fits the full cap.
        for call in 0..40 {
            budget.advance_to(now);
            assert!(
                !budget.spills(SPAWN_INLINE_BUDGET_NS),
                "sequential awaiter must retain the 1ms cap at call {call}"
            );
            budget.enter_inline();
            now += Duration::from_micros(50);
            budget.exit_inline(now);
            drop(budget.begin_in_flight());
            now += Duration::from_micros(1);
        }
        assert_eq!(budget.remaining_ns, super::SPAWN_INLINE_FLOOR_NS);

        // Once this same thread keeps an unpolled or unfinished token alive, its next call sees
        // the depleted remaining_ns immediately.
        let held = budget.begin_in_flight();
        assert!(budget.spills(super::SPAWN_INLINE_FLOOR_NS + 1));
        assert!(!budget.spills(super::SPAWN_INLINE_FLOOR_NS));
        drop(held);
        assert!(!budget.spills(SPAWN_INLINE_BUDGET_NS));

        // Another thread holding a token on the same Policy and call site does not engage this
        // thread's budget. A 2ms inline job at a second site first drains this thread's own
        // allowance to the floor, so a peer token that counted here would send the 70us job to
        // the pool.
        let policy = Policy::default();
        let location = Location::caller();
        let drain = Location::caller();
        let seed = spawn_plan(SpawnExecution::Offload, Spawner::Outside, true);
        for site in [location, drain] {
            policy.record_spawn_job(site, 64, PARALLELISM, seed, Duration::from_micros(70));
            policy.record_spawn_round_trip(
                site,
                64,
                PARALLELISM,
                seed,
                Duration::from_millis(6),
                Duration::from_micros(70),
            );
        }
        let (_, _, draining, _) = policy.choose_outside_spawn(drain, 64, PARALLELISM);
        let draining = draining.unwrap();
        std::thread::sleep(Duration::from_millis(2));
        drop(draining.finish());
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let peer_policy = policy.clone();
        let peer = std::thread::spawn(move || {
            let (plan, _, inline, _) = peer_policy.choose_outside_spawn(location, 64, PARALLELISM);
            assert_eq!(plan.execution, SpawnExecution::Inline);
            let (_, token) = inline.unwrap().finish();
            assert!(super::outside_has_in_flight());
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
            drop(token);
        });
        held_rx.recv().expect("peer must hold its token");
        for _ in 0..30 {
            assert!(
                !super::outside_has_in_flight(),
                "a peer thread's token must not count on this thread"
            );
            let (plan, _, inline, _) = policy.choose_outside_spawn(location, 64, PARALLELISM);
            assert_eq!(plan.execution, SpawnExecution::Inline);
            let (_, token) = inline.unwrap().finish();
            drop(token);
        }
        drop(release_tx);
        peer.join().unwrap();
    }

    /// Unseeded bursts measure one in-flight seed per resample interval for each spawner, wrap
    /// back after a full interval if a future is leaked without dropping, re-arm immediately when
    /// a cancelled seed drops its recorder, and keep a later seed's round trip only when lower.
    #[test]
    fn cold_spawn_burst_measures_single_seed_and_rearms_on_drop_or_interval() {
        let policy = Policy::default();
        let location = Location::caller();

        // Only the first call in the interval measures for Outside, while Worker seeds
        // independently.
        let first = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
        assert_eq!(
            first,
            spawn_plan(SpawnExecution::Offload, Spawner::Outside, true)
        );
        for _ in 1..RESAMPLE_INTERVAL {
            let next = policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
            assert_eq!(
                next,
                spawn_plan(SpawnExecution::Offload, Spawner::Outside, false)
            );
        }
        assert_eq!(
            policy.choose_spawn(location, 64, PARALLELISM, Spawner::Worker),
            spawn_plan(SpawnExecution::Offload, Spawner::Worker, true)
        );

        // After RESAMPLE_INTERVAL unseeded arrivals, measurement re-arms automatically.
        assert_eq!(
            policy.choose_spawn(location, 64, PARALLELISM, Spawner::Outside),
            spawn_plan(SpawnExecution::Offload, Spawner::Outside, true)
        );

        // Dropping an unrecorded seed recorder re-arms measurement for the very next call.
        let fresh = Policy::default();
        let (seeded, cold) =
            fresh.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
        assert!(seeded.measure);
        assert!(cold);
        let recorder = fresh.spawn_recorder(location, 64, PARALLELISM, seeded, true);
        assert!(
            !fresh
                .choose_spawn(location, 64, PARALLELISM, Spawner::Outside)
                .measure
        );
        drop(recorder);
        assert!(
            fresh
                .choose_spawn(location, 64, PARALLELISM, Spawner::Outside)
                .measure
        );

        // Warm measured offloads do not arm cold-seed cancellation.
        let warm_policy = Policy::default();
        let (seed_plan, cold) =
            warm_policy.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
        let seed_recorder = warm_policy.spawn_recorder(
            location,
            64,
            PARALLELISM,
            seed_plan,
            cold && seed_plan.measure,
        );
        assert!(seed_recorder.armed);
        warm_policy.record_spawn_job(
            location,
            64,
            PARALLELISM,
            seed_plan,
            Duration::from_millis(2),
        );
        seed_recorder.record_round_trip(
            Duration::from_millis(2) + Duration::from_micros(50),
            Duration::from_millis(2),
        );
        let (warm_boundary, warm_cold) =
            warm_policy.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
        assert_eq!(warm_boundary.execution, SpawnExecution::Offload);
        assert!(warm_boundary.measure);
        assert!(!warm_cold);
        let warm_recorder =
            warm_policy.spawn_recorder(location, 64, PARALLELISM, warm_boundary, warm_cold);
        assert!(!warm_recorder.armed);
        drop(warm_recorder);

        // A second seed claimed after the interval wrapped lands after the first. Its round trip
        // may hold the queueing of the burst it rode in, so only the first one is recorded.
        let wrapped = Policy::default();
        let (first_plan, _) =
            wrapped.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
        let first_seed = wrapped.spawn_recorder(location, 64, PARALLELISM, first_plan, true);
        for _ in 1..RESAMPLE_INTERVAL {
            let _ = wrapped.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
        }
        let (second_plan, second_cold) =
            wrapped.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
        assert!(second_cold && second_plan.measure);
        let second_seed = wrapped.spawn_recorder(location, 64, PARALLELISM, second_plan, true);
        first_seed.record_round_trip(Duration::from_micros(150), Duration::from_micros(100));
        second_seed.record_round_trip(Duration::from_millis(25), Duration::from_micros(100));
        assert_eq!(
            wrapped.spawn_overhead_estimates(location, 64, PARALLELISM),
            Some((Some(50_000), None))
        );

        // If either seed lands first with transient queue wait, a strictly lower duplicate seed
        // observed second still records downward.
        for reverse in [true, false] {
            let pair = Policy::default();
            let (lead_plan, _) =
                pair.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
            let lead_seed = pair.spawn_recorder(location, 64, PARALLELISM, lead_plan, true);
            for _ in 1..RESAMPLE_INTERVAL {
                let _ = pair.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);
            }
            let (late_plan, late_cold) =
                pair.choose_spawn_with_seed(location, 64, PARALLELISM, Spawner::Outside);
            assert!(late_cold && late_plan.measure);
            let late_seed = pair.spawn_recorder(location, 64, PARALLELISM, late_plan, true);
            if reverse {
                late_seed.record_round_trip(Duration::from_millis(25), Duration::from_micros(100));
                lead_seed.record_round_trip(Duration::from_micros(150), Duration::from_micros(100));
            } else {
                lead_seed.record_round_trip(Duration::from_millis(25), Duration::from_micros(100));
                late_seed.record_round_trip(Duration::from_micros(150), Duration::from_micros(100));
            }
            assert_eq!(
                pair.spawn_overhead_estimates(location, 64, PARALLELISM),
                Some((Some(50_000), None))
            );
        }
    }

    /// Exercises `Policy::choose_outside_spawn` across the single-worker path and the micro-job
    /// inline and probe paths. An inline micro-job reads no clock unless it is measured and never
    /// holds an overlap token.
    #[test]
    fn choose_outside_spawn_covers_serial_and_micro() {
        let policy = Policy::default();
        let location = Location::caller();

        // Single-worker pools take the untimed inline fast path.
        let (serial_plan, cold, inline, guard) = policy.choose_outside_spawn(location, 64, 1);
        assert_eq!(serial_plan.execution, SpawnExecution::Inline);
        assert!(!serial_plan.measure);
        assert!(!cold);
        assert!(inline.is_none());
        assert!(guard.is_none());

        // Seed a micro-job (10us <= SPAWN_INLINE_FLOOR_NS) with 80us hand-off overhead.
        let (seed_plan, cold, inline, seed_guard) =
            policy.choose_outside_spawn(location, 64, PARALLELISM);
        assert_eq!(seed_plan.execution, SpawnExecution::Offload);
        assert!(seed_plan.measure);
        assert!(cold);
        assert!(inline.is_none());
        assert!(seed_guard.is_some());
        drop(seed_guard);
        policy.record_spawn_job(
            location,
            64,
            PARALLELISM,
            seed_plan,
            Duration::from_micros(10),
        );
        policy.record_spawn_round_trip(
            location,
            64,
            PARALLELISM,
            seed_plan,
            Duration::from_micros(90),
            Duration::from_micros(10),
        );

        // Post-seed saturated cadence probes offload once on the micro-bound branch, then runs
        // untimed clock-free inline until the preferred-path measurement sample arrives.
        let (probe_plan, probe_seed, probe_inline, probe_guard) =
            policy.choose_outside_spawn(location, 64, PARALLELISM);
        assert_eq!(probe_plan.execution, SpawnExecution::Offload);
        assert!(probe_plan.measure);
        assert!(!probe_seed);
        assert!(probe_inline.is_none());
        assert!(probe_guard.is_some());
        drop(probe_guard);

        let mut saw_untimed_inline = false;
        let mut saw_timed_inline = false;
        for _ in 0..super::PREFERRED_SAMPLE_INTERVAL {
            let (plan, cold, inline, guard) =
                policy.choose_outside_spawn(location, 64, PARALLELISM);
            assert_eq!(plan.execution, SpawnExecution::Inline);
            assert!(!cold);
            assert!(guard.is_none());
            if plan.measure {
                let (_, token) = inline.expect("a measured micro-job is timed").finish();
                assert!(token.is_none());
                saw_timed_inline = true;
            } else {
                let (elapsed, token) = inline.expect("a micro-job is tracked").finish();
                assert_eq!(elapsed, Duration::ZERO);
                assert!(token.is_none());
                saw_untimed_inline = true;
            }
            assert!(!super::outside_has_in_flight());
        }
        assert!(saw_untimed_inline && saw_timed_inline);
    }

    /// A spawn made from inside an inline job plans with the full cap while the thread has no
    /// other spawn unpolled or unfinished, however long the enclosing job has run. The enclosing
    /// job's token starts when the job ends, on the ready future it returns.
    #[test]
    fn outside_inline_job_does_not_overlap_its_nested_spawns() {
        let policy = Policy::default();
        let outer = Location::caller();
        let nested = Location::caller();
        let seed = spawn_plan(SpawnExecution::Offload, Spawner::Outside, true);
        for site in [outer, nested] {
            policy.record_spawn_job(site, 64, PARALLELISM, seed, Duration::from_micros(70));
            policy.record_spawn_round_trip(
                site,
                64,
                PARALLELISM,
                seed,
                Duration::from_millis(6),
                Duration::from_micros(70),
            );
        }

        // The enclosing job runs for 2ms, which drains the thread's allowance to the floor.
        let (outer_plan, _, outer_inline, _) = policy.choose_outside_spawn(outer, 64, PARALLELISM);
        assert_eq!(outer_plan.execution, SpawnExecution::Inline);
        let outer_inline = outer_inline.unwrap();
        std::thread::sleep(Duration::from_millis(2));
        assert!(!super::outside_has_in_flight());

        // A nested job that the enclosing job waits for overlaps nothing and stays inline.
        let (nested_plan, _, nested_inline, _) =
            policy.choose_outside_spawn(nested, 64, PARALLELISM);
        assert_eq!(nested_plan.execution, SpawnExecution::Inline);
        let (_, nested_token) = nested_inline.unwrap().finish();

        // An unpolled nested future is overlap, so the next nested job sees the drained
        // allowance and goes to the pool.
        assert!(super::outside_has_in_flight());
        let (burst_plan, _, burst_inline, burst_token) =
            policy.choose_outside_spawn(nested, 64, PARALLELISM);
        assert_eq!(burst_plan.execution, SpawnExecution::Offload);
        assert!(burst_inline.is_none());
        drop((nested_token, burst_token));

        // The finished enclosing job leaves its token on the ready future.
        let (_, outer_token) = outer_inline.finish();
        assert!(super::outside_has_in_flight());
        drop(outer_token);
        assert!(!super::outside_has_in_flight());
    }

    /// The entry decides before a thread's budget is applied, so a drained caller that sends its
    /// inline choice to the pool leaves the probe schedule of the callers that share its call
    /// site exactly as it is without it.
    #[test]
    fn outside_budget_leaves_the_shared_probe_schedule_alone() {
        let seed = spawn_plan(SpawnExecution::Offload, Spawner::Outside, true);
        let seeded = |sites: &[&'static Location<'static>]| {
            let policy = Policy::default();
            for &site in sites {
                policy.record_spawn_job(site, 64, PARALLELISM, seed, Duration::from_micros(350));
                policy.record_spawn_round_trip(
                    site,
                    64,
                    PARALLELISM,
                    seed,
                    Duration::from_millis(6),
                    Duration::from_micros(350),
                );
            }
            policy
        };
        let location = Location::caller();
        let drain = Location::caller();
        let cold = Location::caller();
        let alone = seeded(&[location]);
        let shared = seeded(&[location, drain]);

        // This thread stays inside an inline job at a second site until the test ends, so after
        // 2ms its allowance sits at the floor and only drains. An offload at a cold third site
        // then leaves a token outstanding, so every later call of this thread is overlapped.
        let (_, _, draining, _) = shared.choose_outside_spawn(drain, 64, PARALLELISM);
        let draining = draining.unwrap();
        std::thread::sleep(Duration::from_millis(2));
        let (_, _, _, held) = shared.choose_outside_spawn(cold, 64, PARALLELISM);
        assert!(held.is_some());

        let mut spilled_measured = 0usize;
        let mut probed_offload = 0usize;
        for call in 0..2 * (RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT) {
            let expected = alone.choose_spawn(location, 64, PARALLELISM, Spawner::Outside);

            // Every 7th call comes from this drained thread and goes to the pool, and the others
            // come from callers with the full cap. Spilled inline choices clear measure so an
            // overlapped burst does not sample its own queue wait, while offload probes keep it.
            if call % 7 == 3 {
                let (plan, _, inline, _) = shared.choose_outside_spawn(location, 64, PARALLELISM);
                assert_eq!(plan.execution, SpawnExecution::Offload, "call {call}");
                assert!(inline.is_none());
                let expected_measure =
                    expected.execution == SpawnExecution::Offload && expected.measure;
                if expected.execution == SpawnExecution::Inline && expected.measure {
                    spilled_measured += 1;
                }
                if expected_measure {
                    probed_offload += 1;
                }
                assert_eq!(plan.measure, expected_measure, "call {call}");
                assert_eq!(
                    plan.spilled,
                    expected.execution == SpawnExecution::Inline,
                    "call {call}"
                );
            } else {
                assert_eq!(
                    shared.choose_spawn(location, 64, PARALLELISM, Spawner::Outside),
                    expected,
                    "call {call}"
                );
            }
        }
        assert!(spilled_measured > 0);
        assert!(probed_offload > 0);
        drop(held);
        drop(draining);
    }

    /// When offload is preferred because `inline_ns` is stale and high, the boundary recovery
    /// probe checks `job_ns` against the thread's remaining allowance rather than the stale
    /// `inline_ns` estimate it is probing to repair.
    #[test]
    fn outside_budget_admits_inline_recovery_probe_on_worker_estimate() {
        let seeded = |site: &'static Location<'static>, job: Duration, overhead: Duration| {
            let policy = Policy::default();
            let plan = spawn_plan(SpawnExecution::Offload, Spawner::Outside, true);
            policy.record_spawn_job(site, 64, PARALLELISM, plan, job);
            policy.record_spawn_round_trip(site, 64, PARALLELISM, plan, job + overhead, job);
            policy.record_spawn_inline(site, 64, PARALLELISM, Duration::from_millis(15));

            // Offload is preferred by at least 30 to 1, so the first boundary is call 3,200.
            for call in 1..(RESAMPLE_INTERVAL << MAX_RESAMPLE_SHIFT) {
                let plan = policy.choose_spawn(site, 64, PARALLELISM, Spawner::Outside);
                assert_eq!(plan.execution, SpawnExecution::Offload, "call {call}");
            }
            policy
        };
        let micro_site = Location::caller();
        let medium_site = Location::caller();
        let drain = Location::caller();
        let cold = Location::caller();

        // Control: with nothing outstanding the boundary call probes inline. Because the worker
        // estimate fits the micro-job floor, the timed probe leaves no overlap token.
        let control = seeded(
            micro_site,
            Duration::from_micros(2),
            Duration::from_micros(50),
        );
        let (plan, _, inline, _) = control.choose_outside_spawn(micro_site, 64, PARALLELISM);
        assert_eq!(plan.execution, SpawnExecution::Inline);
        assert!(plan.measure);
        assert!(!plan.spilled);
        assert!(inline.unwrap().finish().1.is_none());

        // With an offloaded spawn outstanding and a full allowance, a 200us worker job still fits
        // the allowance and probes inline despite the 15ms inline estimate.
        let undrained = seeded(
            medium_site,
            Duration::from_micros(200),
            Duration::from_micros(500),
        );
        let (_, _, _, held) = undrained.choose_outside_spawn(cold, 64, PARALLELISM);
        assert!(held.is_some());
        let (plan, _, inline, _) = undrained.choose_outside_spawn(medium_site, 64, PARALLELISM);
        assert_eq!(plan.execution, SpawnExecution::Inline);
        assert!(plan.measure);
        assert!(!plan.spilled);
        assert!(inline.unwrap().finish().1.is_some());
        drop(held);

        // Drain this thread's allowance to the floor while keeping an offload token outstanding.
        let drained = seeded(
            micro_site,
            Duration::from_micros(2),
            Duration::from_micros(50),
        );
        let drain_seed = spawn_plan(SpawnExecution::Offload, Spawner::Outside, true);
        drained.record_spawn_job(
            drain,
            64,
            PARALLELISM,
            drain_seed,
            Duration::from_micros(200),
        );
        drained.record_spawn_round_trip(
            drain,
            64,
            PARALLELISM,
            drain_seed,
            Duration::from_millis(6),
            Duration::from_micros(200),
        );
        let (_, _, draining, _) = drained.choose_outside_spawn(drain, 64, PARALLELISM);
        let draining = draining.unwrap();
        std::thread::sleep(Duration::from_millis(2));
        let (_, _, _, held) = drained.choose_outside_spawn(cold, 64, PARALLELISM);
        assert!(held.is_some());

        // The 2us worker job fits the floor allowance, so its recovery probe still runs inline
        // without leaving an overlap token.
        let (plan, _, inline, _) = drained.choose_outside_spawn(micro_site, 64, PARALLELISM);
        assert_eq!(plan.execution, SpawnExecution::Inline);
        assert!(plan.measure);
        assert!(!plan.spilled);
        assert!(inline.unwrap().finish().1.is_none());

        // A 200us worker job exceeds the floor allowance, so its probe spills without measuring an
        // overlapped round trip.
        let spilled = seeded(
            medium_site,
            Duration::from_micros(200),
            Duration::from_micros(500),
        );
        let (plan, _, inline, token) = spilled.choose_outside_spawn(medium_site, 64, PARALLELISM);
        assert_eq!(plan.execution, SpawnExecution::Offload);
        assert!(!plan.measure);
        assert!(plan.spilled);
        assert!(inline.is_none());
        drop((token, held, draining));
    }

    /// Periodic unpolled bursts after a single quiet cold seed engage the per-thread budget on
    /// item 2 of every burst once item 1's unpolled token is held, offloading the tail of each
    /// 64-job burst.
    #[test]
    fn outside_budget_periodic_bursts_do_not_lock_inline_after_quiet_seed() {
        let mut budget = super::OutsideBudget::new();
        let mut entry = SpawnEntry::default();
        entry.job_ns.record(350_000);
        entry.overhead_ns.record(600_000);
        let _ = entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS);
        let mut now = std::time::Instant::now();

        // Single quiet cold seed completes before the next call arrives.
        budget.advance_to(now);
        let seed = budget.begin_in_flight();
        now += Duration::from_micros(5);
        budget.end_offload_setup(now);
        now += Duration::from_millis(5);
        drop(seed);

        // Five periodic 64-job bursts separated by 18ms gaps: each burst keeps unpolled guards
        // alive until the batch finishes, so at least 60 of 64 jobs per burst offload.
        for burst_idx in 0..5 {
            let mut burst_offloads = 0usize;
            let mut guards = Vec::new();
            for _ in 0..64 {
                budget.advance_to(now);
                let (mut execution, _) = entry.choose(Spawner::Outside, SPAWN_INLINE_BUDGET_NS);
                if execution == SpawnExecution::Inline && budget.spills(350_000) {
                    execution = SpawnExecution::Offload;
                }
                let guard = budget.begin_in_flight();
                match execution {
                    SpawnExecution::Inline => {
                        budget.enter_inline();
                        now += Duration::from_micros(350);
                        budget.exit_inline(now);
                    }
                    SpawnExecution::Offload => {
                        burst_offloads += 1;
                        now += Duration::from_micros(4);
                        budget.end_offload_setup(now);
                    }
                }
                guards.push(guard);
                now += Duration::from_micros(2);
            }
            drop(guards);
            assert!(
                burst_offloads >= 60,
                "burst {burst_idx} must offload after ~1ms inline, offloaded {burst_offloads}/64"
            );
            now += Duration::from_millis(18);
        }
    }

    /// Unmeasured micro-jobs neither falsely refill a drained budget on the next clock read nor
    /// double-drain when nested inside an enclosing timed inline spawn.
    #[test]
    fn outside_budget_unmeasured_micro_jobs_do_not_refill_or_double_drain() {
        let mut budget = super::OutsideBudget::new();
        let mut now = std::time::Instant::now();
        budget.advance_to(now);

        // Drain the budget to the micro-job floor.
        budget.enter_inline();
        now += Duration::from_millis(2);
        budget.exit_inline(now);
        assert_eq!(budget.remaining_ns, super::SPAWN_INLINE_FLOOR_NS);

        // Spend 270us running 9 unmeasured 30us inline micro-jobs continuously.
        for _ in 0..9 {
            budget.drain_estimated(30_000);
            now += Duration::from_micros(30);
        }
        budget.advance_to(now);
        assert_eq!(
            budget.remaining_ns,
            super::SPAWN_INLINE_FLOOR_NS,
            "continuous inline micro-jobs refilled budget from {} to {}",
            super::SPAWN_INLINE_FLOOR_NS,
            budget.remaining_ns,
        );

        // Refill back to 1ms, then run a 200us timed outer inline job that spawns three 30us
        // unmeasured micro-jobs inside its body: only the outer 200us wall time should drain.
        now += Duration::from_millis(4);
        budget.advance_to(now);
        assert_eq!(budget.remaining_ns, SPAWN_INLINE_BUDGET_NS);

        budget.enter_inline();
        for _ in 0..3 {
            budget.drain_estimated(30_000);
            now += Duration::from_micros(30);
        }
        budget.end_offload_setup(now);
        now += Duration::from_micros(110);
        budget.exit_inline(now);
        assert_eq!(budget.remaining_ns, SPAWN_INLINE_BUDGET_NS - 200_000);
    }

    /// Clock-free micro-jobs that run inside another drain the allowance once, by the estimate of
    /// the outer job.
    #[test]
    fn outside_budget_nested_micro_jobs_drain_once() {
        let policy = Policy::default();
        let outer_site = Location::caller();
        let inner_site = Location::caller();

        // Seed a 25us and a 15us micro-job, each with 80us hand-off overhead.
        let seed = spawn_plan(SpawnExecution::Offload, Spawner::Outside, true);
        for (site, job) in [(outer_site, 25), (inner_site, 15)] {
            let job = Duration::from_micros(job);
            let round_trip = job + Duration::from_micros(80);
            policy.record_spawn_job(site, 64, PARALLELISM, seed, job);
            policy.record_spawn_round_trip(site, 64, PARALLELISM, seed, round_trip, job);
        }
        let remaining = || super::OUTSIDE_BUDGET.with_borrow(|budget| budget.remaining_ns);
        assert_eq!(remaining(), SPAWN_INLINE_BUDGET_NS);

        // Run the 15us job twice inside the 25us job.
        let (outer_plan, _, outer, _) = policy.choose_outside_spawn(outer_site, 64, PARALLELISM);
        assert_eq!(outer_plan.execution, SpawnExecution::Inline);
        assert!(!outer_plan.measure);
        for _ in 0..2 {
            let (inner_plan, _, inner, _) =
                policy.choose_outside_spawn(inner_site, 64, PARALLELISM);
            assert_eq!(inner_plan.execution, SpawnExecution::Inline);
            assert!(!inner_plan.measure);
            drop(inner.expect("a micro-job is tracked").finish());
        }
        drop(outer.expect("a micro-job is tracked").finish());
        assert_eq!(remaining(), SPAWN_INLINE_BUDGET_NS - 25_000);

        // A micro-job that starts after the outer job ended drains again.
        let (_, _, next, _) = policy.choose_outside_spawn(inner_site, 64, PARALLELISM);
        drop(next.expect("a micro-job is tracked").finish());
        assert_eq!(remaining(), SPAWN_INLINE_BUDGET_NS - 40_000);
    }
}
