//! Simulation plan: declarative test configuration with select-loop orchestration.

use super::{
    action::{Action, Crash, Schedule},
    engine::EngineDefinition,
    exit::{ExitCondition, MinimumFinalizations},
    processed::ProcessedHeight as _,
    property::{FinalizationProperty, Property},
    team::{Faults, Team},
    tracker::{FinalizationUpdate, ProgressTracker},
};
use commonware_macros::select_loop;
use commonware_p2p::{
    Manager as _,
    simulated::{self, Link, Network},
};
use commonware_runtime::{Clock, Runner as _, Spawner, Supervisor as _, deterministic};
use commonware_utils::{
    Array, NZUsize, TryCollect, channel::mpsc, ordered::Set, probability, sync::Mutex,
};
use rand::seq::{IndexedRandom, SliceRandom};
use std::{
    collections::{BTreeSet, HashSet},
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tracing::{error, info};

/// Command sent from the action scheduler to the select loop.
enum ScheduleCmd<N: Array> {
    Crash(N),
    Restart(N, Option<deterministic::FaultConfig>),
}

/// Result of a simulation run.
pub struct PlanResult<D: EngineDefinition> {
    /// Auditor state (deterministic hash) at simulation end.
    pub state: String,

    /// Final progress tracker state.
    pub tracker: ProgressTracker<D::Name>,

    /// Number of validator crashes that occurred during the simulation.
    pub crashes: u64,

    /// Number of scheduled actions that were applied.
    pub scheduled_actions: u64,

    /// Whether delayed validators were started.
    pub delayed_started: bool,
}

/// Declarative configuration for a simulation run.
///
/// All parameters needed to reproduce a test deterministically.
pub struct Plan<D: EngineDefinition> {
    /// Deterministic seed. Same seed produces identical execution.
    pub seed: u64,

    /// Participant names in order.
    pub participants: Vec<D::Name>,

    /// Network link configuration.
    pub link: Link,

    /// Engine definition (how to wire up each validator).
    pub engine: D,

    /// Crash/action injection strategies.
    pub crashes: Vec<Crash<D::Name>>,

    /// Number of finalizations required before the simulation stops.
    ///
    /// Used by the default exit condition when no custom condition is set.
    pub required_finalizations: u64,

    /// Exit condition that determines when the simulation should terminate.
    pub exit_condition: Box<dyn ExitCondition<D::Name, D::State>>,

    /// Maximum simulation wall-clock time (deterministic time).
    pub timeout: Option<Duration>,

    /// Optional storage fault injection configuration.
    pub storage_fault: Option<deterministic::FaultConfig>,

    /// Properties checked after each finalization.
    pub finalization_property: Vec<Box<dyn FinalizationProperty<D::State>>>,

    /// Properties checked at simulation end with state and tracker access.
    pub property: Vec<Box<dyn Property<D::Name, D::State>>>,
}

/// Builder for constructing a [`Plan`] with sensible defaults.
///
/// Only the engine is required. Everything else has defaults suitable
/// for quick tests.
pub struct PlanBuilder<D: EngineDefinition> {
    seeds: Vec<u64>,
    participants: Vec<D::Name>,
    link: Link,
    engine: D,
    crashes: Vec<Crash<D::Name>>,
    required_finalizations: u64,
    exit_condition: Option<ExitConditionFactory<D>>,
    timeout: Option<Duration>,
    storage_fault: Option<deterministic::FaultConfig>,
    finalization_property: Vec<FinalizationPropertyFactory<D>>,
    property: Vec<PropertyFactory<D>>,
}

type ExitConditionFactory<D> = Box<
    dyn Fn()
        -> Box<dyn ExitCondition<<D as EngineDefinition>::Name, <D as EngineDefinition>::State>>,
>;

type FinalizationPropertyFactory<D> =
    Box<dyn Fn() -> Box<dyn FinalizationProperty<<D as EngineDefinition>::State>>>;

type PropertyFactory<D> = Box<
    dyn Fn() -> Box<dyn Property<<D as EngineDefinition>::Name, <D as EngineDefinition>::State>>,
>;

impl<D: EngineDefinition> PlanBuilder<D> {
    /// Create a builder with the required engine and sensible defaults.
    ///
    /// Participants are derived from the engine via
    /// [`EngineDefinition::participants`].
    ///
    /// Defaults: seed 0, good links (10ms latency, 5ms jitter, 100% success),
    /// no crashes, 10 required finalizations, no timeout.
    pub fn new(engine: D) -> Self {
        let participants = engine.participants();
        Self {
            seeds: vec![0],
            participants,
            link: Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(5),
                success_rate: probability!(1.0),
            },
            engine,
            crashes: vec![],
            required_finalizations: 10,
            exit_condition: None,
            timeout: None,
            storage_fault: None,
            finalization_property: vec![],
            property: vec![],
        }
    }

    /// Set the deterministic seeds used by [`Self::run`].
    ///
    /// At least one seed must be provided.
    pub fn seeds(mut self, seeds: impl IntoIterator<Item = u64>) -> Self {
        let seeds: Vec<u64> = seeds.into_iter().collect();
        assert!(!seeds.is_empty(), "at least one seed must be configured");
        self.seeds = seeds;
        self
    }

    /// Convenience method for configuring a single seed.
    pub fn seed(self, seed: u64) -> Self {
        self.seeds([seed])
    }

    pub const fn link(mut self, link: Link) -> Self {
        self.link = link;
        self
    }

    pub fn crash(mut self, crash: Crash<D::Name>) -> Self {
        match crash {
            Crash::DelayRound { .. } => assert!(
                !self
                    .crashes
                    .iter()
                    .any(|crash| matches!(crash, Crash::DelayRound { .. })),
                "only one delay strategy may be configured"
            ),
            Crash::Random { .. } => assert!(
                !self
                    .crashes
                    .iter()
                    .any(|crash| matches!(crash, Crash::Random { .. })),
                "only one Crash::Random strategy may be configured"
            ),
            Crash::ProcessedHeight { .. } => {}
            Crash::Schedule(_) | Crash::OnSyncFailure => {}
        }
        self.crashes.push(crash);
        self
    }

    pub const fn required_finalizations(mut self, n: u64) -> Self {
        self.required_finalizations = n;
        self
    }

    /// Override the default exit condition.
    pub fn exit_condition(
        mut self,
        condition: impl ExitCondition<D::Name, D::State> + Clone + 'static,
    ) -> Self {
        self.exit_condition = Some(Box::new(move || Box::new(condition.clone())));
        self
    }

    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Enable deterministic storage fault injection for the simulation.
    /// Use [Crash::OnSyncFailure] for recovery scenarios. Otherwise an injected
    /// sync error can cause a validator to panic and terminate the simulation.
    pub const fn with_storage_fault(mut self, faults: deterministic::FaultConfig) -> Self {
        self.storage_fault = Some(faults);
        self
    }

    pub fn finalization_property(
        mut self,
        property: impl FinalizationProperty<D::State> + Clone + 'static,
    ) -> Self {
        self.finalization_property
            .push(Box::new(move || Box::new(property.clone())));
        self
    }

    pub fn property(
        mut self,
        property: impl Property<D::Name, D::State> + Clone + 'static,
    ) -> Self {
        self.property
            .push(Box::new(move || Box::new(property.clone())));
        self
    }

    /// Build the [`Plan`].
    pub fn build(self) -> Plan<D> {
        let seed = self
            .seeds
            .first()
            .copied()
            .expect("at least one seed must be configured");
        self.build_with_seed(seed)
    }

    fn build_with_seed(&self, seed: u64) -> Plan<D> {
        let exit_condition = self.exit_condition.as_ref().map_or_else(
            || Box::new(MinimumFinalizations::new(self.required_finalizations)) as _,
            |factory| factory(),
        );
        let finalization_property = self
            .finalization_property
            .iter()
            .map(|factory| factory())
            .collect();
        let property = self.property.iter().map(|factory| factory()).collect();
        Plan {
            seed,
            participants: self.participants.clone(),
            link: self.link.clone(),
            engine: self.engine.clone(),
            crashes: self.crashes.clone(),
            required_finalizations: self.required_finalizations,
            exit_condition,
            timeout: self.timeout,
            storage_fault: self.storage_fault.clone(),
            finalization_property,
            property,
        }
    }

    /// Build a fresh plan per seed and run each simulation.
    pub fn run(self) -> Result<Vec<PlanResult<D>>, String> {
        let mut results = Vec::with_capacity(self.seeds.len());
        for &seed in &self.seeds {
            let plan = self.build_with_seed(seed);
            let result = plan.run().map_err(|e| format!("seed {seed}: {e}"))?;
            results.push(result);
        }
        Ok(results)
    }
}

impl<D: EngineDefinition> Plan<D> {
    fn delay_reached(&self, tracker: &ProgressTracker<D::Name>) -> bool {
        self.crashes.iter().any(|crash| match crash {
            Crash::DelayRound { round, .. } => tracker.max_round().is_some_and(|max| max >= *round),
            _ => false,
        })
    }

    fn has_delay(&self) -> bool {
        self.crashes
            .iter()
            .any(|crash| matches!(crash, Crash::DelayRound { .. }))
    }

    fn random_crash(&self) -> Option<(Duration, Duration, usize)> {
        self.crashes.iter().find_map(|crash| match crash {
            Crash::Random {
                frequency,
                downtime,
                count,
            } => Some((*frequency, *downtime, *count)),
            _ => None,
        })
    }

    fn schedules(&self) -> impl Iterator<Item = &Schedule<D::Name>> {
        self.crashes.iter().filter_map(|crash| match crash {
            Crash::Schedule(schedule) => Some(schedule),
            _ => None,
        })
    }

    fn processed_height_crashes(
        &self,
    ) -> impl Iterator<Item = (usize, &[D::Name], RangeInclusive<u64>, Duration)> {
        self.crashes
            .iter()
            .enumerate()
            .filter_map(|(index, crash)| match crash {
                Crash::ProcessedHeight {
                    participants,
                    heights,
                    downtime,
                } => Some((index, &participants[..], heights.clone(), *downtime)),
                _ => None,
            })
    }

    async fn trigger_processed_height_crashes(
        &self,
        ctx: &deterministic::Context,
        team: &mut Team<D>,
        triggered: &mut HashSet<usize>,
        restart_tx: &mpsc::Sender<D::Name>,
    ) -> u64 {
        let mut crashes = 0;
        for (index, participants, heights, downtime) in self.processed_height_crashes() {
            if triggered.contains(&index) {
                continue;
            }

            // The crash is due once every participant is running and reports a height inside the
            // window. A reported height past the window fails the run.
            let mut due = true;
            for participant in participants {
                let Some(state) = team.active_state(participant) else {
                    due = false;
                    continue;
                };
                let processed = state.processed_height().await;
                assert!(
                    processed <= *heights.end(),
                    "reported processed height must not be past the crash window: {processed} not in {heights:?}",
                );
                due &= processed >= *heights.start();
            }
            // Reading a height can yield to an independent sync-failure watcher.
            // Recheck the whole group before consuming this trigger.
            if !due
                || participants
                    .iter()
                    .any(|name| team.active_state(name).is_none())
            {
                continue;
            }

            triggered.insert(index);
            for participant in participants {
                if !team.crash(participant) {
                    continue;
                }
                crashes += 1;
                let name = participant.clone();
                let restart_tx = restart_tx.clone();
                ctx.child("processed_height_restart")
                    .spawn(move |ctx| async move {
                        if downtime > Duration::ZERO {
                            ctx.sleep(downtime).await;
                        }
                        let _ = restart_tx.send(name).await;
                    });
            }
        }
        crashes
    }

    /// Determine which participants should be delayed at startup.
    fn delayed_participants(&self) -> BTreeSet<D::Name> {
        self.crashes
            .iter()
            .find_map(|crash| match crash {
                Crash::DelayRound { participants, .. } => {
                    Some(participants.iter().cloned().collect())
                }
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Check finalization properties against the active validators.
    async fn check_finalization(&self, team: &Team<D>) -> Result<(), String> {
        for prop in &self.finalization_property {
            match team.check(async |states| prop.check(states).await).await {
                Ok(()) => {
                    info!(
                        target: "simulator",
                        property = prop.name(),
                        "finalization property passed"
                    );
                }
                Err(e) => {
                    error!(
                        target: "simulator",
                        property = prop.name(),
                        error = %e,
                        "finalization property failed"
                    );
                    return Err(format!(
                        "finalization property violation ({}): {e}",
                        prop.name()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Evaluate against one live set, as for property checks.
    async fn reached(
        &self,
        tracker: &ProgressTracker<D::Name>,
        team: &Team<D>,
        target_count: usize,
    ) -> Result<bool, String> {
        team.check(async |states| {
            self.exit_condition
                .reached(tracker, states, target_count)
                .await
        })
        .await
        .map_err(|e| {
            format!(
                "exit condition evaluation failed ({}): {e}",
                self.exit_condition.name()
            )
        })
    }

    /// Stop accepting reports and check the ones already queued.
    async fn drain(
        &self,
        tracker: &mut ProgressTracker<D::Name>,
        monitor: &mut mpsc::UnboundedReceiver<FinalizationUpdate<D::Name>>,
        team: &Team<D>,
    ) -> Result<(), String> {
        monitor.close();
        while let Some(update) = monitor.recv().await {
            tracker.observe(update)?;
            self.check_finalization(team).await?;
        }
        Ok(())
    }

    /// Check post-run properties, log completion, and build the result.
    async fn finish(
        &self,
        ctx: &deterministic::Context,
        tracker: ProgressTracker<D::Name>,
        team: &Team<D>,
        crashes: u64,
        scheduled_actions: &AtomicU64,
        delayed_started: bool,
    ) -> Result<PlanResult<D>, String> {
        for prop in &self.property {
            match team
                .check(async |states| prop.check(&tracker, states).await)
                .await
            {
                Ok(()) => {
                    info!(
                        target: "simulator",
                        property = prop.name(),
                        "post-run property passed"
                    );
                }
                Err(e) => {
                    error!(
                        target: "simulator",
                        property = prop.name(),
                        error = %e,
                        "post-run property failed"
                    );
                    return Err(format!(
                        "post-run property violation ({}): {e}",
                        prop.name()
                    ));
                }
            }
        }
        let crashes = crashes + team.sync_crashes();
        let scheduled_actions_applied = scheduled_actions.load(Ordering::Relaxed);
        info!(
            target: "simulator",
            required = self.required_finalizations,
            exit_condition = self.exit_condition.name(),
            crashes,
            scheduled_actions = scheduled_actions_applied,
            delayed_started,
            "all validators reached required progress"
        );
        Ok(PlanResult {
            state: ctx.auditor().state(),
            tracker,
            crashes,
            scheduled_actions: scheduled_actions_applied,
            delayed_started,
        })
    }

    /// Run the simulation. This is the main async entry point.
    async fn run_inner(
        &self,
        mut ctx: deterministic::Context,
        world: Option<deterministic::World>,
    ) -> Result<PlanResult<D>, String> {
        let (network, oracle) = Network::<_, D::Name>::new(
            ctx.child("network"),
            simulated::Config {
                max_size: self.engine.max_message_size(),
                max_peers_per_set: NZUsize!(self.participants.len()),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();

        // Seed initial peers so resolver subscriptions can reconcile immediately.
        let mut manager = oracle.manager();
        manager.track(
            0,
            self.participants
                .iter()
                .cloned()
                .try_collect::<Set<D::Name>>()
                .expect("participants must be unique"),
        );

        let total = self.participants.len();
        let mut team = Team::new(self.engine.clone(), self.participants.clone());
        let isolated = world.is_some();
        if let Some(world) = world {
            team.isolate(world, self.storage_fault.clone().unwrap_or_default());
        }
        let (monitor_tx, mut monitor_rx) = mpsc::unbounded_channel::<FinalizationUpdate<D::Name>>();
        let (restart_tx, mut restart_rx) = mpsc::channel::<D::Name>(10);
        let (crash_tx, mut crash_rx) = mpsc::channel::<()>(1);
        // The plan bounds the number of commands. A slow restart must never
        // block the scheduler from changing faults or restoring connectivity.
        let (schedule_tx, mut schedule_rx) = mpsc::unbounded_channel::<ScheduleCmd<D::Name>>();
        let scheduled_actions = Arc::new(AtomicU64::new(0));

        let delayed = self.delayed_participants();
        if !isolated && let Some(storage_fault) = &self.storage_fault {
            ctx.storage().set_config(storage_fault.clone());
            info!(
                target: "simulator",
                ?storage_fault,
                "enabled storage fault injection"
            );
        }
        team.start(
            &ctx,
            &oracle,
            self.link.clone(),
            monitor_tx.clone(),
            &delayed,
        )
        .await;

        // Spawn crash ticker for Random crashes.
        if let Some((frequency, _, _)) = self.random_crash() {
            let crash_tx = crash_tx.clone();
            ctx.child("crash_ticker").spawn(move |ctx| async move {
                loop {
                    ctx.sleep(frequency).await;
                    if crash_tx.send(()).await.is_err() {
                        break;
                    }
                }
            });
        }

        for schedule in self.schedules().cloned() {
            let faults = team.faults();
            let oracle_clone = oracle.clone();
            let participants = self.participants.clone();
            let schedule_tx_clone = schedule_tx.clone();
            let scheduled_actions_clone = scheduled_actions.clone();
            ctx.child("scheduler").spawn(move |ctx| async move {
                Self::run_action_scheduler(
                    ctx,
                    faults,
                    schedule,
                    &oracle_clone,
                    &participants,
                    schedule_tx_clone,
                    scheduled_actions_clone,
                )
                .await;
            });
        }

        let mut tracker = ProgressTracker::default();
        let mut delayed_started = false;
        let mut processed_height_crashes = HashSet::new();
        let active_count = total - delayed.len();
        let mut crashes: u64 = 0;
        let mut result: Result<PlanResult<D>, String> =
            Err("simulation stopped before completion".into());
        const EXIT_POLL: Duration = Duration::from_millis(25);

        // Branches are polled in order. Delayed restarts, scheduled crashes and restarts, and
        // random crash ticks come before monitor updates, so a steady stream of updates cannot
        // starve them.
        select_loop! {
            ctx,
            on_stopped => {
                result = Err("simulation stopped".into());
            },
            Some(name) = restart_rx.recv() else break => {
                let was_delayed = delayed.contains(&name);
                team.restart(&ctx, &oracle, name, monitor_tx.clone(), was_delayed)
                    .await;
            },
            Some(cmd) = schedule_rx.recv() else break => {
                match cmd {
                    ScheduleCmd::Crash(name) => {
                        if team.crash(&name) {
                            crashes += 1;
                        }
                    }
                    ScheduleCmd::Restart(name, config) => {
                        let was_delayed = delayed.contains(&name);
                        team.start_with_config(&ctx, &oracle, name, monitor_tx.clone(), was_delayed, config)
                            .await;
                    }
                }
                scheduled_actions.fetch_add(1, Ordering::Relaxed);
            },
            _ = crash_rx.recv() => {
                let Some((_, downtime, count)) = self.random_crash() else {
                    continue;
                };
                let active = team.active_names();
                let crash_count = count.min(active.len());
                let to_crash: Vec<D::Name> =
                    active.sample(&mut ctx, crash_count).cloned().collect();
                for name in to_crash {
                    if !team.crash(&name) {
                        continue;
                    }
                    crashes += 1;
                    let restart_tx = restart_tx.clone();
                    ctx.child("restart_delay").spawn(move |ctx| async move {
                        if downtime > Duration::ZERO {
                            ctx.sleep(downtime).await;
                        }
                        let _ = restart_tx.send(name).await;
                    });
                }
            },
            Some(update) = monitor_rx.recv() else {
                result = Err("monitor channel closed".into());
                break;
            } => {
                tracker.observe(update)?;
                crashes += self
                    .trigger_processed_height_crashes(
                        &ctx,
                        &mut team,
                        &mut processed_height_crashes,
                        &restart_tx,
                    )
                    .await;

                // Check finalization properties
                self.check_finalization(&team).await?;

                // Check termination.
                let target_count = if delayed_started { total } else { active_count };
                let done = self.reached(&tracker, &team, target_count).await?;
                if done {
                    self.drain(&mut tracker, &mut monitor_rx, &team).await?;
                    result = self
                        .finish(
                            &ctx,
                            tracker,
                            &team,
                            crashes,
                            &scheduled_actions,
                            delayed_started,
                        )
                        .await;
                    break;
                }

                // Start delayed validators after enough progress
                if !delayed_started && !delayed.is_empty() && self.delay_reached(&tracker) {
                    info!(target: "simulator", "starting delayed participants");
                    let mut order: Vec<_> = delayed.iter().cloned().collect();
                    order.shuffle(&mut ctx);
                    for name in order {
                        team.start_one(&ctx, &oracle, name, monitor_tx.clone(), true)
                            .await;
                    }
                    delayed_started = true;
                }
            },
            _ = ctx.sleep(EXIT_POLL) => {
                if !self.exit_condition.requires_polling() {
                    continue;
                }
                let target_count = if delayed_started { total } else { active_count };
                let done = self.reached(&tracker, &team, target_count).await?;
                if !done {
                    continue;
                }

                self.drain(&mut tracker, &mut monitor_rx, &team).await?;
                result = self
                    .finish(
                        &ctx,
                        tracker,
                        &team,
                        crashes,
                        &scheduled_actions,
                        delayed_started,
                    )
                    .await;
                break;
            },
        }

        // Assert that configured crashes were actually exercised.
        if let Ok(ref r) = result {
            if self.random_crash().is_some() {
                assert!(
                    r.crashes > 0,
                    "Crash::Random configured but no crashes occurred. \
                     Increase required_finalizations or decrease crash frequency."
                );
            }

            let scheduled_events: usize =
                self.schedules().map(|schedule| schedule.events.len()).sum();
            if scheduled_events > 0 {
                assert!(
                    r.scheduled_actions > 0,
                    "Crash::Schedule configured with {} events but none were applied. \
                     Schedule events may be timed after consensus completes.",
                    scheduled_events
                );
            }

            if self.has_delay() {
                assert!(
                    r.delayed_started,
                    "delay configured but delayed validators were never started. \
                     Increase required_finalizations or decrease the delay threshold."
                );
            }

            let expected_processed_height_crashes = self.processed_height_crashes().count();
            assert_eq!(
                processed_height_crashes.len(),
                expected_processed_height_crashes,
                "not all Crash::ProcessedHeight triggers were reached",
            );
        }

        result
    }

    /// Sleeps until each scheduled time and applies its action. Network
    /// actions go directly to the oracle, and node actions (crash/restart)
    /// go as commands to the select loop that owns the team.
    async fn run_action_scheduler(
        ctx: deterministic::Context,
        faults: Option<Arc<Mutex<Faults<D::Name>>>>,
        schedule: Schedule<D::Name>,
        oracle: &simulated::Oracle<D::Name, deterministic::Context>,
        participants: &[D::Name],
        cmd_tx: mpsc::UnboundedSender<ScheduleCmd<D::Name>>,
        actions_applied: Arc<AtomicU64>,
    ) {
        let start = ctx.current();

        // Updating a live link preserves traffic already in flight. An engine may
        // have removed a link through its oracle before the schedule restores it.
        let set_link = async |from: &D::Name, to: &D::Name, link: &Link| {
            if matches!(
                oracle
                    .update_link(from.clone(), to.clone(), link.clone())
                    .await,
                Err(simulated::Error::LinkMissing)
            ) {
                let _ = oracle
                    .add_link(from.clone(), to.clone(), link.clone())
                    .await;
            }
        };

        for (time, action) in schedule.events {
            let elapsed = ctx
                .current()
                .duration_since(start)
                .unwrap_or(Duration::ZERO);
            if time > elapsed {
                ctx.sleep(time - elapsed).await;
            }
            match action {
                Action::SetStorageFault(storage_fault) => {
                    if let Some(faults) = &faults {
                        faults.lock().set_config(storage_fault.clone());
                    } else {
                        ctx.storage().set_config(storage_fault.clone());
                    }
                    actions_applied.fetch_add(1, Ordering::Relaxed);
                    info!(target: "simulator", ?storage_fault, "storage faults updated");
                }
                Action::Heal(ref link) => {
                    for v1 in participants {
                        for v2 in participants {
                            if v1 == v2 {
                                continue;
                            }
                            set_link(v1, v2, link).await;
                        }
                    }
                    actions_applied.fetch_add(1, Ordering::Relaxed);
                    info!(target: "simulator", "links reset");
                }
                Action::UpdateLink {
                    ref from,
                    ref to,
                    ref link,
                } => {
                    set_link(from, to, link).await;
                    actions_applied.fetch_add(1, Ordering::Relaxed);
                    info!(target: "simulator", ?from, ?to, "link updated");
                }
                Action::Crash(name) => {
                    if cmd_tx.send(ScheduleCmd::Crash(name)).is_err() {
                        break;
                    }
                }
                Action::Restart(name) => {
                    let config = faults.as_ref().map(|f| f.lock().config.clone());
                    if cmd_tx.send(ScheduleCmd::Restart(name, config)).is_err() {
                        break;
                    }
                }
            }
        }
    }

    /// Run the simulation synchronously using [`Self::seed`].
    ///
    /// Creates a deterministic runner with the plan's seed and timeout,
    /// then executes the simulation.
    pub fn run(&self) -> Result<PlanResult<D>, String> {
        self.run_with_seed(self.seed)
    }

    /// Run the simulation synchronously with an explicit seed.
    pub fn run_with_seed(&self, seed: u64) -> Result<PlanResult<D>, String> {
        let cfg = deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(self.timeout);
        let runner = deterministic::Runner::new(cfg);
        if self
            .crashes
            .iter()
            .any(|c| matches!(c, Crash::OnSyncFailure))
        {
            runner.orchestrate(|world| {
                let controller = world.host(std::net::Ipv4Addr::LOCALHOST.into());
                self.run_inner(controller.context(), Some(world))
            })
        } else {
            runner.start(|ctx| self.run_inner(ctx, None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{exit::ProcessedHeightAtLeast, processed::ProcessedHeight},
        *,
    };
    use commonware_consensus::types::{Epoch, Height, Round, View};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{Blob as _, Clock, Handle, Quota, Spawner, Storage as _};
    use commonware_utils::vec::NonEmptyVec;
    use std::{
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[derive(Clone)]
    struct FinalizingEngine {
        /// Participant public keys in index order.
        participants: Vec<ed25519::PublicKey>,
        /// Delay before a node emits any report.
        finalize_after: Duration,
        /// Number of ordinary finalizations each node reports, one per view.
        finalizations: u64,
        /// Delay after each ordinary finalization. Zero emits a burst.
        period: Duration,
        /// Scripted (validator, view and height, digest byte) reports emitted by
        /// the first node before ordinary finalizations.
        script: Vec<(ed25519::PublicKey, u64, u8)>,
        /// Participant indices recorded in delayed initialization order.
        starts: Arc<Mutex<Vec<usize>>>,
    }

    struct FinalizingNode {
        /// Runtime context for the reporting task.
        context: deterministic::Context,
        /// Channel for reporting finalizations to the harness.
        monitor: mpsc::UnboundedSender<FinalizationUpdate<ed25519::PublicKey>>,
        /// Validator reported for ordinary finalizations.
        pk: ed25519::PublicKey,
        /// Delay before emitting any report.
        finalize_after: Duration,
        /// Number of ordinary finalizations to report, one per view.
        finalizations: u64,
        /// Delay after each ordinary finalization. Zero emits a burst.
        period: Duration,
        /// Scripted (validator, view and height, digest byte) reports emitted
        /// before ordinary finalizations.
        script: Vec<(ed25519::PublicKey, u64, u8)>,
    }

    #[derive(Clone, Copy)]
    enum Probe {
        Report,
        Sync,
        SyncAfterReport,
        Panic,
    }

    #[derive(Clone)]
    struct FaultObservingEngine {
        first: Probe,
        slow_restart: Option<Arc<AtomicUsize>>,
        participants: Vec<ed25519::PublicKey>,
    }

    struct FaultObservingNode {
        probe: Probe,
        context: deterministic::Context,
        monitor: mpsc::UnboundedSender<FinalizationUpdate<ed25519::PublicKey>>,
        pk: ed25519::PublicKey,
    }

    #[derive(Clone)]
    struct AllStatesSawFault;

    /// Validators that each process and report one height per period.
    #[derive(Clone)]
    struct ProcessingEngine {
        /// Participant public keys in index order.
        participants: Vec<ed25519::PublicKey>,
        /// Time each validator takes to process a height, in participant order.
        periods: Vec<Duration>,
        /// Height each validator has processed, kept across restarts.
        processed: Vec<Arc<AtomicU64>>,
        /// Every validator start, in order.
        starts: Arc<Mutex<Vec<Start>>>,
    }

    /// A validator start in a [ProcessingEngine] run.
    #[derive(Debug)]
    struct Start {
        /// Participant index of the validator that started.
        index: usize,
        /// Height each validator had processed by then, in participant order.
        heights: Vec<u64>,
    }

    struct ProcessingNode {
        /// Runtime context for the processing task.
        context: deterministic::Context,
        /// Channel for reporting processed heights to the harness.
        monitor: mpsc::UnboundedSender<FinalizationUpdate<ed25519::PublicKey>>,
        /// Validator reported for each height.
        pk: ed25519::PublicKey,
        /// Time taken to process a height.
        period: Duration,
        /// Height this validator has processed.
        processed: Arc<AtomicU64>,
    }

    /// Height a [ProcessingEngine] validator has processed.
    struct Processed(Arc<AtomicU64>);

    impl FinalizingEngine {
        fn new(num_validators: u64, finalize_after: Duration, finalizations: u64) -> Self {
            let participants = (0..num_validators)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect();
            Self {
                participants,
                finalize_after,
                finalizations,
                period: Duration::ZERO,
                script: vec![],
                starts: Arc::default(),
            }
        }
    }

    impl FaultObservingEngine {
        fn new(num_validators: u64) -> Self {
            let participants = (0..num_validators)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect();
            Self {
                participants,
                first: Probe::Report,
                slow_restart: None,
            }
        }
    }

    impl ProcessingEngine {
        fn new(periods: impl IntoIterator<Item = Duration>) -> Self {
            let periods: Vec<_> = periods.into_iter().collect();
            Self {
                participants: (0..periods.len() as u64)
                    .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                    .collect(),
                processed: periods.iter().map(|_| Arc::default()).collect(),
                periods,
                starts: Arc::default(),
            }
        }
    }

    impl ProcessedHeight for Processed {
        async fn processed_height(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    impl EngineDefinition for FinalizingEngine {
        type Name = ed25519::PublicKey;
        type Engine = FinalizingNode;
        type State = ();

        fn participants(&self) -> Vec<Self::Name> {
            self.participants.clone()
        }

        fn channels(&self) -> Vec<(u64, Quota)> {
            vec![]
        }

        fn max_message_size(&self) -> u32 {
            commonware_p2p::max_message_size(core::iter::empty::<usize>())
        }

        fn init(
            &self,
            ctx: super::super::engine::InitContext<'_, Self::Name>,
        ) -> impl Future<Output = (Self::Engine, Self::State)> + Send {
            let finalize_after = self.finalize_after;
            let finalizations = self.finalizations;
            let period = self.period;

            // Only the first node emits the script so its reports stay ordered.
            let script = if ctx.index == 0 {
                self.script.clone()
            } else {
                vec![]
            };

            if ctx.delayed {
                self.starts.lock().push(ctx.index);
            }
            async move {
                (
                    FinalizingNode {
                        context: ctx.context,
                        monitor: ctx.monitor,
                        pk: ctx.name.clone(),
                        finalize_after,
                        finalizations,
                        period,
                        script,
                    },
                    (),
                )
            }
        }

        fn start(engine: Self::Engine) -> Handle<()> {
            let pk = engine.pk;
            let monitor = engine.monitor;
            let finalize_after = engine.finalize_after;
            let finalizations = engine.finalizations;
            let period = engine.period;
            let script = engine.script;
            engine.context.spawn(move |ctx| async move {
                // The initial delay lets scheduled actions run before reports arrive.
                if finalize_after > Duration::ZERO {
                    ctx.sleep(finalize_after).await;
                }

                // Synchronous sends queue the full script before the plan can
                // process earlier progress, preserving a trailing conflict.
                for (pk, view, digest) in script {
                    monitor
                        .send(FinalizationUpdate {
                            name: pk,
                            round: Round::new(Epoch::zero(), View::new(view)),
                            height: Height::new(view),
                            block_digest: vec![digest],
                        })
                        .expect("report must enter monitor queue");
                }

                // Emit ordinary progress at the configured pace. A nonzero period
                // keeps the reporter active while the plan checks completion.
                for view in 1..=finalizations {
                    let _ = monitor.send(FinalizationUpdate {
                        name: pk.clone(),
                        round: Round::new(Epoch::zero(), View::new(view)),
                        height: Height::new(view),
                        block_digest: vec![view as u8],
                    });
                    if period > Duration::ZERO {
                        ctx.sleep(period).await;
                    }
                }
            })
        }
    }

    impl EngineDefinition for FaultObservingEngine {
        type Name = ed25519::PublicKey;
        type Engine = FaultObservingNode;
        type State = bool;

        fn participants(&self) -> Vec<Self::Name> {
            self.participants.clone()
        }

        fn channels(&self) -> Vec<(u64, Quota)> {
            vec![]
        }

        fn max_message_size(&self) -> u32 {
            commonware_p2p::max_message_size(core::iter::empty::<usize>())
        }

        fn init(
            &self,
            ctx: super::super::engine::InitContext<'_, Self::Name>,
        ) -> impl Future<Output = (Self::Engine, Self::State)> + Send {
            let saw_fault = ctx.context.storage().config().open_rate == Some(probability!(1.0));
            async move {
                if ctx.index == 1
                    && let Some(starts) = &self.slow_restart
                    && starts.fetch_add(1, Ordering::Relaxed) > 0
                {
                    ctx.context.sleep(Duration::from_millis(30)).await;
                }
                (
                    FaultObservingNode {
                        probe: if ctx.index == 0 {
                            self.first
                        } else {
                            Probe::Report
                        },
                        context: ctx.context,
                        monitor: ctx.monitor,
                        pk: ctx.name.clone(),
                    },
                    saw_fault,
                )
            }
        }

        fn start(engine: Self::Engine) -> Handle<()> {
            let pk = engine.pk;
            let monitor = engine.monitor;
            engine.context.spawn(move |ctx| async move {
                match engine.probe {
                    Probe::Sync => {
                        let (blob, _) = ctx.open("probe", b"value").await.unwrap();
                        blob.sync().await.unwrap();
                    }
                    Probe::Panic => panic!("unrelated validator bug"),
                    Probe::Report | Probe::SyncAfterReport => {}
                }
                ctx.sleep(Duration::from_millis(10)).await;
                let _ = monitor.send(FinalizationUpdate {
                    name: pk,
                    round: Round::new(Epoch::zero(), View::new(1)),
                    height: Height::new(1),
                    block_digest: vec![1],
                });
                if matches!(engine.probe, Probe::SyncAfterReport) {
                    ctx.sleep(Duration::from_millis(2)).await;
                    let (blob, _) = ctx.open("probe", b"value").await.unwrap();
                    blob.sync().await.unwrap();
                }
            })
        }
    }

    impl EngineDefinition for ProcessingEngine {
        type Name = ed25519::PublicKey;
        type Engine = ProcessingNode;
        type State = Processed;

        fn participants(&self) -> Vec<Self::Name> {
            self.participants.clone()
        }

        fn channels(&self) -> Vec<(u64, Quota)> {
            vec![]
        }

        fn max_message_size(&self) -> u32 {
            commonware_p2p::max_message_size(core::iter::empty::<usize>())
        }

        fn init(
            &self,
            ctx: super::super::engine::InitContext<'_, Self::Name>,
        ) -> impl Future<Output = (Self::Engine, Self::State)> + Send {
            let processed = self.processed[ctx.index].clone();
            let heights = self
                .processed
                .iter()
                .map(|height| height.load(Ordering::Relaxed))
                .collect();
            self.starts.lock().push(Start {
                index: ctx.index,
                heights,
            });
            let node = ProcessingNode {
                context: ctx.context,
                monitor: ctx.monitor,
                pk: ctx.name.clone(),
                period: self.periods[ctx.index],
                processed: processed.clone(),
            };
            async move { (node, Processed(processed)) }
        }

        fn start(engine: Self::Engine) -> Handle<()> {
            let ProcessingNode {
                context,
                monitor,
                pk,
                period,
                processed,
            } = engine;
            context.spawn(move |context| async move {
                loop {
                    context.sleep(period).await;
                    let height = processed.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = monitor.send(FinalizationUpdate {
                        name: pk.clone(),
                        round: Round::new(Epoch::zero(), View::new(height)),
                        height: Height::new(height),
                        block_digest: vec![height as u8],
                    });
                }
            })
        }
    }

    #[derive(Clone)]
    struct AtLeastTrackedValidators {
        min: usize,
    }

    impl ExitCondition<ed25519::PublicKey, ()> for AtLeastTrackedValidators {
        fn name(&self) -> &str {
            "at_least_tracked_validators"
        }

        fn reached<'a>(
            &'a self,
            tracker: &'a ProgressTracker<ed25519::PublicKey>,
            _states: &'a [&'a ()],
            _target_count: usize,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            Box::pin(async move { Ok(tracker.tracked_count() >= self.min) })
        }
    }

    impl Property<ed25519::PublicKey, bool> for AllStatesSawFault {
        fn name(&self) -> &str {
            "all_states_saw_fault"
        }

        fn check<'a>(
            &'a self,
            _tracker: &'a ProgressTracker<ed25519::PublicKey>,
            states: &'a [&'a bool],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                if states.iter().all(|state| **state) {
                    return Ok(());
                }
                Err("storage fault was not visible during engine init".to_string())
            })
        }
    }

    #[derive(Default)]
    struct SingleUseProperty {
        calls: AtomicUsize,
    }

    impl Clone for SingleUseProperty {
        fn clone(&self) -> Self {
            Self::default()
        }
    }

    impl Property<ed25519::PublicKey, ()> for SingleUseProperty {
        fn name(&self) -> &str {
            "single_use_property"
        }

        fn check<'a>(
            &'a self,
            _tracker: &'a ProgressTracker<ed25519::PublicKey>,
            _states: &'a [&'a ()],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                let previous = self.calls.fetch_add(1, Ordering::Relaxed);
                if previous == 0 {
                    return Ok(());
                }
                Err(format!(
                    "property reused across runs: call {}",
                    previous + 1
                ))
            })
        }
    }

    /// A delayed property check that can overlap with report production.
    #[derive(Clone)]
    struct SlowCheck {
        /// Deterministic clock used to suspend the check.
        context: Arc<deterministic::Context>,
        /// Number of checks completed or in progress.
        calls: Arc<AtomicUsize>,
    }

    impl<S> FinalizationProperty<S> for SlowCheck {
        fn name(&self) -> &str {
            "slow_check"
        }
        fn check<'a>(
            &'a self,
            _states: &'a [&'a S],
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.context.sleep(Duration::from_millis(5)).await;
                Ok(())
            })
        }
    }

    /// Completion must drain the accepted backlog while the reporter keeps sending.
    #[test]
    fn completion_does_not_require_a_quiet_reporter() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
            // Emit reports every millisecond while each check takes five.
            let mut engine = FinalizingEngine::new(1, Duration::ZERO, u64::MAX);
            engine.period = Duration::from_millis(1);
            let calls = Arc::new(AtomicUsize::new(0));
            let property = SlowCheck {
                context: Arc::new(context.child("check")),
                calls: calls.clone(),
            };
            let result = PlanBuilder::new(engine)
                .required_finalizations(1)
                .finalization_property(property)
                .build()
                .run_inner(context, None)
                .await
                .expect("finite checks must complete despite continuous finalizations");

            // Every accepted tip is checked, including tips queued during a check.
            let checked = calls.load(Ordering::Relaxed);
            assert!(
                checked > 1,
                "must check the backlog accepted during the first check"
            );
            assert_eq!(checked as u64, result.tracker.min_view());
        });
    }

    #[test]
    fn queued_fork_must_fail_simulation() {
        // Reports from both validators meet the exit condition before the final
        // report conflicts with an earlier digest at the same height.
        let mut engine = FinalizingEngine::new(2, Duration::ZERO, 0);
        let a = engine.participants[0].clone();
        let b = engine.participants[1].clone();
        engine.script = vec![(b.clone(), 2, 2), (a, 3, 3), (b, 3, 4)];

        // Every accepted report must be checked before the simulation succeeds.
        let error = PlanBuilder::new(engine)
            .required_finalizations(2)
            .timeout(Duration::from_secs(2))
            .run()
            .err()
            .expect("queued conflict must fail");
        assert!(error.contains("fork detected"), "{error}");
    }

    /// Draining the accepted backlog after completion must not start delayed validators.
    #[test]
    #[should_panic(expected = "delayed validators were never started")]
    fn delayed_start_does_not_follow_completion() {
        // The active node queues three tips at once. Completion commits after the
        // first tip, while the delay round is only reached by the queued third tip.
        let mut engine = FinalizingEngine::new(2, Duration::ZERO, 0);
        let active = engine.participants[0].clone();
        let delayed = engine.participants[1].clone();
        engine.script = vec![
            (active.clone(), 1, 1),
            (active.clone(), 2, 2),
            (active, 3, 3),
        ];

        // The plan must keep its team fixed after completion.
        let _ = PlanBuilder::new(engine)
            .required_finalizations(1)
            .timeout(Duration::from_secs(2))
            .crash(Crash::DelayRound {
                participants: vec![delayed],
                round: Round::new(Epoch::zero(), View::new(3)),
            })
            .run();
    }

    #[test]
    fn multi_delayed_start_is_deterministic() {
        // Repeat the same seeded run and capture the delayed initialization order.
        let mut observed = HashSet::new();
        for _ in 0..24 {
            // Two participants start after the active nodes reach view one.
            let engine = FinalizingEngine::new(4, Duration::from_millis(100), 2);
            let delayed = engine.participants[..2].to_vec();
            let starts = engine.starts.clone();
            PlanBuilder::new(engine)
                .seed(7)
                .required_finalizations(2)
                .timeout(Duration::from_secs(2))
                .crash(Crash::DelayRound {
                    participants: delayed,
                    round: Round::new(Epoch::zero(), View::new(1)),
                })
                .run()
                .unwrap();

            // Both delayed nodes must start, in the same order on every run.
            let order = starts.lock().clone();
            assert_eq!(order.len(), 2);
            observed.insert(order);
        }
        assert_eq!(observed.len(), 1, "different start orders: {observed:?}");
    }

    #[test]
    fn schedule_action_applied_before_completion_is_counted() {
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(0),
            success_rate: probability!(1.0),
        };
        let result = PlanBuilder::new(FinalizingEngine::new(1, Duration::from_millis(100), 1))
            .required_finalizations(1)
            .timeout(Duration::from_secs(2))
            .crash(Crash::Schedule(
                Schedule::new()
                    .at(Duration::from_millis(1), Action::Heal(link.clone()))
                    .at(Duration::from_secs(5), Action::Heal(link)),
            ))
            .run()
            .expect("simulation should complete")
            .into_iter()
            .next()
            .expect("expected one result for the default seed");
        assert!(
            result.scheduled_actions >= 1,
            "expected at least one applied action before completion, got {}",
            result.scheduled_actions
        );
    }

    #[test]
    fn delay_and_schedule_actions_compose() {
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(0),
            success_rate: probability!(1.0),
        };
        let engine = FinalizingEngine::new(2, Duration::from_millis(100), 2);
        let delayed = engine.participants[0].clone();
        let result = PlanBuilder::new(engine)
            .required_finalizations(2)
            .timeout(Duration::from_secs(2))
            .crash(Crash::DelayRound {
                participants: vec![delayed],
                round: Round::new(Epoch::zero(), View::new(1)),
            })
            .crash(Crash::Schedule(
                Schedule::new().at(Duration::from_millis(1), Action::Heal(link)),
            ))
            .run()
            .expect("simulation should complete")
            .into_iter()
            .next()
            .expect("expected one result for the default seed");
        assert!(
            result.delayed_started,
            "delayed validator should still start when schedule crashes are also configured"
        );
        assert!(
            result.scheduled_actions >= 1,
            "scheduled crashes should still run when delay crashes are also configured"
        );
    }

    #[test]
    fn schedule_double_crash_before_restart_counts_one_crash() {
        let pk = ed25519::PrivateKey::from_seed(0).public_key();
        let result = PlanBuilder::new(FinalizingEngine::new(1, Duration::from_millis(50), 1))
            .required_finalizations(1)
            .timeout(Duration::from_secs(2))
            .crash(Crash::Schedule(
                Schedule::new()
                    .at(Duration::from_millis(1), Action::Crash(pk.clone()))
                    .at(Duration::from_millis(2), Action::Crash(pk.clone()))
                    .at(Duration::from_millis(3), Action::Restart(pk)),
            ))
            .run()
            .expect("simulation should complete")
            .into_iter()
            .next()
            .expect("expected one result for the default seed");

        assert_eq!(
            result.crashes, 1,
            "second crash before restart should be a no-op and not counted"
        );
    }

    /// Runs one validator against `crash` while its reports outpace the plan's checks, and
    /// returns the number of crashes the plan applied.
    fn crashes_while_reports_outpace_checks(
        crash: impl FnOnce(ed25519::PublicKey) -> Crash<ed25519::PublicKey> + Send + 'static,
    ) -> u64 {
        deterministic::Runner::timed(Duration::from_secs(2)).start(|context| async move {
            // Emit reports every millisecond while each check takes five, so reports stay
            // queued behind the check in progress.
            let mut engine = FinalizingEngine::new(1, Duration::ZERO, u64::MAX);
            engine.period = Duration::from_millis(1);
            let crash = crash(engine.participants[0].clone());
            let property = SlowCheck {
                context: Arc::new(context.child("check")),
                calls: Arc::new(AtomicUsize::new(0)),
            };
            PlanBuilder::new(engine)
                .required_finalizations(20)
                .finalization_property(property)
                .crash(crash)
                .build()
                .run_inner(context, None)
                .await
                .expect("simulation must complete")
                .crashes
        })
    }

    #[test]
    fn scheduled_crash_applies_while_reports_outpace_checks() {
        let crashes = crashes_while_reports_outpace_checks(|pk| {
            Crash::Schedule(
                Schedule::new()
                    .at(Duration::from_millis(10), Action::Crash(pk.clone()))
                    .at(Duration::from_millis(20), Action::Restart(pk)),
            )
        });
        assert_eq!(crashes, 1, "scheduled crash must apply before completion");
    }

    #[test]
    fn random_crash_applies_while_reports_outpace_checks() {
        let crashes = crashes_while_reports_outpace_checks(|_| Crash::Random {
            frequency: Duration::from_millis(30),
            downtime: Duration::from_millis(5),
            count: 1,
        });
        assert!(crashes > 0, "random crash must apply before completion");
    }

    /// A processed-height crash waits until every participant is running and inside the
    /// window, then stops them together.
    #[test]
    fn processed_height_crash_stops_participants_together() {
        // The fast validators enter the shared window after about 50ms. The slow validator first
        // stops alone at height 2 for 200ms, so it enters the window after about 350ms. It sits
        // between the fast validators in participant order, so neither the first nor the last
        // participant decides alone when the shared crash is due.
        let (slow, fast) = (1, [0, 2]);
        let engine = ProcessingEngine::new([
            Duration::from_millis(10),
            Duration::from_millis(30),
            Duration::from_millis(10),
        ]);
        let participants = engine.participants.clone();
        let starts = engine.starts.clone();
        let result = PlanBuilder::new(engine)
            .crash(Crash::ProcessedHeight {
                participants: NonEmptyVec::new(participants[slow].clone()),
                heights: 2..=2,
                downtime: Duration::from_millis(200),
            })
            .crash(Crash::ProcessedHeight {
                participants: NonEmptyVec::try_from(participants)
                    .expect("engine must have participants"),
                heights: 5..=45,
                downtime: Duration::from_millis(100),
            })
            .exit_condition(ProcessedHeightAtLeast::new(8))
            .timeout(Duration::from_secs(2))
            .run()
            .expect("simulation must complete")
            .pop()
            .expect("one seed must produce one result");
        assert_eq!(
            result.crashes, 4,
            "the slow validator must stop twice and each fast validator once"
        );

        // After every validator starts, the slow one restarts alone, once the fast ones have
        // processed 20 heights or more. The last three restarts then record the same heights, so no
        // validator ran while another was stopped. The slow validator stopped as it entered the
        // window, when the fast ones were already inside it.
        let starts = starts.lock();
        let [_, _, _, alone, together @ ..] = starts.as_slice() else {
            panic!("validators must start at least four times: {starts:?}");
        };
        assert_eq!(
            alone.index, slow,
            "the slow validator must restart alone first"
        );
        assert!(
            fast.iter().all(|&index| alone.heights[index] >= 20),
            "the slow validator must stay stopped for its downtime"
        );
        let mut restarted: Vec<_> = together.iter().map(|start| start.index).collect();
        restarted.sort_unstable();
        assert_eq!(
            restarted,
            [0, 1, 2],
            "every validator must restart once after the shared crash"
        );
        let heights = &together[0].heights;
        assert!(
            together.iter().all(|start| start.heights == *heights),
            "validators must stop together"
        );
        assert_eq!(
            heights[slow], 5,
            "the crash must come as the slow validator enters"
        );
        assert!(
            fast.iter().all(|&index| heights[index] > 5),
            "the fast validators must run until the slow one enters"
        );
    }

    /// A participant that passes the window before another enters it fails the run.
    #[test]
    #[should_panic(expected = "reported processed height must not be past the crash window")]
    fn processed_height_crash_requires_every_participant_inside_window() {
        // The fast validator processes height 10, past the window, after about 100ms. The slow
        // validator has then processed only height 3 and has yet to enter the window.
        let engine = ProcessingEngine::new([Duration::from_millis(10), Duration::from_millis(30)]);
        let participants = NonEmptyVec::try_from(engine.participants.clone())
            .expect("engine must have participants");
        let _ = PlanBuilder::new(engine)
            .crash(Crash::ProcessedHeight {
                participants,
                heights: 5..=9,
                downtime: Duration::from_millis(100),
            })
            .exit_condition(ProcessedHeightAtLeast::new(8))
            .timeout(Duration::from_secs(2))
            .run();
    }

    /// Runs one validator that processes a height every 10ms against `crash` until it has
    /// processed `exit` heights. Returns the number of crashes the plan applied and the height
    /// the validator had processed at each of its starts.
    fn crashes_and_start_heights(
        crash: impl FnOnce(ed25519::PublicKey) -> Crash<ed25519::PublicKey>,
        exit: u64,
    ) -> (u64, Vec<u64>) {
        let engine = ProcessingEngine::new([Duration::from_millis(10)]);
        let crash = crash(engine.participants[0].clone());
        let starts = engine.starts.clone();
        let result = PlanBuilder::new(engine)
            .crash(crash)
            .exit_condition(ProcessedHeightAtLeast::new(exit))
            .timeout(Duration::from_secs(2))
            .run()
            .expect("simulation must complete")
            .pop()
            .expect("one seed must produce one result");
        let heights = starts.lock().iter().map(|start| start.heights[0]).collect();
        (result.crashes, heights)
    }

    /// A validator stopped by a processed-height crash with no downtime restarts and keeps
    /// processing.
    #[test]
    fn processed_height_crash_restarts_without_downtime() {
        let (crashes, starts) = crashes_and_start_heights(
            |pk| Crash::ProcessedHeight {
                participants: NonEmptyVec::new(pk),
                heights: 2..=2,
                downtime: Duration::ZERO,
            },
            4,
        );
        assert_eq!(crashes, 1, "the validator must stop once");
        assert_eq!(
            starts,
            [0, 2],
            "the validator must restart at the height it stopped at"
        );
    }

    /// A validator stopped by random crashes with no downtime restarts each time and keeps
    /// processing.
    #[test]
    fn random_crash_restarts_without_downtime() {
        // A crash is due every 25ms. With immediate restarts the validator needs 70ms to
        // process six heights, so it stops exactly twice.
        let (crashes, starts) = crashes_and_start_heights(
            |_| Crash::Random {
                frequency: Duration::from_millis(25),
                downtime: Duration::ZERO,
                count: 1,
            },
            6,
        );
        assert_eq!(crashes, 2, "the validator must stop twice");
        assert_eq!(
            starts,
            [0, 2, 4],
            "the validator must restart at the height it stopped at"
        );
    }

    #[test]
    fn custom_exit_condition_overrides_required_finalizations() {
        let result = PlanBuilder::new(FinalizingEngine::new(2, Duration::from_millis(10), 1))
            .required_finalizations(100)
            .exit_condition(AtLeastTrackedValidators { min: 2 })
            .timeout(Duration::from_secs(2))
            .run()
            .expect("simulation should complete with custom exit condition")
            .into_iter()
            .next()
            .expect("expected one result for the default seed");

        assert_eq!(
            result.tracker.tracked_count(),
            2,
            "custom exit condition should see both validators"
        );
    }

    #[test]
    fn multi_seed_run_reconstructs_properties_per_seed() {
        PlanBuilder::new(FinalizingEngine::new(1, Duration::from_millis(10), 1))
            .seeds([0, 1])
            .timeout(Duration::from_secs(1))
            .required_finalizations(1)
            .property(SingleUseProperty::default())
            .run()
            .expect("stateful properties should not be reused across seed runs");
    }

    #[rstest::rstest]
    #[case::initial(false)]
    #[case::scheduled(true)]
    fn sync_failure_during_finalization_check(#[case] scheduled: bool) {
        #[derive(Clone)]
        struct NoActiveValidators;
        impl Property<ed25519::PublicKey, bool> for NoActiveValidators {
            fn name(&self) -> &str {
                "no_active_validators"
            }

            fn check<'a>(
                &'a self,
                _: &'a ProgressTracker<ed25519::PublicKey>,
                states: &'a [&'a bool],
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async move {
                    assert!(states.is_empty(), "crashed validator is still active");
                    Ok(())
                })
            }
        }

        // Keep the polling cost of restart and registration below the
        // millisecond gaps between the scripted events.
        let config = deterministic::Config::new()
            .with_timeout(Some(Duration::from_secs(1)))
            .with_cycle(commonware_utils::NZDuration!(Duration::from_micros(1)));
        deterministic::Runner::new(config).orchestrate(|world| async move {
            let ctx = world.host(std::net::Ipv4Addr::LOCALHOST.into()).context();
            let mut engine = FaultObservingEngine::new(1);
            engine.first = Probe::SyncAfterReport;
            let first = engine.participants[0].clone();
            // Relative to startup, the validator reports at 10 ms and syncs at
            // 12 ms while the controller is in a property check until 15 ms.
            let plan = PlanBuilder::new(engine)
                .crash(Crash::OnSyncFailure)
                .required_finalizations(1)
                .finalization_property(SlowCheck {
                    context: Arc::new(ctx.child("check")),
                    calls: Arc::new(AtomicUsize::new(0)),
                })
                .property(NoActiveValidators);
            let faults = deterministic::FaultConfig::default().sync(probability!(1.0));
            let plan = if scheduled {
                plan.crash(Crash::Schedule(
                    Schedule::new()
                        .at(Duration::from_millis(1), Action::Restart(first))
                        .at(Duration::from_millis(12), Action::SetStorageFault(faults))
                        .at(
                            Duration::from_millis(14),
                            Action::SetStorageFault(Default::default()),
                        ),
                ))
            } else {
                plan.with_storage_fault(faults)
            };
            let result = plan.build().run_inner(ctx, Some(world)).await.unwrap();
            assert_eq!(result.crashes, 1);
            if scheduled {
                assert_eq!(result.scheduled_actions, 3);
            }
        });
    }

    #[test]
    fn sync_fault_crashes_one_validator_until_restart() {
        let mut engine = FaultObservingEngine::new(2);
        engine.first = Probe::Sync;
        let first = engine.participants[0].clone();
        let schedule = Schedule::new()
            .at(
                Duration::from_millis(50),
                Action::SetStorageFault(deterministic::FaultConfig::default()),
            )
            .at(Duration::from_millis(100), Action::Restart(first));
        let plan = PlanBuilder::new(engine)
            .with_storage_fault(deterministic::FaultConfig::default().sync(probability!(1.0)))
            .crash(Crash::OnSyncFailure)
            .crash(Crash::Schedule(schedule))
            .timeout(Duration::from_secs(1))
            .required_finalizations(1)
            .build();
        let result = plan.run().unwrap();
        assert_eq!(result.crashes, 1);
        assert_eq!(result.tracker.tracked_count(), 2);
        assert_eq!(result.state, plan.run().unwrap().state);
    }

    #[test]
    #[should_panic(expected = "unrelated validator bug")]
    fn sync_faults_do_not_mask_unrelated_panics() {
        let mut engine = FaultObservingEngine::new(1);
        engine.first = Probe::Panic;
        PlanBuilder::new(engine)
            .with_storage_fault(deterministic::FaultConfig::default().sync(probability!(1.0)))
            .crash(Crash::OnSyncFailure)
            .timeout(Duration::from_secs(1))
            .run()
            .unwrap();
    }

    /// A sync crash invalidates a pending read even if that read would
    /// otherwise report a missing reply or declare the run complete.
    #[rstest::rstest]
    #[case::exit(false, false)]
    #[case::post_run(true, false)]
    #[case::finalization(false, true)]
    fn sync_crash_invalidates_suspended_checks(#[case] post_run: bool, #[case] finalization: bool) {
        #[derive(Clone)]
        struct Check(Arc<deterministic::Context>, Arc<AtomicUsize>);

        impl Check {
            async fn read(&self, states: &[&bool]) -> Result<(), String> {
                let first = self.1.fetch_add(1, Ordering::Relaxed) == 0;
                assert_eq!(states.len(), usize::from(first));
                if first {
                    self.0.sleep(Duration::from_millis(10)).await;
                    return Err("reply lost during crash".into());
                }
                Ok(())
            }
        }

        impl ExitCondition<ed25519::PublicKey, bool> for Check {
            fn name(&self) -> &str {
                "exit"
            }
            fn reached<'a>(
                &'a self,
                _: &'a ProgressTracker<ed25519::PublicKey>,
                states: &'a [&'a bool],
                _: usize,
            ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
                // Even a successful answer from the stale snapshot must be discarded.
                Box::pin(async move {
                    let _ = self.read(states).await;
                    Ok(true)
                })
            }
        }

        impl Property<ed25519::PublicKey, bool> for Check {
            fn name(&self) -> &str {
                "post_run"
            }
            fn check<'a>(
                &'a self,
                _: &'a ProgressTracker<ed25519::PublicKey>,
                states: &'a [&'a bool],
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(self.read(states))
            }
        }

        impl FinalizationProperty<bool> for Check {
            fn name(&self) -> &str {
                "finalization"
            }
            fn check<'a>(
                &'a self,
                states: &'a [&'a bool],
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(self.read(states))
            }
        }

        deterministic::Runner::timed(Duration::from_secs(1)).orchestrate(|world| async move {
            let ctx = world.host(std::net::Ipv4Addr::LOCALHOST.into()).context();
            let mut engine = FaultObservingEngine::new(1);
            engine.first = Probe::SyncAfterReport;
            let calls = Arc::new(AtomicUsize::new(0));
            let check = Check(Arc::new(ctx.child("check")), calls.clone());
            let plan = PlanBuilder::new(engine)
                .crash(Crash::OnSyncFailure)
                .required_finalizations(1)
                .with_storage_fault(deterministic::FaultConfig::default().sync(probability!(1.0)));
            let plan = if post_run {
                plan.property(check)
            } else if finalization {
                plan.finalization_property(check)
            } else {
                plan.exit_condition(check)
            };
            let result = plan.build().run_inner(ctx, Some(world)).await.unwrap();
            assert_eq!(result.crashes, 1);
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        });
    }

    #[test]
    fn slow_restart_does_not_delay_faults_on_live_peers() {
        // The first validator syncs at 12 ms. Its peer is still restarting
        // when the fault window opens and closes.
        let ms = Duration::from_millis;
        let mut engine = FaultObservingEngine::new(2);
        engine.first = Probe::SyncAfterReport;
        engine.slow_restart = Some(Arc::default());
        let schedule = Schedule::new()
            .at(ms(1), Action::Restart(engine.participants[1].clone()))
            .at(
                ms(5),
                Action::SetStorageFault(
                    deterministic::FaultConfig::default().sync(probability!(1.0)),
                ),
            )
            .at(ms(20), Action::SetStorageFault(Default::default()));
        let result = PlanBuilder::new(engine)
            .crash(Crash::OnSyncFailure)
            .crash(Crash::Schedule(schedule))
            .timeout(Duration::from_secs(1))
            .required_finalizations(1)
            .run()
            .unwrap();
        assert_eq!(result[0].scheduled_actions, 3);
        assert_eq!(result[0].crashes, 1);
    }

    #[test]
    fn scheduled_fault_does_not_overtake_an_earlier_restart() {
        let engine = FaultObservingEngine::new(1);
        let validator = engine.participants[0].clone();
        let at = Duration::from_millis(1);
        // Both events are due together. The new incarnation must still see
        // the old policy during initialization.
        let schedule = Schedule::new()
            .at(at, Action::Restart(validator))
            .at(at, Action::SetStorageFault(Default::default()));
        let result = PlanBuilder::new(engine)
            .with_storage_fault(deterministic::FaultConfig::default().open(probability!(1.0)))
            .crash(Crash::OnSyncFailure)
            .crash(Crash::Schedule(schedule))
            .timeout(Duration::from_secs(1))
            .required_finalizations(1)
            .property(AllStatesSawFault)
            .run()
            .unwrap();
        assert_eq!(result[0].scheduled_actions, 2);
    }

    #[test]
    fn storage_fault_is_visible_during_engine_init() {
        PlanBuilder::new(FaultObservingEngine::new(1))
            .with_storage_fault(deterministic::FaultConfig::default().open(probability!(1.0)))
            .timeout(Duration::from_secs(1))
            .required_finalizations(1)
            .property(AllStatesSawFault)
            .run()
            .expect("storage fault should be configured before engine init");
    }
}
