//! Sync failure scenarios for the stateful recovery tests.

use super::{EngineDefinition, Plan, PlanBuilder, Team};
use commonware_runtime::{Clock as _, Error, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{Probability, channel::mpsc, probability};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

impl<D: EngineDefinition> PlanBuilder<D> {
    /// Inject sync failures until 2s, then restart every initial validator.
    /// Only query validator mailboxes once every restart has completed.
    pub(crate) fn run_with_sync_failures(self, from: Duration, rate: Probability) {
        let mut total = 0;
        for &seed in &self.seeds {
            let plan = self.build_with_seed(seed);
            let config = deterministic::Config::new()
                .with_seed(seed)
                .with_timeout(plan.timeout);
            let runner = deterministic::Runner::new(config);
            total += runner.orchestrate(|world| recover(plan, world, from, rate));
        }
        assert!(total > 0, "no validator hit a sync fault");
    }
}

async fn recover<D: EngineDefinition>(
    plan: Plan<D>,
    world: deterministic::World,
    from: Duration,
    rate: Probability,
) -> usize {
    let ctx = world.host(Ipv4Addr::LOCALHOST.into()).context();
    let oracle = plan.network(&ctx);
    let mut team = Team::new(plan.engine.clone(), plan.participants.clone());
    Team::<D>::link(&plan.participants, &oracle, &plan.link).await;
    let (monitor_tx, monitor_rx) = mpsc::unbounded_channel();
    let delayed = plan.delayed_participants();

    // Leave the late joiner to the plan's round trigger.
    let mut hosts = Vec::new();
    for (index, name) in plan.participants.iter().enumerate() {
        if delayed.contains(name) {
            continue;
        }
        let host = world.host(Ipv6Addr::from(index as u128 + 1).into());
        let node = host.context();
        team.start_one(&node, &oracle, name.clone(), monitor_tx.clone(), false)
            .await;

        // Exercise both possible outcomes for unsynced writes across validators.
        let storage = node.storage();
        if index.is_multiple_of(2) {
            storage.set_write_faults(Some(deterministic::WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: deterministic::PartialWriteMode::Prefix,
            }));
        }
        hosts.push((name.clone(), host, storage));
    }

    let start = ctx.current();
    ctx.sleep_until(start + from).await;

    let mut watchers = Vec::new();
    for (_, host, storage) in &hosts {
        let failed = storage.park_on_sync_failure();
        storage.set_sync_rate(Some(rate));
        let victim = host.clone();
        watchers.push(ctx.child("sync_failure").spawn(move |_| async move {
            failed.await.expect("host stopped before restart");
            victim.crash();
        }));
    }

    ctx.sleep_until(start + Duration::from_secs(2)).await;
    for (_, _, storage) in &hosts {
        storage.set_sync_rate(None);
    }

    // A deferred write keeps its issue-time policy. Stop each watcher
    // before replacing the host so it cannot crash the new incarnation.
    let mut crashes = 0;
    let mut next = start + Duration::from_millis(2500);
    for ((name, host, _), watcher) in hosts.into_iter().zip(watchers) {
        ctx.sleep_until(next).await;
        watcher.abort();
        match watcher.await {
            Ok(()) => crashes += 1,
            Err(Error::Closed) => {}
            Err(error) => panic!("sync failure watcher failed: {error}"),
        }
        let node = host.restart();
        node.storage()
            .set_config(deterministic::FaultConfig::default());
        team.restart(&node, &oracle, name, monitor_tx.clone(), false)
            .await;
        next += Duration::from_millis(250);
    }

    // Keep the original channel so a fork before a restart still fails the run.
    assert_eq!(
        team.active_states().len() + delayed.len(),
        plan.participants.len()
    );
    plan.drive(ctx, oracle, team, delayed, monitor_tx, monitor_rx)
        .await
        .unwrap_or_else(|error| panic!("seed {}: {error}", plan.seed));
    crashes
}
