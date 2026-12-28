//! Crash validators on failed syncs while their peers keep running.

use super::{EngineDefinition, FinalizationUpdate, PlanBuilder, Team, simulated};
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::{Probability, channel::mpsc, probability};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

/// Keep unsynced writes on restart without injecting write errors.
pub(super) const RETAIN_WRITES: deterministic::WriteConfig = deterministic::WriteConfig {
    failure_rate: probability!(0.0),
    retention_rate: probability!(1.0),
    mode: deterministic::PartialWriteMode::Prefix,
};

impl<D: EngineDefinition> PlanBuilder<D> {
    /// Start injecting sync failures after `delay` and stop two seconds after startup.
    /// Restart all initially active validators before checking progress.
    pub(crate) fn run_with_sync_failures(self, delay: Duration, rate: Probability) {
        let mut crashes = 0;
        for &seed in &self.seeds {
            let _span = tracing::info_span!("simulate.sync_recovery", seed).entered();
            let plan = self.build_with_seed(seed);
            let config = deterministic::Config::new()
                .with_seed(seed)
                .with_timeout(plan.timeout);

            let runner = deterministic::Runner::new(config);
            runner.orchestrate(async |world| {
                let ctx = world.host(Ipv4Addr::LOCALHOST.into()).context();
                plan.run_inner(ctx, async |team, _, oracle, link, monitor, delayed| {
                    Team::<D>::link(team.participants(), oracle, &link).await;

                    // Leave the late joiner to the plan's round trigger.
                    let mut hosts = Vec::new();
                    for (index, name) in plan.participants.iter().enumerate() {
                        if delayed.contains(name) {
                            continue;
                        }

                        let host = world.host(Ipv6Addr::from(index as u128 + 1).into());
                        let node = host.context();
                        team.start_one(&node, oracle, name.clone(), monitor.clone(), false)
                            .await;

                        // Alternate between retaining and discarding unsynced writes on crash.
                        let storage = node.storage();
                        if index.is_multiple_of(2) {
                            storage.set_write_faults(Some(RETAIN_WRITES));
                        }

                        hosts.push((name.clone(), host, storage));
                    }

                    crashes += recover(&world, team, oracle, monitor, hosts, delay, rate).await;
                })
                .await
                .unwrap_or_else(|error| panic!("seed {seed}: {error}"));
            });
        }

        assert!(
            crashes > 0,
            "no validator hit a sync fault with {}",
            std::any::type_name::<D>()
        );
    }
}

async fn recover<D: EngineDefinition>(
    world: &deterministic::World,
    team: &mut Team<D>,
    oracle: &simulated::Oracle<D::Name, deterministic::Context>,
    monitor: mpsc::UnboundedSender<FinalizationUpdate<D::Name>>,
    hosts: Vec<(D::Name, deterministic::Host, deterministic::storage::Oracle)>,
    delay: Duration,
    rate: Probability,
) -> usize {
    let start = world.current();
    world.sleep_until(start + delay).await;

    // The storage owner must take its normal fatal path. Only the injected
    // error can explain a validator crash in this experiment.
    let mut failures = Vec::new();
    for (_, host, storage) in &hosts {
        failures.push(world.watch_panic(host, "injected storage fault"));
        storage.set_sync_rate(Some(rate));
    }

    world.sleep_until(start + Duration::from_secs(2)).await;
    for (_, _, storage) in &hosts {
        storage.set_sync_rate(None);
    }

    // A deferred write keeps its fault policy until it settles. Count
    // crashes up to each restart, including after the fault window closes.
    let mut crashes = 0;
    let mut next = start + Duration::from_millis(2500);
    for ((name, host, storage), mut failure) in hosts.into_iter().zip(failures) {
        world.sleep_until(next).await;
        if let Ok(task) = failure.try_recv() {
            let retain = storage.config().write_rate.is_some();
            tracing::info!(?name, task, retain, "validator crashed on sync");
            crashes += 1;
        }

        // Hosts that crashed before we cleared the fault rate still have it on restart.
        let node = host.restart();
        node.storage()
            .set_config(deterministic::FaultConfig::default());

        team.restart(&node, oracle, name, monitor.clone(), false)
            .await;

        next += Duration::from_millis(250);
    }

    crashes
}
