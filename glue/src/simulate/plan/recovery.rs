//! Crash validators on failed syncs while their peers keep running.

use super::{EngineDefinition, FinalizationUpdate, PlanBuilder, Team, simulated};
use commonware_runtime::{Clock as _, Error, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{Probability, channel::mpsc, probability};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

impl<D: EngineDefinition> PlanBuilder<D> {
    /// Start injecting sync failures after `delay` and stop two seconds after startup.
    /// Restart all initially active validators before checking progress.
    pub(crate) fn run_with_sync_failures(self, delay: Duration, rate: Probability) {
        let mut crashes = 0;
        for &seed in &self.seeds {
            let plan = self.build_with_seed(seed);
            let config = deterministic::Config::new()
                .with_seed(seed)
                .with_timeout(plan.timeout);

            let runner = deterministic::Runner::new(config);
            runner.orchestrate(async |world| {
                let ctx = world.host(Ipv4Addr::LOCALHOST.into()).context();
                plan.run_inner(ctx, async |team, ctx, oracle, link, monitor, delayed| {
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
                            storage.set_write_faults(Some(deterministic::WriteConfig {
                                failure_rate: probability!(0.0),
                                retention_rate: probability!(1.0),
                                mode: deterministic::PartialWriteMode::Prefix,
                            }));
                        }

                        hosts.push((name.clone(), host, storage));
                    }

                    crashes += recover(ctx, team, oracle, monitor, hosts, delay, rate).await;
                })
                .await
                .unwrap_or_else(|error| panic!("seed {seed}: {error}"));
            });
        }

        assert!(crashes > 0, "no validator hit a sync fault");
    }
}

async fn recover<D: EngineDefinition>(
    ctx: &deterministic::Context,
    team: &mut Team<D>,
    oracle: &simulated::Oracle<D::Name, deterministic::Context>,
    monitor: mpsc::UnboundedSender<FinalizationUpdate<D::Name>>,
    hosts: Vec<(D::Name, deterministic::Host, deterministic::storage::Oracle)>,
    delay: Duration,
    rate: Probability,
) -> usize {
    let start = ctx.current();
    ctx.sleep_until(start + delay).await;

    // A fault during initialization would park the controller itself.
    let mut watchers = Vec::new();
    for (_, host, storage) in &hosts {
        let failed = storage.park_on_fault();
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

    // Deferred writes can still fail after we clear the rate. Stop each
    // watcher before restart so a late signal cannot crash the replacement.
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
