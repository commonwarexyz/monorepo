//! Validator set management for simulation testing.
//!
//! Manages starting, crashing, and restarting validators.

use super::{
    engine::{ChannelPair, EngineDefinition, InitContext},
    tracker::FinalizationUpdate,
};
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{AbortOnDrop, Handle, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::channel::mpsc;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv6Addr,
};
use tracing::info;

/// Manages running validators and their engines.
///
/// Handles starting, crashing, and restarting individual nodes.
pub struct Team<D: EngineDefinition> {
    /// Isolated storage and supervision for sync-failure scenarios.
    isolation: Option<Isolation<D::Name>>,

    /// Engine definition shared by every validator init and restart.
    definition: D,

    /// All participant names in order.
    participants: Vec<D::Name>,

    /// Running task handles, keyed by validator name.
    handles: BTreeMap<D::Name, Handle<()>>,

    /// Inspectable state per validator.
    states: BTreeMap<D::Name, D::State>,

    /// Restart count per validator (monotonically increasing).
    restart_counts: BTreeMap<D::Name, u32>,
}

struct Isolation<N> {
    world: deterministic::World,
    hosts: BTreeMap<N, deterministic::Host>,
    // Dropping a controller cancels it before a new incarnation can run.
    controllers: BTreeMap<N, Controller>,
    faults: deterministic::FaultConfig,
    failed: mpsc::UnboundedSender<(N, u32)>,
}

struct Controller {
    storage: deterministic::storage::Oracle,
    _watcher: AbortOnDrop<()>,
}

impl<D: EngineDefinition> Team<D> {
    /// Create a new team with the given participants.
    pub const fn new(definition: D, participants: Vec<D::Name>) -> Self {
        Self {
            isolation: None,
            definition,
            participants,
            handles: BTreeMap::new(),
            states: BTreeMap::new(),
            restart_counts: BTreeMap::new(),
        }
    }

    pub(super) fn isolate(
        &mut self,
        world: deterministic::World,
        faults: deterministic::FaultConfig,
        failed: mpsc::UnboundedSender<(D::Name, u32)>,
    ) {
        self.isolation = Some(Isolation {
            world,
            hosts: BTreeMap::new(),
            controllers: BTreeMap::new(),
            faults,
            failed,
        });
    }

    pub(super) fn set_faults(&mut self, faults: deterministic::FaultConfig) {
        let isolation = self.isolation.as_mut().expect("isolated validators");
        for controller in isolation.controllers.values() {
            controller.storage.set_config(faults.clone());
        }
        isolation.faults = faults;
    }

    pub(super) fn crash_if_current(&mut self, name: &D::Name, incarnation: u32) -> bool {
        self.restart_counts.get(name) == Some(&incarnation) && self.crash(name)
    }

    /// Start a single validator. Registers channels, calls init, start.
    ///
    /// If the validator is already running, aborts its existing handle first.
    pub async fn start_one(
        &mut self,
        ctx: &deterministic::Context,
        oracle: &Oracle<D::Name, deterministic::Context>,
        name: D::Name,
        monitor: mpsc::UnboundedSender<FinalizationUpdate<D::Name>>,
        delayed: bool,
    ) {
        // Abort existing handle if present
        if let Some(handle) = self.handles.remove(&name) {
            handle.abort();
        }

        let restart_count = self.restart_counts.entry(name.clone()).or_insert(0);
        let index = self
            .participants
            .iter()
            .position(|p| p == &name)
            .expect("participant not found");
        let validator_ctx = if let Some(isolation) = &mut self.isolation {
            isolation.controllers.remove(&name);
            let host = if let Some(host) = isolation.hosts.get(&name) {
                host.restart()
            } else {
                let ip = Ipv6Addr::from(index as u128 + 1);
                let host = isolation.world.host(ip.into());
                let context = host.context();
                isolation.hosts.insert(name.clone(), host);
                context
            };
            // The controller awaits initialization inline. Arm sync failures
            // only once it can service a crash notification.
            let mut faults = isolation.faults.clone();
            faults.sync_rate = None;
            host.storage().set_config(faults);
            host.child("validator")
        } else {
            ctx.child("validator")
        }
        .with_attribute("index", index)
        .with_attribute("restart", *restart_count);
        *restart_count += 1;

        // Register channels
        let control = oracle.control(name.clone());
        let channel_specs = self.definition.channels();
        let mut channels: Vec<ChannelPair<D::Name>> = Vec::with_capacity(channel_specs.len());
        for (channel_id, quota) in &channel_specs {
            let pair = control
                .register(*channel_id, *quota)
                .await
                .expect("channel registration failed");
            channels.push(pair);
        }

        let storage = validator_ctx.storage();
        // Init engine
        let (engine, state) = self
            .definition
            .init(InitContext {
                context: validator_ctx,
                index,
                delayed,
                name: &name,
                oracle,
                channels,
                participants: &self.participants,
                monitor,
            })
            .await;

        if let Some(isolation) = &mut self.isolation {
            let host = isolation.hosts[&name].clone();
            let fault = storage.park_on_sync_failure();
            storage.set_config(isolation.faults.clone());
            let failed = isolation.failed.clone();
            let validator = name.clone();
            let incarnation = *restart_count;
            // The plan can be awaiting a reply from the stalled validator.
            // Crash from an independent controller task to release that wait.
            let watcher = ctx.child("sync_failure").spawn(move |_| async move {
                if fault.await.is_ok() {
                    host.crash();
                    let _ = failed.send((validator, incarnation));
                }
            });
            isolation.controllers.insert(
                name.clone(),
                Controller {
                    storage,
                    _watcher: watcher.abort_on_drop(),
                },
            );
        }

        // Start engine
        let handle = D::start(engine);
        self.handles.insert(name.clone(), handle);
        self.states.insert(name, state);
    }

    /// Start all non-delayed validators and link all peers.
    pub async fn start(
        &mut self,
        ctx: &deterministic::Context,
        oracle: &Oracle<D::Name, deterministic::Context>,
        link: Link,
        monitor: mpsc::UnboundedSender<FinalizationUpdate<D::Name>>,
        delayed: &BTreeSet<D::Name>,
    ) {
        // Link all participants
        let participants = self.participants.clone();
        for v1 in &participants {
            for v2 in &participants {
                if v1 == v2 {
                    continue;
                }
                oracle
                    .add_link(v1.clone(), v2.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }

        // Start non-delayed participants
        for name in participants {
            if delayed.contains(&name) {
                info!(target: "simulator", ?name, "delayed participant");
                continue;
            }
            self.start_one(ctx, oracle, name, monitor.clone(), false)
                .await;
        }
    }

    /// Crash the validator host when isolated, otherwise abort its task handle.
    ///
    /// Returns `true` if the validator was running and is now crashed.
    pub fn crash(&mut self, name: &D::Name) -> bool {
        self.handles.remove(name).is_some_and(|handle| {
            if let Some(isolation) = &mut self.isolation {
                isolation.controllers.remove(name);
                isolation.hosts[name].crash();
            } else {
                handle.abort();
            }
            info!(target: "simulator", ?name, "crashed validator");
            true
        })
    }

    /// Restart a previously crashed validator.
    pub async fn restart(
        &mut self,
        ctx: &deterministic::Context,
        oracle: &Oracle<D::Name, deterministic::Context>,
        name: D::Name,
        monitor: mpsc::UnboundedSender<FinalizationUpdate<D::Name>>,
        delayed: bool,
    ) {
        info!(target: "simulator", ?name, "restarting validator");
        self.start_one(ctx, oracle, name, monitor, delayed).await;
    }

    /// Collect references to all active (non-crashed) validator states.
    pub fn active_states(&self) -> Vec<&D::State> {
        self.handles
            .keys()
            .filter_map(|name| self.states.get(name))
            .collect()
    }

    /// Get the names of all currently active validators.
    pub fn active_names(&self) -> Vec<D::Name> {
        self.handles.keys().cloned().collect()
    }

    /// Get a validator's inspectable state if it is currently active.
    pub fn active_state(&self, name: &D::Name) -> Option<&D::State> {
        if !self.handles.contains_key(name) {
            return None;
        }
        self.states.get(name)
    }

    /// All participants (including crashed ones).
    pub fn participants(&self) -> &[D::Name] {
        &self.participants
    }
}
