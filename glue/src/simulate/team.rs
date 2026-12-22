//! Validator set management for simulation testing.
//!
//! Manages starting, crashing, and restarting validators.

use super::{
    engine::{ChannelPair, EngineDefinition, InitContext},
    tracker::FinalizationUpdate,
};
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{AbortOnDrop, Handle, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{
    channel::mpsc,
    sync::{Mutex, Notify},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv6Addr,
    sync::Arc,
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
    watchers: BTreeMap<N, AbortOnDrop<()>>,
    faults: Arc<Mutex<Faults<N>>>,
    changed: Arc<Notify>,
}

// A property check can suspend the plan while a schedule changes the fault
// policy or a watcher crashes a validator. Both must take effect immediately.
pub(super) struct Faults<N> {
    pub(super) config: deterministic::FaultConfig,
    live: BTreeMap<N, (u32, deterministic::storage::Oracle)>,
    crashes: u64,
}

impl<N> Faults<N> {
    /// Apply a scheduled change to running validators and future starts.
    pub(super) fn set_config(&mut self, config: deterministic::FaultConfig) {
        for (_, storage) in self.live.values() {
            storage.set_config(config.clone());
        }
        self.config = config;
    }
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
        config: deterministic::FaultConfig,
    ) {
        self.isolation = Some(Isolation {
            world,
            hosts: BTreeMap::new(),
            changed: Arc::new(Notify::new()),
            watchers: BTreeMap::new(),
            faults: Arc::new(Mutex::new(Faults {
                config,
                live: BTreeMap::new(),
                crashes: 0,
            })),
        });
    }

    pub(super) fn faults(&self) -> Option<Arc<Mutex<Faults<D::Name>>>> {
        self.isolation.as_ref().map(|i| i.faults.clone())
    }

    /// A sync crash can invalidate a suspended mailbox read. Cancel that
    /// snapshot before polling it again, even if the crash also woke its reply.
    /// The controller owns every other membership change.
    pub(super) async fn check<T>(&self, mut check: impl AsyncFnMut(&[&D::State]) -> T) -> T {
        loop {
            let states = self.active_states();
            let Some(isolation) = &self.isolation else {
                return check(&states).await;
            };
            commonware_macros::select! {
                _ = isolation.changed.notified() => continue,
                result = check(&states) => return result,
            }
        }
    }

    pub(super) fn sync_crashes(&self) -> u64 {
        self.isolation
            .as_ref()
            .map_or(0, |i| i.faults.lock().crashes)
    }

    fn active(&self, name: &D::Name) -> bool {
        self.handles.contains_key(name)
            && self
                .isolation
                .as_ref()
                .is_none_or(|i| i.faults.lock().live.contains_key(name))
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
        self.start_with_config(ctx, oracle, name, monitor, delayed, None)
            .await;
    }

    /// A scheduled restart uses the policy at its position in the schedule
    /// during initialization, then joins the current policy before running.
    pub(super) async fn start_with_config(
        &mut self,
        ctx: &deterministic::Context,
        oracle: &Oracle<D::Name, deterministic::Context>,
        name: D::Name,
        monitor: mpsc::UnboundedSender<FinalizationUpdate<D::Name>>,
        delayed: bool,
        config: Option<deterministic::FaultConfig>,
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
            isolation.watchers.remove(&name);
            isolation.faults.lock().live.remove(&name);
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
            let mut faults = config.unwrap_or_else(|| isolation.faults.lock().config.clone());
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
            let incarnation = *restart_count;
            let faults = isolation.faults.clone();
            let changed = isolation.changed.clone();
            {
                let mut state = faults.lock();
                storage.set_config(state.config.clone());
                state.live.insert(name.clone(), (incarnation, storage));
            }
            let validator = name.clone();
            // A property may be awaiting a reply from the stalled validator.
            // Crash from an independent task and publish membership and count
            // together, before any observer can take another snapshot.
            let watcher = ctx.child("sync_failure").spawn(move |_| async move {
                if fault.await.is_err() {
                    return;
                }
                {
                    let mut state = faults.lock();
                    if !matches!(state.live.get(&validator), Some((n, _)) if *n == incarnation) {
                        return;
                    }
                    state.live.remove(&validator);
                    state.crashes += 1;
                }
                changed.notify_waiters();
                host.crash();
                info!(target: "simulator", ?validator, "sync failure crashed validator");
            });
            isolation
                .watchers
                .insert(name.clone(), watcher.abort_on_drop());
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
                isolation.watchers.remove(name);
                if isolation.faults.lock().live.remove(name).is_none() {
                    return false;
                }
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
            .filter_map(|name| self.active_state(name))
            .collect()
    }

    /// Get the names of all currently active validators.
    pub fn active_names(&self) -> Vec<D::Name> {
        self.handles
            .keys()
            .filter(|name| self.active(name))
            .cloned()
            .collect()
    }

    /// Get a validator's inspectable state if it is currently active.
    pub fn active_state(&self, name: &D::Name) -> Option<&D::State> {
        if !self.active(name) {
            return None;
        }
        self.states.get(name)
    }

    /// All participants (including crashed ones).
    pub fn participants(&self) -> &[D::Name] {
        &self.participants
    }
}
