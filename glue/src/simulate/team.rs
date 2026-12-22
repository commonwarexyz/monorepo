//! Validator set management for simulation testing.
//!
//! Manages starting, crashing, and restarting validators.

use super::{
    engine::{ChannelPair, EngineDefinition, InitContext},
    tracker::FinalizationUpdate,
};
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{Handle, Supervisor as _, deterministic};
use commonware_utils::channel::mpsc;
use std::collections::{BTreeMap, BTreeSet};
use tracing::info;

/// Manages running validators and their engines.
///
/// Handles starting, crashing, and restarting individual nodes.
pub struct Team<D: EngineDefinition> {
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

impl<D: EngineDefinition> Team<D> {
    /// Create a new team with the given participants.
    pub const fn new(definition: D, participants: Vec<D::Name>) -> Self {
        Self {
            definition,
            participants,
            handles: BTreeMap::new(),
            states: BTreeMap::new(),
            restart_counts: BTreeMap::new(),
        }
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
        let validator_ctx = ctx
            .child("validator")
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

        // Start engine
        let handle = D::start(engine);
        self.handles.insert(name.clone(), handle);
        self.states.insert(name, state);
    }

    /// Connect every pair of participants, including delayed validators.
    pub(super) async fn link(
        participants: &[D::Name],
        oracle: &Oracle<D::Name, deterministic::Context>,
        link: &Link,
    ) {
        for v1 in participants {
            for v2 in participants {
                if v1 == v2 {
                    continue;
                }
                oracle
                    .add_link(v1.clone(), v2.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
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
        Self::link(&self.participants, oracle, &link).await;

        // Start non-delayed participants
        for name in self.participants.clone() {
            if delayed.contains(&name) {
                info!(target: "simulator", ?name, "delayed participant");
                continue;
            }
            self.start_one(ctx, oracle, name, monitor.clone(), false)
                .await;
        }
    }

    /// Crash a validator by aborting its task handle.
    ///
    /// Returns `true` if the validator was running and is now crashed.
    pub fn crash(&mut self, name: &D::Name) -> bool {
        self.handles.remove(name).is_some_and(|handle| {
            handle.abort();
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
