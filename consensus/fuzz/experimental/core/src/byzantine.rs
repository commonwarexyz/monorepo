//! Run-scoped, per-actor counts of the actions Byzantine actors take.
//!
//! An action is a message the simulated network accepted from an actor's
//! sender ([`Counting`]), a twin secondary message the split forwarder
//! addressed to a node other than the twin ([`twin_secondary`]), or a
//! receiver-side forgery an actor reports with [`record`]. Each actor counts
//! under its own label, so a smoke test can require the actor its target
//! exists for to have acted even while another actor of the same run keeps
//! sending.
//!
//! The twins forwarder is part of the adversary's wiring, so the secondary is
//! counted after it; network links and partitions are the environment under
//! fuzz, so nothing is counted at delivery. The counts never gate a fuzz run:
//! many inputs legitimately leave an adversary quiet. Smoke tests read them
//! after a fixed input to catch a regression that silences an adversary.
//!
//! The counts are thread-local. The deterministic runtime executes every task
//! inline on the thread that started it, so a run's actions all land on the
//! caller's counters and concurrent test threads never share them.
//!
//! A test can also turn on the twin record ([`start_twin_record`]): which half
//! of a twin pair built each block a workload records ([`record_twin_built`]),
//! and every notarize vote a twin half sent, with the honest recipients the
//! split forwarder resolved ([`record_twin_notarize`]). The record is off by
//! default, so a fuzz run keeps nothing.

use commonware_actor::{Feedback, Unreliable};
use commonware_p2p::{
    CheckedSender, LimitedSender, Recipients,
    simulated::{SplitForwarder, SplitOrigin},
};
use commonware_runtime::{IoBuf, IoBufs};
use commonware_utils::Array;
use std::{cell::RefCell, collections::BTreeMap, time::SystemTime};

thread_local! {
    static COUNTS: RefCell<BTreeMap<&'static str, u64>> = const { RefCell::new(BTreeMap::new()) };
    static TWINS: RefCell<Option<TwinRecord>> = const { RefCell::new(None) };
}

/// A block that one half of a twin pair built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwinBuilt {
    /// The participant index of the twin pair.
    pub twin: usize,
    /// The half that built the block.
    pub origin: SplitOrigin,
    /// The round of the block: epoch and view.
    pub round: (u64, u64),
    /// The digest of the block.
    pub digest: Vec<u8>,
    /// Whether the block is valid for the workload.
    pub valid: bool,
}

/// A notarize vote that one half of a twin pair sent. In the view it leads, a
/// half's notarize vote is its proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwinNotarize {
    /// The participant index of the twin pair.
    pub twin: usize,
    /// The half that sent the vote.
    pub origin: SplitOrigin,
    /// The round of the proposal: epoch and view.
    pub round: (u64, u64),
    /// The encoded payload of the proposal.
    pub payload: Vec<u8>,
    /// The participant indices the split forwarder handed the vote to, the
    /// twin itself left out, sorted.
    pub recipients: Vec<usize>,
    /// The participant indices of the sending half's partition in this view,
    /// the twin itself left out, sorted.
    pub half: Vec<usize>,
}

/// What the twin record holds since [`start_twin_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TwinRecord {
    /// The blocks the halves of twin pairs built, in build order.
    pub built: Vec<TwinBuilt>,
    /// The notarize votes the halves of twin pairs sent, in send order.
    pub notarizes: Vec<TwinNotarize>,
}

/// Start an empty twin record on this thread.
pub fn start_twin_record() {
    TWINS.with(|record| *record.borrow_mut() = Some(TwinRecord::default()));
}

/// Stop the twin record on this thread and return what it holds; empty when
/// it was not started.
pub fn stop_twin_record() -> TwinRecord {
    TWINS.with(|record| record.borrow_mut().take().unwrap_or_default())
}

/// Whether the twin record runs on this thread.
pub fn twin_record_started() -> bool {
    TWINS.with(|record| record.borrow().is_some())
}

/// Record `built` when the twin record runs; otherwise do nothing.
pub fn record_twin_built(built: TwinBuilt) {
    TWINS.with(|record| {
        if let Some(record) = record.borrow_mut().as_mut() {
            record.built.push(built);
        }
    });
}

/// Record `notarize` when the twin record runs; otherwise do nothing.
pub fn record_twin_notarize(notarize: TwinNotarize) {
    TWINS.with(|record| {
        if let Some(record) = record.borrow_mut().as_mut() {
            record.notarizes.push(notarize);
        }
    });
}

/// Label of the secondary half of a twin pair, counted by [`twin_secondary`].
pub const TWIN_SECONDARY: &str = "twin_secondary";

/// Actions `actor` took on this thread since the last [`reset`].
pub fn count(actor: &'static str) -> u64 {
    COUNTS.with(|counts| counts.borrow().get(actor).copied().unwrap_or(0))
}

/// Actions every actor took on this thread since the last [`reset`].
pub fn total() -> u64 {
    COUNTS.with(|counts| counts.borrow().values().sum())
}

/// Every actor's count on this thread since the last [`reset`].
pub fn snapshot() -> BTreeMap<&'static str, u64> {
    COUNTS.with(|counts| counts.borrow().clone())
}

/// Restart this thread's counts.
pub fn reset() {
    COUNTS.with(|counts| counts.borrow_mut().clear());
}

/// Count one action of `actor`.
pub fn record(actor: &'static str) {
    COUNTS.with(|counts| *counts.borrow_mut().entry(actor).or_insert(0) += 1);
}

/// A sender that counts, under `actor`, the sends the network accepted for at
/// least one recipient.
#[derive(Clone, Debug)]
pub struct Counting<S> {
    inner: S,
    actor: &'static str,
}

impl<S> Counting<S> {
    pub const fn new(inner: S, actor: &'static str) -> Self {
        Self { inner, actor }
    }
}

impl<S: LimitedSender> LimitedSender for Counting<S> {
    type Name = S::Name;
    type Checked<'a>
        = CountingChecked<S::Checked<'a>>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let actor = self.actor;
        self.inner
            .check(recipients)
            .map(|inner| CountingChecked { inner, actor })
    }
}

pub struct CountingChecked<C> {
    inner: C,
    actor: &'static str,
}

impl<C: CheckedSender> CheckedSender for CountingChecked<C> {
    type Name = C::Name;

    fn recipients(&self) -> Vec<Self::Name> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let addressed = !self.inner.recipients().is_empty();
        let feedback = self.inner.send(message, priority);
        if addressed && feedback.accepted() {
            record(self.actor);
        }
        feedback
    }
}

/// Wraps a twins split forwarder so every secondary message it addresses to a
/// node other than `twin` counts under [`TWIN_SECONDARY`].
///
/// A scripted round may give the secondary an empty set, or one holding only
/// the twin itself. Such a message reaches no other node, so it is not counted.
pub fn twin_secondary<K: Array, F: SplitForwarder<K>>(
    forwarder: F,
    twin: K,
) -> impl SplitForwarder<K> {
    move |origin: SplitOrigin, recipients: &Recipients<K>, message: &IoBuf| {
        let forwarded = forwarder(origin, recipients, message);
        if origin == SplitOrigin::Secondary
            && forwarded
                .as_ref()
                .is_some_and(|forwarded| reaches_other(forwarded, &twin))
        {
            record(TWIN_SECONDARY);
        }
        forwarded
    }
}

fn reaches_other<K: Array>(recipients: &Recipients<K>, twin: &K) -> bool {
    match recipients {
        Recipients::All => true,
        Recipients::AllBut(_) => true,
        Recipients::Some(peers) => peers.iter().any(|peer| peer != twin),
        Recipients::One(peer) => peer != twin,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simplex_certificate_mock as cert_mock;
    use commonware_p2p::{
        Sender as _,
        simulated::{Config, Network},
    };
    use commonware_runtime::{Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::NZUsize;
    use std::num::NonZeroU32;

    #[test]
    fn counts_per_actor_after_forwarding() {
        deterministic::Runner::seeded(1).start(|mut context| async move {
            let peers = cert_mock::fixture(&mut context, b"byzantine_counting", 3).participants;
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                Config {
                    max_size: 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: false,
                    tracked_peer_sets: NZUsize!(1),
                },
                peers.clone(),
            )
            .await;
            network.start();
            let (sender, _receiver) = oracle
                .control(peers[0].clone())
                .register(0, Quota::per_second(NonZeroU32::MAX))
                .await
                .unwrap();

            // The secondary half is routed to the twin itself, as a blind
            // scripted round would, except for the message tagged 2, which
            // reaches a peer, and the message tagged 3, which is rejected.
            let twin = peers[0].clone();
            let peer = peers[1].clone();
            let (primary, secondary) = sender.split_with(twin_secondary(
                move |origin: SplitOrigin, recipients: &Recipients<_>, message: &IoBuf| match (
                    origin,
                    message.as_ref(),
                ) {
                    (SplitOrigin::Primary, _) => Some(recipients.clone()),
                    (SplitOrigin::Secondary, [2]) => Some(Recipients::One(peer.clone())),
                    (SplitOrigin::Secondary, [3]) => None,
                    (SplitOrigin::Secondary, _) => Some(Recipients::Some(vec![twin.clone()])),
                },
                peers[0].clone(),
            ));
            let mut primary = Counting::new(primary, "primary");
            let mut secondary = Counting::new(secondary, "secondary");

            reset();
            assert!(!primary.send(Recipients::All, vec![1u8], false).is_empty());
            assert!(secondary.send(Recipients::All, vec![1u8], false).is_empty());
            assert_eq!(count("secondary"), 0, "self-only forwarding is rejected");
            assert_eq!(count(TWIN_SECONDARY), 0);
            assert!(!secondary.send(Recipients::All, vec![2u8], false).is_empty());
            assert!(secondary.send(Recipients::All, vec![3u8], false).is_empty());
            assert_eq!(count("primary"), 1);
            assert_eq!(
                count("secondary"),
                1,
                "the sender counts every accepted send"
            );
            assert_eq!(
                count(TWIN_SECONDARY),
                1,
                "only the message that reaches a peer"
            );
            assert_eq!(total(), 3);

            record("forgery");
            assert_eq!(count("forgery"), 1);

            reset();
            assert_eq!(total(), 0);
        });
    }
}
