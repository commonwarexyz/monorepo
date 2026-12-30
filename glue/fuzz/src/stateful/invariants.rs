//! What each engine delivered, committed, and verified, and the safety checks
//! over those records.
//!
//! Records are taken from the engine's own reporting path, never from
//! harness-side bookkeeping about what should have been delivered, and are
//! keyed by engine rather than by identity because the compromised identity's
//! two halves share a key.

use super::{Digest, PublicKey, app::Block, backend::StateFold, marshal::Marshal};
use commonware_actor::Feedback;
use commonware_consensus::{
    Block as _, Heightable as _, Reporter,
    simplex::marshal::Update,
    types::{Height, Round, View},
};
use commonware_cryptography::Digestible as _;
use commonware_p2p::simulated::Oracle;
use commonware_runtime::deterministic;
use commonware_utils::{channel::mpsc, sync::Mutex};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
mod carry;

/// Whether an engine's application ever accepted or rejected a block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Verdicts {
    accepted: bool,
    rejected: bool,
}

/// How a delivered block links into the chain: what the check of I1 needs of
/// a block, independent of the commitment the block carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Linkage {
    digest: Digest,
    parent: Digest,
    /// The parent named by the block's embedded consensus context.
    context_parent: Digest,
}

#[derive(Default)]
struct Records {
    /// Arrival-ordered delivery log, so gaps, reordering, duplicates, and
    /// same-height forks all stay observable.
    delivered: Vec<(Height, Digest)>,
    /// The engine was stopped for a restart and its next start has not
    /// recorded its plan yet.
    restarting: bool,
    /// The most recent block delivered at each height.
    blocks: BTreeMap<Height, Linkage>,
    /// The latest finalized tip reported by marshal.
    tip: Option<(Height, Digest)>,
    /// Every database commitment reached at each height. Application is
    /// at-least-once and a restart replays heights, so a height that is applied
    /// more than once contributes more than one entry, and a set with more than
    /// one member is itself a divergence.
    states: BTreeMap<Height, BTreeSet<Digest>>,
    /// Verification verdicts by block digest.
    verdicts: BTreeMap<Digest, Verdicts>,
    /// Restarts this engine completed.
    restarts: usize,
    /// Those of them that crashed the engine with state from its start
    /// before ([`EngineObservations::live`]).
    live_restarts: usize,
    /// The location pruning to each applied height's sync target retains
    /// from, for adapters whose retention is observable.
    floors: BTreeMap<Height, u64>,
    /// The highest height this engine has applied, across restarts.
    max_applied: Option<Height>,
    /// Every start of this engine and every height it applied, in order.
    timeline: Vec<Event>,
    /// One of this engine's metadata copies flipped while it was down, and
    /// its next start has not recorded its plan yet.
    metadata_flipped: bool,
    /// The positions in `timeline` of the starts that followed a flip of one
    /// of this engine's metadata copies.
    after_metadata_flip: Vec<usize>,
    /// Every height applied so far, in order, so a subscriber that arrives
    /// after the fact still sees what it missed.
    applied: Vec<(Height, View)>,
    /// Every read-back of the workload's state, in order.
    folds: Vec<StateFold>,
    /// Subscribers woken when a height is applied and committed.
    waiters: Vec<mpsc::UnboundedSender<(Height, View)>>,
    /// Early handoff proposals (`Handoff::Stage` or `Handoff::Vote`) built in
    /// `Application::prepare`.
    prepared_handoffs: usize,
    /// The leader each delivered block's consensus context names, by view.
    #[cfg(all(test, feature = "stateful-cert-mock-rollback-db"))]
    leaders: BTreeMap<View, super::PublicKey>,
}

/// Per-engine observations. Cloning shares one record set, so it survives a
/// restart of the engine that writes into it.
#[derive(Clone, Default)]
pub(super) struct EngineObservations(Arc<Mutex<Records>>);

impl EngineObservations {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// An identity of this engine's records, shared by its clones.
    #[cfg(test)]
    pub(super) fn id(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    fn record_delivery<M: Marshal>(&self, block: &Block<M>) {
        let mut records = self.0.lock();
        records.delivered.push((block.height(), block.digest()));
        records
            .timeline
            .push(Event::Delivered(block.height(), block.digest()));
        records.blocks.insert(
            block.height(),
            Linkage {
                digest: block.digest(),
                parent: block.parent(),
                context_parent: block.context_parent(),
            },
        );
        #[cfg(all(test, feature = "stateful-cert-mock-rollback-db"))]
        records
            .leaders
            .insert(block.context.round.view(), block.context.leader.clone());
    }

    fn record_tip(&self, height: Height, digest: Digest) {
        self.0.lock().tip = Some((height, digest));
    }

    /// Record what the application observed once `height` was applied, and
    /// wake any waiter. Called from the application's `finalized` hook, which
    /// the stateful actor invokes strictly after the batch is applied, so a
    /// height reported here is committed rather than merely delivered.
    pub(super) fn record_applied(&self, applied: Applied) {
        let Applied {
            height,
            view,
            root,
            prune_floor,
            oldest_retained,
            fold,
        } = applied;
        let mut records = self.0.lock();
        records.states.entry(height).or_default().insert(root);
        records.folds.extend(fold);
        let new_max = records.max_applied.is_none_or(|max| height > max);
        if new_max {
            records.max_applied = Some(height);
        }
        if let Some(floor) = prune_floor {
            records.floors.insert(height, floor);
        }
        let max_applied = records.max_applied.expect("just recorded");
        records.timeline.push(Event::Applied(AppliedEvent {
            height,
            max_applied,
            new_max,
            oldest_retained,
        }));
        records.applied.push((height, view));
        records
            .waiters
            .retain(|waiter| waiter.send((height, view)).is_ok());
    }

    /// Subscribe to this engine's applied heights.
    ///
    /// The heights already applied are replayed into the new subscriber, so a
    /// waiter installed after the engine started still counts them. Without
    /// that, a run could satisfy its height requirement during startup and then
    /// wait out the whole timeout.
    pub(super) fn subscribe_applied(&self) -> mpsc::UnboundedReceiver<(Height, View)> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let mut records = self.0.lock();
        for applied in &records.applied {
            let _ = sender.send(*applied);
        }
        records.waiters.push(sender);
        receiver
    }

    /// Drop every subscriber, before a runtime crash drops the tasks that read them, so no
    /// channel of a crashed runtime reaches the next one.
    pub(super) fn clear_waiters(&self) {
        self.0.lock().waiters.clear();
    }

    /// This engine's application's verdict on the block `digest`: `None` if it
    /// never judged the block, `Some(true)` if it ever accepted it, and
    /// `Some(false)` if it only rejected it.
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    pub(super) fn judged(&self, digest: &Digest) -> Option<bool> {
        self.0
            .lock()
            .verdicts
            .get(digest)
            .map(|verdicts| verdicts.accepted)
    }

    /// The highest view of any height this engine applied, or `View::zero()`
    /// before its first application.
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    pub(super) fn max_applied_view(&self) -> View {
        self.0
            .lock()
            .applied
            .iter()
            .map(|(_, view)| *view)
            .max()
            .unwrap_or_else(View::zero)
    }

    /// The views of the heights this engine applied, in order, repeats
    /// included.
    #[cfg(feature = "stateful-cert-mock-rollback-db")]
    pub(super) fn applied_views(&self) -> Vec<View> {
        self.0
            .lock()
            .applied
            .iter()
            .map(|(_, view)| *view)
            .collect()
    }

    /// The leader each block delivered to this engine named, by view.
    #[cfg(all(test, feature = "stateful-cert-mock-rollback-db"))]
    pub(super) fn leaders(&self) -> BTreeMap<View, super::PublicKey> {
        self.0.lock().leaders.clone()
    }

    pub(super) fn record_verdict(&self, digest: Digest, accepted: bool) {
        let mut records = self.0.lock();
        let entry = records.verdicts.entry(digest).or_default();
        if accepted {
            entry.accepted = true;
        } else {
            entry.rejected = true;
        }
    }

    /// What the read-back at the next applied height covers: the highest
    /// height this engine applied before it, across restarts, and whether it
    /// applied nothing since it last started.
    pub(super) fn fold_scope(&self) -> (Option<Height>, bool) {
        let records = self.0.lock();
        let fresh = records
            .timeline
            .iter()
            .rev()
            .find_map(|event| match event {
                Event::Startup(_) => Some(true),
                Event::Applied(_) => Some(false),
                Event::Delivered(..) => None,
            })
            .unwrap_or(true);
        (records.max_applied, fresh)
    }

    /// Record that the engine is stopped for a restart, until its next start
    /// records its plan.
    pub(super) fn note_stopped(&self) {
        self.0.lock().restarting = true;
    }

    /// Record a completed restart, `live` when the crash met state from the
    /// start before it ([`Self::live`]).
    pub(super) fn note_restart(&self, live: bool) {
        let mut records = self.0.lock();
        records.restarts += 1;
        records.live_restarts += usize::from(live);
    }

    /// Whether this engine holds state from its current start: it was
    /// delivered a block above genesis (applied or still in flight) or
    /// applied a height since it last started, or that start chose peer state
    /// sync, so a sync was in flight or had handed off. A genesis delivery
    /// alone is no state.
    pub(super) fn live(&self) -> bool {
        self.0
            .lock()
            .timeline
            .iter()
            .rev()
            .find_map(|event| match event {
                Event::Startup(startup) => Some(startup.should_sync),
                Event::Applied(_) => Some(true),
                Event::Delivered(height, _) if height.get() > 0 => Some(true),
                Event::Delivered(..) => None,
            })
            .unwrap_or(false)
    }

    /// The highest height this engine has applied, across restarts; zero
    /// before its first.
    pub(super) fn max_applied(&self) -> u64 {
        self.0.lock().max_applied.map_or(0, |height| height.get())
    }

    /// The highest height marshal delivered to this engine, across restarts;
    /// zero before its first delivery.
    #[cfg(all(test, feature = "stateful-cert-mock-restarts-db"))]
    pub(super) fn max_delivered(&self) -> u64 {
        self.0
            .lock()
            .blocks
            .keys()
            .next_back()
            .map_or(0, |height| height.get())
    }

    /// How many starts, deliveries and applications this engine recorded.
    #[cfg(all(test, feature = "stateful-cert-mock-restarts-db"))]
    pub(super) fn events(&self) -> usize {
        self.0.lock().timeline.len()
    }

    /// How many starts this engine has recorded.
    pub(super) fn starts(&self) -> usize {
        self.0
            .lock()
            .timeline
            .iter()
            .filter(|event| matches!(event, Event::Startup(_)))
            .count()
    }

    /// Whether this engine's current start chose peer state sync; `None`
    /// before its first start and while a restart has not recorded its new
    /// start's plan.
    pub(super) fn start_syncs(&self) -> Option<bool> {
        let records = self.0.lock();
        if records.restarting {
            return None;
        }
        records.timeline.iter().rev().find_map(|event| match event {
            Event::Startup(startup) => Some(startup.should_sync),
            Event::Delivered(..) | Event::Applied(_) => None,
        })
    }

    /// How many heights this engine has applied since it last started.
    pub(super) fn applied_since_start(&self) -> usize {
        self.0
            .lock()
            .timeline
            .iter()
            .rev()
            .take_while(|event| !matches!(event, Event::Startup(_)))
            .filter(|event| matches!(event, Event::Applied(_)))
            .count()
    }

    /// The highest height this engine has applied since it last started:
    /// zero before that start applied a height, and while a restart has not
    /// recorded its new start's plan. A height an earlier start applied does
    /// not count, so a crash before that height became durable does not
    /// leave it counted.
    pub(super) fn max_applied_since_start(&self) -> u64 {
        let records = self.0.lock();
        if records.restarting {
            return 0;
        }
        records
            .timeline
            .iter()
            .rev()
            .take_while(|event| !matches!(event, Event::Startup(_)))
            .filter_map(|event| match event {
                Event::Applied(applied) => Some(applied.height.get()),
                Event::Startup(_) | Event::Delivered(..) => None,
            })
            .max()
            .unwrap_or(0)
    }

    /// Record what the startup plan decided when the engine started.
    pub(super) fn note_startup(&self, startup: Startup) {
        let mut records = self.0.lock();
        records.restarting = false;
        if std::mem::take(&mut records.metadata_flipped) {
            let position = records.timeline.len();
            records.after_metadata_flip.push(position);
        }
        records.timeline.push(Event::Startup(startup));
    }

    /// Record that one bit of one of this engine's metadata copies flipped
    /// while it is down, so its next start may recover the other copy, one
    /// sync older, or an empty store ([`check_durability_bracket`]).
    pub(super) fn note_metadata_flip(&self) {
        self.0.lock().metadata_flipped = true;
    }

    fn timeline(&self) -> Vec<Event> {
        self.0.lock().timeline.clone()
    }

    /// The positions in [`Self::timeline`] of the starts that followed a flip
    /// of one of this engine's metadata copies.
    fn after_metadata_flip(&self) -> Vec<usize> {
        self.0.lock().after_metadata_flip.clone()
    }

    /// How many of this engine's starts followed a flip of one of its
    /// metadata copies.
    #[cfg(test)]
    pub(super) fn metadata_flip_starts(&self) -> usize {
        self.0.lock().after_metadata_flip.len()
    }

    /// Whether any start of this engine chose peer state sync.
    fn peer_synced(&self) -> bool {
        self.0.lock().timeline.iter().any(|event| match event {
            Event::Startup(startup) => startup.should_sync,
            Event::Delivered(..) | Event::Applied(_) => false,
        })
    }

    pub(super) fn record_prepared(&self) {
        self.0.lock().prepared_handoffs += 1;
    }

    pub(super) fn prepared_handoffs(&self) -> usize {
        self.0.lock().prepared_handoffs
    }

    pub(super) fn restarts(&self) -> usize {
        self.0.lock().restarts
    }

    pub(super) fn live_restarts(&self) -> usize {
        self.0.lock().live_restarts
    }

    fn delivered(&self) -> Vec<(Height, Digest)> {
        self.0.lock().delivered.clone()
    }

    fn blocks(&self) -> BTreeMap<Height, Linkage> {
        self.0.lock().blocks.clone()
    }

    fn tip(&self) -> Option<(Height, Digest)> {
        self.0.lock().tip
    }

    /// Every database commitment this engine reached, by height.
    pub(super) fn states(&self) -> BTreeMap<Height, BTreeSet<Digest>> {
        self.0.lock().states.clone()
    }

    fn verdicts(&self) -> BTreeMap<Digest, Verdicts> {
        self.0.lock().verdicts.clone()
    }

    fn floors(&self) -> BTreeMap<Height, u64> {
        self.0.lock().floors.clone()
    }

    fn folds(&self) -> Vec<StateFold> {
        self.0.lock().folds.clone()
    }
}

/// What the application observed when one height was applied.
pub(super) struct Applied {
    pub(super) height: Height,
    pub(super) view: View,
    /// The canonical database root, the observable I2 compares.
    pub(super) root: Digest,
    /// The location pruning to this height's sync target retains from, when
    /// the adapter's retention is observable.
    pub(super) prune_floor: Option<u64>,
    /// The oldest operation location the database still retained, when the
    /// adapter's retention is observable.
    pub(super) oldest_retained: Option<u64>,
    /// What reading the workload's state back found, when the adapter's
    /// state is read back.
    pub(super) fold: Option<StateFold>,
}

/// One entry of an engine's timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// The engine started, and its startup plan decided this.
    Startup(Startup),
    /// Marshal delivered a finalized block to the engine.
    Delivered(Height, Digest),
    /// The engine applied a height.
    Applied(AppliedEvent),
}

/// One application of a height, with the retention observed at that moment.
///
/// Taken from the application's `finalized` hook, so a prune that ran before
/// it is visible and one that runs after it is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AppliedEvent {
    height: Height,
    /// The highest height the engine had applied, across restarts.
    max_applied: Height,
    /// Whether this application raised that maximum.
    new_max: bool,
    /// The oldest operation location the database still retained, when the
    /// adapter's retention is observable.
    oldest_retained: Option<u64>,
}

/// What the startup plan decided when an engine started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Startup {
    /// The driver requested peer state sync.
    pub(super) requested: bool,
    /// The plan chose peer state sync.
    pub(super) should_sync: bool,
    /// The plan resumed an interrupted sync from its persisted floor.
    pub(super) resumed: bool,
    /// The durable height below which this engine never peer syncs again:
    /// set by a completed peer sync, and advanced by every marshal-path
    /// startup to the anchor it reconciled the databases against.
    pub(super) sync_height: Option<Height>,
    /// The round of the floor the plan carries, when it chose to sync.
    pub(super) floor_round: Option<Round>,
    /// The processed height marshal recovered from its storage.
    pub(super) marshal_processed: Option<Height>,
}

/// The pruning bound a run was configured with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RetentionWindow {
    /// Finalized heights behind the newest applied height that pruning
    /// never reaches: the acknowledgement window plus the configured QMDB
    /// retention.
    pub(super) heights: u64,
    /// The location a fresh database retains from.
    pub(super) initial_floor: Option<u64>,
}

/// Records what marshal delivered to an engine before forwarding it to the
/// stateful actor's mailbox.
#[derive(Clone)]
pub(super) struct ObservingReporter<R> {
    observations: EngineObservations,
    inner: R,
}

impl<R> ObservingReporter<R> {
    pub(super) const fn new(observations: EngineObservations, inner: R) -> Self {
        Self {
            observations,
            inner,
        }
    }
}

impl<R, M> Reporter for ObservingReporter<R>
where
    R: Reporter<Activity = Update<Block<M>>>,
    M: Marshal,
{
    type Activity = Update<Block<M>>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match &activity {
            Update::Tip(_, height, digest) => self.observations.record_tip(*height, *digest),
            Update::Block(block, _) => {
                #[cfg(test)]
                if let Some(forked) = super::backend::plant::forked_block(block.inner()) {
                    self.observations.record_delivery(&forked);
                    return self.inner.report(activity);
                }
                self.observations.record_delivery(block.inner())
            }
        }
        self.inner.report(activity)
    }
}

/// How much each check actually compared, so a run that measured nothing is
/// never mistaken for a run that found nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Correct nodes observed.
    pub correct_nodes: usize,
    /// Distinct heights checked under I1.
    pub chain_heights: usize,
    /// Peer-synced nodes whose first block, or the first block of a resumed
    /// sync, could not be linked to the chain the other correct nodes
    /// delivered, because none of them had delivered the height below it by
    /// the measurement point. Such an anchor was not checked, so the run is
    /// unmeasured.
    pub unlinked_anchors: usize,
    /// Cross-node database-state comparisons made under I2.
    pub state_comparisons: usize,
    /// Cross-node verdict comparisons made under I3.
    pub verdict_comparisons: usize,
    /// Retention observations checked under I9.
    pub retention_checks: usize,
    /// Retention observations in which pruning had visibly run.
    pub prunes: usize,
    /// Engine starts at which the plan chose peer state sync.
    pub sync_starts: usize,
    /// Engines whose state sync durably completed.
    pub synced_nodes: usize,
    /// Restarts executed.
    pub restarts: usize,
    /// Restarts whose victim had state from its current start when it
    /// crashed: it had been delivered a block above genesis or applied a
    /// height since that start, or that start chose peer state sync.
    pub live_restarts: usize,
    /// Read-backs of the applied state judged under I14, or `None` for an
    /// adapter that reads nothing back.
    pub fold_checks: Option<usize>,
    /// Keys those read-backs read.
    pub fold_keys: usize,
    /// Early handoff proposals (`Handoff::Stage` or `Handoff::Vote`) built by
    /// correct nodes in `Application::prepare`.
    pub prepared_handoffs: usize,
}

impl Counts {
    /// Whether every check compared something, the read-back of I14
    /// included for an adapter whose state is read back.
    pub const fn measured(&self) -> bool {
        self.correct_nodes > 0
            && self.chain_heights > 0
            && self.unlinked_anchors == 0
            && self.state_comparisons > 0
            && self.verdict_comparisons > 0
            && !matches!(self.fold_checks, Some(0))
    }
}

/// A correct node's observations, labelled by its engine.
pub(super) type CorrectNode<'a> = (usize, &'a EngineObservations);

/// I1: the finalized chains observed at the correct nodes are consistent in the
/// sense of the chain-of-blocks method.
///
/// At most one distinct block per height across all correct nodes; each block's
/// recorded parent, and the parent its embedded consensus context names, is the
/// block at the preceding height, rooted at genesis; and each node's delivery
/// sequence advances by one height at a time from its starting anchor. Delivery
/// is at-least-once and restarts make repeats normal, so an exact repeat of a
/// height already delivered is accepted and a differing repeat is not. A node
/// that peer synced starts at the floor it synced from rather than at genesis;
/// its first block must then be the child of the block the other correct nodes
/// delivered below it, and a sync resumed from a newer floor restarts its
/// sequence from that floor, whose first block must be the same.
///
/// Returns the number of distinct heights compared across nodes and the number
/// of peer-synced nodes whose first block, or the first block of a resumed
/// sync, could not be linked because no correct node had delivered the height
/// below it. Nodes deliver in order, so that happens only when the synced node
/// is ahead of every other node's delivery, and then nothing about that anchor
/// can be compared: the caller reports the run as unmeasured rather than as
/// passing.
pub(super) fn check_chain_of_blocks(nodes: &[CorrectNode<'_>], genesis: Digest) -> (usize, usize) {
    let mut by_height: BTreeMap<Height, Digest> = BTreeMap::new();
    for (_, observations) in nodes {
        for (height, block) in observations.blocks() {
            by_height.entry(height).or_insert(block.digest);
        }
    }
    let mut unlinked = 0;
    for (engine, observations) in nodes {
        let synced = observations.peer_synced();
        check_in_order(*engine, &observations.timeline());
        if !check_parent_linkage(*engine, synced, &observations.blocks(), &by_height, genesis) {
            unlinked += 1;
        }
    }
    (check_agreement(nodes), unlinked)
}

/// Per-node in-order, gap-free delivery.
///
/// Delivery is at-least-once and a restart resumes from the node's durable
/// processed height, so a repeat of any height already delivered is normal and
/// is accepted when it carries the same block. Every height delivered for the
/// first time must advance the sequence by exactly one, except that a start
/// which chose peer state sync begins a new sequence at its floor: at genesis
/// or the first finalized container for a node that never synced, anywhere
/// for a node's first sync, and never below an earlier floor for a resumed
/// one, since a floor cannot move backward.
fn check_in_order(engine: usize, timeline: &[Event]) {
    let delivered: Vec<(Height, Digest)> = timeline
        .iter()
        .filter_map(|event| match event {
            Event::Delivered(height, digest) => Some((*height, *digest)),
            Event::Startup(_) | Event::Applied(_) => None,
        })
        .collect();
    let mut seen: BTreeMap<Height, Digest> = BTreeMap::new();
    let mut previous: Option<Height> = None;
    let mut lowest: Option<Height> = None;
    let mut resuming = false;
    for event in timeline {
        let (height, digest) = match event {
            Event::Startup(startup) => {
                if startup.should_sync {
                    previous = None;
                    resuming = true;
                }
                continue;
            }
            Event::Applied(_) => continue,
            Event::Delivered(height, digest) => (*height, *digest),
        };
        if let Some(first_digest) = seen.get(&height) {
            assert_eq!(
                *first_digest,
                digest,
                "I1 violated: engine{engine} redelivered height {} with a different block: \
                 {first_digest} then {digest}; sequence={delivered:?}",
                height.get(),
            );
            previous = Some(height);
            resuming = false;
            continue;
        }
        match previous {
            Some(previous) => assert!(
                previous.get().checked_add(1) == Some(height.get()),
                "I1 violated: engine{engine} delivery is out of order or has a gap: \
                 previous_height={} next_height={}; sequence={delivered:?}",
                previous.get(),
                height.get(),
            ),
            None if resuming => assert!(
                lowest.is_none_or(|lowest| height >= lowest),
                "I1 violated: engine{engine} resumed peer state sync below an earlier floor: \
                 first_height={} earlier_floor={:?}; sequence={delivered:?}",
                height.get(),
                lowest.map(Height::get),
            ),
            None => assert!(
                height.get() <= 1,
                "I1 violated: engine{engine} first delivery at height {} is neither genesis (0) \
                 nor the first finalized container (1); sequence={delivered:?}",
                height.get(),
            ),
        }
        seen.insert(height, digest);
        lowest = Some(lowest.map_or(height, |lowest| lowest.min(height)));
        previous = Some(height);
        resuming = false;
    }
}

/// Every pair of consecutively delivered blocks is parent-linked, by the
/// block's parent and by the parent its embedded consensus context names, and
/// the chain is rooted at genesis: directly, or through the block the other
/// correct nodes delivered below the first block of a sequence a peer sync
/// began, the node's first block or the first one past the gap a resumed sync
/// leaves.
///
/// Returns whether every such sync anchor was linked to the chain. One is not
/// only when the node peer synced and no correct node delivered the height
/// below it.
fn check_parent_linkage(
    engine: usize,
    synced: bool,
    blocks: &BTreeMap<Height, Linkage>,
    by_height: &BTreeMap<Height, Digest>,
    genesis: Digest,
) -> bool {
    let mut linked = true;
    if let Some((height, block)) = blocks.first_key_value() {
        if *height == Height::zero() {
            assert_eq!(
                block.digest, genesis,
                "I1 violated: engine{engine} delivered the wrong genesis block: digest={} \
                 expected={genesis}",
                block.digest,
            );
        } else if !synced || height.get() == 1 {
            assert_eq!(
                block.parent,
                genesis,
                "I1 violated: engine{engine} delivered a chain not rooted at genesis: \
                 first_height={} parent={} expected={genesis}",
                height.get(),
                block.parent,
            );
            assert_eq!(
                block.context_parent,
                genesis,
                "I1 violated: engine{engine} delivered a chain whose embedded consensus parent \
                 is not genesis: first_height={} context parent={} expected={genesis}",
                height.get(),
                block.context_parent,
            );
        } else {
            linked &= check_sync_anchor(engine, "synced onto", *height, block, by_height);
        }
    }

    for (height, block) in blocks {
        let Some(next_height) = height.get().checked_add(1).map(Height::new) else {
            continue;
        };
        let Some(next) = blocks.get(&next_height) else {
            continue;
        };
        assert_eq!(
            next.parent,
            block.digest,
            "I1 violated: engine{engine} delivered a chain with a broken parent link: height {} \
             digest={} but height {} parent={}",
            height.get(),
            block.digest,
            next_height.get(),
            next.parent,
        );
        assert_eq!(
            next.context_parent,
            block.digest,
            "I1 violated: engine{engine} delivered a chain with a broken embedded consensus \
             parent: height {} digest={} but height {} context parent={}",
            height.get(),
            block.digest,
            next_height.get(),
            next.context_parent,
        );
    }

    // `check_in_order` admits a gap only where a resumed sync began a new
    // sequence, so a block past one is that sequence's anchor.
    for (height, block) in blocks.iter().skip(1) {
        if !blocks.contains_key(&Height::new(height.get() - 1)) {
            linked &= check_sync_anchor(
                engine,
                "resumed peer state sync onto",
                *height,
                block,
                by_height,
            );
        }
    }
    linked
}

/// Whether `block`, the first of a sequence a peer sync began at `height`, is
/// the child of the block the correct nodes delivered below it, by its parent
/// and by its embedded consensus parent. Returns `false`, having compared
/// nothing, when none of them delivered that height.
fn check_sync_anchor(
    engine: usize,
    sequence: &str,
    height: Height,
    block: &Linkage,
    by_height: &BTreeMap<Height, Digest>,
) -> bool {
    let below_height = height.get() - 1;
    let Some(below) = by_height.get(&Height::new(below_height)) else {
        return false;
    };
    assert_eq!(
        block.parent,
        *below,
        "I1 violated: engine{engine} {sequence} a chain the other correct nodes did not \
         deliver: first_height={} parent={} but height {below_height} is {below}",
        height.get(),
        block.parent,
    );
    assert_eq!(
        block.context_parent,
        *below,
        "I1 violated: engine{engine} {sequence} a chain the other correct nodes did not \
         deliver, by its embedded consensus parent: first_height={} context parent={} but \
         height {below_height} is {below}",
        height.get(),
        block.context_parent,
    );
    true
}

/// At most one distinct block per height across all correct nodes.
///
/// Returns the number of distinct heights compared.
fn check_agreement(nodes: &[CorrectNode<'_>]) -> usize {
    let mut seen: BTreeMap<Height, (usize, &'static str, Digest)> = BTreeMap::new();
    for (engine, observations) in nodes {
        for (height, digest) in observations.delivered() {
            record_height(&mut seen, *engine, "delivered", height, digest);
        }
        if let Some((height, digest)) = observations.tip() {
            record_height(&mut seen, *engine, "reported tip", height, digest);
        }
    }
    seen.len()
}

fn record_height(
    seen: &mut BTreeMap<Height, (usize, &'static str, Digest)>,
    engine: usize,
    source: &'static str,
    height: Height,
    digest: Digest,
) {
    if let Some((first_engine, first_source, first_digest)) = seen.get(&height) {
        assert_eq!(
            *first_digest,
            digest,
            "I1 violated: correct nodes forked at height {}: engine{first_engine} {first_source} \
             {first_digest} but engine{engine} {source} {digest}",
            height.get(),
        );
        return;
    }
    seen.insert(height, (engine, source, digest));
}

/// I2: for every height finalized by two or more correct nodes, those nodes'
/// committed database state for that height is identical.
///
/// Returns the number of cross-node comparisons made.
pub(super) fn check_state_agreement(nodes: &[CorrectNode<'_>]) -> usize {
    let mut seen: BTreeMap<Height, (usize, Digest)> = BTreeMap::new();
    let mut comparisons = 0;
    for (engine, observations) in nodes {
        for (height, roots) in observations.states() {
            let mut roots = roots.into_iter();
            let root = roots.next().expect("an applied height has a commitment");
            if let Some(other) = roots.next() {
                panic!(
                    "I2 violated: engine{engine} committed different database state on separate \
                     applications of height {}: {root} then {other}",
                    height.get(),
                );
            }
            if let Some((first_engine, first_root)) = seen.get(&height) {
                comparisons += 1;
                assert_eq!(
                    *first_root,
                    root,
                    "I2 violated: correct nodes committed different database state at height {}: \
                     engine{first_engine} committed {first_root} but engine{engine} committed \
                     {root}",
                    height.get(),
                );
                continue;
            }
            seen.insert(height, (*engine, root));
        }
    }
    comparisons
}

/// I3: no correct node's application accepts a block another correct node's
/// application rejected.
///
/// Returns the number of cross-node comparisons made.
pub(super) fn check_verdict_agreement(nodes: &[CorrectNode<'_>]) -> usize {
    let mut accepted_by: BTreeMap<Digest, BTreeSet<usize>> = BTreeMap::new();
    let mut rejected_by: BTreeMap<Digest, BTreeSet<usize>> = BTreeMap::new();
    for (engine, observations) in nodes {
        for (digest, verdicts) in observations.verdicts() {
            if verdicts.accepted {
                accepted_by.entry(digest).or_default().insert(*engine);
            }
            if verdicts.rejected {
                rejected_by.entry(digest).or_default().insert(*engine);
            }
        }
    }

    let mut comparisons = 0;
    for (digest, accepted) in &accepted_by {
        let Some(rejected) = rejected_by.get(digest) else {
            comparisons += accepted.len().saturating_sub(1);
            continue;
        };
        panic!(
            "I3 violated: correct nodes disagreed on block {digest}: accepted by {accepted:?} but \
             rejected by {rejected:?}"
        );
    }
    for (digest, rejected) in &rejected_by {
        if accepted_by.contains_key(digest) {
            continue;
        }
        comparisons += rejected.len().saturating_sub(1);
    }
    comparisons
}

/// I9: pruning never discards operations inside the retention window.
///
/// A retention observation is taken from the application's `finalized` hook,
/// which the actor awaits before it schedules the prune that finalizing the
/// same height may trigger. An observation that raises the engine's maximum
/// to `h` can therefore reflect prunes triggered by heights up to `h - 1`,
/// the newest of which targeted `h - 1 - window.heights`. An observation
/// below an existing maximum `m`, a restarted engine replaying, can reflect
/// the prune triggered by `m` itself, which ran before the crash, so its
/// bound is the floor of `m - window.heights`. Inactivity floors are monotone
/// in height, so either height's prune floor bounds the oldest retained
/// location; below the window nothing may have been pruned at all.
///
/// A database populated by peer state sync starts at the floor of the height
/// it synced to, the height below the first one the engine applied
/// afterwards, rather than at genesis; that floor bounds it until pruning
/// moves past it. Floors are chain properties, so the one recorded by any
/// correct node serves, and I2 has already established that they agree; a
/// height no node applied is bounded by the nearest applied height above it.
///
/// Returns the number of observations checked and the number in which
/// pruning had visibly run.
pub(super) fn check_retention(
    nodes: &[CorrectNode<'_>],
    window: RetentionWindow,
) -> (usize, usize) {
    let Some(initial) = window.initial_floor else {
        return (0, 0);
    };
    let mut floors: BTreeMap<Height, u64> = BTreeMap::new();
    for (engine, observations) in nodes {
        for (height, floor) in observations.floors() {
            if let Some(known) = floors.insert(height, floor) {
                assert_eq!(
                    known,
                    floor,
                    "engine{engine} recorded prune floor {floor} at height {} where another node \
                     recorded {known}",
                    height.get(),
                );
            }
        }
    }
    // The floor of a height no correct node applied is bounded by the floor
    // of the nearest applied height above it, since floors are monotone: a
    // sound, looser bound. This covers a sync height whose block the serving
    // nodes have delivered but not yet applied at the measurement point.
    let floor_of = |engine: &usize, height: u64| {
        if height == 0 {
            return initial;
        }
        floors.range(Height::new(height)..).next().map_or_else(
            || {
                panic!(
                    "engine{engine} needs a prune floor at or above height {height}, which \
                         no node recorded"
                )
            },
            |(_, floor)| *floor,
        )
    };

    let mut checks = 0;
    let mut prunes = 0;
    for (engine, observations) in nodes {
        let mut baseline = initial;
        let mut syncing = false;
        for event in observations.timeline() {
            let applied = match event {
                Event::Startup(startup) => {
                    syncing |= startup.should_sync;
                    continue;
                }
                Event::Delivered(..) => continue,
                Event::Applied(applied) => applied,
            };
            if syncing {
                // The first application after a peer sync sits right above
                // the synced height.
                baseline = floor_of(engine, applied.height.get().saturating_sub(1));
                syncing = false;
            }
            let Some(oldest) = applied.oldest_retained else {
                continue;
            };
            let newest_prune = applied
                .max_applied
                .get()
                .saturating_sub(u64::from(applied.new_max));
            let prunable = newest_prune.saturating_sub(window.heights);
            let bound = floor_of(engine, prunable).max(baseline);
            assert!(
                oldest <= bound,
                "I9 violated: engine{engine} retains operations only from location {oldest} \
                 after applying height {}, but pruning may reach at most location {bound} (the \
                 floor of height {prunable}, {} heights behind, or the floor it synced to)",
                applied.max_applied.get(),
                window.heights,
            );
            checks += 1;
            if oldest > baseline {
                prunes += 1;
            }
        }
    }
    (checks, prunes)
}

/// I10: peer state sync runs at most once per engine, its durable height
/// only advances, and everything applied afterwards lies above it.
///
/// Walking an engine's starts and applications in order: the plan never
/// chooses to sync unless the driver requested it or an interrupted sync had
/// to resume; a start that carries a durable sync height never chooses to
/// sync; the durable sync height, once recorded, is present at every later
/// start and never decreases;
/// a resumed sync never moves its floor backward; and every height applied
/// after a start lies above the sync height that start carried, since state
/// below it is covered by the sync or by marshal reconciliation. An engine
/// counts as peer synced once it applied a height after a start that chose
/// to sync.
///
/// Returns the number of starts at which the plan chose to sync and the
/// number of engines that peer synced.
pub(super) fn check_state_sync(nodes: &[CorrectNode<'_>]) -> (usize, usize) {
    let mut sync_starts = 0;
    let mut synced_nodes = 0;
    for (engine, observations) in nodes {
        let mut highest: Option<Height> = None;
        let mut current: Option<Height> = None;
        let mut floor: Option<Round> = None;
        let mut syncing = false;
        let mut synced = false;
        for (index, event) in observations.timeline().into_iter().enumerate() {
            match event {
                Event::Startup(startup) => {
                    assert!(
                        !startup.should_sync || startup.requested || startup.resumed,
                        "I10 violated: engine{engine} chose peer state sync at event {index} \
                         without a request or an interrupted sync to resume: {startup:?}",
                    );
                    if let Some(now) = startup.sync_height {
                        assert!(
                            !startup.should_sync,
                            "I10 violated: engine{engine} chose peer state sync at event {index} \
                             with a durable sync height of {}: {startup:?}",
                            now.get(),
                        );
                    }
                    if let Some(previous) = highest {
                        let now = startup.sync_height.unwrap_or_else(|| {
                            panic!(
                                "I10 violated: engine{engine} lost its durable sync height {} at \
                                 event {index}: {startup:?}",
                                previous.get(),
                            )
                        });
                        assert!(
                            now >= previous,
                            "I10 violated: engine{engine} moved its durable sync height backward \
                             at event {index}: {} then {}",
                            previous.get(),
                            now.get(),
                        );
                    }
                    if startup.should_sync {
                        sync_starts += 1;
                        syncing = true;
                        let round = startup
                            .floor_round
                            .expect("a start that syncs carries a floor");
                        if let Some(previous) = floor {
                            assert!(
                                round >= previous,
                                "I10 violated: engine{engine} moved its sync floor backward at \
                                 event {index}: {previous:?} then {round:?}",
                            );
                        }
                        floor = Some(round);
                    }
                    highest = highest.max(startup.sync_height);
                    current = startup.sync_height;
                }
                Event::Delivered(..) => {}
                Event::Applied(applied) => {
                    if let Some(floor) = current {
                        assert!(
                            applied.height > floor,
                            "I10 violated: engine{engine} applied height {} at or below the \
                             durable sync height {} it started from",
                            applied.height.get(),
                            floor.get(),
                        );
                    }
                    if syncing && !synced {
                        synced = true;
                        synced_nodes += 1;
                    }
                }
            }
        }
    }
    (sync_starts, synced_nodes)
}

/// I13: across every start that does not choose peer state sync, an engine
/// resumes at or above what was durable before it and at or below what it
/// had in flight.
///
/// Durable in marshal before a start: the previous start's marshal processed
/// height and, when the previous incarnation did not sync and was handed more
/// than `window` distinct heights, its height `window` below the highest one,
/// since marshal syncs its processed height before it hands out a block for
/// the slot an acknowledgement frees. Durable in all: that and the previous
/// start's sync height. The sync height is the stateful actor's own record,
/// which it can persist before marshal syncs the acknowledgement that matches
/// it (genesis when nothing was processed, or a completed peer sync), so it
/// bounds the pair of heights but not marshal's alone. In flight: the
/// previous start's sync height and every height applied before the start,
/// since the application acknowledges a block only after applying it; genesis
/// is acknowledged without being applied, so it counts once anything was
/// delivered. After a start that chose peer sync, the sync height this start
/// recovered counts too: the sync acknowledges the blocks its anchor covers
/// without applying them, and records completion at or above that anchor. An
/// engine that was handed nothing, whose previous start held at most the
/// genesis sync height and that holds no such anchor, has processed nothing,
/// and holds at most the genesis sync height.
/// Both bounds also hold the first delivery after the start: one above
/// marshal's durable height at least, one above the in-flight height at most.
/// A start right after a flip of one of the engine's metadata copies may
/// recover the other copy, one sync older, or an empty store, so it is held
/// to the upper bounds alone, and the start after it takes its lower bounds
/// from what it recovered.
pub(super) fn check_durability_bracket(nodes: &[CorrectNode<'_>], window: usize) {
    for (engine, observations) in nodes {
        check_restart_bracket(
            *engine,
            &observations.timeline(),
            &observations.after_metadata_flip(),
            window,
        );
    }
}

/// Checks I13 over one engine's `timeline`; the starts at the positions
/// `after_metadata_flip` are held to the upper bounds alone.
fn check_restart_bracket(
    engine: usize,
    timeline: &[Event],
    after_metadata_flip: &[usize],
    window: usize,
) {
    let shown = |height: Option<Height>| height.map(Height::get);
    let mut previous: Option<Startup> = None;
    let mut incarnation: BTreeSet<Height> = BTreeSet::new();
    let mut delivered = false;
    let mut max_applied: Option<Height> = None;
    let mut first: Option<(Height, Height)> = None;
    for (index, event) in timeline.iter().enumerate() {
        match event {
            Event::Startup(startup) => {
                first = None;
                if let Some(previous) = previous.filter(|_| !startup.should_sync) {
                    let backpressure = (!previous.should_sync && incarnation.len() > window)
                        .then(|| incarnation.iter().rev().nth(window).copied())
                        .flatten();
                    let marshal_durable = previous.marshal_processed.max(backpressure);
                    let durable = previous.sync_height.max(marshal_durable);
                    let rolled_back = after_metadata_flip.contains(&index);
                    assert!(
                        rolled_back
                            || startup.sync_height.max(startup.marshal_processed) >= durable,
                        "I13 violated: engine{engine} started at event {index} from sync height \
                         {:?} and marshal processed height {:?}, below its durable height {:?}",
                        shown(startup.sync_height),
                        shown(startup.marshal_processed),
                        shown(durable),
                    );
                    assert!(
                        rolled_back || startup.marshal_processed >= marshal_durable,
                        "I13 violated: engine{engine} started at event {index} from marshal \
                         processed height {:?}, below its durable marshal height {:?}",
                        shown(startup.marshal_processed),
                        shown(marshal_durable),
                    );
                    let sync_anchor = startup.sync_height.filter(|_| previous.should_sync);
                    let in_flight = if !delivered
                        && previous.sync_height <= Some(Height::zero())
                        && sync_anchor.is_none()
                    {
                        assert!(
                            startup.marshal_processed.is_none()
                                && startup.sync_height <= Some(Height::zero()),
                            "I13 violated: engine{engine} started at event {index} from sync \
                             height {:?} and marshal processed height {:?} but was never \
                             handed a block",
                            shown(startup.sync_height),
                            shown(startup.marshal_processed),
                        );
                        None
                    } else {
                        let ceiling = previous
                            .sync_height
                            .max(sync_anchor)
                            .unwrap_or_else(Height::zero)
                            .max(max_applied.unwrap_or_else(Height::zero));
                        assert!(
                            startup.marshal_processed <= Some(ceiling)
                                && startup.sync_height <= Some(ceiling),
                            "I13 violated: engine{engine} started at event {index} from sync \
                             height {:?} and marshal processed height {:?}, above its in-flight \
                             height {}",
                            shown(startup.sync_height),
                            shown(startup.marshal_processed),
                            ceiling.get(),
                        );
                        Some(ceiling)
                    };
                    let lowest = marshal_durable
                        .filter(|_| !rolled_back)
                        .map_or_else(Height::zero, Height::next);
                    first = Some((lowest, in_flight.map_or_else(Height::zero, Height::next)));
                }
                previous = Some(*startup);
                incarnation.clear();
            }
            Event::Delivered(height, _) => {
                if let Some((lowest, highest)) = first.take() {
                    assert!(
                        (lowest..=highest).contains(height),
                        "I13 violated: engine{engine} first delivery after the start before \
                         event {index} is height {}, outside [{}, {}]",
                        height.get(),
                        lowest.get(),
                        highest.get(),
                    );
                }
                delivered = true;
                incarnation.insert(*height);
            }
            Event::Applied(applied) => max_applied = max_applied.max(Some(applied.height)),
        }
    }
}

/// I14: every read-back a correct node took of the workload's state
/// matched the closed form at the height it applied.
///
/// The judging happens where the state is read, against the closed form the
/// workload's keys come from; this check fails the run on the first
/// read-back that departed from it. Returns the number of read-backs and the
/// keys they read.
pub(super) fn check_state_fold(nodes: &[CorrectNode<'_>]) -> (usize, usize) {
    let (mut checks, mut keys) = (0, 0);
    for (engine, observations) in nodes {
        for fold in observations.folds() {
            if let Some(mismatch) = &fold.mismatch {
                panic!(
                    "I14 violated: engine{engine} applied height {} but {mismatch}",
                    fold.height
                );
            }
            checks += 1;
            keys += fold.keys;
        }
    }
    (checks, keys)
}

/// I20: no correct identity is blocked on the network of `oracle`, whose
/// participants are `participants`; the identity at `compromised`, the Twins
/// target's, may be.
///
/// A peer blocks another when it judges what that peer sent invalid, and a
/// correct node sends only what its correct stack produces. The simulated
/// network keeps every block for the rest of the run, since no harness lifts
/// one, and with `disconnect_on_block` off a block cuts no traffic (R17), so
/// a run with a wrongful block runs on and only this check sees it.
pub(super) async fn check_no_correct_blocked(
    oracle: &Oracle<PublicKey, deterministic::Context>,
    participants: &[PublicKey],
    compromised: Option<usize>,
) {
    let blocked = oracle.blocked().await.expect("network is up");
    check_blocked(&blocked, participants, compromised);
}

/// I20 on the committee target: no correct identity is blocked on the
/// network of `oracle`, whose participants are `participants`; the
/// Byzantine identities at `byzantine` may be.
#[cfg(feature = "stateful-cert-mock-cluster-n7")]
pub(super) async fn check_no_correct_blocked_among(
    oracle: &Oracle<PublicKey, deterministic::Context>,
    participants: &[PublicKey],
    byzantine: std::ops::Range<usize>,
) {
    let blocked = oracle.blocked().await.expect("network is up");
    check_blocked_except(&blocked, participants, |index| byzantine.contains(&index));
}

/// I20 over the network's `(blocker, blocked)` pairs `blocked`: every
/// blocked peer is the identity at `compromised`, so a run without one
/// blocks nobody.
fn check_blocked(
    blocked: &[(PublicKey, PublicKey)],
    participants: &[PublicKey],
    compromised: Option<usize>,
) {
    check_blocked_except(blocked, participants, |index| Some(index) == compromised);
}

/// I20 over the network's `(blocker, blocked)` pairs `blocked`: every
/// blocked peer is a participant whose index `faulty` accepts.
fn check_blocked_except(
    blocked: &[(PublicKey, PublicKey)],
    participants: &[PublicKey],
    faulty: impl Fn(usize) -> bool,
) {
    let name = |key: &PublicKey| {
        participants
            .iter()
            .position(|participant| participant == key)
            .map_or_else(|| format!("{key}"), |index| format!("identity{index}"))
    };
    for (blocker, peer) in blocked {
        let index = participants
            .iter()
            .position(|participant| participant == peer);
        assert!(
            index.is_some_and(&faulty),
            "I20 violated: {} blocked the correct {}",
            name(blocker),
            name(peer),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::{
        app::Block,
        backend::{FoldKey, FoldMismatch, StateCommitment, u64_to_digest},
        marshal::Standard,
    };
    use commonware_consensus::{
        simplex::types::Context,
        types::{Epoch, View},
    };
    use commonware_cryptography::{Hasher, Sha256, Signer as _, ed25519, sha256};
    use commonware_storage::mmr::Location;
    use commonware_utils::non_empty_range;

    fn digest(label: &[u8]) -> Digest {
        Sha256::hash(&[label])
    }

    fn entry(height: u64, label: &[u8]) -> (Height, Digest) {
        (Height::new(height), digest(label))
    }

    fn block(height: u64, label: &[u8]) -> Block<Standard> {
        Block {
            context: Context {
                round: Round::new(Epoch::zero(), View::new(height)),
                leader: ed25519::PrivateKey::from_seed(0).public_key(),
                parent: (View::new(height.saturating_sub(1)), digest(b"parent")),
            },
            parent: digest(b"parent"),
            height: Height::new(height),
            commitment: StateCommitment {
                root: digest(label),
                sync_root: digest(label),
                range: non_empty_range!(Location::new(0), Location::new(1)),
            },
        }
    }

    /// A timeline of deliveries, optionally begun by a start that syncs.
    fn deliveries(synced: bool, entries: &[(Height, Digest)]) -> Vec<Event> {
        let mut timeline = Vec::new();
        if synced {
            timeline.push(Event::Startup(Startup {
                requested: true,
                should_sync: true,
                resumed: false,
                sync_height: None,
                floor_round: Some(Round::new(Epoch::zero(), View::new(1))),
                marshal_processed: None,
            }));
        }
        timeline.extend(
            entries
                .iter()
                .map(|(height, digest)| Event::Delivered(*height, *digest)),
        );
        timeline
    }

    /// A start that does not sync, with what its plan and marshal recovered.
    fn start(sync_height: Option<u64>, processed: Option<u64>) -> Event {
        Event::Startup(Startup {
            requested: false,
            should_sync: false,
            resumed: false,
            sync_height: sync_height.map(Height::new),
            floor_round: None,
            marshal_processed: processed.map(Height::new),
        })
    }

    /// A start that chose peer sync to a floor at `view`.
    fn synced(view: u64) -> Event {
        Event::Startup(Startup {
            requested: true,
            should_sync: true,
            resumed: false,
            sync_height: None,
            floor_round: Some(Round::new(Epoch::zero(), View::new(view))),
            marshal_processed: None,
        })
    }

    fn handed(height: u64) -> Event {
        Event::Delivered(Height::new(height), digest(b"block"))
    }

    /// A restart is live once its victim holds state from its start: a
    /// delivery above genesis, applied or still in flight, an applied height,
    /// or a start that syncs. A genesis delivery alone is no state, and a new
    /// start without sync clears it.
    #[test]
    fn in_flight_deliveries_above_genesis_are_state() {
        let node = EngineObservations::new();
        let push = |event| node.0.lock().timeline.push(event);
        assert!(!node.live());
        push(start(None, None));
        assert!(!node.live());
        push(handed(0));
        assert!(!node.live());
        push(handed(1));
        assert!(node.live());
        push(start(None, Some(1)));
        assert!(!node.live());
        push(applied_at(2));
        assert!(node.live());
        push(synced(3));
        assert!(node.live());
    }

    fn applied_at(height: u64) -> Event {
        Event::Applied(AppliedEvent {
            height: Height::new(height),
            max_applied: Height::new(height),
            new_max: true,
            oldest_retained: None,
        })
    }

    /// One incarnation handed genesis and heights 1..=4 and applied 1..=4,
    /// then restarted from `restarted` and was handed `first`; the values of
    /// a recorded restart run are `(Some(0), Some(4))` and 5.
    fn bracket(restarted: (Option<u64>, Option<u64>), first: u64) -> Vec<Event> {
        let mut timeline = vec![start(None, None), handed(0)];
        for height in 1..=4 {
            timeline.extend([handed(height), applied_at(height)]);
        }
        timeline.extend([start(restarted.0, restarted.1), handed(first)]);
        timeline
    }

    #[test]
    fn durability_bracket_accepts_a_recorded_restart() {
        check_restart_bracket(0, &bracket((Some(0), Some(4)), 5), &[], 2);
        // The backpressure floor is height 2, two below the highest delivery.
        check_restart_bracket(0, &bracket((Some(0), Some(2)), 3), &[], 2);
    }

    #[test]
    #[should_panic(
        expected = "I13 violated: engine0 started at event 10 from sync height Some(0) and \
                               marshal processed height Some(1), below its durable height Some(2)"
    )]
    fn durability_bracket_rejects_a_height_below_backpressure() {
        check_restart_bracket(0, &bracket((Some(0), Some(1)), 2), &[], 2);
    }

    /// Marshal's own durable height binds marshal alone, so a sync height at
    /// the backpressure floor does not cover a marshal height below it.
    #[test]
    #[should_panic(
        expected = "I13 violated: engine0 started at event 10 from marshal processed height \
                               Some(1), below its durable marshal height Some(2)"
    )]
    fn durability_bracket_rejects_a_marshal_height_below_the_floor() {
        check_restart_bracket(0, &bracket((Some(2), Some(1)), 2), &[], 2);
    }

    #[test]
    #[should_panic(expected = "below its durable height Some(2)")]
    fn durability_bracket_rejects_a_lost_processed_height() {
        check_restart_bracket(0, &bracket((None, None), 0), &[], 2);
    }

    #[test]
    #[should_panic(expected = "above its in-flight height 4")]
    fn durability_bracket_rejects_an_unapplied_processed_height() {
        check_restart_bracket(0, &bracket((Some(0), Some(5)), 6), &[], 2);
    }

    #[test]
    #[should_panic(
        expected = "first delivery after the start before event 11 is height 2, outside \
                               [3, 5]"
    )]
    fn durability_bracket_rejects_a_first_delivery_below_the_floor() {
        check_restart_bracket(0, &bracket((Some(0), Some(4)), 2), &[], 2);
    }

    #[test]
    #[should_panic(expected = "is height 6, outside [3, 5]")]
    fn durability_bracket_rejects_a_first_delivery_past_the_applied_heights() {
        check_restart_bracket(0, &bracket((Some(0), Some(4)), 6), &[], 2);
    }

    #[test]
    #[should_panic(expected = "marshal processed height Some(0) but was never handed a block")]
    fn durability_bracket_rejects_processing_without_a_delivery() {
        check_restart_bracket(0, &[start(None, None), start(None, Some(0))], &[], 2);
    }

    /// The genesis sync height the first start records does not stand for a
    /// delivery: a second restart with nothing delivered still has nothing
    /// processed.
    #[test]
    #[should_panic(expected = "marshal processed height Some(0) but was never handed a block")]
    fn durability_bracket_rejects_processing_without_a_delivery_after_two_restarts() {
        let timeline = [
            start(None, None),
            start(Some(0), None),
            start(Some(0), Some(0)),
            handed(1),
        ];
        check_restart_bracket(0, &timeline, &[], 2);
    }

    #[test]
    #[should_panic(
        expected = "from sync height Some(3) and marshal processed height None but \
                               was never handed a block"
    )]
    fn durability_bracket_rejects_a_sync_height_without_a_delivery() {
        check_restart_bracket(0, &[start(None, None), start(Some(3), None)], &[], 2);
    }

    /// The first start records genesis as its sync height at once, while
    /// marshal syncs genesis processed only after its acknowledgement; two
    /// crashes before that sync (a recorded restart run) restart from sync
    /// height 0 with nothing processed, and genesis is delivered again.
    #[test]
    fn durability_bracket_accepts_a_genesis_sync_height_ahead_of_marshal() {
        let timeline = [
            start(None, None),
            handed(0),
            start(Some(0), None),
            handed(0),
            start(Some(0), None),
            handed(0),
            handed(1),
        ];
        check_restart_bracket(0, &timeline, &[], 2);
        let undelivered = [
            start(None, None),
            start(Some(0), None),
            start(Some(0), None),
            handed(0),
        ];
        check_restart_bracket(0, &undelivered, &[], 2);
    }

    /// A completed peer sync records its height before marshal syncs the
    /// acknowledgement of that height; two crashes before that sync (a
    /// recorded state-sync run) restart from sync height 6 with marshal
    /// processed height 5, and height 6 is delivered again.
    #[test]
    fn durability_bracket_accepts_a_sync_height_ahead_of_marshal() {
        let timeline = [
            synced(5),
            handed(4),
            handed(5),
            handed(6),
            applied_at(6),
            start(Some(6), Some(5)),
            handed(6),
            start(Some(6), Some(5)),
            handed(6),
            handed(7),
        ];
        check_restart_bracket(0, &timeline, &[], 2);
    }

    /// A sync can complete at its anchor before marshal hands that block out,
    /// and marshal may or may not have synced the floor below it.
    #[test]
    fn durability_bracket_accepts_a_sync_completed_before_any_delivery() {
        check_restart_bracket(0, &[synced(9), start(Some(8), Some(7)), handed(8)], &[], 2);
        check_restart_bracket(0, &[synced(9), start(Some(8), None), handed(8)], &[], 2);
    }

    /// Marshal's own durable height binds a node that peer synced too.
    #[test]
    #[should_panic(expected = "from marshal processed height Some(7), below its durable \
                               marshal height Some(8)")]
    fn durability_bracket_rejects_a_lost_marshal_height_after_a_sync() {
        let timeline = [
            synced(9),
            handed(8),
            start(Some(8), Some(8)),
            handed(9),
            start(Some(8), Some(7)),
        ];
        check_restart_bracket(0, &timeline, &[], 2);
    }

    /// Genesis is acknowledged without being applied, so after a delivery of
    /// genesis alone marshal may hold it processed.
    #[test]
    fn durability_bracket_accepts_genesis_processed_unapplied() {
        let timeline = [
            start(None, None),
            handed(0),
            start(Some(0), Some(0)),
            handed(1),
        ];
        check_restart_bracket(0, &timeline, &[], 2);
        check_restart_bracket(
            0,
            &[start(None, None), start(None, None), handed(0)],
            &[],
            2,
        );
    }

    /// A joiner whose sync completed at its anchor, with every pending block
    /// covered and nothing applied, restarts from that anchor.
    #[test]
    fn durability_bracket_accepts_a_restart_after_a_covering_sync() {
        let timeline = [
            synced(9),
            handed(7),
            handed(8),
            start(Some(8), Some(8)),
            handed(9),
        ];
        check_restart_bracket(0, &timeline, &[], 2);
    }

    #[test]
    #[should_panic(expected = "above its in-flight height 8")]
    fn durability_bracket_rejects_a_height_past_a_covering_sync() {
        check_restart_bracket(0, &[synced(9), handed(8), start(Some(8), Some(9))], &[], 2);
    }

    /// The start right after a metadata flip may recover one sync less, or
    /// nothing, and its first delivery may start from genesis; the start
    /// after it takes its lower bounds from what it recovered.
    #[test]
    fn durability_bracket_exempts_the_lower_bounds_of_a_start_after_a_metadata_flip() {
        check_restart_bracket(0, &bracket((Some(0), Some(1)), 2), &[10], 2);
        check_restart_bracket(0, &bracket((Some(0), None), 0), &[10], 2);
        let mut timeline = bracket((Some(0), Some(1)), 2);
        timeline.extend([start(Some(0), Some(1)), handed(2)]);
        check_restart_bracket(0, &timeline, &[10], 2);
    }

    /// The exemption is the marked start's alone: the same start below the
    /// floor fails when another start carries the mark.
    #[test]
    #[should_panic(
        expected = "I13 violated: engine0 started at event 10 from sync height Some(0) and \
                               marshal processed height Some(1), below its durable height Some(2)"
    )]
    fn durability_bracket_rejects_a_start_below_the_floor_when_another_start_follows_the_flip() {
        check_restart_bracket(0, &bracket((Some(0), Some(1)), 2), &[0], 2);
    }

    #[test]
    #[should_panic(expected = "below its durable marshal height Some(2)")]
    fn durability_bracket_rejects_a_low_marshal_height_when_another_start_follows_the_flip() {
        check_restart_bracket(0, &bracket((Some(2), Some(1)), 2), &[0], 2);
    }

    #[test]
    #[should_panic(expected = "above its in-flight height 4")]
    fn durability_bracket_rejects_an_unapplied_processed_height_after_a_metadata_flip() {
        check_restart_bracket(0, &bracket((Some(0), Some(5)), 6), &[10], 2);
    }

    #[test]
    #[should_panic(expected = "is height 6, outside [0, 5]")]
    fn durability_bracket_rejects_a_first_delivery_past_the_applied_heights_after_a_flip() {
        check_restart_bracket(0, &bracket((Some(0), Some(1)), 6), &[10], 2);
    }

    /// The start after the exempt one is held to the height the exempt one
    /// recovered.
    #[test]
    #[should_panic(
        expected = "I13 violated: engine0 started at event 12 from sync height Some(0) and \
                               marshal processed height Some(0), below its durable height Some(1)"
    )]
    fn durability_bracket_rejects_a_start_below_what_the_flipped_start_recovered() {
        let mut timeline = bracket((Some(0), Some(1)), 2);
        timeline.extend([start(Some(0), Some(0)), handed(1)]);
        check_restart_bracket(0, &timeline, &[10], 2);
    }

    /// The records of [`bracket`] with one start more at processed height 2,
    /// written through the engine's hooks, with a metadata flip before the
    /// start below the floor when `flipped`.
    fn recorded_bracket(flipped: bool) -> EngineObservations {
        let startup = |event| match event {
            Event::Startup(startup) => startup,
            Event::Delivered(..) | Event::Applied(_) => unreachable!("a start"),
        };
        let node = EngineObservations::new();
        for (position, event) in bracket((Some(0), Some(1)), 2).into_iter().enumerate() {
            match event {
                Event::Startup(_) => {
                    if flipped && position == 10 {
                        node.note_metadata_flip();
                    }
                    node.note_startup(startup(event));
                }
                event => node.0.lock().timeline.push(event),
            }
        }
        node.note_startup(startup(start(Some(0), Some(2))));
        node
    }

    /// A metadata flip marks the engine's next start alone, and the
    /// end-of-run check exempts that start.
    #[test]
    fn a_metadata_flip_exempts_the_next_start_alone() {
        let node = recorded_bracket(true);
        assert_eq!(node.after_metadata_flip(), vec![10]);
        check_durability_bracket(&[(0, &node)], 2);
    }

    /// The same records without the flip fail I13.
    #[test]
    #[should_panic(
        expected = "I13 violated: engine0 started at event 10 from sync height Some(0) and \
                               marshal processed height Some(1), below its durable height Some(2)"
    )]
    fn a_start_below_the_floor_without_a_metadata_flip_fails() {
        let node = recorded_bracket(false);
        assert!(node.after_metadata_flip().is_empty());
        check_durability_bracket(&[(0, &node)], 2);
    }

    #[test]
    fn contiguous_delivery_is_accepted() {
        check_in_order(
            0,
            &deliveries(false, &[entry(1, b"a"), entry(2, b"b"), entry(3, b"c")]),
        );
    }

    /// A restart resumes from the node's durable processed height, so heights
    /// already delivered arrive again.
    #[test]
    fn restart_rewind_is_accepted() {
        check_in_order(
            0,
            &deliveries(
                false,
                &[
                    entry(1, b"a"),
                    entry(2, b"b"),
                    entry(3, b"c"),
                    entry(2, b"b"),
                    entry(3, b"c"),
                    entry(4, b"d"),
                ],
            ),
        );
    }

    #[test]
    #[should_panic(expected = "redelivered height 2 with a different block")]
    fn differing_repeat_is_rejected() {
        check_in_order(
            0,
            &deliveries(false, &[entry(1, b"a"), entry(2, b"b"), entry(2, b"other")]),
        );
    }

    #[test]
    #[should_panic(expected = "out of order or has a gap")]
    fn gap_is_rejected() {
        check_in_order(0, &deliveries(false, &[entry(1, b"a"), entry(3, b"c")]));
    }

    /// A peer-synced node may start delivering at its floor.
    #[test]
    fn synced_node_starts_at_its_floor() {
        check_in_order(0, &deliveries(true, &[entry(5, b"e"), entry(6, b"f")]));
    }

    #[test]
    #[should_panic(expected = "neither genesis (0) nor the first finalized container (1)")]
    fn unsynced_node_starting_late_is_rejected() {
        check_in_order(0, &deliveries(false, &[entry(5, b"e"), entry(6, b"f")]));
    }

    /// A sync resumed from a newer floor begins a new sequence there.
    #[test]
    fn resumed_sync_restarts_at_a_newer_floor() {
        let mut timeline = deliveries(true, &[entry(5, b"e"), entry(6, b"f")]);
        timeline.extend(deliveries(true, &[entry(11, b"k"), entry(12, b"l")]));
        check_in_order(0, &timeline);
    }

    #[test]
    #[should_panic(expected = "resumed peer state sync below an earlier floor")]
    fn resumed_sync_below_an_earlier_floor_is_rejected() {
        let mut timeline = deliveries(true, &[entry(5, b"e"), entry(6, b"f")]);
        timeline.extend(deliveries(true, &[entry(3, b"c"), entry(4, b"d")]));
        check_in_order(0, &timeline);
    }

    /// Without a sync start, a restart may only repeat or continue.
    #[test]
    #[should_panic(expected = "out of order or has a gap")]
    fn gap_after_a_plain_restart_is_rejected() {
        let mut timeline = deliveries(true, &[entry(5, b"e"), entry(6, b"f")]);
        timeline.push(Event::Startup(Startup {
            requested: true,
            should_sync: false,
            resumed: false,
            sync_height: Some(Height::new(6)),
            floor_round: None,
            marshal_processed: None,
        }));
        timeline.extend(deliveries(false, &[entry(9, b"i")]));
        check_in_order(0, &timeline);
    }

    /// A block at `height` whose parent is `parent`.
    fn child(height: u64, label: &[u8], parent: &[u8]) -> Block<Standard> {
        let mut block = block(height, label);
        block.parent = digest(parent);
        block
    }

    /// A serving node that delivered a chain rooted at `genesis` up to
    /// `top`, and its blocks, the one at height `h` at index `h - 1`.
    fn served(genesis: Digest, top: u64) -> (EngineObservations, Vec<Block<Standard>>) {
        let serving = EngineObservations::new();
        let mut blocks = Vec::new();
        let mut parent = genesis;
        for height in 1..=top {
            let block = linked(height, &height.to_be_bytes(), parent);
            serving.record_delivery(&block);
            parent = block.digest();
            blocks.push(block);
        }
        (serving, blocks)
    }

    /// A serving node that delivered a chain rooted at `genesis` up to
    /// height 4, and the digest of its block at height 4.
    fn serving_chain(genesis: Digest) -> (EngineObservations, Digest) {
        let (serving, blocks) = served(genesis, 4);
        (serving, blocks[3].digest())
    }

    /// A block at `height` whose parent and embedded consensus parent are
    /// both `parent`.
    fn linked(height: u64, label: &[u8], parent: Digest) -> Block<Standard> {
        let mut block = block(height, label);
        block.parent = parent;
        block.context.parent.1 = parent;
        block
    }

    /// A node's first block names genesis as its parent and as its embedded
    /// consensus parent.
    #[test]
    fn first_block_names_genesis_in_its_context() {
        let genesis = digest(b"genesis");
        let node = EngineObservations::new();
        node.record_delivery(&linked(1, b"a", genesis));
        assert_eq!(check_chain_of_blocks(&[(0, &node)], genesis), (1, 0));
    }

    #[test]
    #[should_panic(
        expected = "I1 violated: engine0 delivered a chain whose embedded consensus \
                               parent is not genesis"
    )]
    fn first_block_with_another_context_parent_is_rejected() {
        let genesis = digest(b"genesis");
        let node = EngineObservations::new();
        let mut first = linked(1, b"a", genesis);
        first.context.parent.1 = digest(b"elsewhere");
        node.record_delivery(&first);
        check_chain_of_blocks(&[(0, &node)], genesis);
    }

    /// A joiner that synced to the serving chain `blocks` at height 5,
    /// delivered its blocks 5 and 6, and resumed its sync at height 9, where
    /// it delivered `resumed`.
    fn resumed_joiner(blocks: &[Block<Standard>], resumed: &Block<Standard>) -> EngineObservations {
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        joiner.record_delivery(&blocks[4]);
        joiner.record_delivery(&blocks[5]);
        joiner.note_startup(Startup {
            resumed: true,
            ..sync_start()
        });
        joiner.record_delivery(resumed);
        joiner
    }

    /// The first block of a resumed sync links to what the serving nodes
    /// delivered below it, by its parent and its embedded consensus parent.
    #[test]
    fn resumed_sync_anchor_links_to_the_delivered_chain() {
        let genesis = digest(b"genesis");
        let (serving, blocks) = served(genesis, 10);
        let joiner = resumed_joiner(&blocks, &blocks[8]);
        assert_eq!(
            check_chain_of_blocks(&[(0, &serving), (1, &joiner)], genesis),
            (10, 0)
        );
    }

    /// The serving chain up to height 8, and a resumed sync's first block at
    /// height 9 linked to it, changed by `plant`.
    fn planted_resume(plant: impl FnOnce(&mut Block<Standard>)) {
        let genesis = digest(b"genesis");
        let (serving, blocks) = served(genesis, 8);
        let mut resumed = linked(9, b"i", blocks[7].digest());
        plant(&mut resumed);
        let joiner = resumed_joiner(&blocks, &resumed);
        check_chain_of_blocks(&[(0, &serving), (1, &joiner)], genesis);
    }

    #[test]
    #[should_panic(
        expected = "I1 violated: engine1 resumed peer state sync onto a chain the \
                               other correct nodes did not deliver: first_height="
    )]
    fn resumed_sync_anchor_off_the_delivered_parent_is_rejected() {
        planted_resume(|resumed| resumed.parent = digest(b"elsewhere"));
    }

    #[test]
    #[should_panic(
        expected = "I1 violated: engine1 resumed peer state sync onto a chain the \
                               other correct nodes did not deliver, by its embedded consensus \
                               parent: first_height="
    )]
    fn resumed_sync_anchor_off_the_delivered_context_parent_is_rejected() {
        planted_resume(|resumed| resumed.context.parent.1 = digest(b"elsewhere"));
    }

    /// When no node delivered the height below a resumed sync's first block,
    /// that anchor is reported unlinked, as a first one is.
    #[test]
    fn unlinkable_resumed_sync_anchor_is_unmeasured() {
        let genesis = digest(b"genesis");
        let (serving, blocks) = served(genesis, 6);
        let joiner = resumed_joiner(&blocks, &linked(9, b"i", digest(b"unseen")));
        assert_eq!(
            check_chain_of_blocks(&[(0, &serving), (1, &joiner)], genesis),
            (7, 1)
        );
    }

    /// A synced node's first block links to what the serving nodes delivered
    /// below it.
    #[test]
    fn synced_anchor_links_to_the_delivered_chain() {
        let genesis = digest(b"genesis");
        let (serving, below) = serving_chain(genesis);
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        let first = linked(5, b"e", below);
        joiner.record_delivery(&first);
        assert_eq!(
            check_chain_of_blocks(&[(0, &serving), (1, &joiner)], genesis),
            (5, 0)
        );
    }

    #[test]
    #[should_panic(expected = "synced onto a chain the other correct nodes did not deliver")]
    fn synced_anchor_off_the_delivered_chain_is_rejected() {
        let genesis = digest(b"genesis");
        let (serving, _) = serving_chain(genesis);
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        joiner.record_delivery(&child(5, b"e", b"elsewhere"));
        check_chain_of_blocks(&[(0, &serving), (1, &joiner)], genesis);
    }

    /// When no node delivered the height below a synced node's first block,
    /// nothing can be compared: the anchor is reported unlinked and the run
    /// counts as unmeasured rather than as passing.
    #[test]
    fn unlinkable_synced_anchor_is_unmeasured() {
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        joiner.record_delivery(&child(5, b"e", b"elsewhere"));
        let (heights, unlinked) = check_chain_of_blocks(&[(0, &joiner)], digest(b"genesis"));
        assert_eq!((heights, unlinked), (1, 1));
        let counts = Counts {
            correct_nodes: 1,
            chain_heights: heights,
            unlinked_anchors: unlinked,
            state_comparisons: 1,
            verdict_comparisons: 1,
            retention_checks: 0,
            prunes: 0,
            sync_starts: 1,
            synced_nodes: 0,
            restarts: 0,
            live_restarts: 0,
            fold_checks: None,
            fold_keys: 0,
            prepared_handoffs: 0,
        };
        assert!(!counts.measured());
    }

    #[test]
    #[should_panic(expected = "correct nodes forked at height 2")]
    fn cross_node_fork_is_rejected() {
        let left = EngineObservations::new();
        let right = EngineObservations::new();
        left.record_delivery(&block(2, b"b"));
        right.record_delivery(&block(2, b"other"));
        check_agreement(&[(0, &left), (1, &right)]);
    }

    /// I10 at the starts after a peer sync: a start that carries the durable
    /// height of a completed sync never syncs again, whether or not a height
    /// was applied in between, and keeps that height; a crash after a handoff
    /// applied a height but before completion was recorded resumes the sync.
    #[test]
    fn state_sync_rejects_a_second_sync_after_completion() {
        let start = |should_sync, resumed, sync_height: Option<u64>| Startup {
            requested: true,
            should_sync,
            resumed,
            sync_height: sync_height.map(Height::new),
            floor_round: Some(Round::new(Epoch::zero(), View::new(4))),
            marshal_processed: None,
        };
        let failure = |starts: &[Startup], applied_first: bool| {
            let node = EngineObservations::new();
            node.note_startup(starts[0]);
            if applied_first {
                node.record_applied(applied(5, b"a", 0, 0));
            }
            for startup in &starts[1..] {
                node.note_startup(*startup);
            }
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                check_state_sync(&[(0, &node)])
            }))
            .err()
            .map(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .expect("a formatted message")
            })
        };

        // The first start after the sync completed.
        assert_eq!(
            failure(
                &[start(true, false, None), start(false, false, Some(4))],
                true
            ),
            None
        );
        // A crash in the handoff, after an applied height and before completion.
        assert_eq!(
            failure(&[start(true, false, None), start(true, true, None)], true),
            None
        );
        for applied_first in [true, false] {
            let message = failure(
                &[start(true, false, None), start(true, false, Some(4))],
                applied_first,
            )
            .expect("a second sync must fail I10");
            assert!(
                message.starts_with("I10 violated: engine0 chose peer state sync at event ")
                    && message.contains(" with a durable sync height of 4: "),
                "{message}"
            );
        }
        let message = failure(
            &[
                start(true, false, None),
                start(false, false, Some(4)),
                start(false, false, None),
            ],
            true,
        )
        .expect("a lost sync height must fail I10");
        assert!(
            message.starts_with("I10 violated: engine0 lost its durable sync height 4 at event "),
            "{message}"
        );
    }

    /// An application of `height` reaching `root`, with the retention the
    /// database exposed at that moment.
    fn applied(height: u64, root: &[u8], floor: u64, oldest: u64) -> Applied {
        Applied {
            height: Height::new(height),
            view: View::new(height),
            root: digest(root),
            prune_floor: Some(floor),
            oldest_retained: Some(oldest),
            fold: None,
        }
    }

    /// An application of `height` whose read-back of the keyed state read
    /// two keys and found `mismatch`.
    fn folded(height: u64, mismatch: Option<FoldMismatch>) -> Applied {
        Applied {
            fold: Some(StateFold {
                height,
                counter: Some(height),
                keys: 2,
                mismatch,
            }),
            ..applied(height, b"root", 0, 0)
        }
    }

    #[test]
    fn state_fold_counts_every_read_back() {
        let node = EngineObservations::new();
        node.record_applied(folded(1, None));
        node.record_applied(folded(2, None));
        node.record_applied(applied(3, b"root", 0, 0));
        assert_eq!(check_state_fold(&[(0, &node)]), (2, 4));
    }

    #[test]
    #[should_panic(
        expected = "I14 violated: engine1 applied height 2 but the height key of 3 held 3, \
                               expected nothing"
    )]
    fn state_fold_rejects_a_present_key_above_the_height() {
        let left = EngineObservations::new();
        let right = EngineObservations::new();
        left.record_applied(folded(2, None));
        right.record_applied(folded(1, None));
        right.record_applied(folded(
            2,
            Some(FoldMismatch::Value {
                key: FoldKey::Height(3),
                expected: None,
                found: Some(u64_to_digest(3)),
            }),
        ));
        check_state_fold(&[(0, &left), (1, &right)]);
    }

    #[test]
    #[should_panic(
        expected = "I14 violated: engine0 applied height 1 but the read-back failed: lost"
    )]
    fn state_fold_rejects_a_failed_read() {
        let node = EngineObservations::new();
        node.record_applied(folded(1, Some(FoldMismatch::Read("lost".to_string()))));
        check_state_fold(&[(0, &node)]);
    }

    /// The read-back reads every key at the first application after each
    /// start, and its absent keys run to the highest height applied before,
    /// across restarts.
    #[test]
    fn fold_scope_follows_starts_and_applications() {
        let node = EngineObservations::new();
        assert_eq!(node.fold_scope(), (None, true));
        node.note_startup(sync_start());
        assert_eq!(node.fold_scope(), (None, true));
        node.record_applied(applied(1, b"a", 0, 0));
        node.record_applied(applied(2, b"b", 0, 0));
        assert_eq!(node.fold_scope(), (Some(Height::new(2)), false));
        node.note_startup(sync_start());
        node.record_delivery(&block(1, b"a"));
        assert_eq!(node.fold_scope(), (Some(Height::new(2)), true));
        node.record_applied(applied(1, b"a", 0, 0));
        assert_eq!(node.fold_scope(), (Some(Height::new(2)), false));
    }

    /// A run over an adapter whose state is read back is unmeasured without a
    /// read-back; a run over an adapter that reads nothing back (`None`) is
    /// not held to it.
    #[test]
    fn a_keyed_run_without_read_backs_is_unmeasured() {
        let counts = |fold_checks| Counts {
            correct_nodes: 4,
            chain_heights: 1,
            unlinked_anchors: 0,
            state_comparisons: 1,
            verdict_comparisons: 1,
            retention_checks: 0,
            prunes: 0,
            sync_starts: 0,
            synced_nodes: 0,
            restarts: 0,
            live_restarts: 0,
            fold_checks,
            fold_keys: 0,
            prepared_handoffs: 0,
        };
        assert!(!counts(Some(0)).measured());
        assert!(counts(Some(1)).measured());
        assert!(counts(None).measured());
    }

    #[test]
    #[should_panic(expected = "I2 violated")]
    fn state_divergence_is_rejected() {
        let left = EngineObservations::new();
        let right = EngineObservations::new();
        left.record_applied(applied(2, b"root", 0, 0));
        right.record_applied(applied(2, b"other", 0, 0));
        check_state_agreement(&[(0, &left), (1, &right)]);
    }

    /// A node that applies the same height twice must reach the same
    /// commitment; a replay that changes it is itself a divergence.
    #[test]
    #[should_panic(expected = "on separate applications of height 2")]
    fn replayed_height_changing_commitment_is_rejected() {
        let node = EngineObservations::new();
        node.record_applied(applied(2, b"root", 0, 0));
        node.record_applied(applied(2, b"other", 0, 0));
        check_state_agreement(&[(0, &node)]);
    }

    /// A waiter installed after the fact still sees what was already applied.
    #[test]
    fn subscription_replays_applied_heights() {
        let node = EngineObservations::new();
        node.record_applied(applied(1, b"a", 0, 0));
        node.record_applied(applied(2, b"b", 0, 0));
        let mut applied = node.subscribe_applied();
        assert_eq!(applied.try_recv(), Ok((Height::new(1), View::new(1))));
        assert_eq!(applied.try_recv(), Ok((Height::new(2), View::new(2))));
        assert!(applied.try_recv().is_err());
    }

    /// Clearing the waiters drops their senders: a subscriber keeps what it was sent before,
    /// then sees its channel close, and a later application reaches it no more.
    #[test]
    fn cleared_waiters_close_their_channels() {
        use commonware_utils::channel::mpsc::error::TryRecvError;
        let node = EngineObservations::new();
        node.record_applied(applied(1, b"a", 0, 0));
        let mut subscriber = node.subscribe_applied();
        node.clear_waiters();
        node.record_applied(applied(2, b"b", 0, 0));
        assert_eq!(subscriber.try_recv(), Ok((Height::new(1), View::new(1))));
        assert_eq!(subscriber.try_recv(), Err(TryRecvError::Disconnected));
    }

    /// Two heights behind the newest finalized height may be pruned. The
    /// floors climb by two per height, and an observation that raises the
    /// maximum to 5 precedes the prune height 5 triggers, so the newest
    /// visible prune targeted height 2 and its floor, 4, is the bound.
    const WINDOW: RetentionWindow = RetentionWindow {
        heights: 2,
        initial_floor: Some(0),
    };

    fn pruned_node(oldest_at_five: u64) -> EngineObservations {
        let node = EngineObservations::new();
        for height in 1..=5u64 {
            node.record_applied(applied(
                height,
                b"root",
                height * 2,
                if height == 5 { oldest_at_five } else { 0 },
            ));
        }
        node
    }

    #[test]
    fn pruning_within_the_window_is_accepted() {
        let node = pruned_node(4);
        assert_eq!(check_retention(&[(0, &node)], WINDOW), (5, 1));
    }

    #[test]
    #[should_panic(expected = "I9 violated")]
    fn pruning_into_the_window_is_rejected() {
        let node = pruned_node(5);
        check_retention(&[(0, &node)], WINDOW);
    }

    /// Before the window is full nothing may be pruned, whatever the floors.
    #[test]
    #[should_panic(expected = "I9 violated")]
    fn pruning_before_the_window_fills_is_rejected() {
        let node = EngineObservations::new();
        node.record_applied(applied(1, b"root", 2, 0));
        node.record_applied(applied(2, b"root", 4, 1));
        check_retention(&[(0, &node)], WINDOW);
    }

    /// A restarted engine replaying below its previous maximum is judged
    /// against the maximum it had reached, whose own prune may have run
    /// before the crash: after reaching 5, a replay of 4 may see the floor
    /// of height 3.
    #[test]
    fn replay_below_the_maximum_keeps_the_earlier_bound() {
        let node = pruned_node(4);
        node.record_applied(applied(4, b"root", 8, 6));
        assert_eq!(check_retention(&[(0, &node)], WINDOW), (6, 2));
    }

    #[test]
    #[should_panic(expected = "I9 violated")]
    fn replay_below_the_maximum_is_still_bounded() {
        let node = pruned_node(4);
        node.record_applied(applied(4, b"root", 8, 7));
        check_retention(&[(0, &node)], WINDOW);
    }

    /// A start that chose peer state sync.
    fn sync_start() -> Startup {
        Startup {
            requested: true,
            should_sync: true,
            resumed: false,
            sync_height: None,
            floor_round: Some(Round::new(Epoch::zero(), View::new(1))),
            marshal_processed: None,
        }
    }

    /// Each start reports its own plan: none before the first start, none
    /// while a restart has not recorded its new start, and applied heights do
    /// not change it.
    #[test]
    fn start_syncs_follows_the_current_start() {
        let node = EngineObservations::new();
        assert_eq!(node.start_syncs(), None);
        node.note_startup(sync_start());
        node.record_applied(applied(1, b"root", 0, 0));
        assert_eq!(node.start_syncs(), Some(true));
        node.note_stopped();
        assert_eq!(node.start_syncs(), None);
        node.note_startup(Startup {
            should_sync: false,
            ..sync_start()
        });
        assert_eq!(node.start_syncs(), Some(false));
    }

    /// A synced database starts at the floor of the height it synced to,
    /// recorded by a serving node that applied it.
    #[test]
    fn synced_node_is_bounded_by_its_sync_floor() {
        let serving = EngineObservations::new();
        for height in 1..=5u64 {
            serving.record_applied(applied(height, b"root", height * 2, 0));
        }
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        // Synced to height 5, whose floor is 10; the joiner retains from there.
        joiner.record_applied(applied(6, b"root", 12, 10));
        assert_eq!(
            check_retention(&[(0, &serving), (1, &joiner)], WINDOW),
            (6, 0)
        );
    }

    /// When no node applied the synced height itself, the joiner's own first
    /// height bounds it: floors are monotone, so the bound stays sound.
    #[test]
    fn unapplied_sync_height_is_bounded_from_above() {
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        joiner.record_applied(applied(6, b"root", 12, 10));
        assert_eq!(check_retention(&[(0, &joiner)], WINDOW), (1, 0));
    }

    #[test]
    #[should_panic(expected = "I9 violated")]
    fn synced_node_pruning_past_its_floor_is_rejected() {
        let serving = EngineObservations::new();
        for height in 1..=5u64 {
            serving.record_applied(applied(height, b"root", height * 2, 0));
        }
        let joiner = EngineObservations::new();
        joiner.note_startup(sync_start());
        joiner.record_applied(applied(6, b"root", 12, 11));
        check_retention(&[(0, &serving), (1, &joiner)], WINDOW);
    }

    #[test]
    #[should_panic(expected = "I3 violated")]
    fn verdict_disagreement_is_rejected() {
        let left = EngineObservations::new();
        let right = EngineObservations::new();
        left.record_verdict(digest(b"block"), true);
        right.record_verdict(digest(b"block"), false);
        check_verdict_agreement(&[(0, &left), (1, &right)]);
    }

    /// Silences an unused-import warning when the digest alias resolves to the
    /// same type as the hasher output.
    const _: Option<sha256::Digest> = None;

    fn identities() -> Vec<PublicKey> {
        committee(4)
    }

    fn committee(n: u64) -> Vec<PublicKey> {
        (0..n)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect()
    }

    fn blocked_message(
        blocked: &[(PublicKey, PublicKey)],
        participants: &[PublicKey],
        compromised: Option<usize>,
    ) -> Option<String> {
        failure_message(|| check_blocked(blocked, participants, compromised))
    }

    fn failure_message(check: impl FnOnce()) -> Option<String> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(check))
            .err()
            .map(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .expect("a failed check carries its message")
            })
    }

    /// I20 on an all-correct run: no block passes, and any block of one
    /// identity by another fails.
    #[test]
    fn i20_fails_on_any_block_without_a_compromised_identity() {
        let ids = identities();
        assert_eq!(blocked_message(&[], &ids, None), None);
        let message = blocked_message(&[(ids[0].clone(), ids[1].clone())], &ids, None)
            .expect("a block of a correct identity fails");
        assert!(
            message.starts_with("I20 violated: identity0 blocked the correct identity1"),
            "{message}"
        );
    }

    /// I20 on a Twins run: a block of the compromised identity passes, by a
    /// correct identity or by its own other half; a block of a correct
    /// identity fails, whoever placed it.
    #[test]
    fn i20_allows_only_blocks_of_the_compromised_identity() {
        let ids = identities();
        let compromised = Some(2);
        let allowed = [
            (ids[0].clone(), ids[2].clone()),
            (ids[2].clone(), ids[2].clone()),
        ];
        assert_eq!(blocked_message(&allowed, &ids, compromised), None);
        for wrongful in [
            (ids[0].clone(), ids[1].clone()),
            (ids[2].clone(), ids[3].clone()),
        ] {
            let pairs = [allowed[0].clone(), wrongful];
            let message = blocked_message(&pairs, &ids, compromised)
                .expect("a block of a correct identity fails");
            assert!(message.starts_with("I20 violated"), "{message}");
        }
    }

    /// I20 on a committee run of seven identities, the first two Byzantine:
    /// a block of a Byzantine identity passes, whoever placed it; a block of a
    /// correct identity fails, by a correct or a Byzantine peer, and so does a
    /// block of a key outside the committee.
    #[test]
    fn i20_allows_only_blocks_of_the_byzantine_identities() {
        let ids = committee(7);
        let outsider = ed25519::PrivateKey::from_seed(7).public_key();
        let byzantine = 0..2;
        let check = |pairs: &[(PublicKey, PublicKey)]| {
            failure_message(|| {
                check_blocked_except(pairs, &ids, |index| byzantine.contains(&index))
            })
        };
        let allowed = [
            (ids[2].clone(), ids[0].clone()),
            (ids[6].clone(), ids[1].clone()),
            (ids[0].clone(), ids[1].clone()),
        ];
        assert_eq!(check(&allowed), None);
        for (wrongful, named) in [
            ((ids[3].clone(), ids[2].clone()), "identity2"),
            ((ids[0].clone(), ids[6].clone()), "identity6"),
            ((ids[1].clone(), outsider.clone()), "the correct "),
        ] {
            let pairs = [allowed[0].clone(), wrongful];
            let message = check(&pairs).expect("a block of a correct identity fails");
            assert!(message.starts_with("I20 violated"), "{message}");
            assert!(message.contains(named), "{message}");
        }
    }
}
