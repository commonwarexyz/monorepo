//! Rollback: a role-aware fault schedule on four validators.
//!
//! The schedule asks the elector for the leader `L` of a target view `v`, picks
//! one peer `P`, and names the two others `O1` and `O2`. A driver then runs
//! three network steps on the [`Controller`]:
//!
//! 1. [`Controller::stage`], just before `L` can propose `v`: what `L` sends to
//!    `O1` and `O2` is held at their receivers ([`clog::PairHold`]) or its links
//!    are removed, so `L`'s proposal reaches only `P`. With
//!    [`RollbackPlan::isolate_peer`], `P` and the others are also kept apart.
//! 2. [`Controller::supersede`], after `L` voted for its proposal and a decoded
//!    delay: `P` and the others meet again, and the driver crashes `L` or keeps
//!    it apart from every peer ([`RollbackPlan::crash`]). `P`, `O1` and `O2` are a
//!    quorum: they nullify `v` and finalize past it.
//! 3. [`Controller::rejoin`]: the driver restarts `L` on its storage, and every
//!    held message is delivered, so `O1` and `O2` receive `L`'s stale messages
//!    for `v`.
//!
//! Peers verify a proposal only from the leader's own notarize vote, so `P`'s
//! vote alone does not carry it to `O1` or `O2`. The driver records what each
//! node saw ([`Sighting`]): a run whose proposal reached `O1` or `O2`, or was
//! never made, is vacuous, which [`report`] counts and no oracle fails.
//!
//! A target opts in with [`run`]. The plan reaches the network builders through
//! a thread-local, like [`crate::gray_failure`]: [`attach`] starts the pair hold
//! that the receivers registered next join.

use crate::{PublicKeyOf, clog, fault_log, progress::Watch, simplex::Simplex};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::{
    simplex::elector::{Config as ElectorConfig, Elector, Mode as _},
    types::{Epoch, Round, TermLength, View, ViewDelta},
};
use commonware_cryptography::PublicKey;
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::deterministic;
use commonware_utils::{
    FuzzRng, TryCollect as _,
    ordered::{Quorum as _, Set},
};
use rand::RngExt as _;
use std::{any::Any, cell::RefCell, collections::BTreeSet, fmt, time::Duration};

/// Mixed into every byte of the rollback stream, so that it differs from the
/// base stream over the same bytes.
pub const ROLLBACK_TAG: u8 = 0xa4;

/// The participants of a rollback run.
pub const NODES: usize = 4;

/// The highest term offset: the target view is the first view of the
/// `term_offset`-th eligible term (see [`target`]).
pub const MAX_TERM_OFFSET: u8 = 4;

/// The delays, in milliseconds, between `L`'s vote for its proposal and the
/// supersede step. Small steps reach the stages of `P` before its verify,
/// between its verify and its vote, and after its vote; every delay stays below
/// the leader timeout of the drivers.
pub const STAGE_DELAYS_MS: [u64; 8] = [0, 5, 10, 20, 50, 100, 200, 500];

/// Unit of the time `L` stays down or apart after the supersede phase.
pub const DOWN_STEP: Duration = Duration::from_millis(250);

/// The time `L` stays down or apart after the supersede phase is at most this
/// many [`DOWN_STEP`]s.
pub const MAX_DOWN_STEPS: u8 = 7;

/// The bytes of a rollback target's input.
///
/// Its `Arbitrary` implementation takes the remaining bytes, at most
/// [`crate::MAX_RAW_BYTES`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackInput {
    bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for RollbackInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            bytes: u.bytes(u.len().min(crate::MAX_RAW_BYTES))?.to_vec(),
        })
    }

    fn arbitrary_take_rest(mut u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::arbitrary(&mut u)
    }
}

impl RollbackInput {
    /// The input of `bytes`.
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// The input's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The base stream: the input's bytes as they are.
    pub fn base(&self) -> FuzzRng {
        FuzzRng::new(self.bytes.clone())
    }

    /// The rollback stream: each byte of the input XOR [`ROLLBACK_TAG`].
    pub fn rollback(&self) -> FuzzRng {
        FuzzRng::new(self.bytes.iter().map(|byte| byte ^ ROLLBACK_TAG).collect())
    }
}

/// One rollback of a run of [`NODES`] participants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackPlan {
    /// Which eligible term holds the target view, 1 to [`MAX_TERM_OFFSET`]
    /// (see [`target`]).
    pub term_offset: u8,
    /// Which of the three participants other than `L`, in index order, is
    /// `P`: 0 to 2.
    pub peer: u8,
    /// Remove links instead of holding messages. A held message is delivered
    /// at its release; a message sent over a removed link is lost.
    pub cut: bool,
    /// Keep `P` and the others apart while `L`'s proposal reaches `P`.
    pub isolate_peer: bool,
    /// Crash `L` and restart it on its storage; otherwise keep `L` running and
    /// apart from every peer.
    pub crash: bool,
    /// From `L`'s vote for its proposal to the supersede step: one of
    /// [`STAGE_DELAYS_MS`].
    pub stage_delay: Duration,
    /// How long `L` stays down or apart after the supersede phase: 0 to
    /// [`MAX_DOWN_STEPS`] times [`DOWN_STEP`].
    pub down: Duration,
}

impl RollbackPlan {
    /// Decodes a plan from `stream`. Every field is in its documented range.
    /// The fault mode ([`RollbackPlan::cut`]) and the stage delay are decoded in
    /// reverse, so the empty input gives a hold, `P` connected, a crash and the
    /// longest stage delay: its rollback stages.
    pub fn draw(stream: &mut FuzzRng) -> Self {
        let term_offset = stream.random_range(1..=MAX_TERM_OFFSET);
        let peer = stream.random_range(0..3u8);
        let cut = stream.random_range(0..2u8) == 0;
        let isolate_peer = stream.random_range(0..2u8) == 1;
        let crash = stream.random_range(0..2u8) == 1;
        let stage_delay = Duration::from_millis(
            STAGE_DELAYS_MS
                [STAGE_DELAYS_MS.len() - 1 - stream.random_range(0..STAGE_DELAYS_MS.len())],
        );
        let down = DOWN_STEP * u32::from(stream.random_range(0..=MAX_DOWN_STEPS));
        Self {
            term_offset,
            peer,
            cut,
            isolate_peer,
            crash,
            stage_delay,
            down,
        }
    }
}

impl fmt::Display for RollbackPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{term_offset={} peer={} fault={} isolate_peer={} leader={} stage_delay_ms={} down_ms={}}}",
            self.term_offset,
            self.peer,
            if self.cut { "cut" } else { "hold" },
            self.isolate_peer,
            if self.crash { "crash" } else { "apart" },
            self.stage_delay.as_millis(),
            self.down.as_millis(),
        )
    }
}

/// The roles of a rollback, as participant indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles {
    /// `L`: the leader of the target view.
    pub leader: usize,
    /// `P`: the one peer that receives `L`'s proposal.
    pub peer: usize,
    /// `O1` and `O2`, in index order.
    pub others: [usize; 2],
}

impl Roles {
    /// The roles for the leader `leader` and the plan's choice of peer.
    ///
    /// # Panics
    ///
    /// Panics unless `leader` is below [`NODES`].
    pub fn new(leader: usize, peer: u8) -> Self {
        assert!(leader < NODES, "the leader is a participant");
        let candidates: Vec<usize> = (0..NODES).filter(|node| *node != leader).collect();
        let peer = candidates[usize::from(peer) % candidates.len()];
        let others: Vec<usize> = candidates
            .into_iter()
            .filter(|node| *node != peer)
            .collect();
        Self {
            leader,
            peer,
            others: [others[0], others[1]],
        }
    }
}

/// The leader of each view of a run whose engines use `P`'s elector with
/// `term_length` and `optimistic_views`, in epoch `epoch`, as an index of
/// `participants`. The elector is built here, as the engines build theirs; this
/// holds for an elector whose schedule does not depend on certificates, which
/// every fuzzed elector is.
pub fn leaders<P: Simplex>(
    participants: &[PublicKeyOf<P>],
    term_length: TermLength,
    optimistic_views: ViewDelta,
    epoch: Epoch,
) -> impl Fn(View) -> usize + Send + 'static + use<P> {
    let set: Set<PublicKeyOf<P>> = participants
        .iter()
        .cloned()
        .try_collect()
        .expect("public keys are unique");
    let elector = P::elector(term_length, optimistic_views).build(&set);
    let participants = participants.to_vec();
    move |view| {
        let input =
            <<P::Elector as ElectorConfig<P::Scheme>>::Elector as Elector<P::Scheme>>::Mode::input(
                None,
            );
        let leader = elector.elect(Round::new(epoch, view), input);
        let key = set.key(leader).expect("the leader is a participant");
        participants
            .iter()
            .position(|participant| participant == key)
            .expect("the leader is a participant")
    }
}

/// The target view of `plan`: the first view of the `plan.term_offset`-th term
/// whose first view is at least `3 + lookahead`, so that a certificate for
/// `v - 2 - lookahead` exists to start the stage on.
pub fn target_view(
    plan: &RollbackPlan,
    term_length: TermLength,
    optimistic_views: ViewDelta,
) -> View {
    let earliest = View::new(3 + optimistic_views.get());
    let mut start = earliest.term_start(term_length);
    if start < earliest {
        start = View::new(start.get() + term_length.get());
    }
    View::new(start.get() + u64::from(plan.term_offset.max(1) - 1) * term_length.get())
}

/// The target view of `plan` ([`target_view`]) and its roles. `leader` gives
/// the leader of a view.
pub fn target(
    plan: &RollbackPlan,
    term_length: TermLength,
    optimistic_views: ViewDelta,
    leader: impl Fn(View) -> usize,
) -> (View, Roles) {
    let view = target_view(plan, term_length, optimistic_views);
    (view, Roles::new(leader(view), plan.peer))
}

/// The view whose first certificate starts the stage of a rollback of `view`:
/// `view - 2 - lookahead`. A node that has seen it cannot yet hold the
/// certificate of `view - 1 - lookahead` that lets `L` propose `view`.
///
/// # Panics
///
/// Panics if `view` is below `3 + lookahead`, which no [`target_view`] is.
pub fn trigger(view: View, optimistic_views: ViewDelta) -> View {
    let trigger = view
        .get()
        .checked_sub(2 + optimistic_views.get())
        .filter(|trigger| *trigger >= 1)
        .expect("the target view is at least 3 + lookahead");
    View::new(trigger)
}

/// Whether a node that reported notarizations or finalizations for the views
/// of `certified` and nullifications for the views of `nullified` has reached
/// `trigger`: it holds a certificate for `trigger` or a later view, or a
/// nullification that covers `trigger`. A nullification covers the rest of its
/// view's term, so a nullified earlier view of `trigger`'s term takes every
/// node past `trigger`, which then never gets a certificate.
pub fn reached(
    trigger: View,
    term_length: TermLength,
    certified: impl IntoIterator<Item = View>,
    nullified: impl IntoIterator<Item = View>,
) -> bool {
    certified.into_iter().any(|view| view >= trigger)
        || nullified
            .into_iter()
            .any(|view| view >= trigger || view.covers(trigger, term_length))
}

/// One change the controller made, at a simulated time since the start of the
/// runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// `L`'s messages to the others are held or cut.
    Stage { at: Duration },
    /// `P` meets the others again; `L` is apart from every peer, or crashed.
    Supersede { at: Duration },
    /// Every pair is open again.
    Rejoin { at: Duration },
}

/// What one node of each role saw of `L`'s proposal for the target view, up to
/// the rejoin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sighting {
    /// `L` voted for a proposal of the target view.
    pub proposed: bool,
    /// `P` received `L`'s vote for it.
    pub peer_saw: bool,
    /// `O1` or `O2` received `L`'s vote for it.
    pub others_saw: bool,
    /// Some node reported a notarization of the target view.
    pub notarized: bool,
    /// `O1` or `O2` reported a nullification of the target view.
    pub nullified: bool,
}

impl Sighting {
    /// `L`'s proposal reached only `P`.
    pub const fn staged(&self) -> bool {
        self.proposed && self.peer_saw && !self.others_saw && !self.notarized
    }

    /// The others moved past the target view without `L`'s proposal.
    pub const fn superseded(&self) -> bool {
        self.staged() && self.nullified
    }
}

/// What the last run on this thread did (see [`report`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The run's plan.
    pub plan: Option<RollbackPlan>,
    /// The target view and the roles.
    pub target: Option<(View, Roles)>,
    /// The controller's changes, in order.
    pub events: Vec<Event>,
    /// What the nodes saw, recorded before the rejoin.
    pub sighting: Option<Sighting>,
    /// The messages the pair hold queued in the run, read at the rejoin.
    pub held: usize,
    /// The phases the run passed, each with its name, its watched nodes and
    /// when it passed.
    pub phases: Vec<(&'static str, Vec<Watch>, Duration)>,
}

impl Report {
    /// The rollback was staged and superseded.
    pub fn superseded(&self) -> bool {
        self.sighting.is_some_and(|sighting| sighting.superseded())
    }

    /// The rollback did not stage ([`Sighting::staged`]): `L` did not propose,
    /// `P` did not receive `L`'s vote for its proposal, or `O1`, `O2` or a
    /// notarization saw that proposal.
    pub fn vacuous(&self) -> bool {
        self.sighting.is_some_and(|sighting| !sighting.staged())
    }
}

thread_local! {
    static ARMED: RefCell<Option<RollbackPlan>> = const { RefCell::new(None) };
    /// The pair hold of the run, a `clog::PairHold<P>`.
    static HOLD: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
    static REPORT: RefCell<Report> = RefCell::new(Report::default());
}

/// Arms a plan for the life of the guard.
struct Armed;

impl Armed {
    fn new(plan: RollbackPlan) -> Self {
        ARMED.set(Some(plan));
        HOLD.set(None);
        REPORT.set(Report {
            plan: Some(plan),
            ..Report::default()
        });
        Self
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(None);
        HOLD.set(None);
        clog::detach_pairs();
    }
}

/// Runs `f` with `plan` armed on this thread. The plan is disarmed when `f`
/// returns or unwinds; [`report`] is cleared at the start and kept after.
pub fn run<R>(plan: RollbackPlan, f: impl FnOnce() -> R) -> R {
    let _armed = Armed::new(plan);
    f()
}

/// The plan armed on this thread, if any.
pub fn armed() -> Option<RollbackPlan> {
    ARMED.with_borrow(|armed| *armed)
}

/// The armed plan as a failure message shows it, if any.
pub fn describe() -> Option<String> {
    armed().map(|plan| {
        REPORT.with_borrow(|report| match report.target {
            Some((view, roles)) => format!(
                "{plan} view={view} leader={} peer={} others={:?}",
                roles.leader, roles.peer, roles.others
            ),
            None => plan.to_string(),
        })
    })
}

/// What the last run on this thread did.
pub fn report() -> Report {
    REPORT.with_borrow(Clone::clone)
}

/// Records in [`report`] that the phase `name`, watching `watched`, passed at
/// `at` (a simulated time since the start of the runtime). Does nothing without
/// an armed plan.
pub fn record_phase(name: &'static str, watched: &[Watch], at: Duration) {
    if armed().is_some() {
        REPORT.with_borrow_mut(|report| report.phases.push((name, watched.to_vec(), at)));
    }
}

/// Records in [`report`] what the nodes saw before the rejoin. Does nothing
/// without an armed plan.
pub fn record_sighting(sighting: Sighting) {
    if armed().is_some() {
        REPORT.with_borrow_mut(|report| report.sighting = Some(sighting));
    }
}

/// Prepares the network of a run with an armed plan that holds messages: starts
/// the pair hold ([`clog::attach_pairs`]) that the receivers the builder
/// registers next join. Call it once per network, before registration. With no
/// armed plan, or one that cuts links ([`RollbackPlan::cut`]), it does nothing.
pub fn attach<P: PublicKey>() {
    if armed().is_some_and(|plan| !plan.cut) {
        HOLD.set(Some(Box::new(clog::attach_pairs::<P>())));
    }
}

/// Applies the armed plan's network steps to a run (see the module docs).
pub struct Controller<P: PublicKey> {
    roles: Roles,
    oracle: Oracle<P, deterministic::Context>,
    participants: Vec<P>,
    link: Link,
    /// The pair hold of a plan that holds messages.
    hold: Option<clog::PairHold<P>>,
    /// The directed pairs, a sender and a receiver, held or cut now.
    closed: BTreeSet<(usize, usize)>,
}

impl<P: PublicKey> Controller<P> {
    /// The controller of the armed plan for the target `view` and its `roles`,
    /// on the network of `oracle`, whose participants are `participants` in
    /// index order and whose links are `link`. Records the target in
    /// [`report`].
    ///
    /// # Panics
    ///
    /// Panics without an armed plan, unless there are [`NODES`] participants,
    /// or if the plan holds messages and the network builder did not [`attach`]
    /// the pair hold.
    pub fn new(
        view: View,
        roles: Roles,
        oracle: &Oracle<P, deterministic::Context>,
        participants: &[P],
        link: &Link,
    ) -> Self {
        let plan = armed().expect("a rollback plan is armed");
        assert_eq!(participants.len(), NODES, "a rollback has four nodes");
        let hold = (!plan.cut).then(|| {
            HOLD.with_borrow(|hold| {
                hold.as_ref()
                    .and_then(|hold| hold.downcast_ref::<clog::PairHold<P>>())
                    .cloned()
                    .expect("the network builder attached the pair hold")
            })
        });
        REPORT.with_borrow_mut(|report| report.target = Some((view, roles)));
        Self {
            roles,
            oracle: oracle.clone(),
            participants: participants.to_vec(),
            link: link.clone(),
            hold,
            closed: BTreeSet::new(),
        }
    }

    /// The roles.
    pub const fn roles(&self) -> &Roles {
        &self.roles
    }

    /// Holds or cuts `L`'s pairs to `O1` and `O2`, and with `isolate_peer` the
    /// pairs between `P` and the others, both ways.
    pub async fn stage(&mut self, context: &deterministic::Context, isolate_peer: bool) {
        let Roles {
            leader,
            peer,
            others,
        } = self.roles;
        let mut pairs: BTreeSet<(usize, usize)> =
            others.iter().map(|other| (leader, *other)).collect();
        if isolate_peer {
            for other in others {
                pairs.insert((peer, other));
                pairs.insert((other, peer));
            }
        }
        self.close_only(pairs).await;
        self.record(Event::Stage {
            at: fault_log::now(context),
        });
    }

    /// Opens the pairs between `P` and the others, keeps `L`'s pairs to `O1`
    /// and `O2` closed, and with `isolate_leader` closes every pair of `L`,
    /// both ways.
    pub async fn supersede(&mut self, context: &deterministic::Context, isolate_leader: bool) {
        let Roles { leader, others, .. } = self.roles;
        let mut pairs: BTreeSet<(usize, usize)> =
            others.iter().map(|other| (leader, *other)).collect();
        if isolate_leader {
            for node in (0..NODES).filter(|node| *node != leader) {
                pairs.insert((leader, node));
                pairs.insert((node, leader));
            }
        }
        self.close_only(pairs).await;
        self.record(Event::Supersede {
            at: fault_log::now(context),
        });
    }

    /// Opens every pair: held messages are delivered in arrival order, and cut
    /// links come back. Records the messages the hold queued in [`report`].
    pub async fn rejoin(&mut self, context: &deterministic::Context) {
        self.close_only(BTreeSet::new()).await;
        let held = clog::held_this_run();
        REPORT.with_borrow_mut(|report| report.held = held);
        self.record(Event::Rejoin {
            at: fault_log::now(context),
        });
    }

    /// Closes exactly the pairs of `pairs` and opens every other one.
    async fn close_only(&mut self, pairs: BTreeSet<(usize, usize)>) {
        if let Some(hold) = &self.hold {
            hold.hold_only(pairs.iter().map(|&(sender, receiver)| {
                (
                    self.participants[sender].clone(),
                    self.participants[receiver].clone(),
                )
            }));
        } else {
            for &(sender, receiver) in pairs.difference(&self.closed) {
                self.oracle
                    .remove_link(
                        self.participants[sender].clone(),
                        self.participants[receiver].clone(),
                    )
                    .await
                    .unwrap_or_else(|error| {
                        panic!("rollback harness: remove_link {sender}->{receiver}: {error}")
                    });
            }
            for &(sender, receiver) in self.closed.difference(&pairs) {
                self.oracle
                    .add_link(
                        self.participants[sender].clone(),
                        self.participants[receiver].clone(),
                        self.link.clone(),
                    )
                    .await
                    .unwrap_or_else(|error| {
                        panic!("rollback harness: add_link {sender}->{receiver}: {error}")
                    });
            }
        }
        self.closed = pairs;
    }

    fn record(&self, event: Event) {
        REPORT.with_borrow_mut(|report| report.events.push(event));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, N4F0C4, default_link, setup_network, simplex::SimplexCertificateMock,
        utils::Partition,
    };
    use commonware_cryptography::ed25519;
    use commonware_p2p::{Receiver as _, Recipients, Sender as _};
    use commonware_runtime::{Clock as _, Runner as _, Spawner as _, Supervisor as _};
    use commonware_utils::sync::Mutex;
    use std::{collections::BTreeMap, num::NonZeroU32, sync::Arc};

    fn plan(term_offset: u8, peer: u8) -> RollbackPlan {
        RollbackPlan {
            term_offset,
            peer,
            cut: false,
            isolate_peer: false,
            crash: true,
            stage_delay: Duration::ZERO,
            down: Duration::ZERO,
        }
    }

    fn terms(length: u32) -> TermLength {
        TermLength::new(NonZeroU32::new(length).unwrap())
    }

    #[test]
    fn the_empty_input_holds_and_crashes() {
        let plan = RollbackPlan::draw(&mut RollbackInput::new(Vec::new()).rollback());
        assert_eq!(
            plan,
            RollbackPlan {
                term_offset: MAX_TERM_OFFSET,
                peer: 1,
                cut: false,
                isolate_peer: false,
                crash: true,
                stage_delay: Duration::from_millis(STAGE_DELAYS_MS[STAGE_DELAYS_MS.len() - 1]),
                down: DOWN_STEP * 4,
            }
        );
    }

    #[test]
    fn decoded_plans_stay_in_range() {
        for seed in 0u16..512 {
            let plan =
                RollbackPlan::draw(&mut RollbackInput::new(seed.to_le_bytes().to_vec()).rollback());
            assert!((1..=MAX_TERM_OFFSET).contains(&plan.term_offset));
            assert!(plan.peer < 3);
            assert!(STAGE_DELAYS_MS.contains(&(plan.stage_delay.as_millis() as u64)));
            assert!(plan.down <= DOWN_STEP * u32::from(MAX_DOWN_STEPS));
        }
    }

    #[test]
    fn roles_cover_the_four_nodes_once() {
        for leader in 0..NODES {
            for peer in 0..3 {
                let roles = Roles::new(leader, peer);
                let mut nodes = vec![roles.leader, roles.peer, roles.others[0], roles.others[1]];
                nodes.sort_unstable();
                assert_eq!(nodes, vec![0, 1, 2, 3]);
                assert!(roles.others[0] < roles.others[1]);
            }
        }
    }

    #[test]
    fn the_target_starts_a_term_after_the_trigger() {
        let round_robin = |view: View| (view.term_index(terms(3)) % 4) as usize;
        for lookahead in 0..3 {
            let lookahead = ViewDelta::new(lookahead);
            for offset in 1..=MAX_TERM_OFFSET {
                let (view, roles) = target(&plan(offset, 0), terms(3), lookahead, round_robin);
                assert!(view.is_term_start(terms(3)));
                assert!(view.get() >= 3 + lookahead.get());
                assert!(trigger(view, lookahead).get() >= 1);
                assert_eq!(view, target_view(&plan(offset, 0), terms(3), lookahead));
                assert_eq!(roles.leader, round_robin(view));
            }
        }
    }

    #[test]
    fn a_nullification_covering_the_trigger_reaches_it() {
        let views = |views: &[u64]| {
            views
                .iter()
                .map(|view| View::new(*view))
                .collect::<Vec<_>>()
        };
        // Terms of four views: 5..=8 holds the trigger 7, and 9 starts the next.
        let trigger = View::new(7);
        let reached = |certified: &[u64], nullified: &[u64]| {
            reached(trigger, terms(4), views(certified), views(nullified))
        };
        assert!(!reached(&[], &[]));
        assert!(!reached(&[1, 6], &[2]));
        assert!(reached(&[7], &[]));
        assert!(reached(&[8], &[]));
        assert!(reached(&[], &[7]));
        assert!(reached(&[], &[9]));
        // An earlier view of the trigger's term skips the trigger.
        assert!(reached(&[], &[5]));
        assert!(reached(&[], &[6]));
        // A nullification covers only its own term.
        assert!(!reached(&[], &[4]));
        assert!(!reached(&[], &[3]));
        // In terms of one view, a nullification covers only its own view.
        assert!(!super::reached(
            trigger,
            TermLength::ONE,
            [],
            [View::new(6)]
        ));
        assert!(super::reached(trigger, TermLength::ONE, [], [View::new(7)]));
    }

    #[test]
    fn later_offsets_give_later_terms() {
        let leader = |view: View| (view.get() % 4) as usize;
        let views: Vec<u64> = (1..=MAX_TERM_OFFSET)
            .map(|offset| {
                target(&plan(offset, 0), TermLength::ONE, ViewDelta::zero(), leader)
                    .0
                    .get()
            })
            .collect();
        assert_eq!(views, vec![3, 4, 5, 6]);
    }

    #[test]
    fn sightings_judge_the_stage() {
        let staged = Sighting {
            proposed: true,
            peer_saw: true,
            others_saw: false,
            notarized: false,
            nullified: true,
        };
        assert!(staged.staged() && staged.superseded());
        assert!(
            !Sighting {
                others_saw: true,
                ..staged
            }
            .staged()
        );
        assert!(
            !Sighting {
                notarized: true,
                ..staged
            }
            .staged()
        );
        assert!(
            !Sighting {
                proposed: false,
                ..staged
            }
            .staged()
        );
        assert!(
            !Sighting {
                nullified: false,
                ..staged
            }
            .superseded()
        );
    }

    /// The plans of 512 two-byte inputs.
    fn drawn() -> Vec<RollbackPlan> {
        (0u16..512)
            .map(|seed| {
                RollbackPlan::draw(&mut RollbackInput::new(seed.to_le_bytes().to_vec()).rollback())
            })
            .collect()
    }

    #[test]
    fn draws_reach_every_value_of_every_dimension() {
        let plans = drawn();
        let count =
            |f: &dyn Fn(&RollbackPlan) -> u128| plans.iter().map(f).collect::<BTreeSet<_>>().len();
        assert_eq!(
            count(&|plan| plan.term_offset.into()),
            usize::from(MAX_TERM_OFFSET)
        );
        assert_eq!(count(&|plan| plan.peer.into()), 3);
        assert_eq!(count(&|plan| plan.cut.into()), 2);
        assert_eq!(count(&|plan| plan.isolate_peer.into()), 2);
        assert_eq!(count(&|plan| plan.crash.into()), 2);
        assert_eq!(
            count(&|plan| plan.stage_delay.as_millis()),
            STAGE_DELAYS_MS.len()
        );
        assert_eq!(
            count(&|plan| plan.down.as_millis()),
            usize::from(MAX_DOWN_STEPS) + 1
        );
    }

    #[test]
    fn the_two_streams_differ() {
        let input = RollbackInput::new(vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let mut base = input.base();
        let mut rollback = input.rollback();
        let base: Vec<u64> = (0..4).map(|_| base.random_range(0..u64::MAX)).collect();
        let rollback: Vec<u64> = (0..4).map(|_| rollback.random_range(0..u64::MAX)).collect();
        assert_ne!(base, rollback);
    }

    #[test]
    fn an_input_takes_at_most_the_raw_byte_bound() {
        let bytes = vec![7u8; crate::MAX_RAW_BYTES + 100];
        let input = RollbackInput::arbitrary_take_rest(Unstructured::new(&bytes)).unwrap();
        assert_eq!(input.bytes().len(), crate::MAX_RAW_BYTES);
        let input = RollbackInput::arbitrary_take_rest(Unstructured::new(&[1, 2, 3])).unwrap();
        assert_eq!(input.bytes(), [1, 2, 3]);
    }

    /// A run that unwinds disarms its plan and ends its pair hold, so the next
    /// run on the thread starts clean; its report stays.
    #[test]
    fn an_unwinding_run_disarms_its_plan_and_pair_hold() {
        let plan = plan(1, 0);
        let result = std::panic::catch_unwind(|| {
            run(plan, || {
                attach::<ed25519::PublicKey>();
                assert_eq!(armed(), Some(plan));
                assert!(describe().is_some());
                assert!(HOLD.with_borrow(Option::is_some));
                assert!(clog::pair_hold_attached());
                panic!("the run unwinds");
            })
        });
        assert!(result.is_err());
        assert_eq!(armed(), None);
        assert_eq!(describe(), None);
        assert!(HOLD.with_borrow(Option::is_none));
        assert!(!clog::pair_hold_attached());
        assert_eq!(report().plan, Some(plan));
    }

    /// A plan that cuts links holds no message: it attaches no pair hold, and
    /// its count of held messages is zero.
    #[test]
    fn a_cut_plan_attaches_no_pair_hold() {
        let plan = RollbackPlan {
            cut: true,
            ..plan(1, 0)
        };
        run(plan, || {
            attach::<ed25519::PublicKey>();
            assert!(HOLD.with_borrow(Option::is_none));
            assert!(!clog::pair_hold_attached());
            assert_eq!(clog::held_this_run(), 0);
        });
    }

    #[test]
    fn describe_names_the_plan_then_the_target() {
        assert_eq!(describe(), None);
        let plan = plan(2, 1);
        run(plan, || {
            assert_eq!(describe(), Some(plan.to_string()));
            REPORT.with_borrow_mut(|report| {
                report.target = Some((View::new(4), Roles::new(0, plan.peer)));
            });
            assert_eq!(
                describe(),
                Some(format!("{plan} view=4 leader=0 peer=2 others=[1, 3]"))
            );
        });
        assert_eq!(describe(), None);
    }

    /// A report judges its run by its sighting; a run that recorded none is
    /// neither superseded nor vacuous.
    #[test]
    fn reports_judge_the_run_by_its_sighting() {
        let staged = Sighting {
            proposed: true,
            peer_saw: true,
            others_saw: false,
            notarized: false,
            nullified: true,
        };
        let report = |sighting: Option<Sighting>| Report {
            sighting,
            ..Report::default()
        };
        assert!(report(Some(staged)).superseded());
        assert!(!report(Some(staged)).vacuous());
        let unseen = Sighting {
            peer_saw: false,
            ..staged
        };
        assert!(!unseen.staged());
        assert!(report(Some(unseen)).vacuous());
        assert!(!report(Some(unseen)).superseded());
        let standing = Sighting {
            nullified: false,
            ..staged
        };
        assert!(!report(Some(standing)).superseded());
        assert!(!report(Some(standing)).vacuous());
        assert!(!report(None).superseded());
        assert!(!report(None).vacuous());
    }

    /// The messages each node received, as (origin, byte, time in ms).
    type Arrivals = BTreeMap<usize, Vec<(usize, u8, u64)>>;

    /// The arrivals at each node, as (origin, byte, time in ms), in a network
    /// of four with `plan` armed, `L` node 0 and `P` node 1, and the report.
    /// The controller stages with `P` kept apart at 0, supersedes with `L` kept
    /// apart at 1 s and rejoins at 2 s. In round `r`, at 100 ms after each step,
    /// `L` sends byte `r` to every peer and `P` sends byte `10 + r` to `O1` and
    /// `O2`.
    fn controller_world(plan: RollbackPlan) -> (Arrivals, Report) {
        let arrivals = run(plan, || {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                input.configuration = N4F0C4;
                input.partition = Partition::Connected;
                input.degraded_network = false;
                let (oracle, participants, _, mut registrations) =
                    setup_network::<SimplexCertificateMock>(&mut context, &input).await;
                let roles = Roles::new(0, 0);
                assert_eq!((roles.peer, roles.others), (1, [2, 3]));
                let mut controller =
                    Controller::new(View::new(5), roles, &oracle, &participants, &default_link());
                let index: BTreeMap<_, _> = participants
                    .iter()
                    .enumerate()
                    .map(|(index, key)| (key.clone(), index))
                    .collect();
                let arrivals = Arc::new(Mutex::new(Arrivals::new()));
                let origin = context.current();
                let mut senders = Vec::new();
                for (node, key) in participants.iter().enumerate() {
                    let ((sender, mut inbox), _, _) = registrations.remove(key).unwrap();
                    senders.push(sender);
                    let (arrivals, index) = (arrivals.clone(), index.clone());
                    context.child("receiver").spawn(move |context| async move {
                        while let Ok((from, payload)) = inbox.recv().await {
                            let at = context.current().duration_since(origin).unwrap();
                            arrivals.lock().entry(node).or_default().push((
                                index[&from],
                                payload.as_ref()[0],
                                at.as_millis() as u64,
                            ));
                        }
                    });
                }
                for round in 0..3u8 {
                    match round {
                        0 => controller.stage(&context, true).await,
                        1 => controller.supersede(&context, true).await,
                        _ => controller.rejoin(&context).await,
                    }
                    context.sleep(Duration::from_millis(100)).await;
                    for peer in &participants[1..] {
                        senders[0].send(Recipients::One(peer.clone()), vec![round], false);
                    }
                    for other in roles.others {
                        senders[1].send(
                            Recipients::One(participants[other].clone()),
                            vec![10 + round],
                            false,
                        );
                    }
                    context.sleep(Duration::from_millis(900)).await;
                }
                arrivals.lock().clone()
            })
        });
        (arrivals, report())
    }

    /// The bytes node `to` received from node `from`, each with whether it
    /// arrived after `after_ms`.
    fn received(arrivals: &Arrivals, from: usize, to: usize, after_ms: u64) -> Vec<(u8, bool)> {
        arrivals[&to]
            .iter()
            .filter(|(origin, _, _)| *origin == from)
            .map(|(_, byte, at)| (*byte, *at >= after_ms))
            .collect()
    }

    /// A hold queues the closed pairs' messages and delivers them, in order, when
    /// the pair opens: `P`'s to the others at the supersede, `L`'s at the rejoin.
    #[test]
    fn the_controller_holds_each_step_pairs() {
        let (arrivals, report) = controller_world(plan(1, 0));
        // `P` gets `L`'s first message at once, its second at the rejoin.
        assert_eq!(
            received(&arrivals, 0, 1, 2_000),
            [(0, false), (1, true), (2, true)]
        );
        for other in [2, 3] {
            // `L`'s first two messages wait for the rejoin.
            assert_eq!(
                received(&arrivals, 0, other, 2_000),
                [(0, true), (1, true), (2, true)]
            );
            // `P`'s first message waits for the supersede, and only for it.
            assert_eq!(
                received(&arrivals, 1, other, 1_000),
                [(10, true), (11, true), (12, true)]
            );
            assert!(
                arrivals[&other]
                    .iter()
                    .all(|(origin, byte, at)| *origin != 1 || *byte != 10 || *at < 2_000)
            );
        }
        assert_eq!(report.held, 7);
        assert!(matches!(
            report.events.as_slice(),
            [
                Event::Stage { .. },
                Event::Supersede { .. },
                Event::Rejoin { .. }
            ]
        ));
    }

    /// A cut loses what the closed pairs send, and the rejoin restores every
    /// link.
    #[test]
    fn the_controller_cuts_each_step_pairs() {
        let plan = RollbackPlan {
            cut: true,
            ..plan(1, 0)
        };
        let (arrivals, report) = controller_world(plan);
        assert_eq!(received(&arrivals, 0, 1, 2_000), [(0, false), (2, true)]);
        for other in [2, 3] {
            assert_eq!(received(&arrivals, 0, other, 2_000), [(2, true)]);
            assert_eq!(
                received(&arrivals, 1, other, 1_000),
                [(11, true), (12, true)]
            );
        }
        assert_eq!(report.held, 0);
        assert_eq!(report.events.len(), 3);
    }
}
