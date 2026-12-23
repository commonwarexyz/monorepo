//! Leaving a view without its own exit, repairing the gap this leaves, and anchoring again.

use super::{
    carry::finite_protocol,
    durability::{drive_journaled, view_timer},
    fixtures::{
        Harness, TEST_RESOURCES, TestMachine, admit, attestation, closing_leader, da_run_headers,
        durable_effect, leader, leader_extending_vqc, lqc, observe, poll_seed, route_blocks,
        stage_eligible, start_profile, symbolic_nullification, view_messages, view_vote, vqc,
        vqc_variant,
    },
};
use crate::{
    Viewable as _,
    multimmit::{
        actors::verifier::verify,
        config::{Profile, Role, Tuning},
        epoch::{
            fixtures as epoch,
            tests::{empty_report, payment_committee},
        },
        machine::{
            capability::{Capabilities, Capability, ResolverCommand},
            durability::{Change, ChangeKind, DomainEvent, SignRequest, Snapshot},
            input::{Input, ObservationStatus, Rejection},
            reducer::machine::Machine,
            resolution::ViewRequirement,
            testing::{
                CapabilitiesExt as _, Drive as _, EffectExt, Until, VerifyJobExt as _, cohort,
            },
        },
        mocks::{Committee, FnDsa},
        types::{Artifact, DigestedLeader, SignedLeaderBlock, ViewMessage, Vqc},
    },
    types::{Participant, View, ViewDelta},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_utils::{NZUsize, test_rng};
use rand::RngExt as _;
use rstest::rstest;
use std::{collections::BTreeSet, iter::once, ops::Range};

type Events = Vec<DomainEvent<FnDsa, Digest>>;

/// Returns the view whose exit this node asks for, checking that it asks for at most one.
pub(super) fn open_exit_request(machine: &TestMachine) -> Option<View> {
    let views = machine
        .resolution
        .views
        .keys()
        .filter(|view| machine.resolution.requirement(*view) != Some(ViewRequirement::FloorProbe))
        .collect::<Vec<_>>();
    assert!(
        views.len() <= 1,
        "one request must cover the way out: {views:?}"
    );
    views.first().copied()
}

/// Fires the timer that `effects` armed for the current view and drives the timeout it causes,
/// which leaves its signatures outstanding. Appends the staged events to `journal`.
fn time_out(
    machine: &mut TestMachine,
    effects: &Capabilities<FnDsa, Digest>,
    journal: &mut Vec<DomainEvent<FnDsa, Digest>>,
) -> Capabilities<FnDsa, Digest> {
    let view = machine.view();
    let fired = machine
        .step(Input::TimerFired(view_timer(effects, view)))
        .unwrap();
    drive_journaled(machine, fired.into_capabilities(), journal)
}

/// Returns the consensus messages `effects` ask this node to sign, by view.
fn choices(effects: &[Capability<FnDsa, Digest>]) -> Vec<(View, bool)> {
    effects
        .iter()
        .filter_map(durable_effect)
        .filter_map(EffectExt::signing)
        .flatten()
        .filter_map(|request| match request {
            SignRequest::Vote(body) => Some((body.view(), true)),
            SignRequest::NoVote { round } => Some((round.view(), false)),
            _ => None,
        })
        .collect()
}

/// Replays `events` from `base` and checks what holds between any two of them: a node signs only in
/// its current view, makes no DA choice once that view is closing, and its duties fit their bound.
fn check_journal(profile: &Profile<Digest>, base: &Snapshot<FnDsa, Digest>, events: &Events) {
    let mut machine = Machine::<Sha256, FnDsa>::restore(profile.clone(), base.clone()).unwrap();
    for event in events {
        if let Change::OutboxQueued { effect, .. } = event.change() {
            for request in effect.sign_requests().into_iter().flatten() {
                match request {
                    SignRequest::DaVote(_) => {
                        assert!(!profile.codec().closing(machine.view()));
                    }
                    _ => assert!(
                        request
                            .consensus_view()
                            .is_none_or(|view| view == machine.view()),
                        "{request:?} was signed in view {}",
                        machine.view()
                    ),
                }
            }
        }
        machine.replay(event.clone()).unwrap();
        assert!(machine.discharges_fit(&[]));
    }
}

/// Returns a V-QC of `view` with three votes and two novotes, none by participant 0.
fn split_vqc(machine: &TestMachine, view: u64) -> Vqc<FnDsa, Digest> {
    let proposed = leader(machine, view);
    let messages = view_messages(machine, &proposed, &[1, 2, 3], &[4, 5]);
    vqc(machine, proposed, &messages)
}

/// How the committee left one view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exit {
    Nullification,
    Vqc,
    /// Through a V-QC, although a nullification formed as well. The node hears of the V-QC first.
    Both,
    /// The same, but the node hears of the nullification first.
    BothReversed,
}

/// When the exits of a view reach the node by themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    OnTime,
    /// Right after the exits of the next view.
    Late,
    Never,
}

/// One schedule: how the committee left each view from view 1 on, and when the node heard of it.
type Schedule = [(Exit, Arrival)];

/// The node of participant 0 behind a committee that leaves one view after another.
///
/// Peers serve the exits of the last views they retain, as many as the node, except while they are
/// silent. The node's timer fires whenever the committee has left its view.
struct Lagging<'a> {
    machine: TestMachine,
    schedule: &'a Schedule,
    /// The view the committee is in.
    head: u64,
    retention: u64,
    /// The committee's views in which no peer answers a request.
    silent: Range<u64>,
    /// The effects the node released, which hold its timers.
    effects: Capabilities<FnDsa, Digest>,
    journal: Events,
    /// The views whose nullification the node verified and could keep.
    nullified: BTreeSet<u64>,
}

impl Lagging<'_> {
    fn exit(&self, view: u64) -> (Exit, Arrival) {
        let index = view as usize - 1;
        let settled = (Exit::Nullification, Arrival::OnTime);
        self.schedule.get(index).copied().unwrap_or(settled)
    }

    fn certifies(&self, view: u64) -> bool {
        self.exit(view).0 != Exit::Nullification
    }

    fn nullifies(&self, view: u64) -> bool {
        self.exit(view).0 != Exit::Vqc
    }

    /// Returns the views a leader can build on, latest first.
    fn parents(&self) -> impl Iterator<Item = u64> + '_ {
        (1..self.head)
            .rev()
            .filter(|view| self.certifies(*view))
            .chain([0])
    }

    /// Hands the node one certificate of `view`.
    fn deliver(&mut self, view: u64, certified: bool) {
        let artifact = if certified {
            Artifact::Vqc(split_vqc(&self.machine, view))
        } else {
            Artifact::Nullification(symbolic_nullification(&self.machine, View::new(view), 0))
        };
        let horizon = self
            .machine
            .profile()
            .resources()
            .max_future_view_distance();
        let near = view <= self.machine.view().get() + horizon;
        let step = self
            .machine
            .step(cohort::<Sha256, _>(vec![artifact]))
            .unwrap();
        let job = step.find(|effect| match effect {
            Capability::Verify(job) => Some(job.clone()),
            _ => None,
        });
        self.drive(step.into_capabilities());
        if let Some(job) = job {
            let verified = self.machine.step(Input::Verified(job.all_valid())).unwrap();
            self.drive(verified.into_capabilities());
            if near && !certified {
                self.nullified.insert(view);
            }
        }
    }

    fn drive(&mut self, capabilities: Capabilities<FnDsa, Digest>) {
        let effects = drive_journaled(&mut self.machine, capabilities, &mut self.journal);
        self.effects.extend(effects);
        let exits = self.machine.durable.state.nullified_exits.iter();
        self.nullified.extend(exits.map(|view| view.get()));
    }

    /// Hands over everything that reaches the node by itself once the committee leaves `view`.
    fn hear(&mut self, view: u64) {
        let late = (view > 1 && self.exit(view - 1).1 == Arrival::Late).then(|| view - 1);
        let on_time = (self.exit(view).1 == Arrival::OnTime).then_some(view);
        for view in on_time.into_iter().chain(late) {
            let reversed = self.exit(view).0 == Exit::BothReversed;
            for certified in [!reversed, reversed] {
                if certified && self.certifies(view) || !certified && self.nullifies(view) {
                    self.deliver(view, certified);
                }
            }
        }
    }

    /// Answers one request a peer can still answer, and returns whether there was one.
    fn answer(&mut self) -> bool {
        if self.silent.contains(&self.head) {
            return false;
        }
        let open = self
            .machine
            .resolution
            .views
            .keys()
            .filter_map(|view| Some((view, self.machine.resolution.requirement(view)?)))
            .collect::<Vec<_>>();
        for (view, requirement) in open {
            let view = view.get();
            let retained = view < self.head && view + self.retention + 1 > self.head;
            let certified = requirement == ViewRequirement::Exit && self.certifies(view);
            let served = retained && (certified || self.nullifies(view));
            if served && requirement != ViewRequirement::FloorProbe {
                self.deliver(view, certified);
                assert_ne!(
                    self.machine.resolution.requirement(View::new(view)),
                    Some(requirement),
                    "an answer must end its request"
                );
                return true;
            }
        }
        false
    }

    /// Fires the node's timer if the committee left its view and the node can still act there.
    fn time_out(&mut self) -> bool {
        let view = self.machine.view();
        if view.get() >= self.head || !self.machine.views.undecided(view) {
            return false;
        }
        let effects = std::mem::take(&mut self.effects);
        let released = time_out(&mut self.machine, &effects, &mut self.journal);
        self.effects = effects;
        self.effects.extend(released);
        self.drive(Capabilities::new());
        true
    }

    /// Restarts the node from its durable state. It keeps nothing else, so it forgets an unfinished
    /// repair.
    fn restart(&mut self) {
        let current = self.machine.view();
        let state = &self.machine.durable.state;
        let views = &self.machine.views;
        if !views.gap_is_nullified(state.proposal_anchor_view()) {
            self.nullified.retain(|view| {
                let view = View::new(*view);
                !views.nullified().contains(view, current)
                    || state.nullified.contains(view, current)
            });
        }
        let profile = self.machine.profile().clone();
        let checkpoint = self.machine.live_snapshot_for_test();
        self.machine = Machine::restore(profile, checkpoint).unwrap();
        let recovery = self.machine.step(Input::RecoveryComplete).unwrap();
        self.drive(recovery.into_capabilities());
    }

    /// Checks what the node may skip against what it verified and what the committee did.
    fn check(&self) {
        let current = self.machine.view().get();
        let skipped = |parent, all: &dyn Fn(u64) -> bool| (parent + 1..current).all(all);
        for parent in 0..current {
            if self.machine.views.gap_is_nullified(View::new(parent)) {
                assert!(skipped(parent, &|view| self.nullifies(view)));
            }
        }

        // The node keeps the proof above the V-QC it builds on. Another leader can build on the
        // last V-QC, which this node may never have heard of, and a second skip can drop that
        // proof. If the view of the last V-QC was nullified as well, a leader can build on the one
        // before, and a node without a gap keeps that proof too.
        let anchor = self.machine.durable.state.proposal_anchor_view().get();
        let skips = self
            .journal
            .iter()
            .filter(|event| matches!(event.change(), Change::ViewSkipped { .. }))
            .count();
        let depth = 2usize.saturating_sub(skips);
        for parent in once(anchor)
            .chain(self.parents().take(depth))
            .filter(|parent| *parent < current)
        {
            if skipped(parent, &|view| self.nullified.contains(&view)) {
                assert!(
                    self.machine.views.gap_is_nullified(View::new(parent)),
                    "the node forgot that it may skip from {parent} to {current}: {:?} {:?} {:?}",
                    self.schedule,
                    self.machine.views.nullified(),
                    self.nullified,
                );
            }
        }
        self.machine.assert_artifact_indices();
    }
}

/// Runs `schedule`, with the answers of peers racing the node's timer and the node restarting after
/// every view if asked.
fn run(
    profile: &Profile<Digest>,
    schedule: &Schedule,
    silent: Range<u64>,
    prompt: bool,
    restarts: bool,
) {
    let retention = profile.view_retention().get();
    let (machine, started) = start_profile(profile.clone());
    let base = machine.live_snapshot_for_test();
    let mut node = Lagging {
        machine,
        schedule,
        head: 1,
        retention,
        silent,
        effects: started.into_capabilities(),
        journal: Vec::new(),
        nullified: BTreeSet::new(),
    };

    // After the schedule every view is nullified and heard of, until its evidence has retired.
    for view in 1..=schedule.len() as u64 + retention + 2 {
        node.head = view + 1;
        node.hear(view);
        loop {
            let moved = (prompt && node.answer()) || node.time_out() || node.answer();
            if !moved {
                break;
            }
        }
        node.check();
        if restarts {
            node.restart();
            while node.answer() {}
            node.check();
        }
    }
    assert_eq!(node.machine.view().get(), node.head);
    assert!(node.machine.views.recorded_views().len() as u64 <= retention + 1);
    if !restarts {
        check_journal(profile, &base, &node.journal);
    }
}

const EXITS: [Exit; 4] = [
    Exit::Nullification,
    Exit::Vqc,
    Exit::Both,
    Exit::BothReversed,
];
const ARRIVALS: [Arrival; 3] = [Arrival::OnTime, Arrival::Late, Arrival::Never];

fn lagging_profile(retention: u64) -> Profile<Digest> {
    Harness::validator(0)
        .participants(6)
        .resources(TEST_RESOURCES.with_max_cached_artifacts(NZUsize!(64)))
        .retention(ViewDelta::new(retention))
        .profile()
}

/// Whatever the node misses, it never loses a proof it held: it may skip from its anchor whenever
/// it verified the nullification of every view between.
#[rstest]
fn a_node_never_loses_what_it_proved(
    #[values(1, 2)] retention: u64,
    #[values(false, true)] prompt: bool,
    #[values(false, true)] restarts: bool,
    #[values(Exit::Nullification, Exit::Vqc, Exit::Both, Exit::BothReversed)] first: Exit,
) {
    let views = if retention == 1 && !restarts { 4 } else { 3 };
    let profile = lagging_profile(retention);
    let choices = EXITS.len() * ARRIVALS.len();
    for case in 0..choices.pow(views) {
        let schedule = (0..views)
            .map(|view| case / choices.pow(view) % choices)
            .map(|choice| (EXITS[choice / 3], ARRIVALS[choice % 3]))
            .collect::<Vec<_>>();
        if schedule[0].0 == first {
            run(&profile, &schedule, 0..0, prompt, restarts);
        }
    }
}

/// Longer schedules have several gaps, and skips while a peer can still answer for an earlier gap.
#[test]
fn a_node_never_loses_what_it_proved_over_many_gaps() {
    let mut rng = test_rng();
    for case in 0..500u64 {
        let schedule = (0..14)
            .map(|_| {
                // Mostly nullified runs, since a V-QC ends every gap.
                let exit = match rng.random_range(0..8) {
                    0 => Exit::Vqc,
                    1 => Exit::Both,
                    _ => Exit::Nullification,
                };
                (exit, ARRIVALS[rng.random_range(0..3)])
            })
            .collect::<Vec<_>>();
        let from = rng.random_range(1..10);
        let silent = from..from + rng.random_range(0..6);
        let profile = lagging_profile(1 + case % 6);
        run(
            &profile,
            &schedule,
            silent,
            case / 6 % 2 == 0,
            case / 12 % 2 == 0,
        );
    }
}

/// Runs `machine` until it stages one more event, acknowledges what it emits, and appends the
/// events to `journal`. Returns whether it staged one.
fn advance(machine: &mut TestMachine, journal: &mut Events) -> bool {
    let before = machine.durable.state.cursor;
    let mut effects = machine
        .settle(poll_seed(), Until::CursorAdvance)
        .into_capabilities();
    while let Some(job) = effects.iter().find_map(|effect| match effect {
        Capability::Journal(directive) => Some(directive.job.clone()),
        _ => None,
    }) {
        journal.extend(job.events().iter().cloned());
        effects = machine.persist(&job, Until::Step).into_capabilities();
    }
    machine.durable.state.cursor > before
}

/// Verifies `artifact` without running the work this wakes.
fn accept(machine: &mut TestMachine, artifact: Artifact<FnDsa, Digest>) {
    let job = observe(machine, artifact);
    machine.step(Input::Verified(job.all_valid())).unwrap();
}

/// The node enters the view of an exit before it signs there, so a later exit that arrives between
/// any two of its steps cannot make it sign in view after view without retiring a duty.
#[test]
fn later_exits_between_the_steps_of_a_skip_do_not_exhaust_the_duties() {
    let profile = Harness::validator(0)
        .participants(6)
        .resources(
            TEST_RESOURCES
                .with_max_cached_artifacts(NZUsize!(64))
                .with_max_future_artifacts(NZUsize!(16))
                .with_max_future_view_distance(16),
        )
        .retention(ViewDelta::new(1))
        .profile();
    let (mut machine, started) = start_profile(profile.clone());
    let base = machine.live_snapshot_for_test();
    let mut journal = Vec::new();
    time_out(&mut machine, &started.into_capabilities(), &mut journal);
    for view in 10..=20 {
        let exit = Artifact::Vqc(split_vqc(&machine, view));
        accept(&mut machine, exit);
        advance(&mut machine, &mut journal);
    }
    while advance(&mut machine, &mut journal) {}
    assert_eq!(machine.view(), View::new(21));
    check_journal(&profile, &base, &journal);
}

/// Exits that turn out invalid can push a verified one out of the cache. The node still leaves
/// through it.
#[test]
fn invalid_exits_do_not_displace_the_way_out_of_a_view() {
    let resources = TEST_RESOURCES.with_max_future_artifacts(NZUsize!(4));
    let (mut machine, started) = Harness::validator(0)
        .participants(6)
        .resources(resources)
        .start();
    let exit = Artifact::Vqc(split_vqc(&machine, 2));
    let (_, mut effects) = admit(&mut machine, exit);
    effects.extend(started.into_capabilities());
    let ahead = leader(&machine, 3);
    let forged = (0..4)
        .map(|coins| {
            let exit = vqc_variant(&machine, &ahead, coins);
            observe(&mut machine, exit)
        })
        .collect::<Vec<_>>();
    assert!(!machine.views.holds_exit(View::new(2)));
    for job in forged {
        machine.verify(&job, false, Until::CursorAdvance);
    }
    let effects = time_out(&mut machine, &effects, &mut Vec::new());
    assert!(choices(&effects).contains(&(View::new(2), true)));
    assert_eq!(machine.view(), View::new(3));
    machine.assert_artifact_indices();
}

/// Evicting a peer's copy of a future V-QC whose ID matches a retained L-QC's derived V-QC
/// must keep that derived V-QC forwardable so the floor and view still advance.
#[test]
fn evicting_a_peer_vqc_does_not_strand_a_pending_lqc_floor() {
    let resources = TEST_RESOURCES
        .with_max_future_artifacts(NZUsize!(4))
        .with_max_inflight_verifications(NZUsize!(8));
    let (mut machine, started) = Harness::validator(0)
        .participants(6)
        .resources(resources)
        .start();
    machine.drain_persisting(started);

    // Hold an earlier unverified nullification of view 2 pending so view 2 cannot forward yet.
    let blocker_artifact =
        Artifact::Nullification(symbolic_nullification(&machine, View::new(2), 1));
    let blocker = observe(&mut machine, blocker_artifact);
    let proposed = leader(&machine, 2);
    let votes = (0..5)
        .map(|signer| view_vote(&machine, &proposed, signer))
        .collect::<Vec<_>>();
    let cert_lqc = lqc(&machine, proposed, &votes);
    let derived_vqc = Artifact::Vqc(cert_lqc.derive_vqc(machine.profile().codec()).unwrap());
    let lqc_job = observe(&mut machine, Artifact::Lqc(cert_lqc));
    let vqc_job = observe(&mut machine, derived_vqc);
    let step = machine.verify(&lqc_job, true, Until::CursorAdvance);
    machine.drain_persisting(step);
    let step = machine.verify(&vqc_job, true, Until::CursorAdvance);
    machine.drain_persisting(step);
    assert_eq!(machine.view(), View::new(1));

    // Flood view 3 with forged V-QCs to evict the view 2 peer V-QC cache entry.
    let ahead = leader(&machine, 3);
    let forged = (0..4)
        .map(|coins| {
            let vqc = vqc_variant(&machine, &ahead, coins);
            observe(&mut machine, vqc)
        })
        .collect::<Vec<_>>();
    for job in forged {
        let step = machine.verify(&job, false, Until::CursorAdvance);
        machine.drain_persisting(step);
    }
    // Reject the pending view 2 blocker; the retained L-QC's derived V-QC must forward.
    let step = machine.verify(&blocker, false, Until::CursorAdvance);
    machine.drain_persisting(step);
    assert_eq!(machine.view(), View::new(3));
    assert_eq!(
        machine
            .durable
            .state
            .signing_floor
            .as_ref()
            .and_then(|artifact| artifact.view()),
        Some(View::new(2))
    );
    machine.assert_artifact_indices();
}

/// The vote for the leader of an exit helps it finalize. A full outbox costs that vote, not the way
/// out of the view.
#[test]
fn a_vote_that_does_not_fit_never_holds_the_node_in_its_view() {
    let resources = TEST_RESOURCES.with_max_outbox_effects(NZUsize!(1));
    let (mut machine, _) = Harness::validator(0)
        .participants(6)
        .resources(resources)
        .start();
    for view in 1..=3 {
        let exit = Artifact::Vqc(split_vqc(&machine, view));
        let (_, effects) = admit(&mut machine, exit);
        assert!(choices(&effects).is_empty());
        assert_eq!(machine.view(), View::new(view + 1));
    }
}

/// A closing vote reports every DA vote of the node, whenever a block becomes eligible while the
/// node skips to a closing view.
#[test]
fn a_skip_into_a_closing_view_fences_da_votes_before_the_closing_vote() {
    let c: Committee<FnDsa> = payment_committee(8, 1);
    let profile = Profile::new::<FnDsa>(
        c.config.clone(),
        Role::Validator(Participant::new(5)),
        Tuning::default(),
    )
    .unwrap();
    let closing = View::new(5);
    assert!(c.codec().closing(closing));
    let block = epoch::leader(&c, closing.get());
    let body = epoch::vote_body(
        &c,
        DigestedLeader::new::<Sha256>(&block),
        Some(&empty_report(&c)),
    );
    let messages = (0..3)
        .map(|signer| ViewMessage::Vote(c.signers[signer].sign_vote(body.clone()).unwrap()))
        .chain(
            (3..5).map(|signer| ViewMessage::NoVote(c.novote(Participant::new(signer), closing))),
        )
        .collect::<Vec<_>>();
    let exit = c
        .verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), block, &messages, &Sequential)
        .unwrap();

    let mut fenced = 0;
    for steps in 0..8 {
        let (mut machine, started) = start_profile(profile.clone());
        let base = machine.live_snapshot_for_test();
        let headers = da_run_headers(&machine, 0, 1, "payment");
        let routed = route_blocks(&mut machine, 0, &headers);
        let mut journal = Vec::new();
        time_out(&mut machine, &started.into_capabilities(), &mut journal);
        if steps == 0 {
            stage_eligible(&mut machine, 0, &routed);
            advance(&mut machine, &mut journal);
        }
        accept(&mut machine, Artifact::Vqc(exit.clone()));
        if steps > 0 {
            for _ in 1..steps {
                advance(&mut machine, &mut journal);
            }
            stage_eligible(&mut machine, 0, &routed);
        }
        while advance(&mut machine, &mut journal) {}
        assert_eq!(machine.view(), closing.next());

        let signed = |wanted: fn(&SignRequest<FnDsa, Digest>) -> bool| {
            journal.iter().position(|event| {
                matches!(event.change(), Change::OutboxQueued { effect, .. }
                    if effect.sign_requests().is_some_and(|requests| requests.iter().any(wanted)))
            })
        };
        let vote = signed(|request| matches!(request, SignRequest::Vote(_)));
        match signed(|request| matches!(request, SignRequest::DaVote(_))) {
            Some(choice) => assert!(Some(choice) < vote),
            None => fenced += 1,
        }
        check_journal(&profile, &base, &journal);
    }
    assert_eq!(fenced, 7);
}

/// In a V-QC beyond the horizon participant 1 votes and participant 4 abstains, and both also sign
/// the opposite. The node proves the faults once it enters that view, whether it skips there or
/// walks, whichever half comes first, and also if the opposites come in another V-QC of that view.
#[test]
fn an_exit_from_beyond_the_horizon_still_proves_equivocation() {
    let c = Committee::<FnDsa>::builder(9, 6).build();
    let profile = Profile::new::<FnDsa>(
        c.config.clone(),
        Role::Validator(Participant::new(0)),
        Tuning::default(),
    )
    .unwrap();
    let far = View::new(1 + profile.resources().max_future_view_distance() + 1);
    let block = c.leader_block(far);
    let vote = |signer| ViewMessage::Vote(c.vote(Participant::new(signer), &block));
    let novote = |signer| ViewMessage::NoVote(c.novote(Participant::new(signer), far));
    let exit = |messages: [_; 5]| {
        Artifact::Vqc(
            c.verifier
                .assemble_vqc::<_, Sha256, _>(
                    &mut test_rng(),
                    block.block().clone(),
                    &messages,
                    &Sequential,
                )
                .unwrap(),
        )
    };
    let first = exit([vote(1), vote(2), vote(3), novote(4), novote(5)]);
    let other = exit([novote(1), vote(2), vote(3), vote(4), novote(5)]);
    let opposite = [novote(1), vote(4)].map(|message| match message {
        ViewMessage::Vote(vote) => Artifact::Vote(vote),
        ViewMessage::NoVote(novote) => Artifact::NoVote(novote),
    });

    for (walks, opposite) in [
        (false, opposite.to_vec()),
        (true, opposite.to_vec()),
        (true, vec![other]),
    ] {
        let (mut machine, started) = start_profile(profile.clone());
        let verified = |machine: &mut TestMachine, artifact: &Artifact<FnDsa, Digest>| {
            let job = observe(machine, artifact.clone());
            let completion = verify::<Sha256, _>(&job, &mut test_rng(), &c.verifier, &Sequential);
            let verified = machine.step(Input::Verified(completion)).unwrap();
            machine.drain_persisting(verified)
        };
        let mut effects = verified(&mut machine, &first);
        let contradict = |machine: &mut TestMachine, effects: &mut Capabilities<FnDsa, Digest>| {
            for artifact in &opposite {
                effects.extend(verified(machine, artifact));
            }
        };
        if walks {
            for view in (1..far.get()).map(View::new) {
                if view.next() == far {
                    contradict(&mut machine, &mut effects);
                }
                let exit = Artifact::Nullification(symbolic_nullification(&machine, view, 0));
                let (_, walked) = admit(&mut machine, exit);
                effects.extend(walked);
            }
        } else {
            time_out(&mut machine, &started.into_capabilities(), &mut Vec::new());
            contradict(&mut machine, &mut effects);
        }
        assert_eq!(machine.view(), far.next());
        let blamed = effects
            .iter()
            .filter_map(|effect| match effect {
                Capability::Quarantine(participants) => Some(participants.clone()),
                _ => None,
            })
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(blamed, [1, 4].map(Participant::new));
    }
}

/// A view ends both ways, and one exit reaches the node from beyond the horizon. The other arrives
/// in time and does not replace it, also if a peer sends the first again: the node can build on the
/// view and prove that it may be skipped.
#[test]
fn an_exit_from_beyond_the_horizon_counts_next_to_another_exit_of_its_view() {
    for (certified_first, repeated) in [(false, false), (false, true), (true, false), (true, true)]
    {
        let (mut machine, _) = Harness::validator(0).participants(6).start();
        let far = View::new(1 + machine.profile().resources().max_future_view_distance() + 1);
        let deliver = |machine: &mut TestMachine, view, certified| {
            let exit = if certified {
                Artifact::Vqc(split_vqc(machine, view))
            } else {
                Artifact::Nullification(symbolic_nullification(machine, View::new(view), 0))
            };
            assert_eq!(admit(machine, exit).0, ObservationStatus::Scheduled);
        };
        deliver(&mut machine, far.get(), certified_first);
        for view in 1..far.get() {
            if view + 1 == far.get() {
                if repeated {
                    deliver(&mut machine, far.get(), certified_first);
                }
                deliver(&mut machine, far.get(), !certified_first);
            }
            deliver(&mut machine, view, false);
        }
        assert_eq!(machine.view(), far.next());
        assert!(machine.views.nullified().contains(far, machine.view()));
        assert_eq!(machine.views.proven_anchor().unwrap().0, far);
        assert_eq!(machine.store.by_view[&far].len(), 2);
        machine.assert_artifact_indices();
    }
}

/// Exits beyond the horizon tell a node only how far the committee got, so it keeps the furthest
/// one and derives nothing from the others.
#[test]
fn exits_beyond_the_horizon_leave_only_the_furthest() {
    let (mut machine, started) = Harness::validator(0).participants(6).start();
    let horizon = machine.profile().resources().max_future_view_distance() as usize;
    let bounded = |machine: &TestMachine| {
        assert!(machine.inspect().future_artifacts() <= horizon);
        assert!(machine.views.recorded_views().len() <= horizon);
        assert!(machine.finality.pools().len() <= horizon);
        assert!(machine.accountability.retained_claims() <= 6 * horizon);
        machine.assert_artifact_indices();
    };
    for view in 2..=40 {
        let exit = Artifact::Vqc(split_vqc(&machine, view));
        assert_eq!(admit(&mut machine, exit).0, ObservationStatus::Scheduled);
        bounded(&machine);
    }
    for view in 2..=40 {
        let exit = Artifact::Vqc(split_vqc(&machine, view));
        let (status, _) = admit(&mut machine, exit);
        assert_ne!(status, ObservationStatus::Scheduled);
    }

    // The node uses everything in the furthest exit once it enters its view.
    let effects = time_out(&mut machine, &started.into_capabilities(), &mut Vec::new());
    assert!(choices(&effects).contains(&(View::new(40), true)));
    assert_eq!(machine.view(), View::new(41));
    let pools = machine.finality.pools();
    assert!(
        pools
            .iter()
            .any(|pool| pool.round().view() == View::new(40))
    );
}

/// A gap far longer than the retained window costs one request at a time and constant state,
/// whatever else peers send, and a V-QC in it is the anchor however long ago its view retired.
#[test]
fn a_node_repairs_a_long_gap_from_the_proofs_it_asks_for() {
    const GAP: u64 = 300;
    const CERTIFIED: u64 = GAP - 50;
    let (mut machine, started) = Harness::validator(0)
        .participants(6)
        .resources(TEST_RESOURCES.with_max_cached_artifacts(NZUsize!(64)))
        .retention(ViewDelta::new(8))
        .start();
    let nullified = |machine: &TestMachine, view: u64| {
        Artifact::Nullification(symbolic_nullification(machine, View::new(view), 0))
    };
    let exit = nullified(&machine, GAP);
    admit(&mut machine, exit);
    time_out(&mut machine, &started.into_capabilities(), &mut Vec::new());
    let entered = View::new(GAP + 1);
    assert_eq!(machine.view(), entered);

    // The node cannot check a proposal that skips the gap, so it abstains.
    let owner = machine.profile().protocol().leader(entered).get();
    let block = SignedLeaderBlock::new(leader(&machine, entered.get()), attestation(owner));
    let (_, effects) = admit(&mut machine, Artifact::LeaderBlock(block));
    assert!(choices(&effects).is_empty());

    // Proofs of retired views it did not ask for are not worth verifying.
    for view in (1..machine.retired_view().get()).step_by(7) {
        let unsolicited = nullified(&machine, view);
        assert_eq!(
            admit(&mut machine, unsolicited).0,
            ObservationStatus::Rejected(Rejection::RetiredView)
        );
    }

    let anchor = split_vqc(&machine, CERTIFIED);
    for view in (CERTIFIED..GAP).rev().map(View::new) {
        assert_eq!(machine.gap_request(), Some((view, ViewRequirement::Exit)));
        let answer = if view.get() == CERTIFIED {
            Artifact::Vqc(anchor.clone())
        } else {
            nullified(&machine, view.get())
        };
        admit(&mut machine, answer);
        machine.assert_artifact_indices();
    }
    assert_eq!(
        machine.durable.state.proposal_anchor_view(),
        View::new(CERTIFIED)
    );

    // The node votes for the next leader that builds on the anchor.
    let exit = nullified(&machine, entered.get());
    admit(&mut machine, exit);
    let next = entered.next();
    let (block, _) = leader_extending_vqc(&machine, next.get(), &anchor);
    let owner = machine.profile().protocol().leader(next).get();
    let block = SignedLeaderBlock::new(block, attestation(owner));
    let (_, effects) = admit(&mut machine, Artifact::LeaderBlock(block));
    assert!(choices(&effects).contains(&(next, true)));
}

#[test]
fn a_node_skips_to_the_furthest_vqc_and_votes_for_it() {
    for closing in [21, 1_000] {
        skip_to_the_furthest_vqc(closing);
    }
}

/// Strands a node in view 1 and moves it to view 21 in an epoch that closes at `closing`.
fn skip_to_the_furthest_vqc(closing: u64) {
    let profile = Profile::new::<FnDsa>(
        finite_protocol(6, closing, false),
        Role::Validator(Participant::new(0)),
        Tuning {
            view_retention: ViewDelta::new(8),
            ..Tuning::default()
        },
    )
    .unwrap();
    let (mut machine, started) = start_profile(profile.clone());
    let exit = |machine: &TestMachine, view| {
        let proposed = leader(machine, view);
        let messages = view_messages(machine, &proposed, &[1, 2, 3], &[4, 5]);
        vqc(machine, proposed, &messages)
    };
    let furthest = exit(&machine, 20);
    let before = machine.live_snapshot_for_test();

    // The timeout in view 1 ends its business there. It leaves through the furthest V-QC after
    // voting for its leader, and drops the request for its own exit.
    for view in [12, 20, 15] {
        let exit = Artifact::Vqc(exit(&machine, view));
        admit(&mut machine, exit);
        assert_eq!(machine.view(), View::new(1));
        assert_eq!(open_exit_request(&machine), Some(View::new(1)));
    }
    let mut events = Vec::new();
    let effects = time_out(&mut machine, &started.into_capabilities(), &mut events);
    assert_eq!(
        choices(&effects),
        [(View::new(1), false), (View::new(20), true)]
    );
    assert!(effects.has(
        |effect| matches!(effect, Capability::Resolver(ResolverCommand::Cancel(job)) if job.view() == View::new(1))
    ));
    assert_eq!(open_exit_request(&machine), None);
    assert!(machine.signing_floor().is_none());
    assert_eq!(
        events
            .iter()
            .map(|event| event.change().kind())
            .collect::<Vec<_>>(),
        [
            ChangeKind::OutboxQueued,
            ChangeKind::ViewSkipped,
            ChangeKind::ArtifactForwarded,
            ChangeKind::OutboxQueued,
            ChangeKind::ViewAdvanced
        ]
    );

    // A restart at any durable prefix ends in the same place with the same choices.
    let next = if closing == 21 {
        closing_leader(&machine, 21, &furthest)
    } else {
        leader_extending_vqc(&machine, 21, &furthest).0
    };
    let next = Artifact::LeaderBlock(SignedLeaderBlock::new(next, attestation(2)));
    for cut in 0..=events.len() {
        let mut restored =
            Machine::<Sha256, FnDsa>::restore(profile.clone(), before.clone()).unwrap();
        for event in &events[..cut] {
            restored.replay(event.clone()).unwrap();
        }
        let recovery = restored.step(Input::RecoveryComplete).unwrap();
        let recovered = restored.drain_persisting(recovery);
        if cut <= 1 {
            admit(&mut restored, Artifact::Vqc(furthest.clone()));
        }
        if cut == 0 {
            assert_eq!(open_exit_request(&restored), Some(View::new(1)));
            time_out(&mut restored, &recovered, &mut Vec::new());
        }
        assert_eq!(restored.view(), View::new(21));
        assert!(restored.views.has_voted(View::new(20)));

        // The node acts in the view it entered.
        let (_, effects) = admit(&mut restored, next.clone());
        assert!(choices(&effects).contains(&(View::new(21), true)));
    }
}
