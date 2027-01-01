//! A validator that opens a successor epoch on several candidates, before and after the committee
//! selects one.

use super::fixtures::{TestMachine, observe};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        config::{Profile, Protocol, Role, Tuning},
        epoch::{
            Candidate, PriorParticipation, Selected,
            fixtures::{leader, quorum, vote_body},
            tests::{close, configure, empty_report, payment_committee},
        },
        machine::{
            capability::{Capability, ResolverCommand, TimerCommand},
            durability::{
                Change, ChangeKind, DomainEvent, DurableJob, SignRequest, SigningCompletion,
                Snapshot,
            },
            input::{Input, ObservationStatus, Rejection, Step, StepError, StepStatus},
            reducer::machine::Machine,
            resolution::{Refusal, ResolutionCompletion, ViewRequirement},
            testing::{CapabilitiesExt as _, EffectExt as _, VerifyJobExt as _, cohort},
            view::ViewTimer,
        },
        mocks::{Committee, FnDsa, keys},
        types::{
            Anchor, Artifact, ChainId, ChainProposal, Context, DigestedLeader, LeaderBlock,
            TipRecord, ViewMessage, ViewProof, Vqc, genesis_history,
        },
    },
    types::{Height, Participant, Round, View, ViewDelta},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_utils::test_rng;
use rstest::rstest;
use std::{collections::VecDeque, num::NonZeroUsize, sync::Arc, time::Duration};

type Job = DurableJob<FnDsa, Digest>;
type TestArtifact = Artifact<FnDsa, Digest>;

/// A successor committee whose predecessor closed with two valid proofs. `long` ends the payment
/// chain one block above `short`. The epoch closes from view 5.
struct Rivals {
    committee: Committee<FnDsa>,
    base: Protocol<Digest>,
    short: Arc<Candidate<Digest>>,
    long: Arc<Candidate<Digest>>,
}

impl Rivals {
    fn new() -> Self {
        let old: Committee<FnDsa> = payment_committee(8, 1);
        let mut committee = payment_committee(9, 1);
        committee.network_keys.clone_from(&old.network_keys);
        committee.identities.clone_from(&old.identities);
        Self {
            base: committee.config.clone(),
            committee,
            short: close(&old, 2),
            long: close(&old, 3),
        }
    }

    /// Opens the epoch with both candidates, preferring `long` or `short`.
    fn open(&self, prefers_long: bool) -> Protocol<Digest> {
        let mut choices = [self.short.clone(), self.long.clone()];
        if prefers_long {
            choices.reverse();
        }
        self.base
            .clone()
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::ImmediatePredecessor,
                &choices,
                |_| true,
            )
            .unwrap()
    }

    /// Makes the committee sign and lead for the `long` or the `short` candidate.
    fn follow(&mut self, long: bool) {
        let protocol = self.open(long);
        configure(&mut self.committee, protocol);
    }

    /// Returns the protocol after the committee selects the candidate it follows.
    fn adopt(&self) -> Protocol<Digest> {
        let c = &self.committee;
        let witness = quorum(c, leader(c, 7), &vec![empty_report(c); 5]);
        let selected = Selected::verify::<Sha256, _>(
            &c.config,
            &c.verifier,
            &witness,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        c.config.clone().adopt(&selected).unwrap()
    }
}

fn profile(protocol: Protocol<Digest>, me: Participant, tuning: Tuning) -> Profile<Digest> {
    Profile::new::<FnDsa>(protocol, Role::Validator(me), tuning).unwrap()
}

/// Persists every barrier, fires the pace timer when `pace`, and polls until the machine settles
/// or its checkpoint cut satisfies `until`. Returns the released jobs.
fn drive(
    machine: &mut TestMachine,
    step: Step<FnDsa, Digest>,
    pace: bool,
    until: impl Fn(&TestMachine) -> bool,
) -> Result<Vec<Job>, StepError> {
    let mut pending = VecDeque::from_iter(step.into_capabilities());
    let mut jobs = Vec::new();
    loop {
        while let Some(effect) = pending.pop_front() {
            match effect {
                Capability::Journal(directive) => {
                    let ack = directive.job.ack();
                    pending.extend(machine.step(Input::Persisted(ack))?.into_capabilities());
                    jobs.extend(directive.release_after_enqueue);
                }
                Capability::Released(job) => jobs.push(job),
                Capability::Timer(TimerCommand::Pace(timer)) if pace => {
                    pending.extend(machine.step(Input::PaceFired(timer))?.into_capabilities());
                }
                _ => {}
            }
            if machine.checkpoint_cut().is_some() && until(machine) {
                return Ok(jobs);
            }
        }
        pending.extend(machine.poll(NonZeroUsize::MIN)?.into_capabilities());
        if pending.is_empty() && !machine.work_remaining() {
            return Ok(jobs);
        }
    }
}

/// Polls until `machine` journals the forwarding of a certificate and returns the events of that
/// batch through it.
fn through_forwarding(
    machine: &mut TestMachine,
    step: Step<FnDsa, Digest>,
) -> Vec<DomainEvent<FnDsa, Digest>> {
    let mut effects = step.into_capabilities();
    for _ in 0..64 {
        for effect in &effects {
            let Capability::Journal(directive) = effect else {
                continue;
            };
            let events = directive.job.events();
            if let Some(end) = events
                .iter()
                .position(|event| matches!(event.change(), Change::ArtifactForwarded { .. }))
            {
                return events[..=end].to_vec();
            }
        }
        effects = machine.poll(NonZeroUsize::MIN).unwrap().into_capabilities();
    }
    panic!("the machine must forward its certificate");
}

fn start(profile: Profile<Digest>) -> TestMachine {
    let mut machine = Machine::<Sha256, FnDsa>::new(profile);
    let started = machine.step(Input::Start).unwrap();
    drive(&mut machine, started, false, |_| false).unwrap();
    machine
}

/// Recovers `checkpoint` under `profile`.
fn recover(
    checkpoint: Snapshot<FnDsa, Digest>,
    profile: Profile<Digest>,
) -> Result<(TestMachine, Vec<Job>), StepError> {
    let checkpoint = checkpoint.rebase_opening::<Sha256>(&profile).unwrap();
    let mut machine = Machine::<Sha256, FnDsa>::restore(profile, checkpoint).unwrap();
    let recovered = machine.step(Input::RecoveryComplete)?;
    let jobs = drive(&mut machine, recovered, true, |_| false)?;
    Ok((machine, jobs))
}

fn admit(machine: &mut TestMachine, artifact: TestArtifact) -> Result<Vec<Job>, StepError> {
    let job = observe(machine, artifact);
    let step = machine.step(Input::Verified(job.all_valid()))?;
    drive(machine, step, false, |_| false)
}

/// Returns the V-QC that three votes for `c`'s leader of `view` and two novotes form.
fn split_vqc(c: &Committee<FnDsa>, view: View) -> Vqc<FnDsa, Digest> {
    let block = leader(c, view.get());
    let report = c.codec().closing(view).then(|| empty_report(c));
    let body = vote_body(c, DigestedLeader::new::<Sha256>(&block), report.as_ref());
    let messages = (0..3)
        .map(|i| ViewMessage::Vote(c.signers[i].sign_vote(body.clone()).unwrap()))
        .chain((3..5).map(|i| ViewMessage::NoVote(c.novote(Participant::new(i), view))))
        .collect::<Vec<_>>();
    c.verifier
        .assemble_vqc::<_, Sha256, _>(&mut test_rng(), block, &messages, &Sequential)
        .unwrap()
}

/// Returns the views `jobs` sign votes in.
fn votes(jobs: &[Job]) -> Vec<u64> {
    jobs.iter()
        .filter_map(|job| match job.request().sign_one() {
            Some(SignRequest::Vote(body)) => Some(body.view().get()),
            _ => None,
        })
        .collect()
}

/// Returns the proposal `jobs` sign, with its job.
fn proposal(jobs: &[Job]) -> Option<(Job, LeaderBlock<FnDsa, Digest>)> {
    jobs.iter().find_map(|job| match job.request().sign_one() {
        Some(SignRequest::LeaderBlock(request)) => Some((job.clone(), request.block().clone())),
        _ => None,
    })
}

/// The committee selects `short` in view 1, and the view-2 leader anchors the payment chain at a
/// new certificate above `short`'s tip. A validator that is still opening votes in view 2 and in
/// the closing view 5, whichever candidate it prefers and even if it restarts in between.
#[rstest]
fn an_opener_votes_for_leaders_that_carry_certificates(
    #[values(false, true)] prefers_long: bool,
    #[values(false, true)] restart: bool,
) {
    let me = Participant::new(0);
    let mut rivals = Rivals::new();
    let profile = profile(rivals.open(prefers_long), me, Tuning::default());
    rivals.follow(false);
    let c = &rivals.committee;
    let codec = c.codec();
    let mut machine = start(profile.clone());

    let first = leader(c, 1);
    let selection = quorum(c, first.clone(), &[]);
    let exit = selection.derive_vqc(codec).unwrap();
    let parent = exit.id::<Sha256>();
    let reference = selection.id::<Sha256>();
    admit(&mut machine, Artifact::Vqc(exit)).unwrap();
    admit(&mut machine, Artifact::Lqc(selection)).unwrap();
    assert_eq!(machine.view(), View::new(2));

    let tip = rivals.short.tips()[0];
    let header = Context::new(
        c.config.epoch(),
        tip.chain(),
        Height::new(tip.height().get() + 1),
        tip.digest(),
    )
    .unwrap()
    .payment(reference)
    .header(keys::digest(b"successor payment", 1));
    let anchor = Anchor::Certificate(c.da_certificate(header));
    let second = LeaderBlock::with_predecessor(
        Round::new(c.config.epoch(), View::new(2)),
        parent,
        Some(rivals.short.id()),
        first.history(),
        vec![ChainProposal::new(tip.chain(), anchor, Vec::new(), 0).unwrap()],
        codec,
    )
    .unwrap();
    let signed = c.signers[2].sign_leader_block(second).unwrap();
    let jobs = admit(&mut machine, Artifact::LeaderBlock(signed)).unwrap();
    assert_eq!(votes(&jobs), [2]);
    if restart {
        (machine, _) = recover(machine.checkpoint_cut().unwrap(), profile).unwrap();
    }
    for view in 2..5 {
        let exit = c.nullification(View::new(view));
        admit(&mut machine, Artifact::Nullification(exit)).unwrap();
    }

    // The view-5 leader closes the epoch above the view-1 V-QC.
    let genesis = c.config.genesis();
    let record =
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec()).unwrap();
    let closing = LeaderBlock::closing::<Sha256>(
        Round::new(c.config.epoch(), View::new(5)),
        parent,
        Some(rivals.short.id()),
        record,
        codec,
    )
    .unwrap();
    let signed = c.signers[5].sign_leader_block(closing).unwrap();
    let jobs = admit(&mut machine, Artifact::LeaderBlock(signed)).unwrap();
    assert_eq!(votes(&jobs), [5]);
}

/// What the opening engine had stored when it stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stopped {
    /// The V-QC on the loser is forwarded. The vote for its leader and the exit that follow it
    /// were lost.
    Forwarded,
    /// The view was left, and this node leads the next one without a proposal.
    Exited,
    /// The proposal above the loser is reserved and unsigned.
    Reserved,
    /// The proposal above the loser is signed, and this node has not voted for it.
    Signed,
}

/// View `parent` ends in a V-QC on the losing candidate, and this node leads the next view. It
/// stops while opening and returns with the winner adopted. It keeps running, signs only the
/// choices it had reserved, and makes no new one on the loser. Views from 5 on are closing.
#[rstest]
fn an_adopted_engine_makes_no_new_choice_on_the_losing_predecessor(
    #[values(
        Stopped::Forwarded,
        Stopped::Exited,
        Stopped::Reserved,
        Stopped::Signed
    )]
    stopped: Stopped,
    #[values(3, 4, 5)] parent: u64,
) {
    let me = Participant::new((parent as u32 + 1) % 6);
    let parent = View::new(parent);
    let tuning = || Tuning {
        min_view_duration: Some(Duration::from_millis(80)),
        ..Tuning::default()
    };
    let mut rivals = Rivals::new();
    rivals.follow(true);
    let c = &rivals.committee;
    let mut machine = start(profile(c.config.clone(), me, tuning()));
    for view in 1..parent.get() {
        let exit = c.nullification(View::new(view));
        let jobs = admit(&mut machine, Artifact::Nullification(exit)).unwrap();
        assert!(votes(&jobs).is_empty());
    }

    let before = machine.checkpoint_cut().unwrap();
    let job = observe(&mut machine, Artifact::Vqc(split_vqc(c, parent)));
    let step = machine.step(Input::Verified(job.all_valid())).unwrap();
    let forwarded = stopped == Stopped::Forwarded;
    let pace = matches!(stopped, Stopped::Reserved | Stopped::Signed);
    let jobs = if forwarded {
        let events = through_forwarding(&mut machine, step);
        machine = Machine::restore(machine.profile().clone(), before).unwrap();
        for event in events {
            machine.replay(event).unwrap();
        }
        Vec::new()
    } else {
        drive(&mut machine, step, pace, |_| false).unwrap()
    };
    assert_eq!(machine.view() <= parent, forwarded);
    assert!(machine.durable.state.vqc_forwarded(parent));

    // Leaving the view reserved a vote for the V-QC's leader. It stays this node's choice.
    let reserved_votes = votes(&jobs);
    assert_eq!(reserved_votes.is_empty(), forwarded);
    let reserved = proposal(&jobs);
    assert_eq!(reserved.is_some(), pace);
    let sign = |machine: &mut TestMachine, (job, block): (Job, LeaderBlock<_, _>)| {
        assert_eq!(block.predecessor(), Some(rivals.long.id()));
        let signed = c.signers[usize::from(me)].sign_leader_block(block).unwrap();
        machine.step(Input::SigningCompleted(SigningCompletion::new(
            job.issued(),
            vec![Arc::new(Artifact::LeaderBlock(signed))],
        )))
    };
    if stopped == Stopped::Signed {
        let step = sign(&mut machine, reserved.unwrap()).unwrap();
        let jobs = drive(&mut machine, step, false, |machine| {
            let mut local = machine.durable.state.local.values();
            local.any(|artifact| matches!(artifact.as_ref(), Artifact::LeaderBlock(_)))
        })
        .unwrap();
        assert!(votes(&jobs).is_empty());
    }

    // The committee selects the other candidate.
    let checkpoint = machine.checkpoint_cut().unwrap();
    let mut winners = Rivals::new();
    winners.follow(false);
    let adopted = winners.adopt();
    assert_eq!(adopted.predecessor(), Some(rivals.short.id()));
    let (mut machine, jobs) = recover(checkpoint, profile(adopted.clone(), me, tuning())).unwrap();
    assert_eq!(votes(&jobs), reserved_votes);
    assert_eq!(machine.view(), parent.next());
    // Gap repair must not treat the opening-era losing V-QC as an adopted parent.
    assert_eq!(
        machine.views.missing_exit(),
        Some((parent, ViewRequirement::Exit))
    );

    // Only a reservation still owes its signature, and its slot stays used.
    let reissued = proposal(&jobs);
    assert_eq!(reissued.is_some(), stopped == Stopped::Reserved);
    if let Some(reissued) = reissued {
        let step = sign(&mut machine, reissued).unwrap();
        let jobs = drive(&mut machine, step, true, |_| false).unwrap();
        assert!(votes(&jobs).is_empty());
        assert!(proposal(&jobs).is_none());
    }

    // The leader equivocated, so the same view has a V-QC on the winner. An unused slot proposes on
    // that one, although this node left the view through the other.
    let winner_vqc = split_vqc(&winners.committee, parent);
    let jobs = admit(&mut machine, Artifact::Vqc(winner_vqc.clone())).unwrap();
    let unused = matches!(stopped, Stopped::Forwarded | Stopped::Exited);
    let proposed = proposal(&jobs).map(|(_, block)| block.predecessor());
    assert_eq!(proposed, unused.then(|| Some(rivals.short.id())));

    // The same-view winning V-QC must replace the losing durable anchor and survive restart.
    assert_eq!(
        machine.durable.state.proposal_anchor.as_deref(),
        Some(&Artifact::Vqc(winner_vqc.clone()))
    );
    let after = machine.checkpoint_cut().unwrap();
    let (restarted, _) = recover(after, profile(adopted, me, tuning())).unwrap();
    assert_eq!(
        restarted.durable.state.proposal_anchor.as_deref(),
        Some(&Artifact::Vqc(winner_vqc))
    );
}

/// A peer that is still opening may hold a certificate on the losing candidate. It is no use to an
/// engine that adopted the winner, and no proof that the peer is faulty.
#[test]
fn an_adopted_engine_drops_the_losing_predecessor_without_blame() {
    let view = View::new(1);
    let [loser, winner] = [true, false].map(|long| {
        let mut rivals = Rivals::new();
        rivals.follow(long);
        split_vqc(&rivals.committee, view)
    });
    let mut winners = Rivals::new();
    winners.follow(false);
    let profile = profile(winners.adopt(), Participant::new(0), Tuning::default());
    let snapshot = TestMachine::new(profile.clone()).live_snapshot_for_test();
    let mut machine: TestMachine = Machine::restore(profile, snapshot).unwrap();
    let recovery = machine.step(Input::RecoveryComplete).unwrap();
    let request = recovery
        .find(|effect| match effect {
            Capability::Resolver(ResolverCommand::Resolve(job)) if job.view() == view => Some(*job),
            _ => None,
        })
        .expect("recovery must request an exit proof");

    let pushed = Artifact::Vqc(loser.clone());
    let step = machine.step(cohort::<Sha256, _>(vec![pushed])).unwrap();
    assert!(matches!(
        step.status(),
        StepStatus::Observed(results)
            if results[0].status() == ObservationStatus::Rejected(Rejection::Unsolicited)
    ));
    assert!(step.capabilities().is_empty());

    // As an answer it leaves the request open for one on the winner.
    let mut answer = |proof| {
        let proof = ViewProof::Vqc(Box::new(proof));
        let completion = ResolutionCompletion::new(request, proof);
        machine
            .step(Input::ResolutionCompleted(completion))
            .unwrap()
    };
    assert!(matches!(
        answer(loser).capabilities(),
        [Capability::Resolver(ResolverCommand::Reject(job, Refusal::Unusable))] if *job == request
    ));
    assert!(matches!(
        answer(winner).capabilities(),
        [Capability::Verify(_)]
    ));
}

/// Opening-era ViewAdvanced and RunExtended events referencing a candidate that later lost must
/// still replay cleanly under the adopted profile (including full replay with no checkpoint).
#[test]
fn opening_journal_with_losing_run_extended_replays_under_adopted_profile() {
    let me = Participant::new(0);
    let tuning = Tuning::default();
    let mut rivals = Rivals::new();
    rivals.follow(true);
    let c = &rivals.committee;
    let opening_profile = profile(c.config.clone(), me, tuning);
    let genesis = TestMachine::new(opening_profile.clone()).live_snapshot_for_test();
    let mut machine = TestMachine::restore(opening_profile, genesis.clone()).unwrap();

    // Record every journaled DomainEvent from genesis under the opening profile.
    let mut journal = Vec::new();
    let mut view_timer = None;
    let mut run_step =
        |machine: &mut TestMachine, step: Step<FnDsa, Digest>, timer_slot: &mut Option<_>| {
            let mut pending = VecDeque::from_iter(step.into_capabilities());
            loop {
                while let Some(capability) = pending.pop_front() {
                    match capability {
                        Capability::Journal(directive) => {
                            journal.extend(directive.job.events().iter().cloned());
                            let ack = directive.job.ack();
                            pending.extend(
                                machine
                                    .step(Input::Persisted(ack))
                                    .unwrap()
                                    .into_capabilities(),
                            );
                        }
                        Capability::Timer(TimerCommand::View(timer)) => {
                            *timer_slot = Some(timer);
                        }
                        _ => {}
                    }
                }
                pending.extend(machine.poll(NonZeroUsize::MIN).unwrap().into_capabilities());
                if pending.is_empty() && !machine.work_remaining() {
                    break;
                }
            }
        };
    let start_step = machine.step(Input::RecoveryComplete).unwrap();
    run_step(&mut machine, start_step, &mut view_timer);

    // Skip from view 1 to view 5 via nullification 4 + view 1 timeout, then repair with V_loser@3
    // to emit RunExtended { anchor: Some(V_loser@3), .. }. Next skip to view 7 via nullification 6
    // + view 5 timeout, and repair with nullification 5 to emit RunExtended { anchor: None, .. }
    // above the losing anchor.
    for (artifact, timeout_after) in [
        (Artifact::Nullification(c.nullification(View::new(4))), true),
        (Artifact::Vqc(split_vqc(c, View::new(3))), false),
        (Artifact::Nullification(c.nullification(View::new(6))), true),
        (
            Artifact::Nullification(c.nullification(View::new(5))),
            false,
        ),
    ] {
        let job = observe(&mut machine, artifact);
        let step = machine.step(Input::Verified(job.all_valid())).unwrap();
        run_step(&mut machine, step, &mut view_timer);
        if timeout_after {
            let timer = view_timer.take().expect("current view timer must be armed");
            let fired = machine.step(Input::TimerFired(timer)).unwrap();
            run_step(&mut machine, fired, &mut view_timer);
        }
    }
    assert!(
        journal.iter().any(|event| matches!(
            event.change(),
            Change::RunExtended {
                anchor: Some(_),
                ..
            }
        )),
        "opening journal must record RunExtended installing the losing anchor"
    );
    assert!(
        journal
            .iter()
            .any(|event| matches!(event.change(), Change::RunExtended { anchor: None, .. })),
        "opening journal must record RunExtended above the losing anchor"
    );

    // Now adopt the rival (winning) candidate and replay the entire opening journal from genesis
    // with NO intermediate checkpoint.
    let mut winners = Rivals::new();
    winners.follow(false);
    let adopted_profile = profile(winners.adopt(), me, tuning);
    let rebased = genesis.rebase_opening::<Sha256>(&adopted_profile).unwrap();
    let mut replayed = TestMachine::restore(adopted_profile, rebased).unwrap();
    for event in journal {
        replayed.replay(event).unwrap();
    }
    let recovery = replayed.step(Input::RecoveryComplete).unwrap();
    let _ = drive(&mut replayed, recovery, false, |_| false).unwrap();
    assert_eq!(replayed.usable_proposal_anchor_view(), View::zero());
    assert_eq!(
        replayed.views.missing_exit(),
        Some((View::new(3), ViewRequirement::Exit))
    );
}

/// A machine whose journal is recorded, with its state at every point the journal covers.
struct Tape {
    machine: TestMachine,
    profile: Profile<Digest>,
    journal: Vec<DomainEvent<FnDsa, Digest>>,
    cuts: Vec<Cut>,
    timer: Option<ViewTimer>,
}

/// The state of a machine once the first `events` events of its journal were applied.
struct Cut {
    events: usize,
    profile: Profile<Digest>,
    state: Snapshot<FnDsa, Digest>,
    summary: String,
}

/// Returns the parts of `machine`'s durable state that the proposal anchor decides.
fn summary(machine: &TestMachine) -> String {
    let state = &machine.durable.state;
    format!(
        "view {} anchor {} {:?}",
        state.view,
        state.proposal_anchor_view(),
        state.nullified
    )
}

impl Tape {
    /// Starts a fresh machine and records its genesis.
    fn start(profile: Profile<Digest>) -> Self {
        let machine = TestMachine::new(profile.clone());
        let genesis = Cut {
            events: 0,
            profile: profile.clone(),
            state: machine.live_snapshot_for_test(),
            summary: summary(&machine),
        };
        let mut tape = Self {
            machine,
            profile,
            journal: Vec::new(),
            cuts: vec![genesis],
            timer: None,
        };
        let step = tape.machine.step(Input::Start).unwrap();
        tape.run(step);
        tape
    }

    /// Persists every barrier `step` and its successors release, until the machine settles.
    fn run(&mut self, step: Step<FnDsa, Digest>) {
        let mut pending = VecDeque::from_iter(step.into_capabilities());
        loop {
            while let Some(capability) = pending.pop_front() {
                match capability {
                    Capability::Journal(directive) => {
                        self.journal.extend(directive.job.events().iter().cloned());
                        let ack = Input::Persisted(directive.job.ack());
                        pending.extend(self.machine.step(ack).unwrap().into_capabilities());
                        self.cut();
                    }
                    Capability::Timer(TimerCommand::View(timer)) => self.timer = Some(timer),
                    _ => {}
                }
            }
            let polled = self.machine.poll(NonZeroUsize::MIN).unwrap();
            pending.extend(polled.into_capabilities());
            if pending.is_empty() && !self.machine.work_remaining() {
                return;
            }
        }
    }

    /// Records the state if the journal covers every event applied to it.
    fn cut(&mut self) {
        let state = self.machine.live_snapshot_for_test();
        if self.journal.last().map(DomainEvent::cursor) == Some(state.cursor()) {
            self.cuts.push(Cut {
                events: self.journal.len(),
                profile: self.profile.clone(),
                state,
                summary: summary(&self.machine),
            });
        }
    }

    /// Verifies `artifact` and lets the machine act on it.
    fn admit(&mut self, artifact: TestArtifact) {
        let job = observe(&mut self.machine, artifact);
        let step = self.machine.step(Input::Verified(job.all_valid())).unwrap();
        self.run(step);
    }

    /// Fires the timer of the current view.
    fn timeout(&mut self) {
        let timer = self.timer.take().expect("the view timer must be armed");
        let step = self.machine.step(Input::TimerFired(timer)).unwrap();
        self.run(step);
    }

    /// Stops the machine, keeping the first `events` events of its journal, and recovers it
    /// under `profile` from the whole journal.
    fn restart(&mut self, events: usize, profile: Profile<Digest>) {
        self.journal.truncate(events);
        self.cuts.retain(|cut| cut.events <= events);
        self.profile = profile;
        self.machine = self.replay(&self.cuts[0], events, &self.profile);
        self.timer = None;
        let step = self.machine.step(Input::RecoveryComplete).unwrap();
        self.run(step);
    }

    /// Restores `from` under `profile` and replays the journal after it through `events`.
    fn replay(&self, from: &Cut, events: usize, profile: &Profile<Digest>) -> TestMachine {
        let base = from
            .state
            .clone()
            .rebase_opening::<Sha256>(profile)
            .unwrap();
        let mut machine = TestMachine::restore(profile.clone(), base).unwrap();
        for event in &self.journal[from.events..events] {
            machine
                .replay(event.clone())
                .unwrap_or_else(|error| panic!("{:?} must replay: {error}", event.change().kind()));
        }
        machine
    }

    /// Checks that every recorded state is the one its journal prefix recovers, from genesis and
    /// from every earlier recorded state. A state recorded while opening must also be what the
    /// profile that adopted a predecessor recovers.
    fn assert_replays(&self, adopted: &Profile<Digest>) {
        let mut failures = Vec::new();
        for (index, cut) in self.cuts.iter().enumerate() {
            let mut profiles = vec![&cut.profile];
            if cut.profile.protocol().opening() {
                profiles.push(adopted);
            }
            for profile in profiles {
                let live = cut.state.clone().rebase_opening::<Sha256>(profile).unwrap();
                for from in &self.cuts[..=index] {
                    let replayed = self.replay(from, cut.events, profile);
                    if replayed.live_snapshot_for_test() != live {
                        failures.push(format!(
                            "events {}..{} ending in {:?}: live [{}] replayed [{}]",
                            from.events,
                            cut.events,
                            self.journal[..cut.events]
                                .last()
                                .map(|event| event.change().kind()),
                            cut.summary,
                            summary(&replayed),
                        ));
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "replay must recover every live state:\n{}",
            failures.join("\n")
        );
    }
}

/// A journal written while opening and continued after adoption recovers the state the live
/// machine reached, from every recorded state before it.
///
/// While opening, the node skips to view 4, builds on the losing V-QC of view 3, and forwards the
/// losing V-QC of view 6 without leaving the view. After adoption it leaves view 6 through that
/// V-QC, skips to view 8, forwards the winning V-QC of a view it left through a nullification, and
/// takes a late L-QC below both.
#[test]
fn a_journal_that_spans_adoption_replays_to_the_live_state() {
    let me = Participant::new(0);
    let tuning = Tuning::default();
    let mut rivals = Rivals::new();
    rivals.follow(true);
    let c = &rivals.committee;
    let mut winners = Rivals::new();
    winners.follow(false);
    let w = &winners.committee;
    let adopted = profile(winners.adopt(), me, tuning);

    let mut tape = Tape::start(profile(c.config.clone(), me, tuning));
    tape.admit(Artifact::Nullification(c.nullification(View::new(4))));
    tape.timeout();
    tape.admit(Artifact::Vqc(split_vqc(c, View::new(3))));
    tape.admit(Artifact::Nullification(c.nullification(View::new(5))));
    assert_eq!(tape.machine.view(), View::new(6));

    // The node stops once the losing V-QC of its view is forwarded.
    let before = tape.journal.len();
    let job = observe(&mut tape.machine, Artifact::Vqc(split_vqc(c, View::new(6))));
    let step = tape.machine.step(Input::Verified(job.all_valid())).unwrap();
    let forwarded = through_forwarding(&mut tape.machine, step);
    tape.journal.extend(forwarded);
    assert!(tape.journal.len() > before);
    tape.restart(tape.journal.len(), adopted.clone());
    assert_eq!(tape.machine.view(), View::new(7));

    tape.admit(Artifact::Nullification(w.nullification(View::new(8))));
    tape.timeout();
    assert_eq!(tape.machine.view(), View::new(9));
    tape.admit(Artifact::Vqc(split_vqc(w, View::new(5))));
    tape.admit(Artifact::Lqc(quorum(w, leader(w, 2), &[])));

    let kinds = tape
        .journal
        .iter()
        .map(|event| event.change().kind())
        .collect::<Vec<_>>();
    for kind in [
        ChangeKind::ViewSkipped,
        ChangeKind::RunExtended,
        ChangeKind::ArtifactForwarded,
        ChangeKind::ViewAdvanced,
        ChangeKind::FinalityFloorAdvanced,
    ] {
        assert!(
            kinds.contains(&kind),
            "the journal must hold a {kind}: {kinds:?}"
        );
    }
    tape.assert_replays(&adopted);
}

/// A late L-QC below a losing proposal anchor installs its derived V-QC as the anchor, so it
/// needs room for that V-QC as well as for itself. With room for the L-QC alone the floor waits,
/// and it advances once the cache holds both.
#[test]
fn a_late_lqc_below_a_losing_anchor_waits_for_room_for_its_anchor() {
    const VIEWS: u64 = 12;
    let me = Participant::new(0);
    let tuning = Tuning {
        view_retention: ViewDelta::new(VIEWS),
        ..Tuning::default()
    };
    let mut rivals = Rivals::new();
    rivals.follow(true);
    let c = &rivals.committee;
    let mut winners = Rivals::new();
    winners.follow(false);
    let w = &winners.committee;
    let adopted = profile(winners.adopt(), me, tuning);

    // While opening, the node leaves every view through a nullification and then forwards the
    // view's losing V-QC, so it holds two certificates for each retained view. Then it adopts
    // the winner.
    let mut tape = Tape::start(profile(c.config.clone(), me, tuning));
    for view in 1..=VIEWS {
        tape.admit(Artifact::Nullification(c.nullification(View::new(view))));
    }
    for view in 1..=VIEWS {
        tape.admit(Artifact::Vqc(split_vqc(c, View::new(view))));
    }
    assert_eq!(tape.machine.view(), View::new(VIEWS + 1));
    tape.restart(tape.journal.len(), adopted.clone());
    assert_eq!(
        tape.machine.durable.state.proposal_anchor_view(),
        View::new(VIEWS)
    );
    assert_eq!(tape.machine.usable_proposal_anchor_view(), View::zero());

    let occupancy = |machine: &TestMachine| {
        machine.durable.artifact_references.len() + machine.durable.signing_reservations
    };
    let held = occupancy(&tape.machine);
    let room = |spare: usize| {
        let resources = adopted
            .resources()
            .with_max_cached_artifacts(NonZeroUsize::new(held + spare).unwrap());
        Profile::with_limits(
            adopted.protocol().clone(),
            Role::Validator(me),
            tuning,
            resources,
        )
        .unwrap()
    };
    let floor = || Artifact::Lqc(quorum(w, leader(w, 2), &[]));

    tape.restart(tape.journal.len(), room(1));
    assert_eq!(occupancy(&tape.machine), held);
    tape.admit(floor());
    assert!(tape.machine.signing_floor().is_none());

    tape.restart(tape.journal.len(), room(2));
    tape.admit(floor());
    assert!(tape.machine.signing_floor().is_some());
    assert_eq!(tape.machine.usable_proposal_anchor_view(), View::new(2));
}
