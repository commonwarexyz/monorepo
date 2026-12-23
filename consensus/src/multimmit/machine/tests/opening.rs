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
            capability::{Capability, TimerCommand},
            durability::{
                Change, DomainEvent, DurableJob, SignRequest, SigningCompletion, Snapshot,
            },
            input::{Input, Step, StepError},
            reducer::machine::Machine,
            testing::{EffectExt as _, VerifyJobExt as _},
        },
        mocks::{Committee, FnDsa, keys},
        types::{
            Anchor, Artifact, ChainId, ChainProposal, Context, DigestedLeader, LeaderBlock,
            TipRecord, ViewMessage, Vqc, genesis_history,
        },
    },
    types::{Height, Participant, Round, View},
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
    let witness = quorum(
        &winners.committee,
        leader(&winners.committee, 7),
        &vec![empty_report(&winners.committee); 5],
    );
    let selected = Selected::verify::<Sha256, _>(
        &winners.committee.config,
        &winners.committee.verifier,
        &witness,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    let adopted = winners.committee.config.clone().adopt(&selected).unwrap();
    assert_eq!(adopted.predecessor(), Some(rivals.short.id()));
    let (mut machine, jobs) = recover(checkpoint, profile(adopted, me, tuning())).unwrap();
    assert_eq!(votes(&jobs), reserved_votes);
    assert_eq!(machine.view(), parent.next());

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
    let jobs = admit(
        &mut machine,
        Artifact::Vqc(split_vqc(&winners.committee, parent)),
    )
    .unwrap();
    let unused = matches!(stopped, Stopped::Forwarded | Stopped::Exited);
    let proposed = proposal(&jobs).map(|(_, block)| block.predecessor());
    assert_eq!(proposed, unused.then(|| Some(rivals.short.id())));
}
