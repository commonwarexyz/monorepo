//! A validator that opens a successor epoch on several candidates, before and after the committee
//! selects one.

use super::fixtures::{TestMachine, observe};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        config::{Profile, Protocol, Role, Tuning},
        epoch::{
            Candidate, PriorParticipation,
            fixtures::{leader, quorum},
            tests::{close, configure, payment_committee},
        },
        machine::{
            capability::{Capability, TimerCommand},
            durability::{DurableJob, SignRequest, Snapshot},
            input::{Input, Step, StepError},
            reducer::machine::Machine,
            testing::{EffectExt as _, VerifyJobExt as _},
        },
        mocks::{Committee, FnDsa, keys},
        types::{
            Anchor, Artifact, ChainId, ChainProposal, Context, LeaderBlock, TipRecord,
            genesis_history,
        },
    },
    types::{Height, Participant, Round, View},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use rstest::rstest;
use std::{collections::VecDeque, num::NonZeroUsize, sync::Arc};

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

/// Returns the views `jobs` sign votes in.
fn votes(jobs: &[Job]) -> Vec<u64> {
    jobs.iter()
        .filter_map(|job| match job.request().sign_one() {
            Some(SignRequest::Vote(body)) => Some(body.view().get()),
            _ => None,
        })
        .collect()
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
