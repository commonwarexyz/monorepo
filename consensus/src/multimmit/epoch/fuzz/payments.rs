//! Competing closing quorums, successor selection and durable payment delivery.
//! Model the cut from each signer's explicit choices, before encoding any reports.

use crate::{
    Epochable as _,
    multimmit::{
        config::Protocol,
        epoch::{
            Candidate, Checkpoint, CheckpointConfig, PriorParticipation, Selected,
            fixtures::{configure, leader, payment_committee, quorum, vote_body},
        },
        fuzz::ByteSchedule,
        marshal::{
            OutputIndex,
            boundary::Request,
            handoff::{Delivery, Handoff},
        },
        mocks::{Committee, Ed25519},
        types::{
            Activity, ClosingReport, Context, DigestedLeader, PaymentReport, ReportBase,
            TransactionBlockHeader,
        },
    },
    types::{Height, Participant, View},
};
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Hasher as _, Sha256, ed25519, sha256::Digest as D};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
use commonware_utils::test_rng;
use std::{collections::BTreeMap, sync::Arc};

type Roster = Committee<Ed25519>;
type Header = TransactionBlockHeader<D>;

/// Both quorums use the same six signed votes. The producer can conceal its
/// certificate and lie in its own report, but four honest receipt signers
/// will report at least the receipted height.
fn endings(c: &Roster, schedule: &mut ByteSchedule<'_>) -> ([Arc<Candidate<D>>; 2], Vec<Header>) {
    let genesis = c.config.genesis();
    let initial = genesis.tips()[0];
    let mut parent = initial;
    let depth = 1 + schedule.index() % 4;
    let headers: Vec<_> = (0..depth)
        .map(|_| {
            let header = Context::new(
                c.config.epoch(),
                initial.chain(),
                Height::new(parent.height().get() + 1),
                parent.digest(),
            )
            .unwrap()
            .payment(genesis.lqc())
            .header(Sha256::hash(&[&schedule.take::<8>()]));
            parent = header.block_ref::<Sha256>();
            header
        })
        .collect();

    let mut rng = test_rng();
    let paid = schedule.index() % (depth + 1);
    let outsider = 1 + schedule.index() % 5;
    if paid > 0 {
        let shares = (0..6)
            .filter(|&i| i != outsider)
            .map(|i| c.da_vote(Participant::from_usize(i), headers[paid - 1].clone()))
            .collect::<Vec<_>>();
        let receipt = c
            .verifier
            .assemble_receipt(&mut rng, &shares, &Sequential)
            .unwrap();
        assert!(c.verifier.verify_receipt(&mut rng, &receipt, &Sequential));
    }

    let block = leader(c, 5 + u64::from(schedule.byte() % 4));
    let subject = DigestedLeader::new::<Sha256>(&block);
    let mut support = [0; 6];
    let mut votes = Vec::with_capacity(6);
    for (i, signer) in c.signers.iter().enumerate() {
        let min = if i == 0 || i == outsider { 0 } else { paid };
        let count = min + schedule.index() % (depth + 1 - min);
        support[i] = count;
        let mut suffix = headers[..count].to_vec();
        if i == 0 && schedule.byte() & 1 != 0 && !suffix.is_empty() {
            // A signed rival branch cannot contribute to coverage of the real one.
            suffix.truncate(1);
            suffix[0] = suffix[0].context().header(Sha256::hash(&[b"rival"]));
            support[i] = 0;
        }
        let report = ClosingReport::<Ed25519, D>::new(vec![
            PaymentReport::new(ReportBase::Inherited(initial), suffix, 4).unwrap(),
        ])
        .encode();
        votes.push(
            signer
                .sign_vote(vote_body(c, subject, Some(&report)))
                .unwrap(),
        );
    }
    let mut omitted = [0, 1, 2, 3, 4, 5];
    schedule.shuffle(&mut omitted);
    let candidates = [omitted[0], omitted[1]].map(|skip| {
        let mut subset = votes.clone();
        subset.remove(skip);
        let proof = c
            .verifier
            .assemble_lqc::<_, Sha256, _>(&mut rng, block.clone(), &subset, &Sequential)
            .unwrap();
        let candidate =
            Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut rng, &Sequential)
                .unwrap()
                .finish()
                .unwrap();
        // n = 6, f = 1. A height needs three distinct reports in the chosen five.
        let length = (1..=depth)
            .take_while(|height| {
                support
                    .iter()
                    .enumerate()
                    .filter(|(i, top)| *i != skip && *top >= height)
                    .count()
                    >= 3
            })
            .count();
        assert!(length >= paid);
        let expected = headers[..length]
            .last()
            .map_or(initial, |h| h.block_ref::<Sha256>());
        assert_eq!(candidate.tips(), &[expected]);
        assert_eq!(candidate.tail_len(), length as u64);
        assert_eq!(candidate.through(), c.config.start_index() + length as u64);
        candidate
    });
    assert_ne!(candidates[0].id(), candidates[1].id());
    (candidates, headers)
}

async fn select_ending(
    context: &deterministic::Context,
    old: &Roster,
    next: &Roster,
    prior: PriorParticipation,
    candidates: &[Arc<Candidate<D>>; 2],
    schedule: &mut ByteSchedule<'_>,
) -> (Protocol<D>, Selected<D>) {
    let request = Request::<Sha256, _, _>::new(&old.config, &old.verifier, &next.verifier).unwrap();
    let open = |held: &[Arc<Candidate<D>>]| {
        next.config
            .clone()
            .open_successor(request.sources(), prior.clone(), held, |_| true)
            .unwrap()
    };
    let [winner, other] = candidates;
    let opening = open(candidates);
    let mut follower = open(std::slice::from_ref(other));
    let mut voter = next.clone();
    configure(&mut voter, opening.clone());
    let witness = quorum(&voter, leader(&voter, 1), &[]);
    let mut rng = test_rng();
    assert!(
        request
            .verify(
                other.proof().clone(),
                witness.encode(),
                &mut rng,
                &Sequential
            )
            .is_err()
    );
    request
        .verify(
            winner.proof().clone(),
            witness.encode(),
            &mut rng,
            &Sequential,
        )
        .unwrap();
    let select = |protocol: &Protocol<D>| {
        Selected::verify::<Sha256, _>(
            protocol,
            &voter.verifier,
            &witness,
            &mut test_rng(),
            &Sequential,
        )
    };
    assert!(select(&follower).is_err());
    // Losing the process before acquisition finishes must not consume the
    // request or change the node's first proposal preference.
    let bootstrap = || request.bootstrap(context.child("acquire"), "follower");
    let mut held = bootstrap().await.unwrap();
    held.remember(other).await.unwrap();
    let hint = Activity::<Ed25519, D>::CandidateRequired {
        id: winner.id(),
        view: View::new(1),
        certified: false,
    };
    assert_eq!(held.needed(&hint).await.unwrap(), Some(winner.id()));
    if schedule.byte() & 1 != 0 {
        drop(held);
        held = bootstrap().await.unwrap();
        assert_eq!(held.needed(&hint).await.unwrap(), Some(winner.id()));
    }
    held.remember(winner).await.unwrap();
    assert_eq!(held.needed(&hint).await.unwrap(), None);
    assert_eq!(held.held().unwrap(), &[other.id(), winner.id()]);
    follower = follower
        .acquire(std::slice::from_ref(winner), |c| {
            held.held().unwrap().contains(&c.id())
        })
        .unwrap();
    let selected = select(&follower).unwrap();
    assert_eq!(
        selected.checkpoint(),
        select(&opening).unwrap().checkpoint()
    );
    assert_eq!(selected.candidate().id(), winner.id());

    (follower, selected)
}

pub(crate) fn exercise(input: &[u8]) {
    let mut schedule = ByteSchedule::cycling(input);
    let hops = 1 + schedule.index() % 4;
    deterministic::Runner::default().start(|context| async move {
        let mut old = payment_committee::<Ed25519>(0, 1);
        let mut last_seen = BTreeMap::new();
        let mut index = 0;
        for epoch in 1..=hops {
            let (candidates, headers) = endings(&old, &mut schedule);
            for key in &old.identities {
                last_seen.insert(key.clone(), old.config.epoch());
            }
            let mut next = payment_committee::<Ed25519>(epoch as u64, 1);
            if schedule.byte() & 1 == 0 {
                next.network_keys.clone_from(&old.network_keys);
                next.identities.clone_from(&old.identities);
                let config = next.config.clone();
                configure(&mut next, config);
            }
            let prior = PriorParticipation::Explicit(
                next.identities
                    .iter()
                    .map(|key| last_seen.get(key).copied())
                    .collect(),
            );
            let (follower, selected) =
                select_ending(&context, &old, &next, prior, &candidates, &mut schedule).await;
            let winner = &candidates[0];
            let frozen = OutputIndex::new(index);
            let reopen = || {
                Handoff::open::<Sha256, _, _>(
                    context.child("link"),
                    "payments",
                    selected.clone(),
                    frozen,
                    |_| async { unreachable!("all paths were included in the reports") },
                )
            };
            let mut link = reopen().await.unwrap();
            let mut expected = Vec::new();
            for header in headers.iter().take(winner.tail_len() as usize) {
                index += 1;
                expected.push(Delivery::Payment {
                    index: OutputIndex::new(index),
                    block: header.block_ref::<Sha256>(),
                });
            }
            expected.push(Delivery::End {
                epoch: old.config.epoch(),
                through: OutputIndex::new(index),
                proof: winner.id(),
            });
            let crash = schedule.index() % (expected.len() + 1);
            for (i, item) in expected.into_iter().enumerate() {
                assert_eq!(link.pending(), Some(item));
                if i == crash {
                    drop(link);
                    link = reopen().await.unwrap();
                    assert_eq!(link.pending(), Some(item));
                }
                link = link.acknowledge(item).await.unwrap();
            }
            drop(link);
            let link = reopen().await.unwrap();
            assert_eq!(link.pending(), None);
            let active = link.activate(follower).unwrap();
            assert_eq!(active.start_index(), index);
            assert_eq!(active.predecessor(), Some(winner.id()));
            let cfg = CheckpointConfig::for_parameters::<ed25519::PublicKey>(active.parameters());
            let checkpoint = Checkpoint::decode_cfg(selected.checkpoint().encode(), &cfg).unwrap();
            let resumed = Protocol::resume(active.parameters().clone(), checkpoint).unwrap();
            assert_eq!(resumed.genesis(), active.genesis());
            configure(&mut next, resumed);
            old = next;
        }
    });
}

#[test]
fn competing_cuts_resume_at_each_acknowledgement() {
    for input in [&[][..], &[3, 1, 4, 2, 5, 9], &[255; 17], &[2, 0, 3, 8]] {
        exercise(input);
    }
}
