//! Signed closing transcripts. The oracle counts signers at each explicit
//! height before compression and before any certificate verification.

#[cfg(all(any(test, feature = "fuzz"), not(target_arch = "wasm32")))]
pub(crate) mod live;
#[cfg(all(any(test, feature = "fuzz"), not(target_arch = "wasm32")))]
pub(crate) mod payments;

use super::Candidate;
use crate::{
    Epochable,
    multimmit::{
        config::Protocol,
        fuzz::ByteSchedule,
        mocks::{Committee, Ed25519, Fixture},
        types::{
            ChainId, ClosingReport, Context, DigestedLeader, Extension, LeaderBlock, Lqc,
            PathLimits, PaymentReport, Position, ReportBase, TipRecord, Vote, VoteBody,
            genesis_history,
        },
    },
    types::{Height, Participant, Round, View},
};
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_utils::{NZU64, test_rng};
use std::{collections::BTreeMap, sync::Arc};

const WINDOW: usize = 4;

thread_local! {
    static SIGNERS: Committee<Ed25519> = committee();
}

fn committee() -> Committee<Ed25519> {
    let mut c = Committee::<Ed25519>::builder(41, 6)
        .producers(vec![Participant::new(0)])
        .payments(true)
        .limits(
            PathLimits::new(0, 0)
                .with_pipeline_window(WINDOW as u32)
                .unwrap(),
        )
        .build();
    let genesis = c.config.genesis().clone();
    let parameters = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Ed25519, Digest>(NZU64!(3))
        .unwrap();
    c.config = Protocol::from_parameters(Arc::new(parameters), genesis).unwrap();
    (c.signers, c.verifier) =
        Ed25519::committee(&mut test_rng(), c.config.parameters(), &c.network_keys);
    c
}

pub(crate) fn exercise(input: &[u8]) {
    SIGNERS.with(|c| signed(c, &mut ByteSchedule::cycling(input)));
}

fn signed(c: &Committee<Ed25519>, schedule: &mut ByteSchedule<'_>) {
    let genesis = c.config.genesis();
    let initial = genesis.tips()[0];
    let chain = ChainId::new(0);
    let codec = c.codec();
    let leader = LeaderBlock::closing::<Sha256>(
        Round::new(c.config.epoch(), View::new(3)),
        genesis.vqc(),
        None,
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), vec![initial]).unwrap(),
        codec,
    )
    .unwrap();
    let mut parent = initial;
    let headers = (1..=WINDOW)
        .map(|height| {
            let header = Context::new(
                c.config.epoch(),
                chain,
                Height::new(height as u64),
                parent.digest(),
            )
            .unwrap()
            .payment(genesis.lqc())
            .header(Sha256::hash(&[&schedule.take::<8>()]));
            parent = header.block_ref::<Sha256>();
            header
        })
        .collect::<Vec<_>>();
    let mut counts = [0usize; WINDOW];
    let skip = schedule.index() % c.signers.len();
    let mut votes = Vec::new();
    for (i, signer) in c.signers.iter().enumerate() {
        if i == skip {
            continue;
        }
        let count = schedule.index() % (WINDOW + 1);
        for support in &mut counts[..count] {
            *support += 1;
        }
        let base = schedule.index() % (count + 1);
        let report_base = base.checked_sub(1).map_or_else(
            || ReportBase::Inherited(initial),
            |i| ReportBase::Certified(c.da_certificate(headers[i].clone())),
        );
        let reports = ClosingReport::new(vec![
            PaymentReport::new(report_base, headers[base..count].to_vec(), WINDOW).unwrap(),
        ])
        .encode();
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&leader),
            vec![Position::new(0)],
            vec![Extension::empty()],
            codec,
        )
        .unwrap()
        .with_reports(reports);
        votes.push(signer.sign_vote(body).unwrap());
    }

    let mut rng = test_rng();
    let proof = c
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut rng, leader.clone(), &votes, &Sequential)
        .unwrap();
    let decoded = Lqc::decode_cfg(proof.encode(), &codec).unwrap();
    let by_ref = headers
        .iter()
        .map(|h| (h.block_ref::<Sha256>(), h.clone()))
        .collect::<BTreeMap<_, _>>();
    let checked =
        Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &decoded, &mut rng, &Sequential)
            .unwrap()
            .resolve(|block| {
                by_ref
                    .get(&block)
                    .cloned()
                    .ok_or_else(|| super::Error::MissingAncestor(block.encode()))
            })
            .unwrap();
    let expected = headers
        .iter()
        .zip(counts)
        .filter(|(_, n)| *n >= 3)
        .map(|(header, _)| header.block_ref::<Sha256>())
        .collect::<Vec<_>>();
    assert_eq!(
        checked.tips(),
        &[expected.last().copied().unwrap_or(initial)]
    );
    assert_eq!(checked.tail_len(), expected.len() as u64);
    assert_eq!(checked.through(), expected.len() as u64);

    // Keep the original signature and splice in a different signed subject.
    let i = schedule.index() % votes.len();
    let body = votes[i].body().clone();
    let mut report = body.reports().unwrap().to_vec();
    let at = schedule.index() % report.len();
    report[at] ^= 1 << (schedule.byte() % 8);
    votes[i] = Vote::new(
        body.with_reports(report.into()),
        votes[i].attestation().clone(),
    );
    assert!(
        c.verifier
            .assemble_lqc::<_, Sha256, _>(&mut rng, leader, &votes, &Sequential)
            .is_err()
    );
}
