//! Fuzzes closing L-QCs whose votes carry payment reports.
//!
//! The oracle counts the signers whose report reaches each height directly from the votes it
//! builds, independently of report compression and certificate verification.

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
        mocks::{Committee, Fixture, FnDsa},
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

/// Pipeline window, and the number of payment headers built for each input.
const WINDOW: usize = 4;

thread_local! {
    /// Committee shared by every input on this thread, so keys are generated once.
    static SIGNERS: Committee<FnDsa> = committee();
}

/// Builds a six-member payment committee with one producer whose epoch closes at view 3.
fn committee() -> Committee<FnDsa> {
    let mut c = Committee::<FnDsa>::builder(41, 6)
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
        .with_closing_view::<FnDsa, Digest>(NZU64!(3))
        .unwrap();
    c.config = Protocol::from_parameters(Arc::new(parameters), genesis).unwrap();
    (c.signers, c.verifier) =
        FnDsa::committee(&mut test_rng(), c.config.parameters(), &c.network_keys);
    c
}

/// Runs one fuzz input against the shared committee.
pub(crate) fn exercise(input: &[u8]) {
    SIGNERS.with(|c| signed(c, &mut ByteSchedule::cycling(input)));
}

fn signed(c: &Committee<FnDsa>, schedule: &mut ByteSchedule<'_>) {
    // Build the closing leader and a window of payment headers on chain 0.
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

    // One signer abstains. Each other signer reports the headers between a varying base and
    // a varying top, and the oracle counts the reports that reach each height.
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

    // Resolve the decoded L-QC against the built headers. The cut ends at the highest height
    // that at least three reports reach.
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

    // Flip one report bit under the original signature. Assembly must reject the forged vote.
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
