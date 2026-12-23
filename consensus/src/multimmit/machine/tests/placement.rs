//! Placement of producer blocks reported from local finality.

use super::{
    fixtures::{
        Harness, TestMachine, attestation, digest, leader, leader_extending_vqc, lqc, observe,
        start_profile, symbolic_nullification, view_messages, view_vote, vqc,
    },
    history::admit,
};
use crate::{
    multimmit::{
        machine::{
            input::Input,
            testing::{Drive as _, SymbolicPersistence, Until},
        },
        mocks::FnDsa,
        types::{
            Activity, Artifact, CertificateId, DigestedLeader, Extension, FinalityId, LeaderBlock,
            Placement, Position, SignedLeaderBlock, Vote, VoteBody,
        },
    },
    types::{Height, View, ViewDelta},
};
use commonware_cryptography::{Sha256, sha256::Digest};

type TestActivity = Activity<FnDsa, Digest>;

/// A vote for `proposed` that extends chain 0 by one block above its proposed tip.
fn extending_vote(
    machine: &TestMachine,
    proposed: &LeaderBlock<FnDsa, Digest>,
    signer: u32,
) -> Vote<FnDsa, Digest> {
    let codec = machine.profile().codec();
    let mut extensions = vec![Extension::empty(); codec.chains()];
    extensions[0] = Extension::new(vec![digest(b"extension")], 1).unwrap();
    let body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(proposed),
        vec![Position::new(0); codec.chains()],
        extensions,
        codec,
    )
    .unwrap();
    Vote::new(body, attestation(signer))
}

fn placed(activities: &[TestActivity]) -> Vec<&TestActivity> {
    activities
        .iter()
        .filter(|activity| matches!(activity, Activity::Placed { .. }))
        .collect()
}

/// Returns the identifier and fact of every reported proof.
fn proven(activities: &[TestActivity]) -> Vec<(CertificateId<Digest>, FinalityId<Digest>)> {
    activities
        .iter()
        .filter_map(|activity| match activity {
            Activity::Proven { proof, fact } => {
                assert_eq!(proof.lqc().id::<Sha256>(), proof.id());
                Some((proof.id(), fact.id()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn direct_finality_places_the_final_sweep_above_the_leaders_history() {
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let proposed = leader(&machine, 2);

    // Admitting the proposal reports its history record but places no block.
    let proposal = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(proposed.clone(), attestation(0))),
    );
    let accepted = machine.verify(&proposal, true, Until::CursorAdvance);
    assert!(accepted.activities().iter().any(|activity| matches!(
        activity,
        Activity::HistoryAccepted { view, .. } if *view == View::new(2)
    )));
    assert!(placed(accepted.activities()).is_empty());

    // A quorum of votes that extend chain 0 finalizes the leader directly.
    let mut reports = Vec::new();
    for signer in 0..6 {
        let vote = Artifact::Vote(extending_vote(&machine, &proposed, signer));
        let vote = observe(&mut machine, vote);
        let step = machine.verify(&vote, true, Until::CursorAdvance);
        reports.extend(step.activities().iter().cloned());
        machine.drain_persisting(step);
    }
    let fact = reports
        .iter()
        .rev()
        .find_map(|activity| match activity {
            Activity::LeaderFinalized { fact } | Activity::LeaderFinalityUpdated { fact } => {
                Some(fact)
            }
            _ => None,
        })
        .expect("a quorum of votes must finalize the leader");
    assert!(
        fact.settled()[0],
        "chain 0 must settle when every voter supports the extension"
    );
    let extension = fact.blocks()[0];
    assert_eq!(extension.height(), Height::new(1));

    // Placement is reported once, for the only chain the sweep moves.
    let [
        Activity::Placed {
            view,
            evidence: _,
            history,
            placed,
        },
    ] = placed(&reports)[..]
    else {
        panic!("finality must report placement once: {reports:?}");
    };
    assert_eq!(*view, View::new(2));
    assert_eq!(*history, proposed.history());
    assert_eq!(
        placed,
        &vec![Placement::new(extension, Height::zero(), Height::new(1))]
    );

    // Later certificates report only themselves.
    let report = |machine: &mut TestMachine, signers: core::ops::Range<u32>| {
        let votes = signers
            .map(|signer| extending_vote(machine, &proposed, signer))
            .collect::<Vec<_>>();
        let certificate = Artifact::Lqc(lqc(machine, proposed.clone(), &votes));
        let id = certificate.id::<Sha256>().certificate();
        let pending = observe(machine, certificate);
        let step = machine.verify(&pending, true, Until::CursorAdvance);
        let reported = proven(step.activities());
        machine.drain_persisting(step);
        (id, reported)
    };
    let (id, reported) = report(&mut machine, 0..5);
    assert_eq!(reported, vec![(id, FinalityId::Lqc(id))]);
    let (id, reported) = report(&mut machine, 1..6);
    assert_eq!(reported, vec![(id, FinalityId::Lqc(id))]);
}

#[test]
fn certificate_finality_places_only_once_the_leaders_history_is_known() {
    let run = |known_parent: bool| {
        let profile = Harness::observer().participants(6).profile();
        let (mut machine, _) = start_profile(profile);
        let mut proposed = leader(&machine, 2);
        if known_parent {
            let proposal =
                Artifact::LeaderBlock(SignedLeaderBlock::new(proposed.clone(), attestation(0)));
            let proposal = observe(&mut machine, proposal);
            let step = machine.verify(&proposal, true, Until::CursorAdvance);
            machine.drain_persisting(step);
        } else {
            // Without the parent, the leader's history cannot be reconstructed.
            proposed = LeaderBlock::new(
                proposed.round(),
                CertificateId::new(digest(b"missing parent")),
                proposed.history(),
                proposed.proposals().to_vec(),
                machine.profile().codec(),
            )
            .unwrap();
        }
        let votes = (0..5)
            .map(|signer| extending_vote(&machine, &proposed, signer))
            .collect::<Vec<_>>();
        let certificate = Artifact::Lqc(lqc(&machine, proposed, &votes));
        let id = certificate.id::<Sha256>().certificate();
        let certificate = observe(&mut machine, certificate);
        let step = machine.verify(&certificate, true, Until::CursorAdvance);
        assert!(
            step.activities()
                .iter()
                .any(|activity| matches!(activity, Activity::LeaderFinalized { .. }))
        );

        // The certificate is reported either way.
        assert_eq!(proven(step.activities()), vec![(id, FinalityId::Lqc(id))]);
        placed(step.activities()).len()
    };
    assert_eq!(run(true), 1);
    assert_eq!(run(false), 0);
}

/// Views that end in a V-QC extend the history without a proof. However long that lasts, the
/// reporter gets every record as soon as its leader is admitted.
#[test]
fn every_record_of_a_long_unproven_run_is_reported() {
    const LAST: u64 = 50;
    let (mut machine, _) = Harness::observer()
        .participants(6)
        .retention(ViewDelta::new(4))
        .start();
    let mut block = leader(&machine, 1);
    for view in 1..=LAST {
        let messages = view_messages(&machine, &block, &[0, 1, 2], &[3, 4]);
        let parent = vqc(&machine, block.clone(), &messages);
        let history = block.history();
        let proposal = SignedLeaderBlock::new(block, attestation(0));
        let activities = admit(&mut machine, Artifact::LeaderBlock(proposal));
        assert!(activities.iter().any(|activity| matches!(
            activity,
            Activity::HistoryAccepted { commitment, .. } if *commitment == history
        )));
        admit(&mut machine, Artifact::Vqc(parent.clone()));
        (block, _) = leader_extending_vqc(&machine, view + 1, &parent);
    }
}

/// The first report of a proof may have reached no Marshal, so a restarted engine reports the one
/// it retains again, however far its view has moved on.
#[test]
fn recovery_reports_the_signing_floor_proof() {
    for behind in [0, 6] {
        let profile = Harness::observer()
            .participants(6)
            .retention(ViewDelta::new(2))
            .profile();
        let (mut machine, _) = start_profile(profile.clone());
        let block = leader(&machine, 5);
        let votes = (0..5)
            .map(|signer| view_vote(&machine, &block, signer))
            .collect::<Vec<_>>();
        let certificate = Artifact::Lqc(lqc(&machine, block, &votes));
        let id = certificate.id::<Sha256>().certificate();
        assert_eq!(proven(&admit(&mut machine, certificate)).len(), 1);
        for view in 6..6 + behind {
            let exit = symbolic_nullification(&machine, View::new(view), view);
            admit(&mut machine, Artifact::Nullification(exit));
        }

        let mut restored =
            TestMachine::restore(profile, machine.checkpoint_cut().unwrap()).unwrap();
        let recovery = restored.step(Input::RecoveryComplete).unwrap();
        let (effects, mut activities) = recovery.into_parts();
        restored.drain_reporting(
            &mut SymbolicPersistence,
            effects,
            Until::CursorAdvance,
            &mut activities,
        );
        let [(reported, _)] = proven(&activities)[..] else {
            panic!("recovery must report the proof once: {activities:?}");
        };
        assert_eq!(reported, id);
    }
}

#[test]
fn an_lqc_verified_below_the_finality_floor_still_places() {
    let profile = Harness::observer()
        .participants(6)
        .retention(ViewDelta::new(2))
        .profile();
    let (mut machine, _) = start_profile(profile);
    let proposed = leader(&machine, 2);
    let votes = (0..5)
        .map(|signer| extending_vote(&machine, &proposed, signer))
        .collect::<Vec<_>>();
    let certificate = Artifact::Lqc(lqc(&machine, proposed, &votes));
    let id = certificate.id::<Sha256>();
    let pending = observe(&mut machine, certificate);

    // Nullifications retire the certificate's view before its verification completes.
    let mut activities = Vec::new();
    for view in 1..=4 {
        let exit = symbolic_nullification(&machine, View::new(view), view);
        activities.extend(admit(&mut machine, Artifact::Nullification(exit)));
    }
    assert!(machine.retention_floor() >= View::new(2));
    let verified = machine.verify(&pending, true, Until::CursorAdvance);
    let (effects, reported) = verified.into_parts();
    activities.extend(reported);
    machine.drain_reporting(
        &mut SymbolicPersistence,
        effects,
        Until::CursorAdvance,
        &mut activities,
    );

    // The retired certificate updates no pool, but its own fact still places the extension.
    assert!(
        activities
            .iter()
            .all(|activity| !matches!(activity, Activity::LeaderFinalized { .. }))
    );
    let [
        Activity::Placed {
            view,
            evidence,
            placed,
            ..
        },
    ] = placed(&activities)[..]
    else {
        panic!("the verified certificate must report placement once: {activities:?}");
    };
    assert_eq!(*view, View::new(2));
    assert_eq!(*evidence, FinalityId::Lqc(id.certificate()));
    assert_eq!(proven(&activities), vec![(id.certificate(), *evidence)]);
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].tip().height(), Height::new(1));
    assert_eq!(placed[0].above(), Height::zero());
}

#[test]
fn machine_reports_proposal_and_extension_placement_halts() {
    use crate::multimmit::{
        machine::PlacementHalts,
        types::{Anchor, ChainProposal},
    };

    // Proposal pass halt: chain 0 and chain 1 each propose one block, five voters endorse chain 1,
    // and only three (below 3f + 1 = 4) endorse chain 0, so chain 0 falls short and defers chain 1.
    let profile = Harness::observer().participants(6).profile();
    let (mut machine, _) = start_profile(profile);
    let protocol = machine.profile().protocol();
    let codec = protocol.codec_config();
    let proposals = protocol
        .genesis()
        .tips()
        .iter()
        .enumerate()
        .map(|(index, tip)| {
            let payloads = if index < 2 {
                vec![digest(format!("proposed {index}").as_bytes())]
            } else {
                Vec::new()
            };
            ChainProposal::new(
                tip.chain(),
                Anchor::Tip(*tip),
                payloads,
                codec.pipeline_depth(),
            )
            .unwrap()
        })
        .collect();
    let proposed = LeaderBlock::new(
        leader(&machine, 1).round(),
        protocol.genesis().vqc(),
        leader(&machine, 1).history(),
        proposals,
        codec,
    )
    .unwrap();
    let proposal = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(proposed.clone(), attestation(0))),
    );
    let accepted = machine.verify(&proposal, true, Until::CursorAdvance);
    assert_eq!(accepted.placement_halts(), PlacementHalts::default());

    let mut votes = Vec::new();
    for signer in 0..5u32 {
        let mut positions = vec![Position::new(0); codec.chains()];
        if signer < 3 {
            positions[0] = Position::new(1);
        }
        positions[1] = Position::new(1);
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&proposed),
            positions,
            vec![Extension::empty(); codec.chains()],
            codec,
        )
        .unwrap();
        votes.push(Vote::new(body, attestation(signer)));
    }
    let certificate = Artifact::Lqc(lqc(&machine, proposed, &votes));
    let certificate = observe(&mut machine, certificate);
    let step = machine.verify(&certificate, true, Until::CursorAdvance);
    assert_eq!(
        step.placement_halts(),
        PlacementHalts {
            proposal: 1,
            extension: 0,
        }
    );

    // Extension pass halt: on an empty proposal, all five voters extend chain 1 (finalizing its
    // extension), while two voters extend chain 0 (leaving chain 0 unsettled, since 2 + 1 > f = 1).
    let (mut machine, _) = start_profile(Harness::observer().participants(6).profile());
    let proposed = leader(&machine, 1);
    let codec = machine.profile().codec();
    let proposal = observe(
        &mut machine,
        Artifact::LeaderBlock(SignedLeaderBlock::new(proposed.clone(), attestation(0))),
    );
    machine.verify(&proposal, true, Until::CursorAdvance);
    let mut votes = Vec::new();
    for signer in 0..5u32 {
        let mut extensions = vec![Extension::empty(); codec.chains()];
        if signer < 2 {
            extensions[0] = Extension::new(vec![digest(b"chain0 ext")], 1).unwrap();
        }
        extensions[1] = Extension::new(vec![digest(b"chain1 ext")], 1).unwrap();
        let body = VoteBody::for_leader(
            DigestedLeader::new::<Sha256>(&proposed),
            vec![Position::new(0); codec.chains()],
            extensions,
            codec,
        )
        .unwrap();
        votes.push(Vote::new(body, attestation(signer)));
    }
    let certificate = Artifact::Lqc(lqc(&machine, proposed, &votes));
    let certificate = observe(&mut machine, certificate);
    let step = machine.verify(&certificate, true, Until::CursorAdvance);
    assert_eq!(
        step.placement_halts(),
        PlacementHalts {
            proposal: 0,
            extension: 1,
        }
    );
}
