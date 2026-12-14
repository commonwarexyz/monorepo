//! Run the claims on production signing, ancestry, and assembly decisions.

use super::{
    claims::{self, inputs},
    environment::model::{
        collector::attempt,
        history::{
            Attempt, Build, Header, Observation, Output, Round, Shares, Voter, evaluate,
            evaluate_at, observes, outputs_admitted,
        },
    },
};

#[test]
fn invalid_pending_vote_triggers_fallback_with_valid_quorum() {
    assert!(claims::conditional_collector_progress(
        &inputs::ConditionalCollectorProgress {
            quorum: 3,
            verified: 1,
            pending: 3,
            valid_pending: 2,
            subject_known: true,
            batchable: true,
            optimistic_success: false,
        }
    ));
    assert!(attempt(3, 1, 3, 2, true, true, false).is_some());
    assert!(attempt(4, 1, 3, 2, true, true, false).is_none());
}

fn proposal(parent: u64, old: u64, payload: u64, time: u64, local: bool, finalized: bool) -> Build {
    Build {
        header: Header { parent, payload },
        captured_payload: old,
        at: time,
        notarized_at: time + 2,
        local,
        finalized,
    }
}

fn round(left: Option<Build>, right: Option<Build>, time: u64) -> Round {
    let voters = (0..4)
        .map(|_| {
            let n = |node: Option<Build>| {
                Some(Attempt {
                    issued: time + 1,
                    signed: node.map(|b| b.header),
                    observed: None,
                    received: 0,
                })
            };
            let d = |node: Option<Build>| {
                Some(Attempt {
                    issued: time + 4,
                    signed: node.map(|b| b.header),
                    observed: node.map(|b| b.header),
                    received: time + 3,
                })
            };
            Voter {
                faulty: false,
                notarize: Shares {
                    left: n(left),
                    right: n(right),
                },
                decision: Shares {
                    left: d(left),
                    right: d(right),
                },
            }
        })
        .collect();
    Round {
        left,
        right,
        left_decided_at: time + 5,
        right_decided_at: time + 5,
        voters,
    }
}

fn retarget_right(row: &mut Round, header: Header) {
    row.right.as_mut().unwrap().header = header;
    for member in &mut row.voters {
        member.notarize.right.as_mut().unwrap().signed = Some(header);
        let attempt = member.decision.right.as_mut().unwrap();
        attempt.signed = Some(header);
        attempt.observed = Some(header);
    }
}

#[test]
fn unequal_final_tips_from_admitted_ordinary_paths() {
    let make = || {
        let mut rows = vec![
            round(None, None, 10),
            round(
                Some(proposal(0, 99, 7, 20, true, true)),
                Some(proposal(0, 99, 7, 20, false, false)),
                20,
            ),
            round(None, None, 30),
            round(None, Some(proposal(2, 7, 9, 40, true, true)), 40),
        ];
        for v in &mut rows[3].voters {
            v.decision.left = None;
        }
        rows
    };
    let rows = make();
    let result = evaluate(4, &rows, 0, 99).unwrap();
    assert!(result.left.sealed && result.right.sealed && result.equal);
    assert_eq!((result.left.view, result.right.view), (2, 4));
    let (result, paired) = evaluate_at(4, &rows, 0, 99, 1).unwrap();
    assert!(result.left.sealed && result.right.sealed && result.equal);
    assert_eq!(paired, Some((7, 7)));
    assert_eq!(evaluate_at(4, &rows, 0, 99, 0).unwrap().1, None);
    assert!(evaluate_at(4, &rows, u64::MAX, 99, 1).is_none());
    let mut left = Observation {
        at: 25,
        entries: vec![Output {
            view: 2,
            parent: 0,
            payload: 7,
        }],
    };
    let mut right = Observation {
        at: 45,
        entries: vec![
            left.entries[0],
            Output {
                view: 4,
                parent: 2,
                payload: 9,
            },
        ],
    };

    assert!(observes(&rows, 0, result.left, true, &left));
    assert!(observes(&rows, 0, result.right, false, &right));
    assert!(outputs_admitted(4, &rows, 0, 99, &left, &right));
    right.at = 44;
    assert!(!observes(&rows, 0, result.right, false, &right));
    assert!(!outputs_admitted(4, &rows, 0, 99, &left, &right));
    right.at = 46;
    right.entries.swap(0, 1);
    assert!(!observes(&rows, 0, result.right, false, &right));
    right.entries.swap(0, 1);
    right.entries[0].view = 1;
    assert!(!observes(&rows, 0, result.right, false, &right));
    right.entries[0].view = 2;
    right.entries[1].parent = 1;
    assert!(!observes(&rows, 0, result.right, false, &right));
    right.entries[1].parent = 2;
    left.entries[0].payload = 8;
    assert!(!observes(&rows, 0, result.left, true, &left));
    left.entries[0].payload = 7;
    let unpublished = Observation {
        at: 0,
        entries: vec![],
    };
    assert!(observes(&rows, 0, result.right, false, &unpublished));
    let lagged = Observation {
        at: 50,
        entries: vec![left.entries[0]],
    };
    assert!(observes(&rows, 0, result.right, false, &lagged));
    let omitted = Observation {
        at: 50,
        entries: vec![right.entries[1]],
    };
    assert!(!observes(&rows, 0, result.right, false, &omitted));
    let mut input = inputs::CausalRotatingPrefix {
        n: 4,
        rows,
        floor: 0,
        payload: 99,
        left,
        right,
    };
    assert!(input.left.entries.len() < input.right.entries.len());
    assert!(claims::causal_rotating_prefix(&input));

    for row in &mut input.rows {
        std::mem::swap(&mut row.left, &mut row.right);
        std::mem::swap(&mut row.left_decided_at, &mut row.right_decided_at);
        for voter in &mut row.voters {
            std::mem::swap(&mut voter.notarize.left, &mut voter.notarize.right);
            std::mem::swap(&mut voter.decision.left, &mut voter.decision.right);
        }
    }
    std::mem::swap(&mut input.left, &mut input.right);
    assert!(input.left.entries.len() > input.right.entries.len());
    assert!(outputs_admitted(
        input.n,
        &input.rows,
        input.floor,
        input.payload,
        &input.left,
        &input.right,
    ));
    assert!(claims::causal_rotating_prefix(&input));

    let mut rows = make();
    retarget_right(
        &mut rows[3],
        Header {
            parent: 1,
            payload: 9,
        },
    );
    assert!(!evaluate(4, &rows, 0, 99).unwrap().right.sealed);
    let mut rows = make();
    rows[1].right.as_mut().unwrap().captured_payload = 6;
    assert!(!evaluate(4, &rows, 0, 99).unwrap().right.sealed);
    let mut rows = make();
    rows[0].voters[0].decision.right = None;
    rows[0].voters[1].decision.right = None;
    assert!(!evaluate(4, &rows, 0, 99).unwrap().right.sealed);
    let mut rows = make();
    retarget_right(
        &mut rows[1],
        Header {
            parent: 0,
            payload: 42,
        },
    );
    let result = evaluate(4, &rows, 0, 99).unwrap();
    assert!(result.left.sealed && !result.right.sealed);
    let mut rows = make();
    for member in &mut rows[1].voters {
        member.decision.left.as_mut().unwrap().observed = Some(Header {
            parent: 1,
            payload: 7,
        });
    }
    assert!(!evaluate(4, &rows, 0, 99).unwrap().left.sealed);
    let mut rows = make();
    for member in &mut rows[1].voters {
        member.decision.left.as_mut().unwrap().received = 21;
    }
    assert!(!evaluate(4, &rows, 0, 99).unwrap().left.sealed);
}

#[cfg(feature = "arbitrary")]
#[test]
fn arbitrary_inputs_drive_claims() {
    use super::fuzz::{Claim, check};
    use arbitrary::{Arbitrary, Unstructured};
    use std::{collections::HashSet, mem::discriminant};

    let mut decoded = HashSet::new();
    for seed in 0..=255u8 {
        let mut bytes = [0; 512];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(i as u8).rotate_left((i % 8) as u32);
        }
        if let Ok(claim) = Claim::arbitrary(&mut Unstructured::new(&bytes)) {
            decoded.insert(discriminant(&claim));
            assert!(check(claim), "claim failed for seed {seed}");
        }
    }
    assert_eq!(decoded.len(), 22);
}

#[test]
fn replayed_vote_and_notarization_bind_distinct_subjects() {
    for notarized in [1, 2] {
        assert!(claims::vote_subjects_follow_round_evidence(
            &inputs::VoteSubjectsFollowRoundEvidence {
                voted: 1,
                notarized
            }
        ));
    }
}

#[test]
fn finalization_receipt_follows_observed_subject_across_replay() {
    use super::environment::model::quorum::{Member, NotarizeReceipt, matching_witness};

    for replayed_notarize in [None, Some(1), Some(2)] {
        let members = [Member {
            faulty: false,
            left: true,
            right: true,
            right_first: false,
            crash: None,
            observed: Some(2),
            replayed_notarize,
            certified: true,
            finalize_at: 6,
            notarization_at: 5,
            local_early_leader: false,
            received_parent_view: 0,
            notarize_receipts: vec![Some(NotarizeReceipt {
                subject: 2,
                issued_at: 4,
            })],
        }];
        assert!(matching_witness(1, &members, &[true], 1).is_none());
        let witness = matching_witness(1, &members, &[true], 2).unwrap();
        assert_eq!(
            (witness.finalizer, witness.notarizer, witness.subject),
            (0, 0, 2)
        );
        assert_eq!(
            (
                witness.notarize_at,
                witness.admitted_at,
                witness.finalize_at
            ),
            (4, 5, 6)
        );
    }
}

#[test]
fn durable_vote_can_recover_only_compatible_issuance() {
    use super::{
        claims::terms::Statement,
        environment::model::replay::{Crash, exposes_pair},
    };

    let crash = Crash {
        view: 5,
        anchor: 2,
        retention: 1,
        floor: 2,
        synced: true,
    };
    let first = Statement::Notarize(1);
    assert!(!exposes_pair(&crash, first, Statement::Notarize(2)));
    assert!(exposes_pair(&crash, first, Statement::Finalize(2)));
    assert!(!exposes_pair(
        &Crash {
            synced: false,
            ..crash
        },
        first,
        Statement::Finalize(2)
    ));
}

#[test]
fn issued_or_replayed_votes_keep_their_ancestry_requirements() {
    use super::environment::model::{
        quorum::{Handoff, Member, NotarizeReceipt, StableTerm, counts},
        replay::Crash,
    };

    let handoff = Handoff {
        parent: 4,
        payload: 42,
        size: 1,
        quorum: 1,
    };
    for crashed in [false, true] {
        let mut members = [Member {
            faulty: false,
            left: true,
            right: true,
            right_first: false,
            crash: crashed.then_some(Crash {
                view: 5,
                anchor: 0,
                retention: 1,
                floor: 0,
                synced: true,
            }),
            observed: None,
            replayed_notarize: None,
            certified: true,
            finalize_at: 6,
            notarization_at: 5,
            local_early_leader: true,
            received_parent_view: 3,
            notarize_receipts: vec![Some(NotarizeReceipt {
                subject: 42,
                issued_at: 4,
            })],
        }];
        assert_eq!(counts(&members, &handoff), Some((1, 0, 0)));
        members[0].local_early_leader = false;
        assert_eq!(counts(&members, &handoff), Some((0, 1, 0)));
        members[0].received_parent_view = 4;
        assert_eq!(counts(&members, &handoff), None);
        members[0].local_early_leader = true;
        assert_eq!(counts(&members, &handoff), None);
        members[0].notarize_receipts[0].as_mut().unwrap().subject = 43;
        assert_eq!(counts(&members, &handoff), Some((1, 0, 0)));

        if let Some(crash) = &mut members[0].crash {
            crash.view = 2;
        }
        let stable_term = |frontier| StableTerm {
            term_start: 1,
            nullify: 2,
            finalize: 3,
            frontier,
        };
        assert_eq!(counts(&members, &stable_term(1)), Some((1, 0, 0)));
        assert_eq!(counts(&members, &stable_term(2)), Some((1, 1, 0)));
    }
}

#[test]
fn implementor_contract_rejects_unbound_acceptance() {
    use crate::impl_spec::admission_binds_epoch;

    assert!(admission_binds_epoch(true, Some(1), 1));
    assert!(!admission_binds_epoch(true, Some(1), 0));
    assert!(!admission_binds_epoch(true, None, 0));
    assert!(admission_binds_epoch(false, None, 0));
}

#[test]
fn epoch_outputs_cross_only_a_matching_closed_boundary() {
    use crate::impl_spec::epoch_outputs_at;
    let segment = |floor, payload| {
        let build = proposal(0, floor, payload, 10, true, true);
        let observation = || Observation {
            at: 15,
            entries: vec![Output {
                view: 1,
                parent: 0,
                payload,
            }],
        };
        inputs::CausalRotatingPrefix {
            n: 4,
            rows: vec![round(Some(build), Some(build), 10)],
            floor: 0,
            payload: floor,
            left: observation(),
            right: observation(),
        }
    };
    let mut epochs = [segment(99, 7), segment(7, 11)];
    assert_eq!(epoch_outputs_at(99, &epochs, 0), Some((7, 7)));
    assert_eq!(epoch_outputs_at(99, &epochs, 1), Some((11, 11)));
    assert_eq!(epoch_outputs_at(99, &epochs, 2), None);
    epochs[1].payload = 42;
    assert_eq!(epoch_outputs_at(99, &epochs, 1), None);
    epochs[1].payload = 7;
    epochs[0].right.entries.clear();
    assert_eq!(epoch_outputs_at(99, &epochs, 1), None);
}

#[test]
fn interface_evidence_rejects_mismatched_inputs() {
    use crate::impl_spec::*;
    let mut boundary = Entry {
        floor: 1,
        participants: 2,
        polynomial: 3,
        namespace: 4,
        timestamp: 9,
        elector_activation: 10,
        deferred_activation: 9,
        deferred_override: None,
    };
    let installed = boundary.parameters();
    assert!(boundary.binds_engine(&installed));
    assert!(installed.deferred && !installed.elector_v1);
    boundary.deferred_override = Some(false);
    assert!(!boundary.binds_engine(&installed));
    boundary.deferred_override = None;
    boundary.polynomial = 0;
    assert!(!boundary.binds_engine(&installed));

    let old = Authority {
        epoch: 3,
        key: 10,
        capability: 1,
    };
    let mut new = Authority {
        epoch: 3,
        key: 10,
        capability: 2,
    };
    assert!(old.allows(&new, None));
    new.key = 11;
    assert!(!old.allows(&new, None));
    let proof = Authorization {
        issuer: 10,
        epoch: 3,
        next_key: 11,
    };
    new.epoch = 4;
    assert!(old.allows(&new, Some(&proof)));
    new.epoch = 5;
    assert!(!old.allows(&new, Some(&proof)));
    let saved = Checkpoint {
        anchor_epoch: 3,
        anchor_key: 10,
        tip_epoch: 4,
        tip_key: 11,
    };
    assert!(!saved.permits_restart(&old, &new));
    new.epoch = 4;
    assert!(saved.permits_restart(&old, &new));

    let check = Verification {
        transcript: 12,
        accepted: true,
    };
    struct Verify;
    impl CertificateCheck for Verify {
        fn verifies(&self, transcript: u64) -> bool {
            transcript == 12
        }
    }
    assert!(check.refines(&Verify));
    assert!(
        !Verification {
            transcript: 13,
            accepted: true
        }
        .refines(&Verify)
    );
    let vote = VoteWitness {
        subject: 12,
        finalized: true,
        at: 10,
    };
    let mut completion = Completion {
        subject: 12,
        accepted: true,
        at: 9,
    };
    assert!(vote.binds_completion(true, &completion));
    assert!(!vote.binds_completion(false, &completion));
    completion.at = 11;
    assert!(!vote.binds_completion(true, &completion));
    assert!(verdict_refines(false, true, None));
    assert!(!verdict_refines(false, true, Some(false)));

    let mut ack = Persistence {
        height: 8,
        hash: 1,
        durable_height: 8,
        canonical_hash: 1,
        persisted_at: 4,
        acknowledged_at: 5,
    };
    assert!(ack.permits_ack());
    let mut restored = ReopenedFloor {
        height: 8,
        hash: 1,
        floor_at: 5,
        crash_at: 6,
        durable_height: 8,
        canonical_hash: 1,
    };
    assert!(restored.binds_receipt(&ack));
    restored.canonical_hash = 2;
    assert!(!restored.binds_receipt(&ack));
    ack.durable_height = 7;
    assert!(!ack.permits_ack());
    let block = CertifiedBlock {
        verified: true,
        certificate_epoch: 2,
        block_epoch: Some(2),
        commitment: 10,
        body_commitment: 10,
        hash: 11,
    };
    let pair = SyncedPair {
        commitment: 10,
        block_hash: 11,
        block_at: 3,
        certificate_at: 5,
    };
    assert!(block.authorizes(11));
    assert!(!block.authorizes(10));
    assert!(!pair.available(&block, 4));
    assert!(pair.available(&block, 5));
    assert!(frame_bounds(
        u32::MAX - 1,
        1,
        u32::MAX - 1,
        u32::MAX,
        u32::MAX,
        u32::MAX
    ));
    assert!(!frame_bounds(
        u32::MAX,
        1,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX
    ));
    assert!(!frame_bounds(8, 1, 8, 9, 8, 9));
    assert!(services_boundary(u64::MAX - 1, u64::MAX, u64::MAX));
    assert!(!services_boundary(5, 8, 5));
    assert!(!services_boundary(5, 8, 7));
    assert!(services_boundary(8, 8, 8));
}

#[test]
fn production_arithmetic_is_lawful() {
    use crate::{
        formal::environment::harness::{FixedEpochs, ThreeFPlusOne},
        impl_spec::{LawfulEpocher, LawfulFaults},
    };

    struct Majority;
    impl LawfulFaults for Majority {
        fn max_faults(n: u32) -> u32 {
            (n - 1) / 2
        }

        fn quorum(n: u32) -> u32 {
            n - Self::max_faults(n)
        }
    }

    for n in (0..=100).chain(u32::MAX - 100..=u32::MAX) {
        assert!(ThreeFPlusOne::quorum_within(n));
        assert!(ThreeFPlusOne::quorum_complements_faults(n));
        assert!(ThreeFPlusOne::quorum_exceeds_faults(n));
        assert!(ThreeFPlusOne::quorums_share_honest(n));
        assert!(ThreeFPlusOne::quorum_honest_exceeds_faults(n));
    }
    assert!(Majority::quorum_complements_faults(5));
    assert!(!Majority::quorums_share_honest(5));
    assert!(!Majority::quorum_honest_exceeds_faults(5));

    for length in [0, 1, 2, 3, 7, u64::MAX / 2, u64::MAX] {
        let fixed = FixedEpochs { length };
        for point in (0..=20).chain(u64::MAX - 20..=u64::MAX) {
            assert!(fixed.contains_height(point));
            assert!(fixed.adjacent(point));
            assert!(fixed.monotone(point, point.saturating_add(length)));
            assert!(fixed.monotone(point / 2, point));
        }
    }
    let fixed = FixedEpochs { length: 10 };
    assert_eq!(fixed.containing(25), Some((2, 20, 29)));
    assert_eq!(fixed.bounds(2), Some((20, 29)));
    assert_eq!(fixed.containing(u64::MAX), None);
    assert_eq!(FixedEpochs { length: 1 }.containing(5), None);
}

#[test]
fn admission_law_separates_epoch_binding() {
    use crate::{
        formal::environment::harness::FixedEpochs,
        impl_spec::{LawfulEpochAdmission, LawfulEpocher, guarantees},
    };

    struct Admission {
        fixed: FixedEpochs,
        checks_epoch: bool,
    }
    impl LawfulEpochAdmission for Admission {
        type Epocher = FixedEpochs;

        fn epocher(&self) -> &FixedEpochs {
            &self.fixed
        }

        fn admits(&self, height: u64, certificate_epoch: u64) -> bool {
            !self.checks_epoch
                || matches!(self.fixed.containing(height), Some((epoch, _, _)) if epoch == certificate_epoch)
        }
    }

    for checks_epoch in [false, true] {
        let admission = Admission {
            fixed: FixedEpochs { length: 10 },
            checks_epoch,
        };
        for height in (0..40).chain(u64::MAX - 5..=u64::MAX) {
            for epoch in 0..5 {
                assert_eq!(
                    admission.binds_epoch(height, epoch),
                    checks_epoch || height / 10 == epoch
                );
                assert!(guarantees::admitted_epoch_contains_height(
                    &admission, height, epoch
                ));
            }
        }
    }
}
