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
