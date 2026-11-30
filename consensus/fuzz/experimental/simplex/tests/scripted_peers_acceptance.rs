use commonware_consensus_fuzz_simplex::scripted_peers::{
    Action, Cap, Checks, Encoding, FinalizationFirst, FuzzInput, HARNESS_LABEL, Honest, KINDS,
    Kind, LINK_DELAY, Layout, MAX_ACTIONS, MAX_RUN_TIME, MAX_Z_MESSAGES, NOTARIZE_WAIT,
    OUTBOUND_LABEL, Options, Origin, PHASES, PROPOSAL_WAIT, Place, Plant, Point, REPORTED_LABEL,
    RUNTIME_SEED, SETTLE_WAIT, STEP_GAP, Schedule, Script, Stage, StageTable, TIMEOUT_WAIT, Unsent,
    VIEWS, VoteKind, Wait, Which, WireKind, accept, expand, run, run_with,
};
use std::{
    collections::BTreeSet,
    panic::{self, AssertUnwindSafe},
    time::Duration,
};

type DeliveryGroups = Vec<(u64, Vec<(usize, WireKind, u64)>)>;

fn action(kind: Kind, view: u64, phase: u8) -> Action {
    Action::new(kind, view, phase)
}

fn script(actions: impl IntoIterator<Item = Action>) -> Script {
    Script::new(actions.into_iter().collect())
}

fn options(plant: Plant, checks: Checks) -> Options {
    Options {
        plant,
        checks,
        ..Options::default()
    }
}

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("control must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&'static str>()
                .map(|text| (*text).to_owned())
        })
        .unwrap_or_else(|| "<non-string panic>".to_owned())
}

fn assert_i3(outcome: &commonware_consensus_fuzz_simplex::scripted_peers::Outcome) {
    assert_eq!(outcome.cap, None, "baseline must run all three views");
    assert_eq!(outcome.outbound.notarize, VIEWS);
    assert_eq!(outcome.outbound.finalize, VIEWS);
    let finalized: BTreeSet<_> = outcome
        .reported
        .finalizations
        .iter()
        .map(|(view, _)| *view)
        .collect();
    assert_eq!(finalized, BTreeSet::from([1, 2, 3]));
}

fn assert_i4(schedule: &Schedule) {
    assert_eq!(
        schedule.check(),
        Ok(()),
        "accepted schedule must satisfy A4 to A6"
    );
}

fn view_messages(schedule: &Schedule, view: u64) -> Vec<(VoteKind, Option<Which>, Origin, Place)> {
    schedule
        .messages
        .iter()
        .filter(|message| message.view == view)
        .map(|message| {
            (
                message.vote,
                message.proposal,
                message.origin,
                message.place,
            )
        })
        .collect()
}

fn assert_no_early_admission_failure(
    outcome: &commonware_consensus_fuzz_simplex::scripted_peers::Outcome,
) {
    for stage in [Stage::S1, Stage::S2, Stage::S3, Stage::S4] {
        assert_eq!(
            outcome.count(stage),
            0,
            "unexpected admission stage {stage:?}"
        );
    }
}

#[test]
fn scripted_peers_layouts_and_encodings_match_the_frozen_mapping() {
    assert_eq!(Layout::BUILD, Layout::Direct);
    assert_eq!(Encoding::BUILD, Encoding::Shipped);
    assert_eq!(Plant::BUILD, Plant::None);
    assert_eq!(KINDS, 13);
    assert_eq!(PHASES, 4);
    assert_eq!(VIEWS, 3);
    assert_eq!(MAX_ACTIONS, 12);
    assert_eq!(MAX_Z_MESSAGES, 30);
    assert_eq!(
        Kind::ALL,
        [
            Kind::None,
            Kind::Withhold,
            Kind::Nullify,
            Kind::EarlyFinalize,
            Kind::Reorder,
            Kind::Delay,
            Kind::Duplicate,
            Kind::Split,
            Kind::BadContents,
            Kind::ConflictingNotarize,
            Kind::ConflictingFinalize,
            Kind::NullifyFinalize,
            Kind::HonestFinalizationFirst,
        ]
    );

    for byte in u8::MIN..=u8::MAX {
        let expected = action(
            Kind::ALL[usize::from(byte) % KINDS],
            1 + (u64::from(byte) / KINDS as u64) % VIEWS,
            ((usize::from(byte) / (KINDS * VIEWS as usize)) % PHASES) as u8,
        );
        assert_eq!(Action::from_byte(byte), expected);
        assert_eq!(
            Script::decode(&[byte], Layout::Direct, Encoding::Shipped).actions,
            vec![expected]
        );

        let shuffled = byte.wrapping_mul(73).wrapping_add(41);
        assert_eq!(
            Script::decode(&[byte], Layout::Direct, Encoding::ShuffledBytes).actions,
            vec![Action::from_byte(shuffled)]
        );

        let neutral = action(
            Kind::ALL[(usize::from(byte) % KINDS + 6) % KINDS],
            expected.view,
            expected.phase,
        );
        assert_eq!(
            Script::decode(&[byte], Layout::Direct, Encoding::NeutralDefault).actions,
            vec![neutral]
        );
    }

    let baseline = accept(expand(&Script::default()));
    for len in 0..=MAX_ACTIONS {
        let zeros = vec![0; len];
        let direct = Script::decode(&zeros, Layout::Direct, Encoding::Shipped);
        assert_eq!(accept(expand(&direct)), baseline);
        assert!(
            Script::decode(&zeros, Layout::Stream, Encoding::Shipped)
                .actions
                .is_empty()
        );
        let neutral = Script::decode(&zeros, Layout::Direct, Encoding::NeutralDefault);
        assert_eq!(accept(expand(&neutral)), baseline);
    }

    let long: Vec<_> = (0..MAX_ACTIONS + 8).map(|value| value as u8).collect();
    let decoded = Script::decode(&long, Layout::Direct, Encoding::Shipped);
    assert_eq!(decoded.actions.len(), MAX_ACTIONS);
    assert_eq!(
        decoded.actions,
        long[..MAX_ACTIONS]
            .iter()
            .copied()
            .map(Action::from_byte)
            .collect::<Vec<_>>()
    );

    let typed = FuzzInput::from_bytes(&long);
    assert_eq!(typed.script, decoded);
    assert_eq!(typed.runtime_seed, RUNTIME_SEED);
}

#[test]
fn scripted_peers_alphabet_reaches_only_allowed_admission_outcomes() {
    for kind in Kind::ALL {
        let view = if kind.leader_only() { 1 } else { 2 };
        let input = script([action(kind, view, 1)]);
        let raw = expand(&input);
        assert_eq!(raw, expand(&input), "expansion changed for {kind:?}");
        let accepted = accept(raw);
        assert_i4(&accepted);

        let outcome = run_with(&input, Options::default());
        assert_no_early_admission_failure(&outcome);
        assert_eq!(outcome.reported.invalid_certificates, 0);
        assert!(outcome.checked.iter().all(|checked| checked.valid));
    }

    let duplicate = run_with(
        &script([action(Kind::Nullify, 2, 1), action(Kind::Duplicate, 2, 1)]),
        Options::default(),
    );
    assert!(duplicate.count(Stage::S5Duplicate) >= 1);
    assert_no_early_admission_failure(&duplicate);

    let conflict = run_with(
        &script([action(Kind::ConflictingNotarize, 1, 1)]),
        Options::default(),
    );
    assert!(conflict.count(Stage::S5Conflict) >= 1);
    assert!(conflict.blocked);

    let nullify_finalize = run_with(
        &script([action(Kind::NullifyFinalize, 2, 2)]),
        Options::default(),
    );
    assert!(nullify_finalize.count(Stage::S5Conflict) >= 1);
    assert!(nullify_finalize.blocked);
}

#[test]
fn scripted_peers_repair_matches_all_eight_specification_cases() {
    let cases = [
        (
            script([
                action(Kind::Nullify, 2, 1),
                action(Kind::EarlyFinalize, 2, 2),
            ]),
            vec![
                (VoteKind::Nullify, None, Origin::U, Place::at(2, Point::P1)),
                (
                    VoteKind::Notarize,
                    Some(Which::A),
                    Origin::N,
                    Place::at(2, Point::Vote),
                ),
            ],
        ),
        (
            script([
                action(Kind::EarlyFinalize, 2, 2),
                action(Kind::Nullify, 2, 1),
            ]),
            vec![
                (VoteKind::Nullify, None, Origin::U, Place::at(2, Point::P1)),
                (
                    VoteKind::Notarize,
                    Some(Which::A),
                    Origin::N,
                    Place::at(2, Point::Vote),
                ),
            ],
        ),
        (
            script([
                action(Kind::Withhold, 2, 0),
                action(Kind::EarlyFinalize, 2, 1),
            ]),
            vec![],
        ),
        (
            script([action(Kind::Reorder, 2, 0), action(Kind::Delay, 2, 0)]),
            vec![
                (
                    VoteKind::Notarize,
                    Some(Which::A),
                    Origin::N,
                    Place::at(3, Point::P0),
                ),
                (
                    VoteKind::Finalize,
                    Some(Which::A),
                    Origin::F,
                    Place::at(3, Point::P0),
                ),
            ],
        ),
        (
            script([action(Kind::Delay, 2, 0), action(Kind::Reorder, 2, 0)]),
            vec![
                (
                    VoteKind::Notarize,
                    Some(Which::A),
                    Origin::N,
                    Place::at(3, Point::P0),
                ),
                (
                    VoteKind::Finalize,
                    Some(Which::A),
                    Origin::F,
                    Place::at(3, Point::P0),
                ),
            ],
        ),
        (
            script([action(Kind::Nullify, 2, 1), action(Kind::Duplicate, 2, 1)]),
            vec![
                (VoteKind::Nullify, None, Origin::U, Place::at(2, Point::P1)),
                (
                    VoteKind::Nullify,
                    None,
                    Origin::Copy,
                    Place::at(2, Point::P1),
                ),
                (
                    VoteKind::Notarize,
                    Some(Which::A),
                    Origin::N,
                    Place::at(2, Point::Vote),
                ),
            ],
        ),
        (
            script([action(Kind::EarlyFinalize, 2, 0)]),
            vec![
                (
                    VoteKind::Finalize,
                    Some(Which::A),
                    Origin::F,
                    Place::at(2, Point::Known),
                ),
                (
                    VoteKind::Notarize,
                    Some(Which::A),
                    Origin::N,
                    Place::at(2, Point::Vote),
                ),
            ],
        ),
        (
            script([
                action(Kind::Withhold, 2, 0),
                action(Kind::NullifyFinalize, 2, 2),
            ]),
            vec![
                (VoteKind::Nullify, None, Origin::U, Place::at(2, Point::P2)),
                (VoteKind::Finalize, Some(Which::A), Origin::F, Place::After),
            ],
        ),
    ];

    for (input, expected) in cases {
        let schedule = accept(expand(&input));
        assert_i4(&schedule);
        assert_eq!(view_messages(&schedule, 2), expected);
    }
}

#[test]
fn scripted_peers_acceptance_function_is_total_stable_and_deterministic() {
    let actions: Vec<_> = Kind::ALL
        .into_iter()
        .flat_map(|kind| {
            (1..=VIEWS)
                .flat_map(move |view| (0..PHASES as u8).map(move |phase| action(kind, view, phase)))
        })
        .collect();
    assert_eq!(actions.len(), 156);

    let check = |input: Script| {
        let raw = expand(&input);
        assert_eq!(raw, expand(&input));
        let repaired = accept(raw.clone());
        assert_i4(&repaired);
        assert!(repaired.messages.len() <= MAX_Z_MESSAGES);
        if raw.check().is_ok() {
            assert_eq!(repaired, raw, "repair changed a passing schedule");
        }
    };

    for first in &actions {
        check(script([*first]));
        for second in &actions {
            check(script([*first, *second]));
        }
    }

    let mut state = 0x7bb9_7a2d_1c65_4f31_u64;
    for _ in 0..100_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state % (MAX_ACTIONS as u64 + 1)) as usize;
        let mut random_actions = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            random_actions.push(Action::from_byte(state as u8));
        }
        check(Script::new(random_actions));
    }
}

#[test]
fn scripted_peers_i4_negative_control_fails_before_repair() {
    let raw = expand(&script([action(Kind::NullifyFinalize, 2, 0)]));
    assert!(raw.check().is_err());
    let message = panic_text(|| assert_i4(&raw));
    assert!(message.contains("accepted schedule must satisfy A4 to A6"));

    let repaired = accept(raw);
    assert_i4(&repaired);
}

#[test]
fn scripted_peers_empty_and_all_zero_inputs_run_the_full_baseline() {
    let empty = FuzzInput::from_bytes(&[]);
    let public = run(&empty);
    assert_i3(&public);

    for len in 0..=MAX_ACTIONS {
        let input = FuzzInput::from_bytes(&vec![0; len]);
        let outcome = run_with(&input.script, Options::default());
        assert_i3(&outcome);
        assert!(!outcome.blocked);
        assert_eq!(outcome.reported.invalid_certificates, 0);
        assert!(outcome.checked.iter().all(|checked| checked.valid));
        assert_eq!(outcome.count(Stage::S6), 6);
        assert_eq!(outcome.tracked.len(), 6);

        assert_eq!(outcome.roles.leader(1), outcome.roles.z);
        assert_eq!(outcome.roles.leader(2), outcome.roles.h2);
        assert_eq!(outcome.roles.leader(3), outcome.roles.n0);

        let h2 = outcome
            .sent
            .iter()
            .position(|event| {
                event.from == outcome.roles.h2
                    && event.wire.kind == WireKind::Notarize
                    && event.wire.view == 1
            })
            .expect("H2 must notarize view 1");
        let h1 = outcome
            .sent
            .iter()
            .position(|event| {
                event.from == outcome.roles.h1
                    && event.wire.kind == WireKind::Notarize
                    && event.wire.view == 1
            })
            .expect("H1 must notarize view 1");
        assert!(h2 < h1, "H2 must establish activity before it leads view 2");

        for view in 1..=VIEWS {
            let z_notarize = outcome
                .sent
                .iter()
                .position(|event| {
                    event.from == outcome.roles.z
                        && event.wire.kind == WireKind::Notarize
                        && event.wire.view == view
                })
                .expect("baseline Z notarize");
            let notarization = outcome
                .sent
                .iter()
                .position(|event| {
                    event.wire.kind == WireKind::Notarization && event.wire.view == view
                })
                .expect("baseline honest notarization");
            assert!(z_notarize < notarization);

            let z_finalize = outcome
                .sent
                .iter()
                .position(|event| {
                    event.from == outcome.roles.z
                        && event.wire.kind == WireKind::Finalize
                        && event.wire.view == view
                })
                .expect("baseline Z finalize");
            let finalization = outcome
                .sent
                .iter()
                .position(|event| {
                    event.wire.kind == WireKind::Finalization && event.wire.view == view
                })
                .expect("baseline honest finalization");
            assert!(z_finalize < finalization);
        }
    }
}

#[test]
fn scripted_peers_i3_negative_control_is_observable() {
    let outcome = run_with(
        &Script::default(),
        Options {
            silent: Some(Honest::H2),
            ..Options::default()
        },
    );
    assert_eq!(outcome.reported.invalid_certificates, 0);
    assert!(outcome.checked.iter().all(|checked| checked.valid));
    let message = panic_text(|| assert_i3(&outcome));
    assert!(
        message.contains("baseline must run all three views")
            || message.contains("assertion `left == right` failed")
    );
}

#[test]
fn scripted_peers_fixed_seed_runs_are_fully_deterministic() {
    let scenarios = [
        Script::default(),
        script([
            action(Kind::Split, 1, 0),
            action(Kind::HonestFinalizationFirst, 1, 0),
        ]),
        script([
            action(Kind::Nullify, 2, 1),
            action(Kind::Duplicate, 2, 1),
            action(Kind::NullifyFinalize, 3, 2),
        ]),
    ];

    for scenario in scenarios {
        let first = run_with(&scenario, Options::default());
        let second = run_with(&scenario, Options::default());
        assert_eq!(first, second);
    }
}

#[test]
fn scripted_peers_order_bug_replay_has_the_required_k7_k12_order_on_every_seed() {
    let replay = script([
        action(Kind::Split, 1, 0),
        action(Kind::HonestFinalizationFirst, 1, 0),
    ]);

    let normalize = |outcome: &commonware_consensus_fuzz_simplex::scripted_peers::Outcome| {
        let mut groups: DeliveryGroups = Vec::new();
        for event in &outcome.delivered {
            let item = (event.from, event.wire.kind, event.wire.view);
            if let Some((at_ms, entries)) = groups.last_mut()
                && *at_ms == event.at_ms
            {
                entries.push(item);
            } else {
                groups.push((event.at_ms, vec![item]));
            }
        }
        for (_, entries) in &mut groups {
            entries.sort_unstable();
        }
        groups
    };

    let mut reference = None;
    for seed in 0..40 {
        let outcome = run_with(
            &replay,
            Options {
                runtime_seed: seed,
                ..Options::default()
            },
        );
        assert_eq!(outcome.cap, None);
        assert!(outcome.blocked);
        assert_eq!(outcome.reported.invalid_certificates, 0);
        assert!(outcome.checked.iter().all(|checked| checked.valid));
        assert_eq!(
            outcome.views[0].finalization_first,
            FinalizationFirst::Delivered
        );

        let finalization = outcome
            .sent
            .iter()
            .find(|event| event.wire.kind == WireKind::Finalization && event.wire.view == 1)
            .expect("K12 must send an honest finalization");
        let group: Vec<_> = outcome
            .sent
            .iter()
            .filter(|event| {
                event.at_ms == finalization.at_ms
                    && event.wire.view == 1
                    && matches!(event.wire.kind, WireKind::Finalization | WireKind::Notarize)
            })
            .map(|event| (event.from, event.wire.kind))
            .collect();
        assert_eq!(group.len(), 3);
        assert_eq!(group[0].1, WireKind::Finalization);
        assert_eq!(group[1], (outcome.roles.h1, WireKind::Notarize));
        assert_eq!(group[2], (outcome.roles.h2, WireKind::Notarize));

        let later_notarization = outcome
            .sent
            .iter()
            .find(|event| event.wire.kind == WireKind::Notarization && event.wire.view == 1);
        assert!(later_notarization.is_some_and(|event| event.at_ms > finalization.at_ms));

        let finalization_views: BTreeSet<_> = outcome
            .reported
            .finalizations
            .iter()
            .map(|(view, _)| *view)
            .collect();
        let comparable = (
            normalize(&outcome),
            outcome.outbound,
            finalization_views,
            outcome.blocked,
            outcome.cap,
        );
        if let Some(expected) = &reference {
            assert_eq!(
                &comparable, expected,
                "R22 result for runtime seed {seed} differs from seed 0"
            );
        } else {
            reference = Some(comparable);
        }
    }
}

#[test]
fn scripted_peers_k12_is_inert_without_a_buildable_finalization() {
    let unmarked = script([action(Kind::Withhold, 2, 0)]);
    let marked = script([
        action(Kind::Withhold, 2, 0),
        action(Kind::HonestFinalizationFirst, 2, 0),
    ]);
    let plain = run_with(&unmarked, Options::default());
    let controlled = run_with(&marked, Options::default());

    assert_eq!(
        controlled.views[1].finalization_first,
        FinalizationFirst::NoEffect
    );
    assert_eq!(plain.cap, controlled.cap);
    assert_eq!(plain.blocked, controlled.blocked);
    assert_eq!(plain.outbound, controlled.outbound);
    assert_eq!(
        plain
            .sent
            .iter()
            .map(|event| {
                (
                    event.from,
                    event.wire.kind,
                    event.wire.view,
                    event.wire.signer,
                )
            })
            .collect::<Vec<_>>(),
        controlled
            .sent
            .iter()
            .map(|event| {
                (
                    event.from,
                    event.wire.kind,
                    event.wire.view,
                    event.wire.signer,
                )
            })
            .collect::<Vec<_>>()
    );
    assert_eq!(
        plain
            .reported
            .votes
            .iter()
            .map(|(view, kind, signer, _)| (*view, *kind, *signer))
            .collect::<BTreeSet<_>>(),
        controlled
            .reported
            .votes
            .iter()
            .map(|(view, kind, signer, _)| (*view, *kind, *signer))
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        plain
            .reported
            .notarizations
            .iter()
            .map(|(view, _)| *view)
            .collect::<BTreeSet<_>>(),
        controlled
            .reported
            .notarizations
            .iter()
            .map(|(view, _)| *view)
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        plain
            .reported
            .finalizations
            .iter()
            .map(|(view, _)| *view)
            .collect::<BTreeSet<_>>(),
        controlled
            .reported
            .finalizations
            .iter()
            .map(|(view, _)| *view)
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        plain.reported.nullifications,
        controlled.reported.nullifications
    );
    assert_eq!(
        plain.reported.invalid_certificates,
        controlled.reported.invalid_certificates
    );
    assert_eq!(
        plain.reported.invalid_votes,
        controlled.reported.invalid_votes
    );
}

#[test]
fn scripted_peers_cap_e1_keeps_checks_and_accounts_for_unsent_messages() {
    let outcome = run_with(
        &script([
            action(Kind::BadContents, 1, 0),
            action(Kind::ConflictingNotarize, 1, 0),
        ]),
        Options::default(),
    );
    assert_eq!(outcome.cap, Some(Cap::NoCertificate { view: 1 }));
    assert_eq!(outcome.reported.invalid_certificates, 0);
    assert!(outcome.checked.iter().all(|checked| checked.valid));
    assert!(
        outcome
            .tracked
            .iter()
            .any(|tracked| tracked.stage == Stage::S0 && tracked.unsent == Some(Unsent::Capped))
    );
}

#[test]
fn scripted_peers_stops_all_z_messages_after_the_accepted_block() {
    let outcome = run_with(
        &script([action(Kind::Split, 1, 0), action(Kind::Nullify, 2, 1)]),
        Options::default(),
    );
    assert!(outcome.blocked);
    let first = outcome
        .tracked
        .iter()
        .position(|tracked| tracked.stage == Stage::S0 && tracked.unsent == Some(Unsent::Blocked))
        .expect("a later Z message must be withheld after the accepted block");
    assert!(
        outcome.tracked[first..].iter().all(|tracked| {
            tracked.stage == Stage::S0 && tracked.unsent == Some(Unsent::Blocked)
        })
    );
}

#[test]
fn scripted_peers_certificate_checks_have_independent_negative_controls() {
    let baseline = run_with(&Script::default(), Options::default());
    assert!(!baseline.checked.is_empty());
    assert!(baseline.checked.iter().all(|checked| checked.valid));
    assert_eq!(baseline.reported.invalid_certificates, 0);

    let outbound_other_check = run_with(
        &Script::default(),
        options(
            Plant::RewriteFirstFinalization,
            Checks {
                outbound: false,
                reported: true,
            },
        ),
    );
    assert_eq!(outbound_other_check.reported.invalid_certificates, 0);
    let outbound = panic_text(|| {
        run_with(
            &Script::default(),
            options(
                Plant::RewriteFirstFinalization,
                Checks {
                    outbound: true,
                    reported: false,
                },
            ),
        );
    });
    assert!(outbound.contains(OUTBOUND_LABEL));
    assert!(!outbound.contains(REPORTED_LABEL));
    assert!(!outbound.contains(HARNESS_LABEL));

    let reported_other_check = run_with(
        &Script::default(),
        options(
            Plant::ReportForgedFinalization,
            Checks {
                outbound: true,
                reported: false,
            },
        ),
    );
    assert!(
        reported_other_check
            .checked
            .iter()
            .all(|checked| checked.valid)
    );
    assert!(reported_other_check.reported.invalid_certificates > 0);
    let reported = panic_text(|| {
        run_with(
            &Script::default(),
            options(
                Plant::ReportForgedFinalization,
                Checks {
                    outbound: false,
                    reported: true,
                },
            ),
        );
    });
    assert!(reported.contains(REPORTED_LABEL));
    assert!(!reported.contains(OUTBOUND_LABEL));
    assert!(!reported.contains(HARNESS_LABEL));
}

fn random_scripts(count: usize) -> Vec<Script> {
    let mut state = 0x5a17_c9e3_d402_6b8f_u64;
    (0..count)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = 1 + (state as usize % 8);
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push(state as u8);
            }
            Script::decode(&bytes, Layout::Direct, Encoding::Shipped)
        })
        .collect()
}

fn assert_stage_table_consistent(table: &StageTable) {
    assert_eq!(table.counted(), table.stages.iter().sum::<u64>());
    assert!(table.unsent_capped <= table.stages[0]);
    assert!(table.unsent_no_proposal <= table.stages[0]);
}

#[test]
fn scripted_peers_recorded_share_and_view_plant_have_detection_power() {
    let zeros: Vec<_> = (0..=MAX_ACTIONS)
        .map(|len| Script::decode(&vec![0; len], Layout::Direct, Encoding::Shipped))
        .collect();
    let random = random_scripts(2_000);

    let mut clean_zeros = StageTable::default();
    let mut planted_zeros = StageTable::default();
    for input in &zeros {
        let clean = run_with(input, Options::default());
        let planted = run_with(input, options(Plant::View, Checks::BOTH));
        assert_eq!(clean.schedule, planted.schedule);
        assert_eq!(clean.tracked.len(), planted.tracked.len());
        assert_i3(&clean);
        assert_i3(&planted);
        clean_zeros.add(&clean);
        planted_zeros.add(&planted);
    }

    let mut clean_random = StageTable::default();
    let mut planted_random = StageTable::default();
    for input in &random {
        let clean = run_with(input, Options::default());
        let planted = run_with(input, options(Plant::View, Checks::BOTH));
        assert_eq!(clean.schedule, planted.schedule);
        assert_eq!(clean.tracked.len(), planted.tracked.len());
        assert_eq!(planted.reported.invalid_certificates, 0);
        assert!(planted.checked.iter().all(|checked| checked.valid));
        clean_random.add(&clean);
        planted_random.add(&planted);
    }

    for table in [&clean_zeros, &planted_zeros, &clean_random, &planted_random] {
        assert_stage_table_consistent(table);
    }
    assert!(clean_zeros.share() >= 0.70, "{clean_zeros}");
    assert!(clean_random.share() >= 0.70, "{clean_random}");
    assert!(planted_zeros.share() < 0.70, "{planted_zeros}");
    assert!(planted_random.share() < 0.70, "{planted_random}");

    for table in [&clean_zeros, &clean_random] {
        assert_eq!(table.stages[1], 0, "S1 must be empty: {table}");
        assert_eq!(table.stages[2], 0, "S2 must be empty: {table}");
        assert_eq!(table.stages[3], 0, "S3 must be empty: {table}");
        assert_eq!(table.stages[4], 0, "S4 must be empty: {table}");
    }
    assert!(planted_zeros.stages[3] > 0, "{planted_zeros}");
    assert!(planted_random.stages[3] > 0, "{planted_random}");
}

#[test]
fn scripted_peers_named_waits_and_maximum_time_guard_match_the_specification() {
    assert_eq!(LINK_DELAY, Duration::from_millis(10));
    assert_eq!(STEP_GAP, Duration::from_millis(40));
    assert_eq!(PROPOSAL_WAIT, Duration::from_millis(400));
    assert_eq!(NOTARIZE_WAIT, Duration::from_millis(400));
    assert_eq!(TIMEOUT_WAIT, Duration::from_millis(1_300));
    assert_eq!(SETTLE_WAIT, Duration::from_millis(2_000));
    assert_eq!(MAX_RUN_TIME, Duration::from_secs(30));

    let baseline = run_with(&Script::default(), Options::default());
    let proposal = baseline
        .waits
        .iter()
        .find(|wait| wait.wait == Wait::Proposal)
        .expect("baseline waits for n0's proposal");
    assert!(!proposal.expired);
    assert!(proposal.to_ms - proposal.from_ms <= PROPOSAL_WAIT.as_millis() as u64);
    let settle = baseline
        .waits
        .iter()
        .find(|wait| wait.wait == Wait::Settle)
        .expect("baseline settles before reading I2");
    assert!(settle.expired);
    assert_eq!(
        settle.to_ms - settle.from_ms,
        SETTLE_WAIT.as_millis() as u64
    );

    let marked = run_with(
        &script([action(Kind::HonestFinalizationFirst, 1, 0)]),
        Options::default(),
    );
    let notarize = marked
        .waits
        .iter()
        .find(|wait| wait.wait == Wait::Notarize)
        .expect("K12 waits for n0's notarize vote");
    assert!(!notarize.expired);
    assert!(notarize.to_ms - notarize.from_ms <= NOTARIZE_WAIT.as_millis() as u64);

    let bad_contents = run_with(
        &script([action(Kind::BadContents, 1, 0)]),
        Options::default(),
    );
    let timeout = bad_contents
        .waits
        .iter()
        .find(|wait| wait.wait == Wait::Timeout)
        .expect("a nullified view waits for the timeout");
    assert!(timeout.expired);
    assert_eq!(
        timeout.to_ms - timeout.from_ms,
        TIMEOUT_WAIT.as_millis() as u64
    );

    let message = panic_text(|| {
        run_with(
            &Script::default(),
            Options {
                max_run_time: Duration::ZERO,
                ..Options::default()
            },
        );
    });
    assert!(message.contains(HARNESS_LABEL));
}
