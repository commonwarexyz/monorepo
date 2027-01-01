use crate::blame::{
    Adversary, Attack, BYZANTINE, Call, FLOOR_EQUIVOCATIONS, FLOOR_FLOOD_REQUESTS,
    FLOOR_FLOOD_VOTES, FLOOR_JUNK, GUESSES, HONEST, Node, Outcome, Plant, Scenario, Trace,
    attack_at, check_blocks, check_floors, fixed_scenarios, run, run_planted,
};
use commonware_consensus::types::{TermLength, View, ViewDelta};
use commonware_utils::NZU32;
use std::{
    panic::{self, AssertUnwindSafe},
    time::Duration,
};

const RUNS_PER_ATTACK: usize = 12;

fn attack_position(attack: Attack) -> usize {
    Attack::ALL
        .iter()
        .position(|candidate| *candidate == attack)
        .expect("every attack is listed")
}

/// The twelve fixed scenarios of `attack`, in order.
fn attack_scenarios(attack: Attack) -> Vec<Scenario> {
    fixed_scenarios()
        .into_iter()
        .skip(attack_position(attack) * RUNS_PER_ATTACK)
        .take(RUNS_PER_ATTACK)
        .collect()
}

/// A synthetic outcome of `scenario` that meets every floor of its attack: each
/// counter the attack's floor reads at that floor, a block call of every honest
/// node on the Byzantine participant unless the floor forbids calls, and one
/// fallback and one fetched answer at every honest node.
fn passing_outcome(scenario: Scenario) -> Outcome {
    let mut trace = Trace::default();
    let mut blocks = true;
    match scenario.attack {
        Attack::Correct => {
            trace.echoes = 1;
            trace.proposals = 1;
            blocks = false;
        }
        Attack::Silent => blocks = false,
        Attack::Flood => {
            trace.flood_votes = FLOOR_FLOOD_VOTES;
            trace.flood_certificates = 1;
            trace.flood_requests = FLOOR_FLOOD_REQUESTS;
        }
        Attack::BadSignature => trace.bad_signatures = 1,
        Attack::Replay => {
            trace.replayed = 1;
            trace.forged_signers = 1;
        }
        Attack::Junk => trace.junk = FLOOR_JUNK,
        Attack::RushCertificates => {
            trace.rushed = 1;
            trace.relayed = 1;
            blocks = false;
        }
        Attack::BadCertificates => trace.bad_certificates = 1,
        Attack::Equivocate | Attack::EquivocateUnsigned => {
            trace.equivocations = FLOOR_EQUIVOCATIONS;
        }
        Attack::ResolverLies => {
            trace.stale_parents = 1;
            trace.answers = 1;
            trace.guesses = GUESSES;
        }
        Attack::Mixed => {
            trace.flood_votes = FLOOR_FLOOD_VOTES;
            trace.bad_signatures = 1;
            trace.replayed = 1;
            trace.junk = FLOOR_JUNK;
            trace.rushed = 1;
            trace.relayed = 1;
            trace.bad_certificates = 1;
            trace.equivocations = 1;
        }
    }
    let calls: Vec<_> = if blocks {
        HONEST
            .into_iter()
            .map(|blocker| Call {
                blocker,
                blocked: BYZANTINE,
                at: Duration::ZERO,
            })
            .collect()
    } else {
        Vec::new()
    };
    Outcome {
        scenario,
        participants: Vec::new(),
        blocked: calls
            .iter()
            .map(|call| (call.blocker, call.blocked))
            .collect(),
        calls,
        trace,
        nodes: HONEST
            .into_iter()
            .map(|index| Node {
                index,
                finalized: 0,
                fallbacks: 1,
                fetched: 1,
            })
            .collect(),
        finalized_at: Duration::ZERO,
        measured_at: Duration::ZERO,
        windows: Vec::new(),
        adversary: Adversary::default(),
    }
}

/// Synthetic outcomes of the twelve fixed scenarios of `attack`. Asserts that
/// they pass [`check_floors`], so each control that changes one value starts
/// from a passing set.
fn passing_outcomes(attack: Attack) -> Vec<Outcome> {
    let outcomes: Vec<_> = attack_scenarios(attack)
        .into_iter()
        .map(passing_outcome)
        .collect();
    check_floors(attack, &outcomes).unwrap();
    outcomes
}

/// `outcome` under each of the twelve fixed scenarios of its attack, in order.
fn in_every_slot(outcome: &Outcome) -> Vec<Outcome> {
    attack_scenarios(outcome.scenario.attack)
        .into_iter()
        .map(|scenario| Outcome {
            scenario,
            ..outcome.clone()
        })
        .collect()
}

fn panic_text(f: impl FnOnce()) -> String {
    let payload = panic::catch_unwind(AssertUnwindSafe(f)).expect_err("the control must panic");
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

/// Runs the first fixed scenario of an attack. The run panics when the block
/// list names an honest participant (`C7-I1`), when the honest nodes stop
/// finalizing, and when an engine stops or a check of `crate::invariants` on the
/// recorded votes, certificates and history fails.
macro_rules! attack_test {
    ($name:ident, $attack:expr) => {
        #[test]
        fn $name() {
            run(&fixed_scenarios()[attack_position($attack) * RUNS_PER_ATTACK]);
        }
    };
}

attack_test!(blame_grid_correct, Attack::Correct);
attack_test!(blame_grid_silent, Attack::Silent);
attack_test!(blame_grid_flood, Attack::Flood);
attack_test!(blame_grid_bad_signature, Attack::BadSignature);
attack_test!(blame_grid_replay, Attack::Replay);
attack_test!(blame_grid_junk, Attack::Junk);
attack_test!(blame_grid_rush_certificates, Attack::RushCertificates);
attack_test!(blame_grid_bad_certificates, Attack::BadCertificates);
attack_test!(blame_grid_equivocate, Attack::Equivocate);
attack_test!(blame_grid_equivocate_unsigned, Attack::EquivocateUnsigned);
attack_test!(blame_grid_mixed, Attack::Mixed);

#[test]
fn blame_attack_selection() {
    for view in 0..=17 {
        assert_eq!(
            attack_at(Attack::Mixed, View::new(view)),
            Attack::CYCLE[(view % 9) as usize]
        );
        assert_eq!(attack_at(Attack::Replay, View::new(view)), Attack::Replay);
    }
    assert_eq!(attack_at(Attack::Flood, View::new(8)), Attack::Flood);
    assert_eq!(attack_at(Attack::Flood, View::new(16)), Attack::Flood);
    assert_eq!(attack_at(Attack::Flood, View::new(9)), Attack::Correct);
}

#[test]
fn blame_fixed_scenarios() {
    let configurations = [(1, 0), (5, 0), (5, 5), (3, 1)];
    let scenarios = fixed_scenarios();
    assert_eq!(scenarios.len(), 144);
    for (index, scenario) in scenarios.iter().enumerate() {
        let attack = Attack::ALL[index / RUNS_PER_ATTACK];
        let configuration = configurations[(index % RUNS_PER_ATTACK) / 3];
        assert_eq!(scenario.attack, attack, "scenario {index}");
        assert_eq!(
            scenario.term_length,
            TermLength::new(NZU32!(configuration.0))
        );
        assert_eq!(scenario.optimistic_views, ViewDelta::new(configuration.1));
        assert_eq!(scenario.seed, (index % 3) as u64);
    }
    assert_eq!(scenarios[0].attack, Attack::Correct);
    assert_eq!(scenarios[36].attack, Attack::BadSignature);
    assert_eq!(scenarios[132].attack, Attack::Mixed);
}

fn assert_i1_error(blocked: &[(usize, usize)], blocker: usize, honest: usize) {
    let error = check_blocks(blocked).expect_err("an honest blocked identity must fail");
    assert!(error.starts_with("C7-I1"));
    assert!(error.contains(&blocker.to_string()));
    assert!(error.contains(&honest.to_string()));
}

#[test]
fn blame_block_oracle() {
    assert!(check_blocks(&[]).is_ok());
    assert!(check_blocks(&[(1, 0), (2, 0), (3, 0)]).is_ok());
    assert_i1_error(&[(1, 2)], 1, 2);
    assert_i1_error(&[(1, 0), (3, 2)], 3, 2);
    assert_i1_error(&[(0, 1)], 0, 1);
}

#[test]
fn blame_run_delegates_and_replays_deterministically() {
    let scenarios = fixed_scenarios();
    let s0_first = run(&scenarios[0]);
    let s0_second = run(&scenarios[0]);
    let s0_delegated = run_planted(&scenarios[0], None);
    assert_eq!(s0_first, s0_second);
    assert_eq!(s0_first, s0_delegated);

    let s132_first = run(&scenarios[132]);
    let s132_second = run(&scenarios[132]);
    assert_eq!(s132_first, s132_second);
}

#[test]
fn blame_direct_block_control() {
    let scenario = &fixed_scenarios()[0];
    let text = panic_text(|| {
        run_planted(scenario, Some(Plant::DirectBlock { from: 1, to: 2 }));
    });
    assert!(text.starts_with("C7-I1 violated: participant "), "{text}");

    // The healthy side: a block of the Byzantine participant passes.
    run_planted(scenario, Some(Plant::DirectBlock { from: 3, to: 0 }));
}

#[test]
fn blame_corrupt_votes_control() {
    let scenario = &fixed_scenarios()[0];
    for node in 1..=3 {
        let text = panic_text(|| {
            run_planted(scenario, Some(Plant::CorruptVotes { node }));
        });
        assert!(
            text.starts_with("C7-I1 violated: participant "),
            "node {node}: {text}"
        );
    }
}

#[test]
fn blame_corrupt_certificates_control() {
    let scenario = &fixed_scenarios()[0];
    for node in 1..=3 {
        let text = panic_text(|| {
            run_planted(scenario, Some(Plant::CorruptCertificates { node }));
        });
        assert!(
            text.starts_with("C7-I1 violated: participant "),
            "node {node}: {text}"
        );
    }
}

#[test]
fn blame_corrupt_responses_control() {
    let scenario = &fixed_scenarios()[0];
    let text = panic_text(|| {
        run_planted(scenario, Some(Plant::CorruptResponses));
    });
    assert!(text.starts_with("C7-I1 violated: participant "), "{text}");
}

fn assert_floor_error(attack: Attack, outcomes: &[Outcome], floor: &str) {
    let error = check_floors(attack, outcomes).expect_err("the planted floor must fail");
    assert!(
        error.starts_with(&format!("C7-I2 vacuous: {floor}:")),
        "wrong floor: {error}"
    );
}

fn assert_input_error(attack: Attack, outcomes: &[Outcome]) {
    let error = check_floors(attack, outcomes).expect_err("malformed floor input must fail");
    assert!(error.starts_with("C7-I2 input:"), "{error}");
}

fn remove_calls(outcomes: &mut [Outcome], node: usize) {
    for outcome in outcomes {
        outcome.calls.retain(|call| call.blocker != node);
    }
}

fn set_counter(trace: &mut Trace, name: &str, value: u64) {
    match name {
        "echoes" => trace.echoes = value,
        "proposals" => trace.proposals = value,
        "flood_votes" => trace.flood_votes = value,
        "flood_certificates" => trace.flood_certificates = value,
        "flood_requests" => trace.flood_requests = value,
        "bad_signatures" => trace.bad_signatures = value,
        "replayed" => trace.replayed = value,
        "forged_signers" => trace.forged_signers = value,
        "junk" => trace.junk = value,
        "rushed" => trace.rushed = value,
        "relayed" => trace.relayed = value,
        "bad_certificates" => trace.bad_certificates = value,
        "equivocations" => trace.equivocations = value,
        "stale_parents" => trace.stale_parents = value,
        "requests_heard" => trace.requests_heard = value,
        "answers" => trace.answers = value,
        "guesses" => trace.guesses = value,
        _ => panic!("unknown trace counter {name}"),
    }
}

#[test]
fn blame_floor_input_validation() {
    let clean = &passing_outcomes(Attack::Correct);
    assert!(check_floors(Attack::Correct, clean).is_ok());
    assert_input_error(Attack::Correct, &[]);
    assert_input_error(Attack::Correct, &clean[..11]);

    let mut thirteen = clean.to_vec();
    thirteen.push(clean[0].clone());
    assert_input_error(Attack::Correct, &thirteen);

    let mut wrong_attack = clean.to_vec();
    wrong_attack[0].scenario.attack = Attack::Silent;
    assert_input_error(Attack::Correct, &wrong_attack);

    let mut swapped = clean.to_vec();
    swapped.swap(0, 1);
    assert_input_error(Attack::Correct, &swapped);

    let mut duplicated = clean.to_vec();
    duplicated[1] = duplicated[0].clone();
    assert_input_error(Attack::Correct, &duplicated);

    let mut wrong_configuration = clean.to_vec();
    wrong_configuration[0].scenario.seed = u64::MAX;
    assert_input_error(Attack::Correct, &wrong_configuration);
}

#[test]
fn blame_swallowed_block_control() {
    let scenario = &fixed_scenarios()[attack_position(Attack::BadSignature) * RUNS_PER_ATTACK];
    let planted = run_planted(scenario, Some(Plant::SwallowBlocks { node: 1 }));
    let error = check_floors(Attack::BadSignature, &in_every_slot(&planted)).unwrap_err();
    assert!(error.starts_with("C7-I2 vacuous: "), "{error}");
}

#[test]
fn blame_floor_controls_correct() {
    let clean = &passing_outcomes(Attack::Correct);
    for counter in ["echoes", "proposals"] {
        let mut planted = clean.to_vec();
        set_counter(&mut planted[0].trace, counter, 0);
        assert_floor_error(Attack::Correct, &planted, "F-0a");
    }
    let mut call = clean.to_vec();
    call[0].calls.push(Call {
        blocker: 1,
        blocked: 0,
        at: Duration::ZERO,
    });
    assert_floor_error(Attack::Correct, &call, "F-0a");

    let mut no_fetch = clean.to_vec();
    for outcome in &mut no_fetch {
        for node in &mut outcome.nodes {
            node.fetched = 0;
        }
    }
    assert_floor_error(Attack::Correct, &no_fetch, "F-0b");
}

#[test]
fn blame_floor_controls_silent() {
    let clean = &passing_outcomes(Attack::Silent);
    let mut call = clean.to_vec();
    call[0].calls.push(Call {
        blocker: 1,
        blocked: 0,
        at: Duration::ZERO,
    });
    assert_floor_error(Attack::Silent, &call, "F-1");

    for counter in [
        "echoes",
        "proposals",
        "flood_votes",
        "flood_certificates",
        "flood_requests",
        "bad_signatures",
        "replayed",
        "forged_signers",
        "junk",
        "rushed",
        "relayed",
        "bad_certificates",
        "equivocations",
        "stale_parents",
        "answers",
        "guesses",
    ] {
        let mut planted = clean.to_vec();
        set_counter(&mut planted[0].trace, counter, 1);
        assert_floor_error(Attack::Silent, &planted, "F-1");
    }
}

#[test]
fn blame_floor_controls_flood() {
    let clean = &passing_outcomes(Attack::Flood);
    for counter in ["flood_votes", "flood_certificates", "flood_requests"] {
        let mut planted = clean.to_vec();
        set_counter(&mut planted[0].trace, counter, 0);
        assert_floor_error(Attack::Flood, &planted, "F-2");
    }
    let mut no_node_two = clean.to_vec();
    remove_calls(&mut no_node_two, 2);
    assert_floor_error(Attack::Flood, &no_node_two, "F-2");
}

#[test]
fn blame_floor_controls_bad_signature() {
    let clean = &passing_outcomes(Attack::BadSignature);
    let mut no_counter = clean.to_vec();
    no_counter[0].trace.bad_signatures = 0;
    assert_floor_error(Attack::BadSignature, &no_counter, "F-3");

    let mut no_node_two = clean.to_vec();
    remove_calls(&mut no_node_two, 2);
    assert_floor_error(Attack::BadSignature, &no_node_two, "F-3");

    let mut no_fallback = clean.to_vec();
    no_fallback[0]
        .nodes
        .iter_mut()
        .find(|node| node.index == 3)
        .unwrap()
        .fallbacks = 0;
    assert_floor_error(Attack::BadSignature, &no_fallback, "F-3");
}

#[test]
fn blame_floor_controls_replay() {
    let clean = &passing_outcomes(Attack::Replay);
    for counter in ["replayed", "forged_signers"] {
        let mut planted = clean.to_vec();
        set_counter(&mut planted[0].trace, counter, 0);
        assert_floor_error(Attack::Replay, &planted, "F-4");
    }
    let mut no_node_two = clean.to_vec();
    remove_calls(&mut no_node_two, 2);
    assert_floor_error(Attack::Replay, &no_node_two, "F-4");
}

#[test]
fn blame_floor_controls_junk() {
    let clean = &passing_outcomes(Attack::Junk);
    let mut no_counter = clean.to_vec();
    no_counter[0].trace.junk = 0;
    assert_floor_error(Attack::Junk, &no_counter, "F-5");
    let mut no_node_two = clean.to_vec();
    remove_calls(&mut no_node_two, 2);
    assert_floor_error(Attack::Junk, &no_node_two, "F-5");
}

#[test]
fn blame_floor_controls_rush_certificates() {
    let clean = &passing_outcomes(Attack::RushCertificates);
    for counter in ["rushed", "relayed"] {
        let mut planted = clean.to_vec();
        set_counter(&mut planted[0].trace, counter, 0);
        assert_floor_error(Attack::RushCertificates, &planted, "F-6");
    }
    let mut call = clean.to_vec();
    call[0].calls.push(Call {
        blocker: 1,
        blocked: 0,
        at: Duration::ZERO,
    });
    assert_floor_error(Attack::RushCertificates, &call, "F-6");
}

#[test]
fn blame_floor_controls_bad_certificates() {
    let clean = &passing_outcomes(Attack::BadCertificates);
    let mut no_counter = clean.to_vec();
    no_counter[0].trace.bad_certificates = 0;
    assert_floor_error(Attack::BadCertificates, &no_counter, "F-7");
    let mut no_node_two = clean.to_vec();
    remove_calls(&mut no_node_two, 2);
    assert_floor_error(Attack::BadCertificates, &no_node_two, "F-7");
}

fn check_equivocation_controls(attack: Attack, floor: &str) {
    let clean = &passing_outcomes(attack);
    let mut no_counter = clean.to_vec();
    no_counter[0].trace.equivocations = 0;
    assert_floor_error(attack, &no_counter, floor);

    let mut no_run_calls = clean.to_vec();
    no_run_calls[0].calls.clear();
    assert_floor_error(attack, &no_run_calls, floor);

    let mut no_node_three = clean.to_vec();
    remove_calls(&mut no_node_three, 3);
    assert_floor_error(attack, &no_node_three, floor);
}

#[test]
fn blame_floor_controls_equivocate() {
    check_equivocation_controls(Attack::Equivocate, "F-8");
}

#[test]
fn blame_floor_controls_equivocate_unsigned() {
    check_equivocation_controls(Attack::EquivocateUnsigned, "F-9");
}

#[test]
fn blame_floor_controls_mixed() {
    let clean = &passing_outcomes(Attack::Mixed);
    for counter in [
        "flood_votes",
        "bad_signatures",
        "replayed",
        "junk",
        "rushed",
        "relayed",
        "bad_certificates",
        "equivocations",
    ] {
        let mut planted = clean.to_vec();
        set_counter(&mut planted[0].trace, counter, 0);
        assert_floor_error(Attack::Mixed, &planted, "F-11");
    }
    let mut no_node_two = clean.to_vec();
    remove_calls(&mut no_node_two, 2);
    assert_floor_error(Attack::Mixed, &no_node_two, "F-11");

    let mut no_fallback = clean.to_vec();
    no_fallback[0]
        .nodes
        .iter_mut()
        .find(|node| node.index == 3)
        .unwrap()
        .fallbacks = 0;
    assert_floor_error(Attack::Mixed, &no_fallback, "F-11");
}

#[test]
fn blame_windows_control() {
    let planted = run_planted(&fixed_scenarios()[0], Some(Plant::NoWindows));
    let error = check_floors(Attack::Correct, &in_every_slot(&planted)).unwrap_err();
    assert!(error.starts_with("C7-I2 vacuous: "), "{error}");
}

#[test]
fn blame_plant_indices_fail_closed() {
    let scenario = &fixed_scenarios()[0];
    for plant in [
        Plant::DirectBlock { from: 0, to: 0 },
        Plant::DirectBlock { from: 4, to: 0 },
        Plant::DirectBlock { from: 1, to: 4 },
        Plant::CorruptVotes { node: 0 },
        Plant::CorruptVotes { node: 4 },
        Plant::CorruptCertificates { node: 0 },
        Plant::CorruptCertificates { node: 4 },
        Plant::SwallowBlocks { node: 0 },
        Plant::SwallowBlocks { node: 4 },
    ] {
        let text = panic_text(|| {
            run_planted(scenario, Some(plant));
        });
        assert!(text.contains("names participant"), "{plant:?}: {text}");
    }
}

#[test]
fn blame_public_trace_surface() {
    let trace = Trace {
        echoes: 1,
        proposals: 2,
        flood_votes: 3,
        flood_certificates: 4,
        flood_requests: 5,
        bad_signatures: 6,
        replayed: 7,
        forged_signers: 8,
        junk: 9,
        rushed: 10,
        relayed: 11,
        bad_certificates: 12,
        equivocations: 13,
        stale_parents: 14,
        requests_heard: 15,
        answers: 16,
        guesses: 17,
    };
    assert_eq!(trace.clone(), trace);
    assert!(format!("{trace:?}").contains("guesses: 17"));

    let mut outcome = passing_outcome(fixed_scenarios()[0].clone());
    assert_ne!(outcome.trace, trace);
    outcome.trace = trace;
    outcome.calls.push(Call {
        blocker: 1,
        blocked: 0,
        at: Duration::from_millis(1),
    });
    assert_eq!(outcome.calls.last().unwrap().blocked, 0);
}
