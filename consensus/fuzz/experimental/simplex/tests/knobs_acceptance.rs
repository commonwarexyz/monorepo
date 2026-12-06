use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::{
    EPOCH, PAGE_CACHE_SIZE, PAGE_SIZE, state_bounds::VIEW_RETENTION, types::Finalization,
};
use commonware_consensus_fuzz_simplex::{
    SimplexCertificateMock,
    invariants::{install_certificate_probe, take_certificate_probe},
    knobs::{
        ALTERNATIVE_ODDS, EngineKnobs, FuzzInput, KNOB_COUNT, Knob, KnobPlan, LeaderOrder,
        Observation, Plant, Skip, TRIAGE_ENV, baseline_scenario, decode, describe, fuzz,
        last_observation, old_target_run, run_planted, run_reported, start_only,
    },
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_utils::sync::Mutex;
use std::{
    collections::BTreeSet,
    fs,
    panic::{self, AssertUnwindSafe},
    path::Path,
    process::{Command, Output},
    time::Duration,
};

const HONEST_ENGINES: usize = 3;
const CHILD_MODE: &str = "KNOBS_ACCEPTANCE_CHILD_MODE";
const DISTRIBUTION_SAMPLES: u64 = 65_536;
const OLD_TARGET_BUFFER_SIZE: usize = 1024 * 1024;
const SAFETY_CHECKS: [&str; 5] = [
    "check_no_invalid_certificates",
    "check_no_invalid_reports_if_no_faults",
    "check_recorded_vote_invariants",
    "check",
    "check_state_bounds",
];

static RUN_LOCK: Mutex<()> = Mutex::new(());

fn input_with(alternatives: &[Knob], schedule: Vec<u8>) -> FuzzInput {
    FuzzInput {
        plan: KnobPlan::of(alternatives),
        scenario: baseline_scenario(schedule),
    }
}

fn run(input: FuzzInput, plants: Vec<Plant<SimplexCertificateMock>>) -> Observation {
    let _guard = RUN_LOCK.lock();
    run_planted::<SimplexCertificateMock>(input, plants)
}

fn start(input: FuzzInput) -> Observation {
    let _guard = RUN_LOCK.lock();
    start_only::<SimplexCertificateMock>(input)
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&'static str>()
                .map(|message| (*message).to_owned())
        })
        .unwrap_or_else(|| "<non-string panic>".to_owned())
}

fn planted_panic(
    input: FuzzInput,
    plants: Vec<Plant<SimplexCertificateMock>>,
) -> (String, Observation) {
    let _guard = RUN_LOCK.lock();
    let payload = panic::catch_unwind(AssertUnwindSafe(|| {
        run_planted::<SimplexCertificateMock>(input, plants);
    }))
    .expect_err("the planted fault must fail the run");
    let observation = last_observation().expect("a failed run must leave an observation");
    (panic_message(payload), observation)
}

fn old_target_default_knobs() -> EngineKnobs {
    EngineKnobs {
        leader_timeout: Duration::from_secs(1),
        certification_timeout: Duration::from_secs(2),
        timeout_retry: Duration::from_secs(10),
        skip: Skip::Enabled {
            timeout: Duration::from_secs(11),
            budget: None,
        },
        fetch_timeout: Duration::from_secs(1),
        fetch_retry_delay: Duration::from_millis(100),
        view_retention: 10,
        track_historical_votes: false,
        leader_order: LeaderOrder::Participants,
    }
}

fn assert_engine_values_match_old_target(observation: &Observation, input: &FuzzInput) {
    let scenario = &input.scenario;
    assert_eq!(
        observation.engines.len(),
        scenario.configuration.correct as usize
    );
    let forwarding = match format!("{:?}", scenario.forwarding).as_str() {
        "Disabled" => "disabled",
        "SilentVoters" => "silent_voters",
        "SilentLeader" => "silent_leader",
        value => panic!("unknown forwarding policy: {value}"),
    };
    let certify = format!("{:?}", scenario.certify);
    let handoff = format!("{:?}", scenario.handoff);
    let reporting = format!("{:?}", scenario.reporting);

    for (offset, engine) in observation.engines.iter().enumerate() {
        assert_eq!(
            engine.index,
            scenario.configuration.faults as usize + offset
        );
        assert_eq!(engine.values.knobs, input.plan.values.engine());
        assert_eq!(engine.values.term_length, scenario.term_length.get());
        assert_eq!(engine.values.lookahead, scenario.optimistic_views.get());
        assert_eq!(
            engine.values.leaders.len(),
            scenario.configuration.n as usize
        );
        assert_eq!(engine.values.mailbox_size, scenario.mailbox_size.get());
        assert_eq!(engine.values.forwarding, forwarding);
        assert_eq!(engine.values.replay_buffer, OLD_TARGET_BUFFER_SIZE);
        assert_eq!(engine.values.write_buffer, OLD_TARGET_BUFFER_SIZE);
        assert_eq!(engine.values.page_size, PAGE_SIZE.get());
        assert_eq!(engine.values.page_cache_size, PAGE_CACHE_SIZE.get());
        assert_eq!(engine.values.epoch, EPOCH);
        assert_eq!(
            engine.values.participants,
            scenario.configuration.n as usize
        );
        assert_eq!(engine.values.floor, "genesis");
        assert_eq!(engine.values.strategy, "sequential");
        assert_eq!(engine.values.certify, certify);
        assert_eq!(engine.values.handoff, handoff);
        assert_eq!(engine.values.reporting, reporting);
    }
}

fn conflicting_finalizations() -> Plant<SimplexCertificateMock> {
    Plant::EditStates(Box::new(|states| {
        assert!(states.len() >= 2);
        states[0].2.insert(
            50,
            Finalization {
                payload: Sha256Digest::from([0x11; 32]),
                parent: 49,
                signature_count: Some(3),
            },
        );
        states[1].2.insert(
            50,
            Finalization {
                payload: Sha256Digest::from([0x22; 32]),
                parent: 49,
                signature_count: Some(3),
            },
        );
    }))
}

fn certificate_probe_panic(input: FuzzInput) -> String {
    let _guard = RUN_LOCK.lock();
    install_certificate_probe(true);
    let payload = panic::catch_unwind(AssertUnwindSafe(|| {
        run_planted::<SimplexCertificateMock>(input, vec![]);
    }))
    .expect_err("the certificate probe must fail");
    let message = panic_message(payload);
    let calls = take_certificate_probe().expect("the probe remains installed");
    assert!(!calls.is_empty());
    message
}

fn assert_published_safety_faults(input: FuzzInput, plan: &str) {
    let (message, _) = planted_panic(input.clone(), vec![Plant::FarVote(1)]);
    assert!(message.contains("C6-I1"), "{plan}: {message}");

    let (message, _) = planted_panic(input.clone(), vec![Plant::DuplicateVotes(1)]);
    assert!(message.contains("C6-I2"), "{plan}: {message}");

    let (message, _) = planted_panic(input.clone(), vec![conflicting_finalizations()]);
    assert!(
        message.contains("finalized digest mismatch"),
        "{plan}: {message}"
    );

    let (message, _) = planted_panic(input.clone(), vec![Plant::DefaultOrder]);
    assert!(
        message.contains("certificate-derived leader disagrees with recorded leader"),
        "{plan}: {message}"
    );

    let message = certificate_probe_panic(input);
    assert!(
        message.contains("invalid certificates"),
        "{plan}: {message}"
    );
}

fn assert_shared_engine_values(observation: &Observation, input: &FuzzInput) {
    assert_eq!(observation.engines.len(), HONEST_ENGINES);
    let expected_knobs = input.plan.values.engine();
    let expected_lookahead = input.scenario.optimistic_views.get();
    for engine in &observation.engines {
        assert_eq!(engine.values.knobs, expected_knobs);
        assert_eq!(engine.values.lookahead, expected_lookahead);
    }
    for engines in observation.engines.windows(2) {
        assert_eq!(engines[0].values.knobs, engines[1].values.knobs);
        assert_eq!(engines[0].values.lookahead, engines[1].values.lookahead);
    }
}

fn assert_same_run_without_transcript(actual: &Observation, expected: &Observation) {
    assert_eq!(actual.engines, expected.engines);
    assert_eq!(actual.ended_at, expected.ended_at);
    assert_eq!(actual.finalized, expected.finalized);
    assert_eq!(actual.nullified, expected.nullified);
    assert_eq!(actual.retention, expected.retention);
    assert_eq!(actual.leaders, expected.leaders);
    assert_eq!(actual.checks_returned, expected.checks_returned);
    assert_eq!(actual.auditor, expected.auditor);
    assert!(actual.transcript.is_none());
    assert!(expected.transcript.is_some());
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn child_output(test: &str, mode: &str, triage: Option<&str>) -> Output {
    let mut command = Command::new(std::env::current_exe().expect("the test executable exists"));
    command
        .arg(test)
        .arg("--exact")
        .arg("--nocapture")
        .env(CHILD_MODE, mode)
        .env_remove(TRIAGE_ENV);
    if let Some(value) = triage {
        command.env(TRIAGE_ENV, value);
    }
    command.output().expect("the child test starts")
}

fn assert_child_passed(output: &Output) {
    assert!(
        output.status.success(),
        "child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn r1_only_table_knobs_change_engine_start_values() {
    assert_eq!(VIEW_RETENTION.get(), 10);
    assert_eq!(
        KnobPlan::of(&[]).values.engine(),
        old_target_default_knobs()
    );

    let scenarios = [
        baseline_scenario(vec![0x11]),
        decode(&[0x21, 0x43, 0x65, 0x87]).scenario,
        decode(&[0xde, 0xad, 0xbe, 0xef, 0x01]).scenario,
        decode(&[0x73, 0x11, 0xa5, 0x09, 0xfe, 0x42]).scenario,
    ];
    for scenario in scenarios {
        for knob in Knob::ALL {
            let input = FuzzInput {
                plan: KnobPlan::of(&[knob]),
                scenario: scenario.clone(),
            };
            let alternative = start(input.clone());
            assert_engine_values_match_old_target(&alternative, &input);
        }
    }

    let input = input_with(&[Knob::LeaderTimeout], vec![0x11]);
    let planted = run(input.clone(), vec![Plant::ExtraValue]);
    let fault_was_rejected = panic::catch_unwind(AssertUnwindSafe(|| {
        assert_engine_values_match_old_target(&planted, &input);
    }));
    assert!(
        fault_was_rejected.is_err(),
        "the non-knob fault must fail the oracle"
    );
}

#[test]
fn r2_each_knob_has_exactly_its_default_and_one_alternative() {
    assert_eq!(KNOB_COUNT, 11);
    assert_eq!(Knob::ALL.len(), KNOB_COUNT);
    assert_eq!(
        Knob::ALL.into_iter().collect::<BTreeSet<_>>().len(),
        KNOB_COUNT
    );

    let defaults = KnobPlan::of(&[]);
    assert!(defaults.is_default());
    for knob in Knob::ALL {
        assert_ne!(knob.default_value(), knob.alternative());
        assert_eq!(defaults.value(knob), knob.default_value());

        let alternative = KnobPlan::of(&[knob]);
        assert_eq!(alternative.changed(), vec![knob]);
        for candidate in Knob::ALL {
            let expected = if candidate == knob {
                candidate.alternative()
            } else {
                candidate.default_value()
            };
            assert_eq!(alternative.value(candidate), expected);
        }
    }

    for seed in 0..4_096_u64 {
        let input = decode(&splitmix64(seed).to_le_bytes());
        for knob in Knob::ALL {
            assert!(matches!(
                input.plan.value(knob),
                value if value == knob.default_value() || value == knob.alternative()
            ));
        }
    }
}

#[test]
fn r3_every_combination_is_legal_and_starts() {
    for mask in 0..(1_u16 << KNOB_COUNT) {
        let alternatives: Vec<_> = Knob::ALL
            .into_iter()
            .filter(|knob| mask & (1 << knob.index()) != 0)
            .collect();
        let input = input_with(&alternatives, mask.to_le_bytes().to_vec());
        let engine = input.plan.values.engine();
        assert!(engine.certification_timeout > engine.leader_timeout);
        if let Skip::Enabled { timeout, .. } = engine.skip {
            assert!(timeout > engine.certification_timeout);
            assert!(timeout > engine.timeout_retry);
        }
        let observation = start(input.clone());
        assert_shared_engine_values(&observation, &input);
    }
}

#[test]
fn r4_campaign_plans_are_nondefault_and_have_the_required_distribution() {
    assert_eq!(ALTERNATIVE_ODDS, 16);
    let mut exactly_one = 0_u64;
    let mut fixed_pair = 0_u64;
    let first = Knob::LeaderTimeout;
    let second = Knob::HistoricalVotes;

    for seed in 0..DISTRIBUTION_SAMPLES {
        let bytes = splitmix64(seed).to_le_bytes();
        let input = decode(&bytes);
        assert!(!input.plan.is_default());
        exactly_one += u64::from(input.plan.changed().len() == 1);
        fixed_pair += u64::from(input.plan.holds(first) && input.plan.holds(second));

        if seed < 256 {
            let mut unstructured = Unstructured::new(&bytes);
            let arbitrary = FuzzInput::arbitrary(&mut unstructured).expect("all bytes decode");
            assert_eq!(unstructured.len(), 0);
            assert_eq!(describe(&arbitrary), describe(&input));
        }
    }

    let one_rate = exactly_one as f64 / DISTRIBUTION_SAMPLES as f64;
    assert!(
        (0.82..=0.88).contains(&one_rate),
        "one-alternative rate: {one_rate}"
    );
    let pair_rate = fixed_pair as f64 / DISTRIBUTION_SAMPLES as f64;
    assert!(
        (1.0 / 384.0..=1.0 / 192.0).contains(&pair_rate),
        "fixed-pair rate: {pair_rate}"
    );
}

#[test]
fn r5_every_honest_engine_gets_the_plan_and_shared_lookahead() {
    let plans = [
        vec![Knob::LeaderTimeout],
        vec![Knob::ViewRetention, Knob::HistoricalVotes],
        Knob::ALL.to_vec(),
    ];
    for (index, alternatives) in plans.into_iter().enumerate() {
        let input = input_with(&alternatives, vec![index as u8, 0x55]);
        let observation = start(input.clone());
        assert_shared_engine_values(&observation, &input);
    }

    let input = input_with(&[Knob::LeaderTimeout], vec![0x22]);
    let defaults = run(input.clone(), vec![Plant::EngineDefaults(1)]);
    let default_fault = panic::catch_unwind(AssertUnwindSafe(|| {
        assert_shared_engine_values(&defaults, &input);
    }));
    assert!(
        default_fault.is_err(),
        "one default engine must fail the oracle"
    );

    let lookahead = run(input.clone(), vec![Plant::EngineLookahead(1)]);
    let lookahead_fault = panic::catch_unwind(AssertUnwindSafe(|| {
        assert_shared_engine_values(&lookahead, &input);
    }));
    assert!(
        lookahead_fault.is_err(),
        "one lookahead mismatch must fail the oracle"
    );
}

#[test]
fn r6_old_target_safety_checks_run_and_reject_published_faults() {
    let input = input_with(&[Knob::LeaderTimeout], vec![0x33]);
    let observation = run(input.clone(), vec![]);
    assert_eq!(observation.checks_returned, SAFETY_CHECKS);

    let (message, _) = planted_panic(input.clone(), vec![Plant::FarVote(1)]);
    assert!(
        message.contains("C6-I1"),
        "wrong admission failure: {message}"
    );

    let (message, _) = planted_panic(input.clone(), vec![Plant::DuplicateVotes(1)]);
    assert!(
        message.contains("C6-I2"),
        "wrong uniqueness failure: {message}"
    );

    let (message, _) = planted_panic(input.clone(), vec![conflicting_finalizations()]);
    assert!(
        message.contains("finalized digest mismatch"),
        "wrong safety failure: {message}"
    );

    let message = certificate_probe_panic(input);
    assert!(
        message.contains("invalid certificates"),
        "wrong certificate failure: {message}"
    );
}

#[test]
fn r7_knob_dependent_checks_use_retention_and_leader_order_from_the_plan() {
    let retention_input = input_with(&[Knob::ViewRetention], vec![0x44]);
    let retention = run(retention_input.clone(), vec![]);
    assert!(!retention.retention.is_empty());
    assert!(
        retention
            .retention
            .iter()
            .all(|record| record.view_retention == retention_input.plan.values.view_retention)
    );
    let default_retention = run(retention_input.clone(), vec![Plant::DefaultRetention]);
    let retention_fault = panic::catch_unwind(AssertUnwindSafe(|| {
        assert!(
            default_retention
                .retention
                .iter()
                .all(|record| record.view_retention == retention_input.plan.values.view_retention)
        );
    }));
    assert!(
        retention_fault.is_err(),
        "default retention must fail the oracle"
    );

    let order_input = input_with(&[Knob::LeaderOrder], vec![0x45]);
    let order = run(order_input.clone(), vec![]);
    let expected = &order.engines[0].values.leaders;
    assert_eq!(order.leaders.as_ref(), Some(expected));
    let (message, default_order) = planted_panic(order_input, vec![Plant::DefaultOrder]);
    assert!(
        message.contains("certificate-derived leader disagrees with recorded leader"),
        "wrong leader-order failure: {message}"
    );
    assert_ne!(default_order.leaders.as_ref(), Some(expected));
}

#[test]
fn r8_isolation_without_progress_does_not_fail_but_a_progress_check_does() {
    let input = input_with(&[Knob::FetchTimeout], vec![0x55]);
    let isolated = run(input.clone(), vec![Plant::Isolate]);
    assert_eq!(isolated.ended_at, Some(Duration::from_secs(15)));
    assert!(isolated.finalized.iter().all(|count| *count == 0));
    assert!(!isolated.checks_returned.is_empty());

    let (message, observation) = planted_panic(input, vec![Plant::Isolate, Plant::ProgressCheck]);
    assert!(
        message.contains("no progress"),
        "wrong progress failure: {message}"
    );
    assert!(observation.checks_returned.is_empty());
}

#[test]
fn r9_empty_input_with_defaults_finalizes_on_every_honest_engine() {
    let decoded = decode(&[]);
    assert_eq!(decoded.scenario.raw_bytes, Vec::<u8>::new());
    let input = decoded.with_default_plan();
    let observation = run(input, vec![]);
    assert_eq!(observation.finalized.len(), HONEST_ENGINES);
    assert!(observation.finalized.iter().all(|count| *count > 0));
}

#[test]
fn r10_failed_run_reports_every_knob_and_its_value_before_failure() {
    let input = input_with(
        &[
            Knob::LeaderTimeout,
            Knob::FetchRetryDelay,
            Knob::LeaderOrder,
        ],
        vec![0xab, 0xcd],
    );
    if std::env::var(CHILD_MODE).as_deref() == Ok("r10-campaign-failure") {
        install_certificate_probe(true);
        let payload = panic::catch_unwind(AssertUnwindSafe(|| {
            fuzz::<SimplexCertificateMock>(input);
        }))
        .expect_err("the planted certificate failure must end the campaign run");
        let message = panic_message(payload);
        let calls = take_certificate_probe().expect("the probe remains installed");
        assert!(!calls.is_empty());
        assert!(
            message.contains("invalid certificates"),
            "wrong campaign failure: {message}"
        );
        return;
    }

    let expected_changed = format!(
        "changed: {}",
        Knob::ALL
            .into_iter()
            .filter(|knob| input.plan.holds(*knob))
            .map(Knob::name)
            .collect::<Vec<_>>()
            .join(" ")
    );
    let expected_values = format!(
        "knobs:{}",
        Knob::ALL
            .into_iter()
            .map(|knob| format!(" {}={}", knob.name(), input.plan.value(knob)))
            .collect::<String>()
    );
    let expected_report = describe(&input);

    let guard = RUN_LOCK.lock();
    let mut report = Vec::new();
    let payload = panic::catch_unwind(AssertUnwindSafe(|| {
        run_reported::<SimplexCertificateMock>(
            input.clone(),
            vec![Plant::Isolate, Plant::ProgressCheck],
            &mut report,
        );
    }))
    .expect_err("the planted progress check must fail");
    assert!(panic_message(payload).contains("no progress"));
    let report = String::from_utf8(report).expect("the report is UTF-8");
    let lines: Vec<_> = report.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "knobs input: tape=abcd");
    assert_eq!(lines[1], expected_changed);
    assert_eq!(lines[2], expected_values);
    assert!(lines[3].starts_with("scenario:"));
    drop(guard);

    let campaign = child_output(
        "r10_failed_run_reports_every_knob_and_its_value_before_failure",
        "r10-campaign-failure",
        None,
    );
    assert_child_passed(&campaign);
    let stdout = String::from_utf8_lossy(&campaign.stdout);
    assert!(
        stdout.contains(&expected_report),
        "campaign report missing from stdout:\n{stdout}"
    );
}

#[test]
fn r11_same_input_repeats_plan_messages_and_result() {
    let bytes = [0x73, 0x11, 0xa5, 0x09, 0xfe, 0x42, 0x19, 0x80];
    let first_input = decode(&bytes);
    let second_input = decode(&bytes);
    assert_eq!(describe(&first_input), describe(&second_input));

    let first = run(first_input, vec![]);
    let second = run(second_input, vec![]);
    assert_eq!(first, second);
    let transcript = first.transcript.expect("the test run records messages");
    assert!(transcript.entries > 0);
}

#[test]
fn r12_external_switch_replays_the_same_scenario_with_every_default() {
    if let Ok(mode) = std::env::var(CHILD_MODE)
        && matches!(mode.as_str(), "r12-defaults" | "r12-other")
    {
        let input = decode(&[0x91, 0x73, 0x55, 0x37, 0x19, 0xfb]);
        assert!(!input.plan.is_default());
        let expected_input = if mode == "r12-defaults" {
            input.clone().with_default_plan()
        } else {
            input.clone()
        };
        let expected = run_planted::<SimplexCertificateMock>(expected_input, vec![]);
        fuzz::<SimplexCertificateMock>(input);
        let actual = last_observation().expect("the target records its run");
        assert_same_run_without_transcript(&actual, &expected);
        return;
    }

    let defaults = child_output(
        "r12_external_switch_replays_the_same_scenario_with_every_default",
        "r12-defaults",
        Some("1"),
    );
    assert_child_passed(&defaults);
    assert!(String::from_utf8_lossy(&defaults.stdout).contains("changed: none"));

    let other = child_output(
        "r12_external_switch_replays_the_same_scenario_with_every_default",
        "r12-other",
        Some("0"),
    );
    assert_child_passed(&other);
    assert!(!String::from_utf8_lossy(&other.stdout).contains("changed:"));
}

#[test]
fn r13_one_named_target_exists_and_the_old_path_ignores_the_new_switch() {
    if let Ok(mode) = std::env::var(CHILD_MODE)
        && matches!(mode.as_str(), "r13-plain" | "r13-triage")
    {
        let scenario = baseline_scenario(vec![0x13, 0x37]);
        let defaults = KnobPlan::of(&[]).values.engine();
        let auditor = old_target_run::<SimplexCertificateMock>(scenario, defaults);
        println!("R13_AUDITOR={auditor}");
        return;
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("manifest exists");
    assert_eq!(
        manifest
            .matches("name = \"exp_simplex_cert_mock_knobs\"")
            .count(),
        1
    );
    assert!(
        manifest_dir
            .join("fuzz_targets/exp_simplex_cert_mock_knobs.rs")
            .is_file()
    );

    let plain = child_output(
        "r13_one_named_target_exists_and_the_old_path_ignores_the_new_switch",
        "r13-plain",
        None,
    );
    let triage = child_output(
        "r13_one_named_target_exists_and_the_old_path_ignores_the_new_switch",
        "r13-triage",
        Some("1"),
    );
    assert_child_passed(&plain);
    assert_child_passed(&triage);
    let auditor_line = |output: &Output| {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find(|line| line.starts_with("R13_AUDITOR="))
            .expect("the child prints its auditor state")
            .to_owned()
    };
    assert_eq!(auditor_line(&plain), auditor_line(&triage));
}

#[test]
fn r14_alternatives_stay_sound_and_do_not_weaken_planted_fault_checks() {
    for knob in Knob::ALL {
        let input = input_with(&[knob], vec![0x14, knob.index() as u8]);
        let normal = run(input.clone(), vec![]);
        assert!(!normal.checks_returned.is_empty());

        let (message, _) = planted_panic(input.clone(), vec![Plant::FarVote(1)]);
        assert!(message.contains("C6-I1"), "{knob}: {message}");

        let (message, _) = planted_panic(input.clone(), vec![Plant::DuplicateVotes(1)]);
        assert!(message.contains("C6-I2"), "{knob}: {message}");

        let message = certificate_probe_panic(input);
        assert!(
            message.contains("invalid certificates"),
            "{knob}: {message}"
        );
    }

    // This bounded mixed-plan set covers two independent pairs, an interacting
    // skip group, and the plan with every alternative.
    let mixed_plans = [
        vec![Knob::LeaderTimeout, Knob::LeaderOrder],
        vec![Knob::ViewRetention, Knob::LeaderOrder],
        vec![
            Knob::SkipPolicy,
            Knob::SkipBudget,
            Knob::SkipMargin,
            Knob::LeaderOrder,
        ],
        Knob::ALL.to_vec(),
    ];
    for (index, alternatives) in mixed_plans.into_iter().enumerate() {
        let plan = format!("mixed plan {alternatives:?}");
        let input = input_with(&alternatives, vec![0x14, 0x80 + index as u8]);
        let normal = run(input.clone(), vec![]);
        assert_eq!(normal.checks_returned, SAFETY_CHECKS, "{plan}");
        assert_published_safety_faults(input, &plan);
    }
}
