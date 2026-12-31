//! The replay override end to end: the input decoder pins the knobs that
//! `CONSENSUS_FUZZ_KNOB_OVERRIDE` names on the plan the input draws, keeps the
//! plan when the variable is unset or blank, and fails loudly on a bad
//! override. A process reads the variable once, so each override runs in a
//! child process of this test binary.

use crate::FuzzInput;
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::{
    framing::{FramedInput, MIN_TAPE_LEN, catalog},
    knobs::{KNOB_OVERRIDE_ENV, KnobOverride, KnobPlan, KnobsExt},
};
use std::process::Command;

/// The test a child process runs.
const CHILD: &str = "integration::knob_override::a_child_process_prints_the_plans_it_decodes";

/// Set in a child process's environment, so [`CHILD`] runs only there.
const CHILD_ENV: &str = "KNOB_OVERRIDE_TEST_CHILD";

/// The knob bytes of the framed input: a liveness-safe plan of one knob, the
/// first liveness-safe leader timeout.
const DRAWN: KnobsExt = KnobsExt { raw: [10, 0, 0, 0] };

/// The Standard framed input with every extension mild but its knobs at
/// [`DRAWN`], and a zero tape.
fn framed() -> Vec<u8> {
    let mut input = FramedInput::<catalog::Standard>::decode(&[]);
    input.extensions.5 = DRAWN;
    input.tape = vec![0; MIN_TAPE_LEN];
    input.encode()
}

/// The plan the input decoder gives `bytes`.
fn decoded(bytes: &[u8]) -> KnobPlan {
    FuzzInput::arbitrary(&mut Unstructured::new(bytes))
        .expect("the input decodes")
        .knobs
}

/// The entry of the child processes, a no-op outside them: prints the plan of
/// the empty input and of [`framed`] as the decoder gives them, so the process
/// reads the variable for two inputs.
#[test]
fn a_child_process_prints_the_plans_it_decodes() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    println!("empty {}", decoded(&[]));
    println!("framed {}", decoded(&framed()));
}

/// The outcome of [`CHILD`] in a child process with the override `text`, or
/// with the variable removed for `None`: whether it passed, and its standard
/// output and standard error.
fn child(text: Option<&str>) -> (bool, String, String) {
    let mut command = Command::new(std::env::current_exe().expect("the test binary"));
    command
        .args(["--exact", CHILD, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1");
    match text {
        Some(text) => command.env(KNOB_OVERRIDE_ENV, text),
        None => command.env_remove(KNOB_OVERRIDE_ENV),
    };
    let output = command.output().expect("the child process runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The lines a child prints when the decoder pins `pins` on the empty input's
/// plan and on [`DRAWN`]'s.
fn printed(pins: KnobOverride) -> [String; 2] {
    [
        format!("empty {}\n", pins.apply(KnobPlan::DEFAULT)),
        format!("framed {}\n", pins.apply(DRAWN.resolve())),
    ]
}

#[test]
fn a_child_process_decodes_each_input_under_each_override() {
    assert!(!DRAWN.resolve().is_default());
    for text in [None, Some(" ")] {
        let (passed, stdout, stderr) = child(text);
        assert!(passed, "{stderr}");
        for line in printed(KnobOverride::default()) {
            assert!(stdout.contains(&line), "{text:?}: {stdout}");
        }
        assert!(!stderr.contains(KNOB_OVERRIDE_ENV), "{text:?}: {stderr}");
    }
    for (text, class) in [
        ("leader_timeout=2000ms,view_retention=4", "liveness_safe"),
        ("view_retention=4", "liveness_safe"),
        ("leader_timeout=20ms", "aggressive"),
        ("leader_timeout=250ms", "unlisted"),
    ] {
        let pins = KnobOverride::parse(text).expect("a valid override");
        let (passed, stdout, stderr) = child(Some(text));
        assert!(passed, "{text}: {stderr}");
        for line in printed(pins) {
            assert!(stdout.contains(&line), "{text}: {stdout}");
        }
        assert!(
            stdout.contains(&format!("framed knobs={class}[")),
            "{text}: {stdout}"
        );
        let announced = format!("{KNOB_OVERRIDE_ENV}: pins {pins}\n");
        assert_eq!(stderr.matches(&announced).count(), 1, "{text}: {stderr}");
    }
    for (text, error) in [
        ("leadr_timeout=250ms", "`leadr_timeout` is not a knob"),
        (
            "leader_timeout=2s",
            "leader_timeout=2s: a value is milliseconds",
        ),
        (
            "leader_timeout=6000ms",
            "leader_timeout=6000ms: the values are",
        ),
    ] {
        let (passed, _, stderr) = child(Some(text));
        assert!(!passed, "{text}");
        assert!(
            stderr.contains(&format!("{KNOB_OVERRIDE_ENV}={text:?}: {error}")),
            "{stderr}"
        );
    }
}
