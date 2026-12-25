//! The targets of the Simplex `reach_audit` tool
//! (`examples/simplex_reach_audit.rs`,
//! [`commonware_consensus_fuzz_core::reach::audit`]): the required labels of
//! each target, the decoder that records the labels its runner records before
//! the run, and the entry that runs it.
//!
//! A decoded input goes through what its entry and runner do before they
//! record its modes: the fault wrapper of its plan slot ([`clogged`],
//! [`slowed`], or the compound preparation `compound::run` over
//! [`enveloped`]), the rejected certification of the audit
//! (`arm_reject_cert`), the pinned fields of a chaos episode (`pin_input`), the
//! admission of its fault profile on the runner's table (`admit_profile`,
//! armed by [`fault_profile::run`]), the per-request handoff answers
//! (`arm_per_request`) and the size plan. Then it records them with the
//! runner's own recorder (`record_run_modes`).

use crate::{
    Chaos, CodeCoverage, FuzzInput, N7AuditInput, SimplexCertificateMock,
    SimplexCertificateMockAttributable, Standard, chaos, compound, fuzz_cert_mock, fuzz_n7_audit,
    inputs::{ChaosInput, ClogInput, CompoundInput, SlowInput, clogged, enveloped, slowed},
    invariants::{OPTIMISTIC_VOTE, PROGRESS_GAPS_JUDGED},
};
use commonware_consensus_fuzz_core::{
    block_relay::{HANDOFF_STAGE, HANDOFF_VOTE},
    fault_profile::{self, ProfileRunner},
    framing::{FramedInput, catalog},
    reach::{
        RequiredProfile,
        audit::Target,
        decode_input,
        labels::{fault, mode, oracle},
    },
    simplex::Simplex,
    sizes,
};

/// The decode-time labels of the seven-node audit target.
const N7_DECODE: &[&str] = &[
    mode::N7,
    mode::FORWARDING_SILENT_VOTERS,
    mode::FORWARDING_SILENT_LEADER,
    mode::CERTIFY_PENDING,
    mode::CERTIFY_CANCEL,
    mode::WITHHOLD_ACTIVE,
    mode::REPORTING_NON_SOLO,
    mode::REJECT_CERT_ARMED,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
];

/// The runtime labels of the seven-node audit target.
const N7_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    HANDOFF_VOTE,
    HANDOFF_STAGE,
    OPTIMISTIC_VOTE,
];

/// The decode-time labels of the standard target.
const STANDARD_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
];

/// [`STANDARD_DECODE`] and the clogs of the clog target.
const CLOG_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CLOG_ACTIVE,
];

/// [`STANDARD_DECODE`] and the slow links of the slow-link target.
const SLOW_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::SLOW_ACTIVE,
];

/// [`STANDARD_DECODE`], the clogs and the slow links of the compound target.
const COMPOUND_DECODE: &[&str] = &[
    mode::N4,
    mode::N5,
    mode::N6,
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::LOOKAHEAD_ABOVE,
    mode::DEGRADED_ACTIVE,
    mode::SIZES_ARMED,
    fault::KNOBS_SAFE,
    fault::CONGESTION_TEMP,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
];

/// The runtime labels of the standard and compound targets.
const STANDARD_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
    PROGRESS_GAPS_JUDGED,
];

/// The runtime labels of the clog and slow-link targets: those of
/// [`STANDARD_EXECUTE`] but the progress-gap check, which a clogged or slowed
/// run skips.
const FAULT_WRAPPED_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    oracle::LIVENESS_SAFETY_ONLY,
];

/// The decode-time labels of the chaos target.
const CHAOS_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    fault::KNOBS_SAFE,
    fault::HETERO_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::STORAGE_IO_ACTIVE,
    fault::STORAGE_IO_BITFLIP,
];

/// The runtime labels of the chaos target.
const CHAOS_EXECUTE: &[&str] = &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];

/// Records the modes of a standard run of `input` under the scheme `P`, with
/// its fault profile admitted on `runner`'s table and armed, and its
/// per-request handoff answers armed, as its runner arms them.
fn record_standard<P: Simplex>(mut input: FuzzInput, runner: ProfileRunner) {
    let (admitted, budget) = crate::admit_profile(&mut input, false, runner);
    fault_profile::run(admitted, budget, || {
        let _per_request = crate::arm_per_request(&input);
        let _sizes = arm_sizes(&input);
        crate::record_run_modes(&input, P::effective_term_length(input.term_length));
    });
}

/// The size plan a runner without a continuation arms for `input`.
fn arm_sizes(input: &FuzzInput) -> Option<sizes::SizesGuard> {
    input.sizes_enable.then(|| sizes::arm(input.runtime_tape()))
}

/// The decode-time labels of a standard input. Both certificate mocks the
/// target draws between run the same terms.
fn decode_standard(data: &[u8]) {
    if let Some(input) = decode_input::<FuzzInput>(data) {
        record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard);
    }
}

fn decode_n7(data: &[u8]) {
    if let Some(input) = decode_input::<N7AuditInput>(data) {
        let reject_cert = input.extensions.5.reject_cert;
        let mut input = input.into_fuzz_input();
        crate::arm_reject_cert::<SimplexCertificateMockAttributable>(&mut input, reject_cert);
        record_standard::<SimplexCertificateMockAttributable>(input, ProfileRunner::N7Audit);
    }
}

fn decode_clog(data: &[u8]) {
    if let Some(input) = decode_input::<ClogInput>(data) {
        clogged(input)
            .run(|input| record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard));
    }
}

fn decode_slow(data: &[u8]) {
    if let Some(input) = decode_input::<SlowInput>(data) {
        slowed(input)
            .run(|input| record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard));
    }
}

fn decode_compound(data: &[u8]) {
    if let Some(input) = decode_input::<CompoundInput>(data) {
        let _ = compound::run(enveloped(input), |input| {
            record_standard::<SimplexCertificateMock>(input, ProfileRunner::Standard)
        });
    }
}

/// The decode-time labels of a chaos input, whose episode arms no per-request
/// handoff answers.
fn decode_chaos(data: &[u8]) {
    if let Some(input) = decode_input::<ChaosInput>(data) {
        let mut input = input.into_fuzz_input();
        chaos::runner::pin_input(&mut input);
        let steps = chaos::runner::episode_steps(&input);
        let (admitted, budget) = chaos::runner::admit_profile(&mut input, steps);
        fault_profile::run(admitted, budget, || {
            let _sizes = arm_sizes(&input);
            crate::record_run_modes(
                &input,
                SimplexCertificateMock::effective_term_length(input.term_length),
            );
        });
    }
}

/// Every target the Simplex `reach_audit` tool knows.
pub const TARGETS: [Target; 6] = [
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_attributable_n7_audit",
            prefix_len: Some(N7AuditInput::PREFIX_LEN),
            decode_required: N7_DECODE,
            execute_required: N7_EXECUTE,
        },
        decode: decode_n7,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_n7_audit::<SimplexCertificateMockAttributable>(input);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock",
            prefix_len: Some(FramedInput::<catalog::Standard>::PREFIX_LEN),
            decode_required: STANDARD_DECODE,
            execute_required: STANDARD_EXECUTE,
        },
        decode: decode_standard,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_cert_mock::<Standard, CodeCoverage>(input);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_clog",
            prefix_len: Some(ClogInput::PREFIX_LEN),
            decode_required: CLOG_DECODE,
            execute_required: FAULT_WRAPPED_EXECUTE,
        },
        decode: decode_clog,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                clogged::<catalog::Standard>(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_slow",
            prefix_len: Some(SlowInput::PREFIX_LEN),
            decode_required: SLOW_DECODE,
            execute_required: FAULT_WRAPPED_EXECUTE,
        },
        decode: decode_slow,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                slowed(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_compound",
            prefix_len: Some(CompoundInput::PREFIX_LEN),
            decode_required: COMPOUND_DECODE,
            execute_required: STANDARD_EXECUTE,
        },
        decode: decode_compound,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                let _ = compound::fuzz_cert_mock(enveloped(input));
            }
        },
    },
    Target {
        profile: RequiredProfile {
            target: "exp_simplex_cert_mock_chaos",
            prefix_len: Some(ChaosInput::PREFIX_LEN),
            decode_required: CHAOS_DECODE,
            execute_required: CHAOS_EXECUTE,
        },
        decode: decode_chaos,
        execute: |data| {
            if let Some(input) = decode_input::<ChaosInput>(data) {
                fuzz_cert_mock::<Chaos, CodeCoverage>(input.into_fuzz_input());
            }
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{
        channel_cut::ChannelCutExt,
        congestion::CongestionExt,
        extensions::{
            BaseExt, ClogExt, CompoundExt, CoreProfile, NetworkExt, RejectCertExt, SlowExt,
            StandardN4, StandardN7, StrategyExt, TermExt, WithholdExt,
        },
        fault_envelope::PLAN_SLOT_BYTES,
        fault_profile::{FaultProfileExt, Profile},
        framing::{ConfigTuple, MIN_TAPE_LEN, PlanExtension, SlottedFramedInput},
        hetero::HeteroExt,
        knobs::KnobsExt,
        reach::{CampaignReport, audit},
        storage_io::StorageIoExt,
    };
    use std::{collections::BTreeSet, fs, marker::PhantomData, path::PathBuf};

    /// Inputs in a structured batch.
    const BATCH: usize = 64;

    fn target(name: &str) -> &'static Target {
        TARGETS
            .iter()
            .find(|target| target.profile.target == name)
            .expect("a profiled target")
    }

    /// The value of a field for batch input `i`: each field steps through
    /// the selector values in `values`, so every value reaches the decoder.
    fn pick<T: Copy>(values: &[T], i: usize) -> T {
        values[i % values.len()]
    }

    fn base<P: CoreProfile>(i: usize) -> BaseExt<P> {
        BaseExt {
            containers: pick(&[15, 3, 7, 11, 31, 0, 20], i),
            slow_certifiers: false,
            forwarding: pick(&[0, 1, 2], i),
            sizes_enable: pick(&[true, false], i),
            mailbox: 0,
            reporting: pick(&[0, 4, 9, 12, 15], i),
            profile: PhantomData,
        }
    }

    /// Term lengths 1 to 5 and, for each, a lookahead inside, at and above it.
    fn term(i: usize) -> TermExt {
        TermExt {
            term: pick(&[0, 2, 5, 8, 12], i),
            lookahead: pick(&[0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f], i),
            handoff: pick(&[0, 128, 255], i),
        }
    }

    /// Degraded links in every input: active wherever the partition is
    /// connected and the configuration is not the quiet pair.
    fn network<P: CoreProfile>(i: usize, configurations: &[u8]) -> NetworkExt<P> {
        NetworkExt {
            partition: pick(&[0, 1, 2, 0, 3], i),
            degraded: 7,
            victim: pick(&[0, 1, 2, 3, 4, 5, 6, 7], i),
            configuration: pick(configurations, i),
            slow_certifiers: false,
            certify_target: pick(&[0, 1, 2], i),
            static_part_seed: u16::try_from(i).expect("a batch index fits"),
            certify_mode: pick(&[0, 2, 3, 1], i),
            profile: PhantomData,
        }
    }

    fn strategy(i: usize) -> StrategyExt {
        StrategyExt {
            fault_bound: pick(&[0, 2, 4, 6, 7], i),
            fault_rounds: pick(&[0, 1, 2, 3], i),
            strategy: pick(&[0, 6, 7], i),
        }
    }

    fn withhold(i: usize) -> WithholdExt {
        WithholdExt {
            draw: pick(&[0, 7, 3, 7, 5], i),
            view: pick(&[0, 1, 2, 3], i),
            target: pick(&[0, 1, 2], i),
        }
    }

    /// One low selector byte of a fault extension: `modes` steps through its
    /// mode selectors, and the bits above step through every value.
    fn selector(modes: &[u8], i: usize) -> u8 {
        pick(modes, i) | (u8::try_from(i % 32).expect("below 32") << 3)
    }

    fn knobs(i: usize) -> KnobsExt {
        KnobsExt {
            raw: [
                pick(&[0, 10, 11, 12, 13, 14, 15], i) | (pick(&[0, 1, 2, 3], i) << 4),
                u8::try_from(i).expect("a batch index fits"),
                u8::try_from(i * 7 % 256).expect("a byte"),
                u8::try_from(i * 13 % 256).expect("a byte"),
            ],
        }
    }

    fn congestion(i: usize) -> CongestionExt {
        CongestionExt {
            raw: [
                selector(&[0, 4, 5, 6, 7], i),
                u8::try_from(i * 3 % 256).unwrap(),
            ],
        }
    }

    fn hetero(i: usize) -> HeteroExt {
        HeteroExt {
            raw: [selector(&[0, 4, 5, 6, 7], i + 1), u8::try_from(i).unwrap()],
        }
    }

    fn channel_cut(i: usize) -> ChannelCutExt {
        ChannelCutExt {
            raw: [
                selector(&[0, 4, 5, 6, 7], i + 2),
                u8::try_from(i * 11 % 256).unwrap(),
            ],
        }
    }

    fn storage_io(i: usize) -> StorageIoExt {
        StorageIoExt {
            raw: [
                selector(&[0, 4, 5, 6, 7], i + 3),
                u8::try_from(i * 5 % 256).unwrap(),
            ],
        }
    }

    /// Profile bytes that step through every mode, half of them with a profile.
    fn fault_profile(i: usize) -> FaultProfileExt {
        FaultProfileExt {
            raw: [
                u8::try_from((i * 29) % 256).expect("a byte"),
                u8::try_from((i * 7) % 256).expect("a byte"),
            ],
        }
    }

    fn tape(i: usize) -> Vec<u8> {
        vec![u8::try_from(i).expect("a batch index fits"); MIN_TAPE_LEN]
    }

    /// Four nodes, five and six nodes, and four correct nodes; no quiet pair.
    const STANDARD_CONFIGURATIONS: &[u8] = &[0, 12, 13, 15];

    fn standard(i: usize) -> catalog::Standard {
        (
            base(i),
            term(i),
            network::<StandardN4>(i, STANDARD_CONFIGURATIONS),
            strategy(i),
            withhold(i),
            knobs(i),
            congestion(i),
            hetero(i),
            channel_cut(i),
            fault_profile(i),
        )
    }

    /// A plan slot whose bytes step through every value.
    fn slot(i: usize) -> [u8; PLAN_SLOT_BYTES] {
        std::array::from_fn(|byte| u8::try_from((i * 37 + byte * 11) % 256).expect("a byte"))
    }

    /// Seven nodes with two faults, five and six nodes, seven nodes with one
    /// fault, and seven correct nodes; no quiet pair.
    const N7_CONFIGURATIONS: &[u8] = &[0, 10, 11, 12, 14];

    /// The structured batch of `target`.
    fn batch(name: &str) -> Vec<Vec<u8>> {
        (0..BATCH)
            .map(|i| match name {
                "exp_simplex_cert_mock_attributable_n7_audit" => FramedInput {
                    extensions: (
                        base::<StandardN7>(i),
                        term(i),
                        network::<StandardN7>(i, N7_CONFIGURATIONS),
                        strategy(i),
                        withhold(i),
                        RejectCertExt {
                            reject_cert: pick(&[true, false, true], i),
                        },
                        knobs(i),
                        congestion(i),
                        hetero(i),
                        channel_cut(i),
                        fault_profile(i),
                    ),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock" => FramedInput {
                    extensions: standard(i),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_clog" => SlottedFramedInput {
                    extensions: standard(i),
                    plan: ClogExt::decode_slot(&slot(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_slow" => SlottedFramedInput {
                    extensions: standard(i),
                    plan: SlowExt::decode_slot(&slot(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_compound" => SlottedFramedInput {
                    extensions: standard(i),
                    plan: CompoundExt::decode_slot(&slot(i)),
                    tape: tape(i),
                }
                .encode(),
                "exp_simplex_cert_mock_chaos" => FramedInput {
                    extensions: (
                        base::<StandardN4>(i),
                        term(i),
                        knobs(i),
                        congestion(i),
                        hetero(i),
                        channel_cut(i),
                        storage_io(i),
                        fault_profile(i),
                    ),
                    tape: tape(i),
                }
                .encode(),
                other => panic!("no batch for {other}"),
            })
            .collect()
    }

    fn decode_report(target: &Target, inputs: &[Vec<u8>]) -> CampaignReport {
        audit::audit_inputs(
            target,
            audit::Mode::Decode,
            inputs.iter().map(Vec::as_slice),
        )
    }

    #[test]
    fn every_profile_names_a_target_and_distinct_labels() {
        let manifest = env!("CARGO_MANIFEST_DIR");
        let mut names = BTreeSet::new();
        for target in &TARGETS {
            let profile = &target.profile;
            assert!(names.insert(profile.target), "{} twice", profile.target);
            let file = PathBuf::from(manifest)
                .join("fuzz_targets")
                .join(format!("{}.rs", profile.target));
            assert!(file.is_file(), "{} is not a fuzz target", profile.target);
            let required = profile.required(audit::Mode::Execute);
            let distinct: BTreeSet<_> = required.iter().collect();
            assert_eq!(distinct.len(), required.len(), "{}", profile.target);
        }
    }

    /// Every decode profile is reachable: a batch whose fields step through
    /// their selectors reaches every label it requires.
    #[test]
    fn every_decode_profile_passes_on_a_structured_batch() {
        for target in &TARGETS {
            let name = target.profile.target;
            let report = decode_report(target, &batch(name));
            assert_eq!(report.runs, BATCH as u64);
            assert_eq!(report.short_inputs, 0, "{name}");
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Ok(()),
                "{name}: {}",
                report.format_text(target.profile.decode_required)
            );
        }
    }

    /// The empty input decodes to the mild defaults: four nodes (seven for the
    /// seven-node audit) under single-view terms that wait for certification,
    /// with nothing armed. The gate names every other required label.
    #[test]
    fn the_empty_input_misses_every_label_beyond_the_mild_defaults() {
        let standard_missing: Vec<&str> = STANDARD_DECODE
            .iter()
            .copied()
            .filter(|label| ![mode::N4, mode::HANDOFF_WAIT].contains(label))
            .collect();
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            let mut missing = standard_missing.clone();
            missing.extend_from_slice(extra);
            missing
        };
        let cases: [(&str, Vec<&str>); 6] = [
            (
                "exp_simplex_cert_mock_attributable_n7_audit",
                N7_DECODE[1..].to_vec(),
            ),
            ("exp_simplex_cert_mock", standard_missing.clone()),
            ("exp_simplex_cert_mock_clog", with(&[fault::CLOG_ACTIVE])),
            ("exp_simplex_cert_mock_slow", with(&[fault::SLOW_ACTIVE])),
            (
                "exp_simplex_cert_mock_compound",
                with(&[fault::CLOG_ACTIVE, fault::SLOW_ACTIVE]),
            ),
            ("exp_simplex_cert_mock_chaos", CHAOS_DECODE[1..].to_vec()),
        ];
        assert_eq!(N7_DECODE[0], mode::N7);
        assert_eq!(CHAOS_DECODE[0], mode::HANDOFF_WAIT);
        for (name, missing) in cases {
            let target = target(name);
            let report = decode_report(target, &[Vec::new()]);
            assert_eq!(report.empty_inputs, 1);
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Err(missing),
                "{name}"
            );
        }
        let n7 = decode_report(
            target("exp_simplex_cert_mock_attributable_n7_audit"),
            &[Vec::new()],
        )
        .missing(N7_DECODE);
        assert!(n7.contains(&mode::REJECT_CERT_ARMED));
        assert!(n7.contains(&mode::WITHHOLD_ACTIVE));
    }

    /// Writes `inputs` into a fresh directory named for `name`.
    fn corpus(name: &str, inputs: &[Vec<u8>]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("reach-audit-simplex-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (index, input) in inputs.iter().enumerate() {
            fs::write(dir.join(format!("seed-{index:02}")), input).unwrap();
        }
        dir
    }

    fn run(args: &[&str]) -> (i32, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let mut out = Vec::new();
        let code = audit::run(&args, &TARGETS, &mut out, &mut Vec::new());
        (code, String::from_utf8(out).unwrap())
    }

    /// The command line of the tool: the target list, and a JSON decode
    /// audit of a corpus directory whose gate passes on the structured batch
    /// and fails on the empty input.
    #[test]
    fn the_command_line_lists_targets_and_audits_a_corpus() {
        let (code, out) = run(&["--list-targets"]);
        assert_eq!(code, audit::EXIT_OK);
        for target in &TARGETS {
            assert!(out.contains(target.profile.target), "{out}");
        }
        let name = "exp_simplex_cert_mock_clog";
        let dir = corpus("batch", &batch(name));
        let path = dir.to_str().unwrap();
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            path,
            "--mode",
            "decode",
            "--json",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_OK, "{out}");
        assert!(
            out.starts_with(&format!("{{\"target\":\"{name}\",\"runs\":{BATCH},")),
            "{out}"
        );
        assert!(out.ends_with(",\"missing\":[]}\n"), "{out}");
        fs::remove_dir_all(&dir).unwrap();

        let dir = corpus("empty", &[Vec::new()]);
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            dir.to_str().unwrap(),
            "--json",
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(out.contains("\"missing\":[\"mode_n5\","), "{out}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A chaos episode cuts only the three P2P channels, so no chaos input
    /// records a cut of the block relay, also where its extension selects one.
    #[test]
    fn the_chaos_decoder_records_no_block_relay_cut() {
        let name = "exp_simplex_cert_mock_chaos";
        let inputs = batch(name);
        assert!(
            inputs.iter().any(|data| {
                decode_input::<ChaosInput>(data)
                    .expect("decodes")
                    .into_fuzz_input()
                    .channel_cut
                    .cuts_block_relay()
            }),
            "the batch selects a block-relay cut"
        );
        let report = decode_report(target(name), &inputs);
        assert!(report.runs_reached.contains_key(fault::CHANNEL_CUT_TEMP));
        assert!(
            !report
                .runs_reached
                .contains_key(fault::CHANNEL_CUT_BLOCK_RELAY)
        );
    }

    /// Every profiled entry restarts the counts of its run, so a run's labels
    /// never carry over to the next input on the thread.
    #[test]
    fn every_entry_starts_its_own_counts() {
        const STALE: &str = "stale_label_of_an_earlier_run";
        for target in &TARGETS {
            commonware_consensus_fuzz_core::reach::reset();
            commonware_consensus_fuzz_core::reach::record(STALE);
            (target.execute)(&[]);
            assert_eq!(
                commonware_consensus_fuzz_core::reach::count(STALE),
                0,
                "{}",
                target.profile.target
            );
        }
    }

    /// The labels a runner records before its run are those decode mode
    /// records, on the empty input of the standard target.
    #[test]
    fn execute_mode_records_the_decode_labels() {
        let target = target("exp_simplex_cert_mock");
        let (decoded, _) = audit::run_one(target, audit::Mode::Decode, &[]);
        let (executed, _) = audit::run_one(target, audit::Mode::Execute, &[]);
        for label in decoded.keys() {
            assert!(executed.contains_key(label), "{label}: {executed:?}");
        }
        assert!(
            executed.contains_key(oracle::SAFETY_MEASURED),
            "{executed:?}"
        );
    }

    /// The profile bytes that select `profile`.
    fn profile_ext(profile: Profile) -> FaultProfileExt {
        (0..=u8::MAX)
            .map(|byte| FaultProfileExt { raw: [byte, 0] })
            .find(|ext| ext.profile() == profile)
            .expect("a byte selects every profile")
    }

    /// Decode mode records the families a fault profile arms, as its runner
    /// records them before the run: a gray failure and clogs on a mild
    /// standard input, which the run then records too, and a rollback and
    /// clogs on a mild chaos input.
    #[test]
    fn decode_mode_records_the_families_of_a_fault_profile() {
        let mut extensions = <catalog::Standard as ConfigTuple>::mild_default();
        extensions.9 = profile_ext(Profile::GrayAndClog);
        let data = FramedInput {
            extensions,
            tape: tape(0),
        }
        .encode();
        let standard = target("exp_simplex_cert_mock");
        let (decoded, _) = audit::run_one(standard, audit::Mode::Decode, &data);
        for label in [fault::GRAY_FAILURE_ACTIVE, fault::CLOG_ACTIVE] {
            assert!(decoded.contains_key(label), "{label}: {decoded:?}");
        }
        let (executed, _) = audit::run_one(standard, audit::Mode::Execute, &data);
        for label in decoded.keys() {
            assert!(executed.contains_key(label), "{label}: {executed:?}");
        }

        let mut extensions = <catalog::Chaos as ConfigTuple>::mild_default();
        extensions.7 = profile_ext(Profile::RollbackAndClog);
        let data = FramedInput {
            extensions,
            tape: tape(0),
        }
        .encode();
        let (decoded, _) = audit::run_one(
            target("exp_simplex_cert_mock_chaos"),
            audit::Mode::Decode,
            &data,
        );
        for label in [fault::ROLLBACK_ACTIVE, fault::CLOG_ACTIVE] {
            assert!(decoded.contains_key(label), "{label}: {decoded:?}");
        }
    }
}
