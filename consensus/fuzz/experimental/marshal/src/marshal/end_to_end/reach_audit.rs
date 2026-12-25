//! The targets of the marshal `reach_audit` tool
//! (`examples/marshal_reach_audit.rs`,
//! [`commonware_consensus_fuzz_core::reach::audit`]): the required labels of
//! each target, the decoder that records the labels its runner records before
//! the run, and the entry that runs it.
//!
//! These targets decode with `Unstructured`, so they have no fixed prefix
//! (`prefix_len: None`). A decoded input records its modes, the size plan a
//! run without a continuation arms and the fault plans its compound
//! preparation arms, with the runners' own recorders
//! (`record_marshal_disrupter_modes`, `record_marshal_twins_modes`,
//! `record_armed_faults`) in place of the run.

use super::{
    compound,
    framing::{FramedCompoundDisrupter, FramedMultiEpoch},
    input::{MarshalDisrupterInput, MarshalTwinsInput},
    invariants::{PREPARE_STAGE, PREPARE_VOTE, PREPARE_WAIT},
    modes, multi_epoch,
    runner::{POST_GST_MEASURED, fuzz_marshal_coding_disrupter, fuzz_marshal_standard_disrupter},
    twins::fuzz_marshal_standard_twins,
};
use commonware_consensus_fuzz_core::{
    SimplexCertificateMock,
    reach::{
        RequiredProfile,
        audit::Target,
        decode_input,
        labels::{fault, mode, oracle},
    },
    sizes,
};

/// The decode-time labels of every profiled target.
const DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
];

/// [`DECODE`] and the fault plans of the compound and multi-epoch targets.
const COMPOUND_DECODE: &[&str] = &[
    mode::HANDOFF_WAIT,
    mode::HANDOFF_STAGE,
    mode::HANDOFF_VOTE,
    mode::TERM_MULTI,
    mode::LOOKAHEAD_INSIDE,
    mode::FORWARDING_SILENT_VOTERS,
    mode::STRATEGY_HEADER,
    mode::STRATEGY_SMALL,
    fault::CLOG_ACTIVE,
    fault::SLOW_ACTIVE,
    fault::CRASH_ACTIVE,
    fault::CHANNEL_CUT_TEMP,
    fault::HETERO_ACTIVE,
    fault::VERIFY_DELAY_ACTIVE,
];

/// The runtime labels of every profiled target.
const EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
];

/// [`EXECUTE`] and a measured post-GST phase, which the disrupter liveness
/// phases record and the Twins post-prefix wait and the multi-epoch phases do
/// not.
const DISRUPTER_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
    POST_GST_MEASURED,
];

/// [`EXECUTE`] and the epoch events of the multi-epoch target.
const MULTI_EPOCH_EXECUTE: &[&str] = &[
    oracle::SAFETY_MEASURED,
    oracle::LIVENESS_CHECKED,
    PREPARE_WAIT,
    PREPARE_STAGE,
    PREPARE_VOTE,
    multi_epoch::PRUNED,
    multi_epoch::HINTED,
];

const fn profile(
    target: &'static str,
    decode_required: &'static [&'static str],
    execute_required: &'static [&'static str],
) -> RequiredProfile {
    RequiredProfile {
        target,
        prefix_len: None,
        decode_required,
        execute_required,
    }
}

/// Records the decode-time labels of a disrupter input.
fn decode_disrupter(data: &[u8]) {
    if let Some(input) = decode_input::<MarshalDisrupterInput>(data) {
        record_disrupter(&input);
    }
}

/// Records the decode-time labels of a disrupter run of `input`, with the
/// size plan a run without a continuation arms over its runtime tape.
fn record_disrupter(input: &MarshalDisrupterInput) {
    let _sizes = sizes::arm(&input.raw_bytes);
    modes::record_marshal_disrupter_modes(input);
    modes::record_armed_faults();
}

/// Records the decode-time labels of a compound input on the coding stack or
/// the standard one, decoded as its target decodes it
/// ([`FramedCompoundDisrupter`]).
fn decode_compound(data: &[u8], coding: bool) {
    if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
        let _ = compound::run(framed.into_inner(), coding, |input| {
            record_disrupter(&input)
        });
    }
}

/// Records the decode-time labels of a multi-epoch input, decoded as its
/// target decodes it ([`FramedMultiEpoch`]). Its entry also moves a pruning
/// run's budget to safety only after the preparation, which arms no other
/// plan.
fn decode_multi_epoch(data: &[u8]) {
    if let Some(framed) = decode_input::<FramedMultiEpoch>(data) {
        let _ = compound::run_with(
            framed.into_inner(),
            false,
            |input| &mut input.base,
            |input| record_disrupter(&input.base),
        );
    }
}

/// Records the decode-time labels of a Twins input.
fn decode_twins(data: &[u8]) {
    if let Some(input) = decode_input::<MarshalTwinsInput>(data) {
        let _sizes = sizes::arm(&input.raw_bytes);
        modes::record_marshal_twins_modes(&input);
        modes::record_armed_faults();
    }
}

/// Every target the marshal `reach_audit` tool knows.
pub const TARGETS: [Target; 6] = [
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_disrupter",
            DECODE,
            DISRUPTER_EXECUTE,
        ),
        decode: decode_disrupter,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_compound",
            COMPOUND_DECODE,
            DISRUPTER_EXECUTE,
        ),
        decode: |data| decode_compound(data, false),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
                let _ = compound::fuzz_marshal_standard_compound::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_deferred_cert_mock_multi_epoch",
            COMPOUND_DECODE,
            MULTI_EPOCH_EXECUTE,
        ),
        decode: decode_multi_epoch,
        execute: |data| {
            if let Some(framed) = decode_input::<FramedMultiEpoch>(data) {
                let _ = multi_epoch::fuzz_marshal_standard_multi_epoch::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_disrupter",
            DECODE,
            DISRUPTER_EXECUTE,
        ),
        decode: decode_disrupter,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_coding_disrupter::<SimplexCertificateMock>(input);
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_coding_cert_mock_compound",
            COMPOUND_DECODE,
            DISRUPTER_EXECUTE,
        ),
        decode: |data| decode_compound(data, true),
        execute: |data| {
            if let Some(framed) = decode_input::<FramedCompoundDisrupter>(data) {
                let _ = compound::fuzz_marshal_coding_compound::<SimplexCertificateMock>(
                    framed.into_inner(),
                );
            }
        },
    },
    Target {
        profile: profile(
            "exp_marshal_e2e_standard_app_cert_mock_twins",
            DECODE,
            EXECUTE,
        ),
        decode: decode_twins,
        execute: |data| {
            if let Some(input) = decode_input(data) {
                fuzz_marshal_standard_twins(input);
            }
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::{hetero, multi_epoch::MarshalMultiEpochInput};
    use commonware_consensus_fuzz_core::{
        fault_envelope::FaultEnvelope,
        reach::{CampaignReport, audit},
    };
    use commonware_utils::TestRng;
    use rand::Rng as _;
    use std::{collections::BTreeSet, fs, path::PathBuf};

    /// Inputs in a batch.
    const BATCH: usize = 64;

    /// Bytes of a batch input: enough for every field of every decoder.
    const INPUT_LEN: usize = 96;

    fn target(name: &str) -> &'static Target {
        TARGETS
            .iter()
            .find(|target| target.profile.target == name)
            .expect("a profiled target")
    }

    /// A batch of [`BATCH`] inputs of [`INPUT_LEN`] bytes from the test RNG.
    /// Every required label is common on these decoders (each in at least
    /// one input in ten), so the batch reaches all of them.
    fn batch() -> Vec<Vec<u8>> {
        (0..BATCH as u64)
            .map(|seed| {
                let mut bytes = vec![0u8; INPUT_LEN];
                TestRng::new(seed).fill_bytes(&mut bytes);
                bytes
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
            assert_eq!(profile.prefix_len, None, "{}", profile.target);
            let file = PathBuf::from(manifest)
                .join("fuzz_targets")
                .join(format!("{}.rs", profile.target));
            assert!(file.is_file(), "{} is not a fuzz target", profile.target);
            let required = profile.required(audit::Mode::Execute);
            let distinct: BTreeSet<_> = required.iter().collect();
            assert_eq!(distinct.len(), required.len(), "{}", profile.target);
        }
    }

    #[test]
    fn every_decode_profile_passes_on_a_batch() {
        let inputs = batch();
        for target in &TARGETS {
            let name = target.profile.target;
            let report = decode_report(target, &inputs);
            assert_eq!(report.runs, BATCH as u64);
            assert_eq!(report.prefixed_runs, 0, "{name}");
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Ok(()),
                "{name}: {}",
                report.format_text(target.profile.decode_required)
            );
        }
    }

    /// A 1-byte input is short: each extension fills the bytes the input does
    /// not cover from a `FuzzRng` over the input XOR the extension's tag, so
    /// the byte draws one handoff, one forwarding policy and one strategy, with
    /// single-view terms and no lookahead. On the disrupter extension it draws
    /// `Vote`, silent voters and the header scope; on the Twins extension
    /// `Stage`, no forwarding and the header scope. A compound or multi-epoch
    /// input arms the fault plans its preparation draws from that byte, and
    /// misses the others.
    #[test]
    fn a_one_byte_input_misses_every_mode_beyond_the_lower_bounds() {
        let data = [0u8];
        for target in &TARGETS {
            let name = target.profile.target;
            let reached: &[&str] = if name.ends_with("_twins") {
                &[mode::HANDOFF_STAGE, mode::STRATEGY_HEADER]
            } else {
                &[
                    mode::HANDOFF_VOTE,
                    mode::FORWARDING_SILENT_VOTERS,
                    mode::STRATEGY_HEADER,
                ]
            };
            let report = decode_report(target, &[data.to_vec()]);
            assert_eq!(report.empty_inputs, 0);
            let mut missing: Vec<&str> = DECODE
                .iter()
                .copied()
                .filter(|label| !reached.contains(label))
                .collect();
            if target.profile.decode_required == COMPOUND_DECODE {
                let armed = armed_faults(name, &data);
                missing.extend(
                    COMPOUND_DECODE[DECODE.len()..]
                        .iter()
                        .copied()
                        .filter(|label| !armed.contains(label)),
                );
            }
            assert_eq!(
                report.check_gate(target.profile.decode_required),
                Err(missing),
                "{name}"
            );
        }
    }

    /// The compound and multi-epoch audits decode the framed input their
    /// fuzz target decodes: on every input of a batch, the audit records
    /// exactly the fault labels of the plans that input's framed slot arms.
    /// The generic envelope, which reads its plans from the input's tail,
    /// arms other plans on some of these inputs.
    #[test]
    fn the_compound_audits_decode_the_framed_inputs_of_their_targets() {
        let faults = &COMPOUND_DECODE[DECODE.len()..];
        let inputs = batch();
        for target in &TARGETS {
            let name = target.profile.target;
            if target.profile.decode_required != COMPOUND_DECODE {
                continue;
            }
            let mut tail_differs = false;
            for data in &inputs {
                let report = decode_report(target, std::slice::from_ref(data));
                let missing = report.check_gate(faults).err().unwrap_or_default();
                let recorded: BTreeSet<&str> = faults
                    .iter()
                    .copied()
                    .filter(|label| !missing.contains(label))
                    .collect();
                let framed = armed_faults(name, data);
                assert_eq!(recorded, framed, "{name}: {data:?}");
                let tail = if name.ends_with("multi_epoch") {
                    multi_epoch_faults(decode_input(data).expect("decodes"))
                } else {
                    compound_faults(
                        decode_input(data).expect("decodes"),
                        name.contains("coding"),
                    )
                };
                tail_differs |= tail != framed;
            }
            assert!(tail_differs, "{name}");
        }
    }

    /// The fault labels the compound preparation of `data` arms for target
    /// `name`, decoded as the target decodes it, read from the plans it
    /// returns.
    fn armed_faults(name: &str, data: &[u8]) -> BTreeSet<&'static str> {
        if name.ends_with("multi_epoch") {
            multi_epoch_faults(FramedMultiEpoch::decode(data).into_inner())
        } else {
            compound_faults(
                FramedCompoundDisrupter::decode(data).into_inner(),
                name.contains("coding"),
            )
        }
    }

    /// The fault labels the multi-epoch preparation of `envelope` arms.
    fn multi_epoch_faults(
        envelope: FaultEnvelope<MarshalMultiEpochInput>,
    ) -> BTreeSet<&'static str> {
        let (envelope, crash, _, settings, cut) =
            compound::prepare_with(envelope, false, |input| &mut input.base);
        fault_labels(
            !envelope.clogs.is_empty(),
            !envelope.slow.is_empty(),
            crash.is_some(),
            cut.is_temporary(),
            &settings,
        )
    }

    /// The fault labels the compound preparation of `envelope` arms on the
    /// coding stack or the standard one.
    fn compound_faults(
        envelope: FaultEnvelope<MarshalDisrupterInput>,
        coding: bool,
    ) -> BTreeSet<&'static str> {
        let (envelope, crash, _, settings, cut) = compound::prepare(envelope, coding);
        fault_labels(
            !envelope.clogs.is_empty(),
            !envelope.slow.is_empty(),
            crash.is_some(),
            cut.is_temporary(),
            &settings,
        )
    }

    /// The fault labels of armed clogs, slow links, a crash, a temporary
    /// channel cut and `settings`.
    fn fault_labels(
        clogs: bool,
        slow: bool,
        crash: bool,
        cut: bool,
        settings: &hetero::Settings,
    ) -> BTreeSet<&'static str> {
        let mut armed = BTreeSet::new();
        if clogs {
            armed.insert(fault::CLOG_ACTIVE);
        }
        if slow {
            armed.insert(fault::SLOW_ACTIVE);
        }
        if crash {
            armed.insert(fault::CRASH_ACTIVE);
        }
        if cut {
            armed.insert(fault::CHANNEL_CUT_TEMP);
        }
        if !settings.hetero.is_homogeneous() {
            armed.insert(fault::HETERO_ACTIVE);
        }
        if !settings.verify_delay.is_off() {
            armed.insert(fault::VERIFY_DELAY_ACTIVE);
        }
        armed
    }

    /// Writes `inputs` into a fresh directory named for `name`.
    fn corpus(name: &str, inputs: &[Vec<u8>]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("reach-audit-marshal-{}-{name}", std::process::id()));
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
    /// audit of a corpus directory whose gate passes on the batch and fails on
    /// a 1-byte input, with no short share for a target without a prefix.
    #[test]
    fn the_command_line_lists_targets_and_audits_a_corpus() {
        let (code, out) = run(&["--list-targets"]);
        assert_eq!(code, audit::EXIT_OK);
        for target in &TARGETS {
            assert!(
                out.contains(&format!("{} prefix_len=none\n", target.profile.target)),
                "{out}"
            );
        }
        let name = "exp_marshal_e2e_standard_app_cert_mock_twins";
        let dir = corpus("batch", &batch());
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
        assert!(out.contains(",\"short_pct\":null,"), "{out}");
        assert!(out.ends_with(",\"missing\":[]}\n"), "{out}");
        fs::remove_dir_all(&dir).unwrap();

        let dir = corpus("byte", &[vec![0]]);
        let (code, out) = run(&[
            "--target",
            name,
            "--corpus",
            dir.to_str().unwrap(),
            "--check-gate",
        ]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(out.contains("short inputs: n/a\n"), "{out}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Every profiled entry restarts the counts of its run, so a run's labels
    /// never carry over to the next input on the thread.
    #[test]
    fn every_entry_starts_its_own_counts() {
        const STALE: &str = "stale_label_of_an_earlier_run";
        for target in &TARGETS {
            commonware_consensus_fuzz_core::reach::reset();
            commonware_consensus_fuzz_core::reach::record(STALE);
            (target.execute)(&[0]);
            assert_eq!(
                commonware_consensus_fuzz_core::reach::count(STALE),
                0,
                "{}",
                target.profile.target
            );
        }
    }

    /// The labels a runner records before its run are those decode mode
    /// records, on a 1-byte input of the standard disrupter target.
    #[test]
    fn execute_mode_records_the_decode_labels() {
        let target = target("exp_marshal_e2e_standard_deferred_cert_mock_disrupter");
        let (decoded, _) = audit::run_one(target, audit::Mode::Decode, &[0]);
        let (executed, _) = audit::run_one(target, audit::Mode::Execute, &[0]);
        for label in decoded.keys() {
            assert!(executed.contains_key(label), "{label}: {executed:?}");
        }
        assert!(
            executed.contains_key(oracle::SAFETY_MEASURED),
            "{executed:?}"
        );
    }
}
