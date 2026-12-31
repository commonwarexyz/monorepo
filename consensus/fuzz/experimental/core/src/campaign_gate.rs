//! The campaign gate: the execute-mode reach audit of every scheduled target
//! of a fuzz campaign, and the receipt that records it.
//!
//! A campaign manifest ([`Manifest`]) lists the scheduled targets, the
//! targets the campaign runs without a reach audit, which the receipt names
//! and the gate does not check, and, for each target it configures, the suite
//! whose reach-audit tool knows the target, the corpus directory, whether the
//! target's joint profile is gated and an optional input limit. The campaign's
//! own manifest is [`CAMPAIGN_MANIFEST`]. The gate ([`run`]) runs the tool of each
//! configured target's suite as a child process with the arguments of
//! [`audit_args`] (`--mode execute --check-gate --json`) over a private
//! snapshot of the target's corpus ([`snapshot_corpus`]), reads the report the
//! tool prints ([`target_receipt`]) and writes a [`CampaignReceipt`]: the
//! bundle commit, the corpus revision, the campaign's seed range, duration and
//! determinism checks, and for each scheduled target its executed label
//! counts and what its gate missed. [`validate_receipt`] checks a receipt, and
//! `--validate-receipt` checks a receipt file.
//!
//! The snapshot holds a copy of the files the target's audit reads, and the
//! gate hashes the bytes it copies, so the corpus revision the gate computes
//! names exactly the inputs that produced the reach counts. The tool's stdout
//! is kept up to [`MAX_JSON_BYTES`] (a tool that prints more is stopped) and
//! its stderr up to its last [`MAX_ECHO_BYTES`], and its streams have
//! [`DRAIN_TIMEOUT`] to close after it exits. The gate checks a report
//! against itself, not against a list of its own: which labels and joint
//! cells a target requires is the tool's decision. A receipt is at most
//! [`MAX_RECEIPT_BYTES`]: the manifest schedules at most [`MAX_TARGETS`]
//! targets, and each target's entry and failures are bounded.
//!
//! A suite is a name of [`SUITES`] and the path of its tool
//! (`--tool <suite>=<path>`). Every tool speaks the command line of
//! [`crate::reach::audit`], so a new suite needs only its name in [`SUITES`].
//!
//! The exit code is [`audit::EXIT_USAGE`] for a bad command line or manifest
//! and when any target gave a usage error (a tool that did not start, a tool
//! that exited with [`audit::EXIT_USAGE`] or left its streams open, a report
//! the gate cannot read or that contradicts itself, a corpus the gate cannot
//! copy); else [`audit::EXIT_GATE`] when any scheduled
//! target failed (not configured, no run, a missing required label or joint
//! cell, fewer liveness-checked runs than the target's floor, a tool that
//! exited with another code, as after an input that panicked); else
//! [`audit::EXIT_OK`]. The gate writes the receipt whenever
//! the command line and the manifest are valid. A receipt with a gate failure
//! only is valid; a usage failure can leave it without a corpus revision.

use crate::reach::{LivenessFloor, audit, json_string, labels::oracle};
use commonware_cryptography::{Hasher, Sha256};
#[cfg(any(unix, test))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};
#[cfg(unix)]
use std::{
    panic,
    process::{Command, Stdio},
    thread,
    time::Instant,
};

/// The schema version of a manifest and of a receipt.
pub const SCHEMA_VERSION: u64 = 1;

/// The campaign manifest, `consensus/fuzz/experimental/core/campaign_manifest.json`:
/// the targets a campaign schedules and, for each target a reach-audit tool
/// knows, its entry, with its corpus directory named after it (one directory
/// per target under `--corpus-root`, as `seed_gen --out` writes them).
pub const CAMPAIGN_MANIFEST: &str = include_str!("../campaign_manifest.json");

/// The suites a manifest may name, each with a reach-audit tool of its own.
pub const SUITES: &[&str] = &["simplex", "marshal"];

/// The largest manifest or tool report the gate reads.
pub const MAX_JSON_BYTES: u64 = 4 << 20;

/// The most targets a manifest schedules.
pub const MAX_TARGETS: usize = 256;

/// The longest target name and the longest bundle commit, corpus revision
/// and seed range, in bytes.
pub const MAX_NAME_BYTES: usize = 256;

/// The largest entry of one target in a receipt, in bytes; a larger one is a
/// usage failure of the target and keeps no result of its audit.
pub const MAX_ENTRY_BYTES: usize = 64 << 10;

/// The most characters a failure of a receipt keeps.
pub const MAX_FAILURE_CHARS: usize = 1024;

/// The most failures of one target in a receipt: a run with no input, missing
/// labels, missing joint cells, a liveness floor the runs missed and an exit
/// code the report contradicts.
const MAX_TARGET_FAILURES: usize = 5;

/// The largest receipt the gate writes and reads. A JSON string takes at most
/// six bytes per character (`\u00XX`), so the metadata, the unaudited
/// targets, and for each of the [`MAX_TARGETS`] scheduled targets its name,
/// its entry and its failures, fit.
pub const MAX_RECEIPT_BYTES: u64 = 32 << 20;

/// The receipt's keys, numbers, metadata (three strings of at most
/// [`MAX_NAME_BYTES`]) and unaudited targets (at most [`MAX_TARGETS`] names),
/// with room to spare.
const RECEIPT_FIXED_BYTES: usize =
    3 * 6 * MAX_NAME_BYTES + MAX_TARGETS * (6 * MAX_NAME_BYTES + 3) + 4096;

const _: () = assert!(
    RECEIPT_FIXED_BYTES
        + MAX_TARGETS
            * (6 * MAX_NAME_BYTES
                + 3
                + MAX_ENTRY_BYTES
                + 1
                + MAX_TARGET_FAILURES * (6 * MAX_FAILURE_CHARS + 3))
        <= MAX_RECEIPT_BYTES as usize
);

/// The deepest nesting of arrays and objects the gate reads.
pub const MAX_JSON_DEPTH: usize = 32;

/// The most bytes of a failed tool's stderr the gate passes on to its own.
pub const MAX_ECHO_BYTES: usize = 16 << 10;

/// The most characters of a tool's message a failure keeps.
pub const MAX_REASON_CHARS: usize = 512;

/// The prefix of a corpus revision the gate computes ([`corpus_revision`]).
pub const REVISION_PREFIX: &str = "sha256:";

/// The names the gate tries for a new file or directory before it gives up.
const NEW_NAME_ATTEMPTS: u32 = 100;

/// How often the gate checks whether a running tool exited, and the longest
/// one read of a tool's stream waits for bytes.
#[cfg(unix)]
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// How long the gate waits for a tool's streams to close after the tool
/// exits; a process the tool started can keep them open.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// The bytes the gate reads from a tool's stream at a time.
#[cfg(any(unix, test))]
const READ_CHUNK: usize = 64 << 10;

/// The command line.
pub const USAGE: &str = "usage: campaign_gate --manifest <file> --receipt <file> --bundle-commit <id> --tool <suite>=<path>... [--corpus-root <dir>] [--corpus-revision <id>] [--seed-range <text>] [--duration-secs <N>] [--determinism-every <N>] [--determinism-checks <N>]\n       campaign_gate --validate-receipt <file> [--require-pass]\n";

/// One configured target of a [`Manifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The suite whose tool audits the target, one of [`SUITES`].
    pub suite: String,
    /// The target's name, as the tool's `--list-targets` prints it.
    pub target: String,
    /// The corpus directory; a relative one is taken from the corpus root.
    pub corpus_dir: PathBuf,
    /// Whether the audit also gates the target's joint profile (`--joint`).
    pub joint: bool,
    /// The most corpus files the audit reads (`--limit`); every file when
    /// `None`.
    pub limit: Option<u64>,
}

/// A campaign manifest: the scheduled targets, the configured ones, and the
/// targets the campaign runs without a reach audit.
///
/// Its JSON form is one object with the keys `schema_version`
/// ([`SCHEMA_VERSION`]), `scheduled_targets` (target names), `targets`
/// (objects with the keys `suite`, `target`, `corpus_dir` and the optional
/// `joint`, false when absent, and `limit`, every file when absent or null)
/// and the optional `unaudited_targets` (target names, none when absent),
/// which the receipt names and the gate never fails.
/// At most [`MAX_TARGETS`] targets are scheduled and at most [`MAX_TARGETS`]
/// unaudited, every name of either list is distinct, not blank and at most
/// [`MAX_NAME_BYTES`] long, no name is in both, and every
/// configured target is scheduled once, in a suite of [`SUITES`], with a
/// corpus directory and a limit above zero. A scheduled target that is not
/// configured is not a manifest error: the gate fails it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub scheduled_targets: Vec<String>,
    pub targets: Vec<Entry>,
    /// The targets the campaign runs that have no reach audit.
    pub unaudited_targets: Vec<String>,
}

impl Manifest {
    /// The manifest of the JSON `text`, or the first problem found.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut root = json::Object::new(json::parse(text)?, "manifest")?;
        let version = json::number(root.required("schema_version")?, "schema_version")?;
        if version != SCHEMA_VERSION {
            return Err(format!("schema_version is {version}, not {SCHEMA_VERSION}"));
        }
        let scheduled_targets =
            json::strings(root.required("scheduled_targets")?, "scheduled_targets")?;
        let mut targets = Vec::new();
        for (index, value) in json::array(root.required("targets")?, "targets")?
            .into_iter()
            .enumerate()
        {
            let context = format!("targets[{index}]");
            let mut entry = json::Object::new(value, &context)?;
            let suite = json::string(entry.required("suite")?, "suite")?;
            let target = json::string(entry.required("target")?, "target")?;
            let corpus_dir = json::string(entry.required("corpus_dir")?, "corpus_dir")?;
            let joint = entry
                .take("joint")
                .map(|value| json::boolean(value, "joint"))
                .transpose()?
                .unwrap_or(false);
            let limit = json::optional_number(entry.take("limit"), "limit")?;
            entry.finish()?;
            targets.push(Entry {
                suite,
                target,
                corpus_dir: PathBuf::from(corpus_dir),
                joint,
                limit,
            });
        }
        let unaudited_targets = root
            .take("unaudited_targets")
            .map(|value| json::strings(value, "unaudited_targets"))
            .transpose()?
            .unwrap_or_default();
        root.finish()?;
        let manifest = Self {
            scheduled_targets,
            targets,
            unaudited_targets,
        };
        manifest.check()?;
        Ok(manifest)
    }

    /// The configured entry of `target`.
    pub fn entry(&self, target: &str) -> Option<&Entry> {
        self.targets.iter().find(|entry| entry.target == target)
    }

    /// The problems of the manifest against `suite`, whose fuzz targets are
    /// `fuzz_targets` and whose reach-audit tool knows `targets`, of which
    /// `joints` have a joint profile: every target of `targets` is a fuzz
    /// target, scheduled and configured in `suite`, its corpus directory named
    /// after it, with no limit and with its joint profile gated exactly when
    /// it has one; every entry of `suite` names a target of `targets`; and
    /// every other fuzz target is unaudited.
    pub fn suite_problems(
        &self,
        suite: &str,
        fuzz_targets: &[&str],
        targets: &[&str],
        joints: &[&str],
    ) -> Vec<String> {
        let mut problems = Vec::new();
        for target in targets {
            if !fuzz_targets.contains(target) {
                problems.push(format!("{target} is not a fuzz target of {suite}"));
            }
            if !self.scheduled_targets.iter().any(|name| name == target) {
                problems.push(format!("{target} is not scheduled"));
            }
            let Some(entry) = self.entry(target) else {
                problems.push(format!("{target} is not configured"));
                continue;
            };
            if entry.suite != suite {
                problems.push(format!(
                    "{target} is in the suite {}, not {suite}",
                    entry.suite
                ));
            }
            if entry.corpus_dir != Path::new(target) {
                problems.push(format!(
                    "{target} has the corpus directory {}, not {target}",
                    entry.corpus_dir.display()
                ));
            }
            if entry.limit.is_some() {
                problems.push(format!("{target} has a limit"));
            }
            if entry.joint != joints.contains(target) {
                problems.push(format!(
                    "{target} has joint {}, but its tool has {} joint profile for it",
                    entry.joint,
                    if entry.joint { "no" } else { "a" }
                ));
            }
        }
        for entry in self.targets.iter().filter(|entry| entry.suite == suite) {
            if !targets.contains(&entry.target.as_str()) {
                problems.push(format!(
                    "{} is configured in {suite}, whose tool does not know it",
                    entry.target
                ));
            }
        }
        for name in fuzz_targets.iter().filter(|name| !targets.contains(name)) {
            if !self
                .unaudited_targets
                .iter()
                .any(|unaudited| unaudited == name)
            {
                problems.push(format!(
                    "{name} has no reach audit and is not in unaudited_targets"
                ));
            }
        }
        problems
    }

    fn check(&self) -> Result<(), String> {
        let scheduled = distinct_names(&self.scheduled_targets, "scheduled_targets")?;
        if scheduled.len() > MAX_TARGETS {
            return Err(format!(
                "scheduled_targets has {} names, above the limit {MAX_TARGETS}",
                scheduled.len()
            ));
        }
        if let Some(name) = scheduled.iter().find(|name| name.len() > MAX_NAME_BYTES) {
            return Err(format!(
                "the scheduled name {}... is above {MAX_NAME_BYTES} bytes",
                name.chars().take(32).collect::<String>()
            ));
        }
        if self.unaudited_targets.len() > MAX_TARGETS {
            return Err(format!(
                "unaudited_targets has {} names, above the limit {MAX_TARGETS}",
                self.unaudited_targets.len()
            ));
        }
        let mut unaudited = BTreeSet::new();
        for name in &self.unaudited_targets {
            if name.trim().is_empty() {
                return Err("unaudited_targets has a blank name".to_string());
            }
            if name.len() > MAX_NAME_BYTES {
                return Err(format!(
                    "the unaudited name {}... is above {MAX_NAME_BYTES} bytes",
                    name.chars().take(32).collect::<String>()
                ));
            }
            if !unaudited.insert(name.as_str()) {
                return Err(format!("unaudited_targets names {name} twice"));
            }
            if scheduled.contains(name.as_str()) {
                return Err(format!("{name} is both scheduled and unaudited"));
            }
        }
        let mut configured = BTreeSet::new();
        for entry in &self.targets {
            let target = entry.target.as_str();
            if !SUITES.contains(&entry.suite.as_str()) {
                return Err(format!(
                    "{target}: unknown suite {}; the suites are {}",
                    entry.suite,
                    SUITES.join(", ")
                ));
            }
            if !scheduled.contains(target) {
                return Err(format!("{target} is configured but not scheduled"));
            }
            if !configured.insert(target) {
                return Err(format!("{target} is configured twice"));
            }
            if entry.corpus_dir.as_os_str().is_empty() {
                return Err(format!("{target}: corpus_dir is empty"));
            }
            if entry.limit == Some(0) {
                return Err(format!("{target}: a limit of 0 runs no input"));
            }
        }
        Ok(())
    }
}

/// The names of `names`, the field `field`: an error when the list is empty,
/// a name is blank or a name repeats.
fn distinct_names<'a>(names: &'a [String], field: &str) -> Result<BTreeSet<&'a str>, String> {
    if names.is_empty() {
        return Err(format!("{field} is empty"));
    }
    let mut distinct = BTreeSet::new();
    for name in names {
        if name.trim().is_empty() {
            return Err(format!("{field} has a blank name"));
        }
        if !distinct.insert(name.as_str()) {
            return Err(format!("{field} names {name} twice"));
        }
    }
    Ok(distinct)
}

/// The receipt of one scheduled target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetReceipt {
    /// The target's suite; `None` for a scheduled target the manifest does
    /// not configure, which has no audit.
    pub suite: Option<String>,
    pub target: String,
    /// Whether the audit gated the target's joint profile.
    pub joint: bool,
    /// The input limit of the audit.
    pub limit: Option<u64>,
    /// The inputs the audit ran.
    pub runs: u64,
    /// Each label the runs reached, with the runs that reached it.
    pub executed_labels: BTreeMap<String, u64>,
    /// The runs that reached [`oracle::LIVENESS_CHECKED`], zero when none.
    pub oracle_liveness_checked: u64,
    /// The runs that reached [`oracle::LIVENESS_SAFETY_ONLY`], zero when none.
    pub oracle_liveness_safety_only: u64,
    /// The least share of the runs, in percent (`1..=100`), that must reach
    /// [`oracle::LIVENESS_CHECKED`], as the audit reported it
    /// ([`crate::reach::RequiredProfile::min_liveness_checked_pct`]); `None`
    /// without a floor. A receipt without the key has none.
    pub min_liveness_checked_pct: Option<u8>,
    /// The required labels no run reached.
    pub missing_required: Vec<String>,
    /// The valid joint cells no run witnessed, as the tool names them.
    pub missing_joint_cells: Vec<String>,
    /// Whether the target passed its gate: the tool ran, read its corpus,
    /// ran at least one input, reported nothing missing and met its liveness
    /// floor.
    pub gate_passed: bool,
}

impl TargetReceipt {
    /// The receipt of `entry` before its audit: no run, not passed.
    pub fn empty(entry: &Entry) -> Self {
        Self {
            suite: Some(entry.suite.clone()),
            joint: entry.joint,
            limit: entry.limit,
            ..Self::unconfigured(&entry.target)
        }
    }

    /// The receipt of the scheduled target `target` that the manifest does
    /// not configure: no suite, no run, not passed.
    pub fn unconfigured(target: &str) -> Self {
        Self {
            suite: None,
            target: target.to_string(),
            joint: false,
            limit: None,
            runs: 0,
            executed_labels: BTreeMap::new(),
            oracle_liveness_checked: 0,
            oracle_liveness_safety_only: 0,
            min_liveness_checked_pct: None,
            missing_required: Vec::new(),
            missing_joint_cells: Vec::new(),
            gate_passed: false,
        }
    }

    /// The liveness-checked runs against the entry's floor; `None` without
    /// one.
    pub fn liveness_floor(&self) -> Option<LivenessFloor> {
        self.min_liveness_checked_pct
            .map(|floor_pct| LivenessFloor {
                checked: self.oracle_liveness_checked,
                runs: self.runs,
                floor_pct,
            })
    }

    fn write_json(&self, out: &mut String) {
        let suite = self
            .suite
            .as_deref()
            .map_or_else(|| "null".to_string(), json_string);
        let _ = write!(out, "{{\"suite\":{suite}");
        let _ = write!(out, ",\"target\":{}", json_string(&self.target));
        let _ = write!(out, ",\"joint\":{}", self.joint);
        let _ = write!(out, ",\"limit\":{}", optional_json(self.limit));
        let _ = write!(out, ",\"runs\":{}", self.runs);
        out.push_str(",\"executed_labels\":{");
        for (index, (label, runs)) in self.executed_labels.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:{runs}", json_string(label));
        }
        out.push('}');
        let _ = write!(
            out,
            ",\"oracle_liveness_checked\":{}",
            self.oracle_liveness_checked
        );
        let _ = write!(
            out,
            ",\"oracle_liveness_safety_only\":{}",
            self.oracle_liveness_safety_only
        );
        let _ = write!(
            out,
            ",\"min_liveness_checked_pct\":{}",
            optional_json(self.min_liveness_checked_pct.map(u64::from))
        );
        let _ = write!(
            out,
            ",\"missing_required\":{}",
            strings_json(&self.missing_required)
        );
        let _ = write!(
            out,
            ",\"missing_joint_cells\":{}",
            strings_json(&self.missing_joint_cells)
        );
        let _ = write!(out, ",\"gate_passed\":{}}}", self.gate_passed);
    }

    fn from_json(value: json::Value, context: &str) -> Result<Self, String> {
        let mut object = json::Object::new(value, context)?;
        let mut field = |key: &str| object.required(key);
        let suite = match field("suite")? {
            json::Value::Null => None,
            value => Some(json::string(value, "suite")?),
        };
        let target = json::string(field("target")?, "target")?;
        let joint = json::boolean(field("joint")?, "joint")?;
        let limit = json::optional_number(Some(field("limit")?), "limit")?;
        let runs = json::number(field("runs")?, "runs")?;
        let mut executed_labels = BTreeMap::new();
        let labels = json::Object::new(field("executed_labels")?, "executed_labels")?;
        for (label, value) in labels.into_fields() {
            let runs = json::number(value, &label)?;
            executed_labels.insert(label, runs);
        }
        let oracle_liveness_checked =
            json::number(field("oracle_liveness_checked")?, "oracle_liveness_checked")?;
        let oracle_liveness_safety_only = json::number(
            field("oracle_liveness_safety_only")?,
            "oracle_liveness_safety_only",
        )?;
        let missing_required = json::strings(field("missing_required")?, "missing_required")?;
        let missing_joint_cells =
            json::strings(field("missing_joint_cells")?, "missing_joint_cells")?;
        let gate_passed = json::boolean(field("gate_passed")?, "gate_passed")?;
        let min_liveness_checked_pct = json::optional_percent(
            object.take("min_liveness_checked_pct"),
            "min_liveness_checked_pct",
        )?;
        object.finish()?;
        Ok(Self {
            suite,
            target,
            joint,
            limit,
            runs,
            executed_labels,
            oracle_liveness_checked,
            oracle_liveness_safety_only,
            min_liveness_checked_pct,
            missing_required,
            missing_joint_cells,
            gate_passed,
        })
    }
}

/// The receipt of a campaign gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignReceipt {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u64,
    /// The commit of the fuzzer bundle the campaign ran.
    pub bundle_commit: String,
    /// The corpus revision: as given, or the [`corpus_revision`] of the
    /// audited files.
    pub corpus_revision: String,
    /// The campaign's seed range, empty when it has none.
    pub seed_range: String,
    /// The campaign's duration, zero for a corpus-only audit.
    pub duration_secs: u64,
    /// The determinism check period of the campaign's runner, `None` when
    /// it had none.
    pub determinism_every: Option<u64>,
    /// The inputs the campaign's runner ran twice to check determinism.
    pub determinism_checks: u64,
    /// The scheduled targets of the manifest, in its order.
    pub scheduled_targets: Vec<String>,
    /// The unaudited targets of the manifest, in its order: the campaign
    /// runs them, and the gate does not check them.
    pub unaudited_targets: Vec<String>,
    /// Whether the campaign passed: no failure and every target passed.
    pub passed: bool,
    /// Every failure of the gate, each naming its target.
    pub failures: Vec<String>,
    /// The receipts of the scheduled targets, one per name, in the order of
    /// `scheduled_targets`.
    pub targets: Vec<TargetReceipt>,
}

impl CampaignReceipt {
    /// The receipt as one JSON object, with its keys in a fixed order.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        let _ = write!(out, "\"schema_version\":{}", self.schema_version);
        let _ = write!(
            out,
            ",\"bundle_commit\":{}",
            json_string(&self.bundle_commit)
        );
        let _ = write!(
            out,
            ",\"corpus_revision\":{}",
            json_string(&self.corpus_revision)
        );
        let _ = write!(out, ",\"seed_range\":{}", json_string(&self.seed_range));
        let _ = write!(out, ",\"duration_secs\":{}", self.duration_secs);
        let _ = write!(
            out,
            ",\"determinism_every\":{}",
            optional_json(self.determinism_every)
        );
        let _ = write!(out, ",\"determinism_checks\":{}", self.determinism_checks);
        let _ = write!(
            out,
            ",\"scheduled_targets\":{}",
            strings_json(&self.scheduled_targets)
        );
        let _ = write!(
            out,
            ",\"unaudited_targets\":{}",
            strings_json(&self.unaudited_targets)
        );
        let _ = write!(out, ",\"passed\":{}", self.passed);
        let _ = write!(out, ",\"failures\":{}", strings_json(&self.failures));
        out.push_str(",\"targets\":[");
        for (index, target) in self.targets.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            target.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }

    /// The receipt of the JSON `text`. An error names the first key that is
    /// missing, unknown or of the wrong type.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut root = json::Object::new(json::parse(text)?, "receipt")?;
        let mut field = |key: &str| root.required(key);
        let schema_version = json::number(field("schema_version")?, "schema_version")?;
        let bundle_commit = json::string(field("bundle_commit")?, "bundle_commit")?;
        let corpus_revision = json::string(field("corpus_revision")?, "corpus_revision")?;
        let seed_range = json::string(field("seed_range")?, "seed_range")?;
        let duration_secs = json::number(field("duration_secs")?, "duration_secs")?;
        let determinism_every =
            json::optional_number(Some(field("determinism_every")?), "determinism_every")?;
        let determinism_checks = json::number(field("determinism_checks")?, "determinism_checks")?;
        let scheduled_targets = json::strings(field("scheduled_targets")?, "scheduled_targets")?;
        let unaudited_targets = json::strings(field("unaudited_targets")?, "unaudited_targets")?;
        let passed = json::boolean(field("passed")?, "passed")?;
        let failures = json::strings(field("failures")?, "failures")?;
        let mut targets = Vec::new();
        for (index, value) in json::array(field("targets")?, "targets")?
            .into_iter()
            .enumerate()
        {
            targets.push(TargetReceipt::from_json(
                value,
                &format!("targets[{index}]"),
            )?);
        }
        root.finish()?;
        Ok(Self {
            schema_version,
            bundle_commit,
            corpus_revision,
            seed_range,
            duration_secs,
            determinism_every,
            determinism_checks,
            scheduled_targets,
            unaudited_targets,
            passed,
            failures,
            targets,
        })
    }
}

/// `value` as JSON: the number, or `null`.
fn optional_json(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_string(), |value| value.to_string())
}

/// `values` as a JSON array of strings.
fn strings_json(values: &[String]) -> String {
    let items: Vec<String> = values.iter().map(|value| json_string(value)).collect();
    format!("[{}]", items.join(","))
}

/// Every problem of `receipt`; with `require_pass`, a campaign that did not
/// pass is one too.
///
/// A valid receipt has the schema version [`SCHEMA_VERSION`], a bundle commit
/// and a corpus revision that are not blank, distinct scheduled targets that
/// are not blank, distinct unaudited targets that are not blank and not
/// scheduled, and exactly one entry per scheduled target, in a suite of
/// [`SUITES`] or in none for a target the manifest does not configure. Each
/// entry's oracle counts are those of its executed labels (zero for an absent
/// label), no label has more runs than the entry, the entry has no more runs
/// than its limit (above zero), its liveness floor is 1 to 100, a passed
/// entry has a suite and a run, misses nothing and has at least the share of
/// liveness-checked runs its floor names ([`LivenessFloor::passed`]), an
/// entry without its joint profile misses no joint cell, and an entry without
/// a suite has no joint profile, no limit, no floor, no run and no label.
/// `passed` holds exactly when no failure is listed and every entry
/// passed. A determinism period is above zero (`None` is off), and
/// determinism checks need one.
pub fn validate_receipt(receipt: &CampaignReceipt, require_pass: bool) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    if receipt.schema_version != SCHEMA_VERSION {
        problems.push(format!(
            "schema_version is {}, not {SCHEMA_VERSION}",
            receipt.schema_version
        ));
    }
    if receipt.bundle_commit.trim().is_empty() {
        problems.push("bundle_commit is empty".to_string());
    }
    if receipt.corpus_revision.trim().is_empty() {
        problems.push("corpus_revision is empty".to_string());
    }
    match receipt.determinism_every {
        Some(0) => problems.push("determinism_every is 0; null means off".to_string()),
        None if receipt.determinism_checks > 0 => problems.push(format!(
            "determinism_checks is {} without determinism_every",
            receipt.determinism_checks
        )),
        _ => {}
    }
    if receipt.scheduled_targets.is_empty() {
        problems.push("scheduled_targets is empty".to_string());
    }
    let mut scheduled = BTreeSet::new();
    for name in &receipt.scheduled_targets {
        if name.trim().is_empty() {
            problems.push("scheduled_targets has a blank name".to_string());
        } else if !scheduled.insert(name.as_str()) {
            problems.push(format!("scheduled_targets names {name} twice"));
        }
    }
    let mut unaudited = BTreeSet::new();
    for name in &receipt.unaudited_targets {
        if name.trim().is_empty() {
            problems.push("unaudited_targets has a blank name".to_string());
        } else if !unaudited.insert(name.as_str()) {
            problems.push(format!("unaudited_targets names {name} twice"));
        } else if scheduled.contains(name.as_str()) {
            problems.push(format!("{name} is both scheduled and unaudited"));
        }
    }
    let mut entries = BTreeSet::new();
    for target in &receipt.targets {
        let name = target.target.as_str();
        if !entries.insert(name) {
            problems.push(format!("targets has two entries for {name}"));
        }
        if !scheduled.contains(name) {
            problems.push(format!("targets has {name}, which is not scheduled"));
        }
        target_problems(target, &mut problems);
    }
    for name in &scheduled {
        if !entries.contains(name) {
            problems.push(format!("scheduled target {name} has no entry in targets"));
        }
    }
    let passed = receipt.failures.is_empty() && receipt.targets.iter().all(|t| t.gate_passed);
    if receipt.passed != passed {
        problems.push(format!(
            "passed is {}, but the failures and the targets say {passed}",
            receipt.passed
        ));
    }
    if require_pass {
        if !receipt.passed {
            problems.push("passed is false".to_string());
        }
        for target in receipt.targets.iter().filter(|target| !target.gate_passed) {
            problems.push(format!("{}: gate_passed is false", target.target));
        }
        for failure in &receipt.failures {
            problems.push(format!("failure: {failure}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Adds the problems of one target's receipt to `problems`.
fn target_problems(target: &TargetReceipt, problems: &mut Vec<String>) {
    let name = &target.target;
    match &target.suite {
        Some(suite) if !SUITES.contains(&suite.as_str()) => {
            problems.push(format!("{name}: unknown suite {suite}"));
        }
        Some(_) => {}
        None => {
            let audited = target.joint
                || target.limit.is_some()
                || target.min_liveness_checked_pct.is_some()
                || target.runs > 0
                || !target.executed_labels.is_empty()
                || !target.missing_required.is_empty()
                || !target.missing_joint_cells.is_empty();
            if audited {
                problems.push(format!("{name}: an audit result without a suite"));
            }
            if target.gate_passed {
                problems.push(format!("{name}: gate_passed without a suite"));
            }
        }
    }
    match target.limit {
        Some(0) => problems.push(format!("{name}: limit is 0")),
        Some(limit) if target.runs > limit => problems.push(format!(
            "{name}: runs is {}, above the limit {limit}",
            target.runs
        )),
        _ => {}
    }
    for (field, label, count) in [
        (
            "oracle_liveness_checked",
            oracle::LIVENESS_CHECKED,
            target.oracle_liveness_checked,
        ),
        (
            "oracle_liveness_safety_only",
            oracle::LIVENESS_SAFETY_ONLY,
            target.oracle_liveness_safety_only,
        ),
    ] {
        let executed = target.executed_labels.get(label).copied().unwrap_or(0);
        if count != executed {
            problems.push(format!(
                "{name}: {field} is {count}, but executed_labels has {executed}"
            ));
        }
    }
    for (label, runs) in &target.executed_labels {
        if *runs > target.runs {
            problems.push(format!(
                "{name}: label {label} has {runs} runs of {}",
                target.runs
            ));
        }
    }
    if !target.joint && !target.missing_joint_cells.is_empty() {
        problems.push(format!(
            "{name}: missing_joint_cells without a joint profile"
        ));
    }
    if let Some(floor) = target
        .min_liveness_checked_pct
        .filter(|floor| !(1..=100).contains(floor))
    {
        problems.push(format!(
            "{name}: min_liveness_checked_pct is {floor}, outside 1 to 100"
        ));
    }
    if target.gate_passed {
        if target.runs == 0 {
            problems.push(format!("{name}: gate_passed with no run"));
        }
        if !target.missing_required.is_empty() {
            problems.push(format!(
                "{name}: gate_passed with missing_required {}",
                target.missing_required.join(", ")
            ));
        }
        if !target.missing_joint_cells.is_empty() {
            problems.push(format!(
                "{name}: gate_passed with missing_joint_cells {}",
                target.missing_joint_cells.join(", ")
            ));
        }
        if let Some(floor) = target.liveness_floor().filter(|floor| !floor.passed()) {
            problems.push(format!(
                "{name}: gate_passed below its liveness floor, {floor}"
            ));
        }
    }
}

/// The length of a hashed part, as 8 big-endian bytes.
fn part_len(len: usize) -> [u8; 8] {
    u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes()
}

/// The bytes of `file`: an error when it holds more than
/// [`audit::MAX_FILE_BYTES`], which the audit refuses too.
fn read_corpus_file(file: &Path) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(file)?
        .take(audit::MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > audit::MAX_FILE_BYTES {
        return Err(io::Error::other(format!(
            "{} is above the {}-byte limit",
            file.display(),
            audit::MAX_FILE_BYTES
        )));
    }
    Ok(data)
}

/// The hash of a corpus: for each file in order, the length and the bytes of
/// its name, then the length and the bytes of its contents.
#[derive(Default)]
struct CorpusHasher(Sha256);

impl CorpusHasher {
    fn add(&mut self, name: &[u8], data: &[u8]) {
        self.0
            .update(&part_len(name.len()))
            .update(name)
            .update(&part_len(data.len()))
            .update(data);
    }

    fn finish(self) -> String {
        self.0.finalize().1.to_string()
    }
}

/// Each file an audit of `dir` with `limit` reads ([`audit::corpus_files`]),
/// with its name and its bytes, passed to `each` in order.
fn read_corpus(
    dir: &Path,
    limit: Option<u64>,
    mut each: impl FnMut(&OsStr, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let limit = limit.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    for file in audit::corpus_files(dir, limit)? {
        let name = file
            .file_name()
            .ok_or_else(|| io::Error::other(format!("{} has no name", file.display())))?;
        each(name, &read_corpus_file(&file)?)?;
    }
    Ok(())
}

/// The SHA-256 of the files an audit of `dir` with `limit` reads
/// ([`audit::corpus_files`]), in hex: for each file in order, the length and
/// the bytes of its name, then the length and the bytes of its contents.
/// Links and directories are not read, and a file above
/// [`audit::MAX_FILE_BYTES`] is an error.
pub fn hash_corpus_dir(dir: &Path, limit: Option<u64>) -> io::Result<String> {
    let mut hasher = CorpusHasher::default();
    read_corpus(dir, limit, |name, data| {
        hasher.add(name.as_encoded_bytes(), data);
        Ok(())
    })?;
    Ok(hasher.finish())
}

/// Copies the files an audit of `dir` with `limit` reads into the new
/// directory `into`, under their names, and returns the
/// [`hash_corpus_dir`] of the bytes it copied. `into` must not exist, and is
/// removed again when the copy fails. An audit of `into` reads the same files
/// in the same order, so the hash names the bytes that audit reads.
pub fn snapshot_corpus(dir: &Path, limit: Option<u64>, into: &Path) -> io::Result<String> {
    fs::create_dir(into)?;
    let mut hasher = CorpusHasher::default();
    let copied = read_corpus(dir, limit, |name, data| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(into.join(name))?
            .write_all(data)?;
        hasher.add(name.as_encoded_bytes(), data);
        Ok(())
    });
    if let Err(error) = copied {
        let _ = fs::remove_dir_all(into);
        return Err(error);
    }
    Ok(hasher.finish())
}

/// A new directory of this process under `base` for the corpus snapshots of
/// one gate run, readable only by its owner; removed with what it holds when
/// dropped.
struct SnapshotDir(PathBuf);

impl SnapshotDir {
    fn create(base: &Path) -> io::Result<Self> {
        for attempt in 0..NEW_NAME_ATTEMPTS {
            let dir = base.join(format!("campaign-gate-{}-{attempt}", std::process::id()));
            let mut directory = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
            match directory.create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other(format!(
            "{NEW_NAME_ATTEMPTS} names for a snapshot directory in {} are taken",
            base.display()
        )))
    }
}

impl Drop for SnapshotDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The corpus revision of the per-target corpus hashes `hashes`
/// ([`hash_corpus_dir`]): [`REVISION_PREFIX`] and the SHA-256, in hex, of each
/// target name and its hash, in the order of the names, each part after its
/// length.
pub fn corpus_revision<'a>(hashes: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let sorted: BTreeMap<&str, &str> = hashes.into_iter().collect();
    let mut hasher = Sha256::default();
    for (target, hash) in sorted {
        hasher
            .update(&part_len(target.len()))
            .update(target.as_bytes())
            .update(&part_len(hash.len()))
            .update(hash.as_bytes());
    }
    format!("{REVISION_PREFIX}{}", hasher.finalize().1)
}

/// The arguments of the reach audit of `entry` over the directory `corpus`.
pub fn audit_args(entry: &Entry, corpus: &Path) -> Vec<String> {
    let mut args = vec![
        "--target".to_string(),
        entry.target.clone(),
        "--corpus".to_string(),
        corpus.to_string_lossy().into_owned(),
        "--mode".to_string(),
        "execute".to_string(),
        "--check-gate".to_string(),
        "--json".to_string(),
    ];
    if entry.joint {
        args.push("--joint".to_string());
    }
    if let Some(limit) = entry.limit {
        args.push("--limit".to_string());
        args.push(limit.to_string());
    }
    args
}

/// What a reach-audit tool returned: its exit code (`None` when a signal
/// ended it), its stdout (at most [`MAX_JSON_BYTES`]), the end of its stderr
/// (at most [`MAX_ECHO_BYTES`]), whether it printed more than
/// [`MAX_JSON_BYTES`] to stdout, which stops it, and whether its streams
/// stayed open for [`DRAIN_TIMEOUT`] after it exited, as when a process it
/// started holds them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_overflow: bool,
    pub streams_open: bool,
}

/// The receipt and the failures of one target's audit, and the exit code
/// they give ([`audit::EXIT_OK`] without a failure).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetOutcome {
    pub receipt: TargetReceipt,
    pub failures: Vec<String>,
    pub code: i32,
}

impl TargetOutcome {
    fn fail(&mut self, code: i32, failure: String) {
        self.failures.push(cut(failure));
        self.code = worse(self.code, code);
    }
}

/// `failure` cut to [`MAX_FAILURE_CHARS`] characters, the last three `...`
/// when it is cut.
fn cut(failure: String) -> String {
    if failure.chars().count() <= MAX_FAILURE_CHARS {
        return failure;
    }
    let mut kept: String = failure.chars().take(MAX_FAILURE_CHARS - 3).collect();
    kept.push_str("...");
    kept
}

/// The worse of two exit codes: [`audit::EXIT_USAGE`] over
/// [`audit::EXIT_GATE`] over [`audit::EXIT_OK`].
const fn worse(a: i32, b: i32) -> i32 {
    const fn rank(code: i32) -> u8 {
        match code {
            audit::EXIT_OK => 0,
            audit::EXIT_GATE => 1,
            _ => 2,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

/// The last line of a tool's `stderr` that starts with `reach_audit:`, or its
/// last line, cut to [`MAX_REASON_CHARS`].
fn reason(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let line = lines
        .iter()
        .rev()
        .find(|line| line.starts_with("reach_audit:"))
        .or_else(|| lines.last())
        .map_or("no message", |line| line.trim());
    line.chars().take(MAX_REASON_CHARS).collect()
}

/// What the gate reads from a tool's report.
struct Report {
    runs: u64,
    labels: BTreeMap<String, u64>,
    missing: Vec<String>,
    missing_cells: Vec<String>,
    min_liveness_checked_pct: Option<u8>,
}

/// The report of `entry` on a tool's `stdout`: the report object on its
/// first line and, for a joint entry, the first later line whose `joint` key
/// names a profile. Keys the gate does not read are skipped. A report with
/// more runs than the entry's limit, a label with more runs than the report,
/// a `missing` list other than the `required` labels no run reached, an
/// `oracle_liveness_checked` or `oracle_liveness_safety_only` count other
/// than the runs of its label, a `min_liveness_checked_pct` outside 1 to 100,
/// a floor without [`oracle::LIVENESS_CHECKED`] in `required` or that label
/// there without a floor, a `liveness_floor_passed` other than the verdict of
/// its `min_liveness_checked_pct` on those runs ([`LivenessFloor::passed`],
/// `null` exactly without a floor), a joint
/// report without cells (a valid joint profile has at least one pair cell), a
/// joint cell with more runs than the report, more executed runs than its
/// own or more witnessed runs than executed ones (a valid joint profile's
/// oracles are not empty, so a run that reaches them all reaches one), or a
/// joint `missing` list other than the valid cells its `cells` show without a
/// witness, is an error.
fn read_report(entry: &Entry, stdout: &[u8]) -> Result<Report, String> {
    if stdout.len() as u64 > MAX_JSON_BYTES {
        return Err(format!("the report is above {MAX_JSON_BYTES} bytes"));
    }
    let text = std::str::from_utf8(stdout).map_err(|_| "the report is not UTF-8".to_string())?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let first = lines.next().ok_or_else(|| "no report".to_string())?;
    let mut report = json::Object::new(json::parse(first)?, "report")?;
    let target = json::string(report.required("target")?, "target")?;
    if target != entry.target {
        return Err(format!("the report is of {target}"));
    }
    let runs = json::number(report.required("runs")?, "runs")?;
    if let Some(limit) = entry.limit.filter(|limit| runs > *limit) {
        return Err(format!("{runs} runs, above the limit {limit}"));
    }
    let mut labels = BTreeMap::new();
    for (index, value) in json::array(report.required("labels")?, "labels")?
        .into_iter()
        .enumerate()
    {
        let mut label = json::Object::new(value, &format!("labels[{index}]"))?;
        let name = json::string(label.required("label")?, "label")?;
        let reached = json::number(label.required("runs_reached")?, "runs_reached")?;
        if reached > runs {
            return Err(format!("{name} has {reached} runs of {runs}"));
        }
        if labels.insert(name.clone(), reached).is_some() {
            return Err(format!("the report lists {name} twice"));
        }
    }
    let required = json::strings(report.required("required")?, "required")?;
    let missing = json::strings(report.required("missing")?, "missing")?;
    let unreached: Vec<&String> = required
        .iter()
        .filter(|label| labels.get(label.as_str()).copied().unwrap_or(0) == 0)
        .collect();
    if !missing.iter().eq(unreached.iter().copied()) {
        return Err(format!(
            "missing is [{}], but the required labels no run reached are [{}]",
            missing.join(", "),
            unreached
                .iter()
                .map(|label| label.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let reached = |label: &str| labels.get(label).copied().unwrap_or(0);
    for (key, label) in [
        ("oracle_liveness_checked", oracle::LIVENESS_CHECKED),
        ("oracle_liveness_safety_only", oracle::LIVENESS_SAFETY_ONLY),
    ] {
        let count = json::number(report.required(key)?, key)?;
        if count != reached(label) {
            return Err(format!(
                "{key} is {count}, but {label} has {} runs",
                reached(label)
            ));
        }
    }
    let min_liveness_checked_pct = json::optional_percent(
        Some(report.required("min_liveness_checked_pct")?),
        "min_liveness_checked_pct",
    )?;
    let checks = required
        .iter()
        .any(|label| label == oracle::LIVENESS_CHECKED);
    match (checks, min_liveness_checked_pct) {
        (true, None) => {
            return Err(format!(
                "required lists {} and min_liveness_checked_pct is null",
                oracle::LIVENESS_CHECKED
            ));
        }
        (false, Some(floor)) => {
            return Err(format!(
                "a floor of {floor}% and required does not list {}",
                oracle::LIVENESS_CHECKED
            ));
        }
        (true, Some(_)) | (false, None) => {}
    }
    let floor = min_liveness_checked_pct.map(|floor_pct| LivenessFloor {
        checked: reached(oracle::LIVENESS_CHECKED),
        runs,
        floor_pct,
    });
    let verdict = match report.required("liveness_floor_passed")? {
        json::Value::Null => None,
        value => Some(json::boolean(value, "liveness_floor_passed")?),
    };
    match (floor, verdict) {
        (None, None) => {}
        (Some(floor), Some(passed)) if passed == floor.passed() => {}
        (None, Some(_)) => {
            return Err("liveness_floor_passed is a verdict without a floor".to_string());
        }
        (Some(floor), None) => {
            return Err(format!(
                "a floor of {}% and no liveness_floor_passed",
                floor.floor_pct
            ));
        }
        (Some(floor), Some(passed)) => {
            return Err(format!("liveness_floor_passed is {passed}, but {floor}"));
        }
    }
    let mut missing_cells = Vec::new();
    if entry.joint {
        let mut joint = None;
        for line in lines {
            let mut object = json::Object::new(json::parse(line)?, "joint report")?;
            if let Some(profile) = object.take("joint") {
                let profile = json::string(profile, "joint")?;
                if profile.trim().is_empty() {
                    return Err("the joint report names a blank profile".to_string());
                }
                joint = Some(object);
                break;
            }
        }
        let mut joint = joint.ok_or_else(|| "no joint report".to_string())?;
        let mut gaps = Vec::new();
        let cells = json::array(joint.required("cells")?, "cells")?;
        if cells.is_empty() {
            return Err("the joint report has no cells".to_string());
        }
        for (index, value) in cells.into_iter().enumerate() {
            let mut cell = json::Object::new(value, &format!("cells[{index}]"))?;
            let values = json::strings(cell.required("values")?, "values")?;
            let excluded = match cell.required("excluded")? {
                json::Value::Null => false,
                value => {
                    json::string(value, "excluded")?;
                    true
                }
            };
            let cell_runs = json::number(cell.required("runs")?, "runs")?;
            let executed = json::number(cell.required("executed")?, "executed")?;
            let witnessed = json::number(cell.required("witnessed")?, "witnessed")?;
            if cell_runs > runs || executed > cell_runs || witnessed > executed {
                return Err(format!(
                    "cells[{index}] has {cell_runs} runs, {executed} executed and {witnessed} witnessed, of {runs} runs"
                ));
            }
            let gap = match (excluded, witnessed, executed, cell_runs) {
                (true, _, _, _) | (false, 1.., _, _) => None,
                (false, 0, _, 0) => Some("not_reached"),
                (false, 0, 0, _) => Some("decoded_only"),
                (false, 0, _, _) => Some("unwitnessed"),
            };
            if let Some(gap) = gap {
                gaps.push((values, gap.to_string()));
            }
        }
        let mut listed = Vec::new();
        for (index, value) in json::array(joint.required("missing")?, "missing")?
            .into_iter()
            .enumerate()
        {
            let mut cell = json::Object::new(value, &format!("missing[{index}]"))?;
            let values = json::strings(cell.required("values")?, "values")?;
            let gap = json::string(cell.required("gap")?, "gap")?;
            listed.push((values, gap));
        }
        if listed != gaps {
            return Err(format!(
                "the joint missing list ({} cells) is not the list of valid cells without a witness that its cells give ({} cells)",
                listed.len(),
                gaps.len()
            ));
        }
        missing_cells = listed
            .into_iter()
            .map(|(values, gap)| format!("{} ({})", values.join(" x "), gap.replace('_', " ")))
            .collect();
    }
    Ok(Report {
        runs,
        labels,
        missing,
        missing_cells,
        min_liveness_checked_pct,
    })
}

/// The outcome of the audit of `entry` that returned `output`.
///
/// A tool that printed more than [`MAX_JSON_BYTES`] to stdout, left its
/// streams open after it exited, exited with [`audit::EXIT_USAGE`], or whose
/// report the gate cannot read, contradicts its exit code or gives an entry
/// above [`MAX_ENTRY_BYTES`], gives a usage failure. A tool
/// that exited with a code other than the three of [`audit`], or was ended
/// by a signal, gives a gate failure, and so do a report with no run, a
/// missing required label, a missing joint cell and runs below the target's
/// liveness floor. Each failure names the target.
pub fn target_receipt(entry: &Entry, output: &AuditOutput) -> TargetOutcome {
    let target = entry.target.as_str();
    let mut outcome = TargetOutcome {
        receipt: TargetReceipt::empty(entry),
        failures: Vec::new(),
        code: audit::EXIT_OK,
    };
    if output.stdout_overflow {
        outcome.fail(
            audit::EXIT_USAGE,
            format!("{target}: the audit printed more than {MAX_JSON_BYTES} bytes and was stopped"),
        );
        return outcome;
    }
    if output.streams_open {
        outcome.fail(
            audit::EXIT_USAGE,
            format!(
                "{target}: the audit's output stayed open {}s after it exited",
                DRAIN_TIMEOUT.as_secs()
            ),
        );
        return outcome;
    }
    match output.status {
        Some(audit::EXIT_OK | audit::EXIT_GATE) => {}
        Some(audit::EXIT_USAGE) => {
            outcome.fail(
                audit::EXIT_USAGE,
                format!("{target}: audit usage error: {}", reason(&output.stderr)),
            );
            return outcome;
        }
        status => {
            let how = status.map_or_else(
                || "was ended by a signal".to_string(),
                |code| format!("exited with code {code}"),
            );
            outcome.fail(
                audit::EXIT_GATE,
                format!("{target}: audit {how}: {}", reason(&output.stderr)),
            );
            return outcome;
        }
    }
    let report = match read_report(entry, &output.stdout) {
        Ok(report) => report,
        Err(problem) => {
            outcome.fail(
                audit::EXIT_USAGE,
                format!("{target}: unreadable audit report: {problem}"),
            );
            return outcome;
        }
    };
    let receipt = &mut outcome.receipt;
    receipt.runs = report.runs;
    receipt.oracle_liveness_checked = report
        .labels
        .get(oracle::LIVENESS_CHECKED)
        .copied()
        .unwrap_or(0);
    receipt.oracle_liveness_safety_only = report
        .labels
        .get(oracle::LIVENESS_SAFETY_ONLY)
        .copied()
        .unwrap_or(0);
    receipt.min_liveness_checked_pct = report.min_liveness_checked_pct;
    receipt.executed_labels = report.labels;
    receipt.missing_required = report.missing;
    receipt.missing_joint_cells = report.missing_cells;
    let mut json = String::new();
    receipt.write_json(&mut json);
    if json.len() > MAX_ENTRY_BYTES {
        outcome.receipt = TargetReceipt::empty(entry);
        outcome.fail(
            audit::EXIT_USAGE,
            format!(
                "{target}: the audit report takes {} bytes in the receipt, above {MAX_ENTRY_BYTES}",
                json.len()
            ),
        );
        return outcome;
    }
    let receipt = &mut outcome.receipt;
    let missed_floor = receipt.liveness_floor().filter(|floor| !floor.passed());
    let gate_failed = !receipt.missing_required.is_empty()
        || !receipt.missing_joint_cells.is_empty()
        || missed_floor.is_some();
    let mut failures = Vec::new();
    if receipt.runs == 0 {
        failures.push((audit::EXIT_GATE, format!("{target}: no input ran")));
    }
    if !receipt.missing_required.is_empty() {
        failures.push((
            audit::EXIT_GATE,
            format!(
                "{target}: gate failed, missing {}",
                receipt.missing_required.join(", ")
            ),
        ));
    }
    if !receipt.missing_joint_cells.is_empty() {
        failures.push((
            audit::EXIT_GATE,
            format!(
                "{target}: joint gate failed, missing {}",
                receipt.missing_joint_cells.join(", ")
            ),
        ));
    }
    if let Some(floor) = missed_floor {
        failures.push((
            audit::EXIT_GATE,
            format!("{target}: liveness floor failed, {floor}"),
        ));
    }
    if gate_failed != (output.status == Some(audit::EXIT_GATE)) {
        failures.push((
            audit::EXIT_USAGE,
            format!(
                "{target}: the audit exited with code {}, which its report contradicts",
                output.status.unwrap_or_default()
            ),
        ));
    }
    for (code, failure) in failures {
        outcome.fail(code, failure);
    }
    outcome.receipt.gate_passed = outcome.failures.is_empty();
    outcome
}

/// A parsed command line.
#[derive(Debug, Default)]
struct Options {
    manifest: Option<PathBuf>,
    receipt: Option<PathBuf>,
    bundle_commit: Option<String>,
    tools: BTreeMap<String, PathBuf>,
    corpus_root: Option<PathBuf>,
    corpus_revision: Option<String>,
    seed_range: Option<String>,
    duration_secs: Option<u64>,
    determinism_every: Option<u64>,
    determinism_checks: Option<u64>,
    validate_receipt: Option<PathBuf>,
    require_pass: bool,
}

impl Options {
    /// Whether any flag of a gate run is set.
    fn has_gate_flags(&self) -> bool {
        self.manifest.is_some()
            || self.receipt.is_some()
            || self.bundle_commit.is_some()
            || !self.tools.is_empty()
            || self.corpus_root.is_some()
            || self.corpus_revision.is_some()
            || self.seed_range.is_some()
            || self.duration_secs.is_some()
            || self.determinism_every.is_some()
            || self.determinism_checks.is_some()
    }
}

/// Sets the flag `flag` once.
fn set<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("{flag} is given twice"));
    }
    Ok(())
}

/// The path `value` of the flag `flag`: an error when it is empty.
fn path_value(flag: &str, value: String) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!("{flag} has an empty path"));
    }
    Ok(PathBuf::from(value))
}

/// The options of `args`: an error on an unknown flag, a flag without its
/// value, a flag given twice (`--tool` once per suite) or an empty path.
fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        let count = |flag: &str, value: String| -> Result<u64, String> {
            value
                .parse()
                .map_err(|_| format!("{flag} takes a count, not {value}"))
        };
        match arg.as_str() {
            "--manifest" => set(&mut options.manifest, arg, path_value(arg, value(arg)?)?)?,
            "--receipt" => set(&mut options.receipt, arg, path_value(arg, value(arg)?)?)?,
            "--bundle-commit" => set(&mut options.bundle_commit, arg, value(arg)?)?,
            "--tool" => {
                let tool = value(arg)?;
                let Some((suite, path)) = tool.split_once('=') else {
                    return Err(format!("--tool takes <suite>=<path>, not {tool}"));
                };
                if !SUITES.contains(&suite) {
                    return Err(format!(
                        "unknown suite {suite}; the suites are {}",
                        SUITES.join(", ")
                    ));
                }
                if path.is_empty() {
                    return Err(format!("--tool {suite} has an empty path"));
                }
                if options
                    .tools
                    .insert(suite.to_string(), PathBuf::from(path))
                    .is_some()
                {
                    return Err(format!("--tool {suite} is given twice"));
                }
            }
            "--corpus-root" => {
                set(&mut options.corpus_root, arg, path_value(arg, value(arg)?)?)?;
            }
            "--corpus-revision" => set(&mut options.corpus_revision, arg, value(arg)?)?,
            "--seed-range" => set(&mut options.seed_range, arg, value(arg)?)?,
            "--duration-secs" => set(&mut options.duration_secs, arg, count(arg, value(arg)?)?)?,
            "--determinism-every" => {
                set(
                    &mut options.determinism_every,
                    arg,
                    count(arg, value(arg)?)?,
                )?;
            }
            "--determinism-checks" => {
                set(
                    &mut options.determinism_checks,
                    arg,
                    count(arg, value(arg)?)?,
                )?;
            }
            "--validate-receipt" => {
                set(
                    &mut options.validate_receipt,
                    arg,
                    path_value(arg, value(arg)?)?,
                )?;
            }
            "--require-pass" => {
                if std::mem::replace(&mut options.require_pass, true) {
                    return Err("--require-pass is given twice".to_string());
                }
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(options)
}

/// The text of `file`: an error when it cannot be read, is above `limit`
/// bytes or is not UTF-8.
fn read_json_file(file: &Path, limit: u64) -> Result<String, String> {
    let mut data = Vec::new();
    fs::File::open(file)
        .and_then(|opened| opened.take(limit + 1).read_to_end(&mut data))
        .map_err(|error| format!("{}: {error}", file.display()))?;
    if data.len() as u64 > limit {
        return Err(format!(
            "{} is above the {limit}-byte limit",
            file.display()
        ));
    }
    String::from_utf8(data).map_err(|_| format!("{} is not UTF-8", file.display()))
}

/// The directory and the file name of the receipt `file`: an error when the
/// path does not end in its file name (a trailing separator or `.`), when a
/// link or a directory is at the file, or when its directory is a link or
/// not a directory.
fn receipt_parts(file: &Path) -> io::Result<(PathBuf, OsString)> {
    let name = file
        .file_name()
        .filter(|name| {
            file.as_os_str()
                .as_encoded_bytes()
                .ends_with(name.as_encoded_bytes())
        })
        .ok_or_else(|| io::Error::other("not a file path"))?
        .to_os_string();
    let dir = match file.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    match fs::symlink_metadata(file) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(io::Error::other("a link or a directory, not a file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    if !fs::symlink_metadata(&dir)?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is a link or a file, not a directory",
            dir.display()
        )));
    }
    Ok((dir, name))
}

/// Every file the system may run for the tool `tool`, links resolved: `tool`
/// itself when it names a directory, else each file of that name in a
/// directory of `search_path` (the value of `PATH`). A file counts whether or
/// not it can be run, because the system skips one it cannot run and takes a
/// later one. A tool named without a directory needs a `search_path`; the
/// system's default search path is not guessed.
fn tool_files(tool: &Path, search_path: Option<&OsStr>) -> Result<Vec<PathBuf>, String> {
    if tool.components().count() > 1 {
        return Ok(fs::canonicalize(tool).ok().into_iter().collect());
    }
    let Some(search_path) = search_path else {
        return Err(format!(
            "the tool {} names no directory, and PATH is not set",
            tool.display()
        ));
    };
    let mut files = Vec::new();
    for dir in std::env::split_paths(search_path) {
        let file = dir.join(tool);
        if fs::metadata(&file).is_ok_and(|metadata| !metadata.is_dir())
            && let Ok(file) = fs::canonicalize(&file)
            && !files.contains(&file)
        {
            files.push(file);
        }
    }
    Ok(files)
}

/// An error when the receipt `name` in `dir` ([`receipt_parts`]) would
/// replace one of the files `inputs` (each as given, and resolved: `None`
/// when it does not resolve) or land in one of the directories `corpora`, as
/// the file system names them ([`one_file`]: links, case folding and name
/// normalization included). An input or a corpus whose path does not
/// resolve is not where the receipt goes: the receipt's directory resolves,
/// and the target's own audit reports the error.
fn check_receipt_inputs(
    dir: &Path,
    name: &OsStr,
    inputs: &[(&Path, Option<PathBuf>)],
    corpora: &[PathBuf],
) -> io::Result<()> {
    for (input, file) in inputs {
        let Some(file) = file else {
            continue;
        };
        let (Some(input_dir), Some(input_name)) = (file.parent(), file.file_name()) else {
            continue;
        };
        if one_file((dir, name), (input_dir, input_name))? {
            return Err(io::Error::other(if file == input {
                format!("the receipt would replace {}", input.display())
            } else {
                format!(
                    "the receipt would replace {} ({})",
                    input.display(),
                    file.display()
                )
            }));
        }
    }
    for corpus in corpora {
        let Ok(corpus_dir) = fs::canonicalize(corpus) else {
            continue;
        };
        if one_file((dir, name), (&corpus_dir, name))? {
            return Err(io::Error::other(format!(
                "the receipt would be written into the corpus {}",
                corpus.display()
            )));
        }
    }
    Ok(())
}

/// The name of new file number `attempt` beside the file `name`.
fn new_file_name(name: &OsStr, attempt: u32) -> OsString {
    let mut next_name = OsString::from(".");
    next_name.push(name);
    next_name.push(format!(".{}.{attempt}.next", std::process::id()));
    next_name
}

/// A file that this call creates in `dir` beside `name`, named
/// `.<name>.<process id>.<n>.next` with the first `n` no file has, and its
/// number `n`. An existing file is never opened or removed.
fn new_file(dir: &Path, name: &OsStr) -> io::Result<(PathBuf, fs::File, u32)> {
    for attempt in 0..NEW_NAME_ATTEMPTS {
        let next = dir.join(new_file_name(name, attempt));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&next)
        {
            Ok(out) => return Ok((next, out, attempt)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(format!(
        "{NEW_NAME_ATTEMPTS} names for a new file beside it are taken"
    )))
}

/// Whether the file system takes `a` and `b`, each a directory and a file
/// name, for one file: a new file created beside `a` shows up under the
/// matching name beside `b` and goes away with it. This holds for equal
/// paths, for links above the directories and for file systems that fold
/// case or normalize names. An unrelated file at the matching name stays,
/// unopened. Only the directory of `a` is written to. A directory of `b` that
/// cannot be searched is another directory: the one of `a` was just written.
fn one_file(a: (&Path, &OsStr), b: (&Path, &OsStr)) -> io::Result<bool> {
    let (probe, file, attempt) = new_file(a.0, a.1)?;
    drop(file);
    let twin = b.0.join(new_file_name(b.1, attempt));
    let found = fs::symlink_metadata(&twin).is_ok();
    fs::remove_file(&probe)?;
    Ok(found && fs::symlink_metadata(&twin).is_err())
}

/// Writes `bytes` to the receipt `file` through a new file beside it
/// ([`new_file`]) renamed over it, so a reader sees the old receipt or the
/// new one.
fn write_receipt(file: &Path, bytes: &[u8]) -> io::Result<()> {
    let (dir, name) = receipt_parts(file)?;
    let (next, mut out, _) = new_file(&dir, &name)?;
    let written = out.write_all(bytes);
    drop(out);
    let written = written.and_then(|()| fs::rename(&next, dir.join(&name)));
    if written.is_err() {
        let _ = fs::remove_file(&next);
    }
    written
}

/// Checks the receipt file `file` ([`validate_receipt`]).
fn validate_file(file: &Path, require_pass: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let text = match read_json_file(file, MAX_RECEIPT_BYTES) {
        Ok(text) => text,
        Err(problem) => {
            let _ = write!(err, "campaign_gate: {problem}\n{USAGE}");
            return audit::EXIT_USAGE;
        }
    };
    let problems = match CampaignReceipt::parse(&text) {
        Ok(receipt) => match validate_receipt(&receipt, require_pass) {
            Ok(()) => {
                let _ = writeln!(out, "receipt valid: {}", file.display());
                return audit::EXIT_OK;
            }
            Err(problems) => problems,
        },
        Err(problem) => vec![problem],
    };
    for problem in problems {
        let _ = writeln!(err, "campaign_gate: invalid receipt: {problem}");
    }
    audit::EXIT_GATE
}

/// The metadata flags of a gate run, checked.
struct Metadata {
    bundle_commit: String,
    corpus_revision: Option<String>,
    seed_range: String,
    duration_secs: u64,
    determinism_every: Option<u64>,
    determinism_checks: u64,
}

fn metadata(options: &Options) -> Result<Metadata, String> {
    let bundle_commit = options
        .bundle_commit
        .clone()
        .ok_or_else(|| "--bundle-commit is required".to_string())?;
    if bundle_commit.trim().is_empty() {
        return Err("--bundle-commit is blank".to_string());
    }
    if options
        .corpus_revision
        .as_ref()
        .is_some_and(|revision| revision.trim().is_empty())
    {
        return Err("--corpus-revision is blank".to_string());
    }
    let texts = [
        ("--bundle-commit", Some(&bundle_commit)),
        ("--corpus-revision", options.corpus_revision.as_ref()),
        ("--seed-range", options.seed_range.as_ref()),
    ];
    if let Some((flag, _)) = texts
        .iter()
        .find(|(_, text)| text.is_some_and(|text| text.len() > MAX_NAME_BYTES))
    {
        return Err(format!("{flag} is above {MAX_NAME_BYTES} bytes"));
    }
    let determinism_every = options.determinism_every.filter(|every| *every > 0);
    let determinism_checks = options.determinism_checks.unwrap_or(0);
    if determinism_every.is_none() && determinism_checks > 0 {
        return Err("--determinism-checks needs --determinism-every above 0".to_string());
    }
    Ok(Metadata {
        bundle_commit,
        corpus_revision: options.corpus_revision.clone(),
        seed_range: options.seed_range.clone().unwrap_or_default(),
        duration_secs: options.duration_secs.unwrap_or(0),
        determinism_every,
        determinism_checks,
    })
}

/// `stderr` with every occurrence of the snapshot directory `snapshot`
/// replaced by the corpus directory `corpus`, so a message names the input
/// where it lives.
fn restore_paths(stderr: &[u8], snapshot: &Path, corpus: &Path) -> Vec<u8> {
    let text = String::from_utf8_lossy(stderr);
    let snapshot = snapshot.to_string_lossy();
    if snapshot.is_empty() {
        return stderr.to_vec();
    }
    text.replace(snapshot.as_ref(), &corpus.to_string_lossy())
        .into_bytes()
}

/// Runs the command line `args` (without the program name), starting each
/// reach-audit tool through `spawn` (the tool's path and its arguments),
/// writing the summary to `out` and every failure to `err`, and returns the
/// exit code (see the module documentation). An argument that is not UTF-8
/// is a usage error.
///
/// A gate run reads the manifest, takes each relative corpus directory from
/// `--corpus-root` (the manifest's directory when absent), and refuses a
/// receipt path that would replace the manifest or a tool or land in a corpus
/// directory. Then, in the order of `scheduled_targets`, it copies each
/// configured target's corpus into a snapshot under `snapshot_base`
/// ([`snapshot_corpus`]), audits the snapshot and removes it, and records a
/// scheduled target the manifest does not configure as a failed entry
/// ([`TargetReceipt::unconfigured`]). The corpus revision is
/// `--corpus-revision`, or the [`corpus_revision`] of the snapshot hashes
/// (empty when a snapshot failed). Last it writes the receipt and checks it.
/// With `--validate-receipt` it checks a receipt file instead:
/// [`audit::EXIT_OK`] when it is valid, [`audit::EXIT_GATE`] when it is not,
/// naming every problem, and [`audit::EXIT_USAGE`] when it cannot be read.
///
/// A tool named without a directory is looked up on `PATH`, and the receipt
/// may not be any file of that name there, runnable or not.
pub fn run(
    args: &[OsString],
    snapshot_base: &Path,
    spawn: &mut dyn FnMut(&Path, &[String]) -> io::Result<AuditOutput>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let search_path = std::env::var_os("PATH");
    run_in(args, snapshot_base, search_path.as_deref(), spawn, out, err)
}

/// [`run`], with the tools looked up on `search_path` instead of `PATH`.
fn run_in(
    args: &[OsString],
    snapshot_base: &Path,
    search_path: Option<&OsStr>,
    spawn: &mut dyn FnMut(&Path, &[String]) -> io::Result<AuditOutput>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let usage = |err: &mut dyn Write, message: &str| {
        let _ = write!(err, "campaign_gate: {message}\n{USAGE}");
        audit::EXIT_USAGE
    };
    let args = match args
        .iter()
        .map(|arg| arg.clone().into_string())
        .collect::<Result<Vec<String>, _>>()
    {
        Ok(args) => args,
        Err(arg) => return usage(err, &format!("{arg:?} is not UTF-8")),
    };
    let options = match parse_args(&args) {
        Ok(options) => options,
        Err(message) => return usage(err, &message),
    };
    if let Some(file) = &options.validate_receipt {
        if options.has_gate_flags() {
            return usage(err, "--validate-receipt takes only --require-pass");
        }
        return validate_file(file, options.require_pass, out, err);
    }
    if options.require_pass {
        return usage(err, "--require-pass needs --validate-receipt");
    }
    let metadata = match metadata(&options) {
        Ok(metadata) => metadata,
        Err(message) => return usage(err, &message),
    };
    let Some(manifest_file) = &options.manifest else {
        return usage(err, "--manifest is required");
    };
    let Some(receipt_file) = &options.receipt else {
        return usage(err, "--receipt is required");
    };
    let manifest = match read_json_file(manifest_file, MAX_JSON_BYTES)
        .and_then(|text| Manifest::parse(&text))
    {
        Ok(manifest) => manifest,
        Err(problem) => {
            return usage(
                err,
                &format!("bad manifest {}: {problem}", manifest_file.display()),
            );
        }
    };
    if let Some(entry) = manifest
        .targets
        .iter()
        .find(|entry| !options.tools.contains_key(&entry.suite))
    {
        return usage(err, &format!("no --tool for the suite {}", entry.suite));
    }
    let root = options
        .corpus_root
        .clone()
        .unwrap_or_else(|| match manifest_file.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        });
    let corpus_of = |entry: &Entry| root.join(&entry.corpus_dir);
    let corpora: Vec<PathBuf> = manifest.targets.iter().map(corpus_of).collect();
    let mut inputs = vec![(
        manifest_file.as_path(),
        fs::canonicalize(manifest_file).ok(),
    )];
    for tool in options.tools.values() {
        let files = match tool_files(tool, search_path) {
            Ok(files) => files,
            Err(message) => return usage(err, &message),
        };
        if files.is_empty() {
            inputs.push((tool.as_path(), None));
        }
        inputs.extend(files.into_iter().map(|file| (tool.as_path(), Some(file))));
    }
    let checked = receipt_parts(receipt_file)
        .and_then(|(dir, name)| check_receipt_inputs(&dir, &name, &inputs, &corpora));
    if let Err(error) = checked {
        return usage(err, &format!("{}: {error}", receipt_file.display()));
    }
    let snapshots = match SnapshotDir::create(snapshot_base) {
        Ok(snapshots) => snapshots,
        Err(error) => {
            return usage(
                err,
                &format!("snapshot directory in {}: {error}", snapshot_base.display()),
            );
        }
    };
    let mut code = audit::EXIT_OK;
    let mut failures = Vec::new();
    let mut hashes = Vec::new();
    let mut targets = Vec::new();
    for (index, name) in manifest.scheduled_targets.iter().enumerate() {
        let Some(entry) = manifest.entry(name) else {
            code = worse(code, audit::EXIT_GATE);
            failures.push(cut(format!(
                "{name}: scheduled but not configured in the manifest"
            )));
            targets.push(TargetReceipt::unconfigured(name));
            continue;
        };
        let corpus = corpus_of(entry);
        let snapshot = snapshots.0.join(index.to_string());
        let hash = match snapshot_corpus(&corpus, entry.limit, &snapshot) {
            Ok(hash) => hash,
            Err(error) => {
                code = worse(code, audit::EXIT_USAGE);
                failures.push(cut(format!(
                    "{name}: the corpus {} cannot be copied: {error}",
                    corpus.display()
                )));
                targets.push(TargetReceipt::empty(entry));
                continue;
            }
        };
        hashes.push((name.as_str(), hash));
        let tool = &options.tools[&entry.suite];
        let spawned = spawn(tool, &audit_args(entry, &snapshot));
        let _ = fs::remove_dir_all(&snapshot);
        let mut output = match spawned {
            Ok(output) => output,
            Err(error) => {
                code = worse(code, audit::EXIT_USAGE);
                failures.push(cut(format!(
                    "{name}: the {} tool {} did not start: {error}",
                    entry.suite,
                    tool.display()
                )));
                targets.push(TargetReceipt::empty(entry));
                continue;
            }
        };
        output.stderr = restore_paths(&output.stderr, &snapshot, &corpus);
        let outcome = target_receipt(entry, &output);
        if !matches!(output.status, Some(audit::EXIT_OK | audit::EXIT_GATE)) {
            let _ = writeln!(err, "campaign_gate: {name} audit stderr:");
            let _ = err.write_all(&output.stderr);
            if !output.stderr.ends_with(b"\n") {
                let _ = writeln!(err);
            }
        }
        code = worse(code, outcome.code);
        failures.extend(outcome.failures);
        targets.push(outcome.receipt);
    }
    drop(snapshots);
    let corpus_revision = match metadata.corpus_revision {
        Some(revision) => revision,
        None if hashes.len() == manifest.targets.len() => {
            corpus_revision(hashes.iter().map(|(target, hash)| (*target, hash.as_str())))
        }
        None => String::new(),
    };
    let passed = failures.is_empty() && targets.iter().all(|target| target.gate_passed);
    let receipt = CampaignReceipt {
        schema_version: SCHEMA_VERSION,
        bundle_commit: metadata.bundle_commit,
        corpus_revision,
        seed_range: metadata.seed_range,
        duration_secs: metadata.duration_secs,
        determinism_every: metadata.determinism_every,
        determinism_checks: metadata.determinism_checks,
        scheduled_targets: manifest.scheduled_targets.clone(),
        unaudited_targets: manifest.unaudited_targets.clone(),
        passed,
        failures,
        targets,
    };
    for target in &receipt.targets {
        let _ = writeln!(
            out,
            "{}: {} runs={} {}={} {}={}",
            target.target,
            if target.gate_passed {
                "passed"
            } else {
                "failed"
            },
            target.runs,
            oracle::LIVENESS_CHECKED,
            target.oracle_liveness_checked,
            oracle::LIVENESS_SAFETY_ONLY,
            target.oracle_liveness_safety_only
        );
    }
    for failure in &receipt.failures {
        let _ = writeln!(err, "campaign_gate: {failure}");
    }
    let mut json = receipt.to_json();
    json.push('\n');
    if json.len() as u64 > MAX_RECEIPT_BYTES {
        let _ = writeln!(
            err,
            "campaign_gate: {}: the receipt is above {MAX_RECEIPT_BYTES} bytes",
            receipt_file.display()
        );
        return audit::EXIT_USAGE;
    }
    if let Err(error) = write_receipt(receipt_file, json.as_bytes()) {
        let _ = writeln!(err, "campaign_gate: {}: {error}", receipt_file.display());
        return audit::EXIT_USAGE;
    }
    if let Err(problems) = validate_receipt(&receipt, false) {
        code = worse(code, audit::EXIT_GATE);
        for problem in problems {
            let _ = writeln!(err, "campaign_gate: invalid receipt: {problem}");
        }
    }
    if !receipt.unaudited_targets.is_empty() {
        let _ = writeln!(
            out,
            "unaudited targets, not gated: {}",
            receipt.unaudited_targets.len()
        );
    }
    let _ = writeln!(
        out,
        "campaign: {}, receipt {}",
        if code == audit::EXIT_OK {
            "passed"
        } else {
            "failed"
        },
        receipt_file.display()
    );
    code
}

/// The first `limit` bytes of a stream, and whether it held more.
#[cfg(any(unix, test))]
#[derive(Debug, Default)]
struct Head {
    kept: Vec<u8>,
    limit: usize,
    over: bool,
}

#[cfg(any(unix, test))]
impl Head {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn add(&mut self, data: &[u8]) {
        let room = self.limit - self.kept.len();
        self.kept.extend_from_slice(&data[..data.len().min(room)]);
        self.over |= data.len() > room;
    }
}

/// The last `limit` bytes of a stream.
#[cfg(any(unix, test))]
#[derive(Debug, Default)]
struct Tail {
    kept: Vec<u8>,
    limit: usize,
}

#[cfg(any(unix, test))]
impl Tail {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn add(&mut self, data: &[u8]) {
        self.kept.extend_from_slice(data);
        if self.kept.len() > 2 * self.limit {
            self.kept.drain(..self.kept.len() - self.limit);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let start = self.kept.len().saturating_sub(self.limit);
        self.kept.split_off(start)
    }
}

/// Reads `stream` into `add` until the stream ends or `stop` is set. A read
/// that times out or is interrupted is tried again once `stop` is checked, so
/// a stream whose reads time out after [`POLL_INTERVAL`] is left within that
/// time of `stop`, and one that never runs dry after its next read.
#[cfg(any(unix, test))]
fn read_stream(
    stream: &mut impl Read,
    stop: &AtomicBool,
    mut add: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut chunk = vec![0u8; READ_CHUNK];
    while !stop.load(Ordering::Relaxed) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => add(&chunk[..read]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Sets its flag when it is dropped, so a scope that ends early or unwinds
/// tells its readers to leave their streams before it joins them.
#[cfg(unix)]
struct SetOnDrop<'a>(&'a AtomicBool);

#[cfg(unix)]
impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Starts the reach-audit tool `tool` with `args`, with no stdin, and waits
/// for it. Its stdout and stderr are sockets, each read by a thread of its
/// own whose reads wait at most [`POLL_INTERVAL`] for bytes, so the gate reads
/// a stream as fast as the tool writes it; this thread checks the tool every
/// [`POLL_INTERVAL`]. Its stdout is kept up to [`MAX_JSON_BYTES`] and the
/// tool is stopped when it prints more; the end of its stderr is kept up to
/// [`MAX_ECHO_BYTES`]. Once the tool exits, its streams have `drain` to end;
/// when one is still open then, as when a process the tool started holds it,
/// the output has `streams_open`. Both readers end, and the gate's ends
/// close, before this returns, so such a process holds nothing of the gate's
/// and fails its next write.
#[cfg(unix)]
fn spawn_tool_with(tool: &Path, args: &[String], drain: Duration) -> io::Result<AuditOutput> {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let (mut stdout, tool_stdout) = UnixStream::pair()?;
    let (mut stderr, tool_stderr) = UnixStream::pair()?;
    stdout.set_read_timeout(Some(POLL_INTERVAL))?;
    stderr.set_read_timeout(Some(POLL_INTERVAL))?;
    // The command is dropped at the end of the statement, so only the tool
    // holds its ends of the sockets.
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(tool_stdout)))
        .stderr(Stdio::from(OwnedFd::from(tool_stderr)))
        .spawn()?;
    let limit = usize::try_from(MAX_JSON_BYTES).unwrap_or(usize::MAX);
    // Stdout passed the limit; a read failed; the readers are to leave their
    // streams.
    let (over, failed, stop) = (
        AtomicBool::new(false),
        AtomicBool::new(false),
        AtomicBool::new(false),
    );
    let captured = thread::scope(|scope| {
        let leave = SetOnDrop(&stop);
        let out = thread::Builder::new().spawn_scoped(scope, || {
            let mut head = Head::new(limit);
            let read = read_stream(&mut stdout, &stop, |data| {
                head.add(data);
                if head.over {
                    over.store(true, Ordering::Relaxed);
                }
            });
            if read.is_err() {
                failed.store(true, Ordering::Relaxed);
            }
            (head, read)
        })?;
        let err = thread::Builder::new().spawn_scoped(scope, || {
            let mut tail = Tail::new(MAX_ECHO_BYTES);
            let read = read_stream(&mut stderr, &stop, |data| tail.add(data));
            if read.is_err() {
                failed.store(true, Ordering::Relaxed);
            }
            (tail, read)
        })?;
        let mut status = None;
        let mut deadline = None;
        let waited = loop {
            let failure = failed.load(Ordering::Relaxed);
            if status.is_none() {
                let exit = if failure || over.load(Ordering::Relaxed) {
                    // The tool can exit before it is stopped; waiting reaps it either way.
                    let _ = child.kill();
                    child.wait().map(Some)
                } else {
                    child.try_wait()
                };
                match exit {
                    Ok(exit) => status = exit,
                    Err(error) => break Err(error),
                }
            }
            if let Some(exit) = status {
                // A failed read is returned below, once its reader is joined.
                if failure || (out.is_finished() && err.is_finished()) {
                    break Ok((exit, false));
                }
                if Instant::now() >= *deadline.get_or_insert_with(|| Instant::now() + drain) {
                    break Ok((exit, true));
                }
            }
            thread::sleep(POLL_INTERVAL);
        };
        drop(leave);
        let out = out
            .join()
            .unwrap_or_else(|payload| panic::resume_unwind(payload));
        let err = err
            .join()
            .unwrap_or_else(|payload| panic::resume_unwind(payload));
        waited.map(|(exit, streams_open)| (exit, streams_open, out, err))
    });
    let (exit, streams_open, (head, out_read), (tail, err_read)) = match captured {
        Ok(captured) => captured,
        // A reader that did not start, or a failed wait, can leave the tool running.
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    out_read?;
    err_read?;
    Ok(AuditOutput {
        status: exit.code(),
        stdout_overflow: head.over,
        stdout: head.kept,
        stderr: tail.finish(),
        streams_open,
    })
}

/// The gate starts tools only on Unix, where their streams are sockets whose
/// reads time out.
#[cfg(not(unix))]
fn spawn_tool_with(_tool: &Path, _args: &[String], _drain: Duration) -> io::Result<AuditOutput> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the campaign gate starts reach-audit tools only on Unix",
    ))
}

/// [`spawn_tool_with`] with [`DRAIN_TIMEOUT`].
fn spawn_tool(tool: &Path, args: &[String]) -> io::Result<AuditOutput> {
    spawn_tool_with(tool, args, DRAIN_TIMEOUT)
}

/// The `main` of the `campaign_gate` tool, with its snapshots under the
/// system's temporary directory.
pub fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = run(
        &args,
        &std::env::temp_dir(),
        &mut spawn_tool,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX))
}

/// A bounded JSON reader for the manifest, the receipt and the tools'
/// reports.
mod json {
    use super::MAX_JSON_DEPTH;
    use std::collections::BTreeMap;

    /// A JSON value. A number keeps its text.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum Value {
        Null,
        Bool(bool),
        Number(String),
        String(String),
        Array(Vec<Self>),
        Object(BTreeMap<String, Self>),
    }

    /// The value of `text`: one JSON value with white space around it, at
    /// most [`MAX_JSON_DEPTH`] arrays and objects deep, with no key twice in
    /// an object.
    pub(super) fn parse(text: &str) -> Result<Value, String> {
        let mut parser = Parser {
            text: text.as_bytes(),
            at: 0,
        };
        let value = parser.value(0)?;
        parser.skip_space();
        if parser.at != parser.text.len() {
            return Err(parser.error("data after the value"));
        }
        Ok(value)
    }

    struct Parser<'a> {
        text: &'a [u8],
        at: usize,
    }

    impl Parser<'_> {
        fn error(&self, what: &str) -> String {
            format!("JSON: {what} at byte {}", self.at)
        }

        fn peek(&self) -> Option<u8> {
            self.text.get(self.at).copied()
        }

        fn next(&mut self) -> Option<u8> {
            let byte = self.peek()?;
            self.at += 1;
            Some(byte)
        }

        fn skip_space(&mut self) {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.at += 1;
            }
        }

        fn value(&mut self, depth: usize) -> Result<Value, String> {
            self.skip_space();
            match self.peek() {
                Some(b'{') => self.object(depth),
                Some(b'[') => self.array(depth),
                Some(b'"') => self.string().map(Value::String),
                Some(b't') => self.literal("true", Value::Bool(true)),
                Some(b'f') => self.literal("false", Value::Bool(false)),
                Some(b'n') => self.literal("null", Value::Null),
                Some(b'-' | b'0'..=b'9') => self.number(),
                Some(_) => Err(self.error("unexpected character")),
                None => Err(self.error("unexpected end")),
            }
        }

        fn nested(&self, depth: usize) -> Result<usize, String> {
            if depth >= MAX_JSON_DEPTH {
                Err(self.error("nesting too deep"))
            } else {
                Ok(depth + 1)
            }
        }

        fn literal(&mut self, word: &str, value: Value) -> Result<Value, String> {
            if self.text[self.at..].starts_with(word.as_bytes()) {
                self.at += word.len();
                Ok(value)
            } else {
                Err(self.error("unknown literal"))
            }
        }

        fn object(&mut self, depth: usize) -> Result<Value, String> {
            let depth = self.nested(depth)?;
            self.at += 1;
            let mut fields = BTreeMap::new();
            self.skip_space();
            if self.peek() == Some(b'}') {
                self.at += 1;
                return Ok(Value::Object(fields));
            }
            loop {
                self.skip_space();
                if self.peek() != Some(b'"') {
                    return Err(self.error("expected a key"));
                }
                let key = self.string()?;
                self.skip_space();
                if self.next() != Some(b':') {
                    return Err(self.error("expected :"));
                }
                let value = self.value(depth)?;
                if fields.contains_key(&key) {
                    return Err(format!("JSON: key {key} appears twice"));
                }
                fields.insert(key, value);
                self.skip_space();
                match self.next() {
                    Some(b',') => {}
                    Some(b'}') => return Ok(Value::Object(fields)),
                    _ => return Err(self.error("expected , or }")),
                }
            }
        }

        fn array(&mut self, depth: usize) -> Result<Value, String> {
            let depth = self.nested(depth)?;
            self.at += 1;
            let mut items = Vec::new();
            self.skip_space();
            if self.peek() == Some(b']') {
                self.at += 1;
                return Ok(Value::Array(items));
            }
            loop {
                items.push(self.value(depth)?);
                self.skip_space();
                match self.next() {
                    Some(b',') => {}
                    Some(b']') => return Ok(Value::Array(items)),
                    _ => return Err(self.error("expected , or ]")),
                }
            }
        }

        fn string(&mut self) -> Result<String, String> {
            self.at += 1;
            let mut out = Vec::new();
            loop {
                match self.next() {
                    None => return Err(self.error("unterminated string")),
                    Some(b'"') => break,
                    Some(b'\\') => {
                        let unescaped = match self.next() {
                            Some(b'"') => '"',
                            Some(b'\\') => '\\',
                            Some(b'/') => '/',
                            Some(b'b') => '\u{8}',
                            Some(b'f') => '\u{c}',
                            Some(b'n') => '\n',
                            Some(b'r') => '\r',
                            Some(b't') => '\t',
                            Some(b'u') => self.unicode()?,
                            _ => return Err(self.error("unknown escape")),
                        };
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(unescaped.encode_utf8(&mut buf).as_bytes());
                    }
                    Some(0x00..=0x1f) => return Err(self.error("control character in a string")),
                    Some(byte) => out.push(byte),
                }
            }
            String::from_utf8(out).map_err(|_| self.error("invalid UTF-8"))
        }

        fn hex4(&mut self) -> Result<u32, String> {
            let mut code = 0;
            for _ in 0..4 {
                let digit = self
                    .next()
                    .and_then(|byte| char::from(byte).to_digit(16))
                    .ok_or_else(|| self.error("bad \\u escape"))?;
                code = code * 16 + digit;
            }
            Ok(code)
        }

        fn unicode(&mut self) -> Result<char, String> {
            let first = self.hex4()?;
            let code = if (0xd800..0xdc00).contains(&first) {
                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                    return Err(self.error("lone surrogate"));
                }
                let second = self.hex4()?;
                if !(0xdc00..0xe000).contains(&second) {
                    return Err(self.error("lone surrogate"));
                }
                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            } else {
                first
            };
            char::from_u32(code).ok_or_else(|| self.error("lone surrogate"))
        }

        fn digits(&mut self) -> Result<(), String> {
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("expected a digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            Ok(())
        }

        fn number(&mut self) -> Result<Value, String> {
            let start = self.at;
            if self.peek() == Some(b'-') {
                self.at += 1;
            }
            if self.peek() == Some(b'0') {
                self.at += 1;
            } else {
                self.digits()?;
            }
            if self.peek() == Some(b'.') {
                self.at += 1;
                self.digits()?;
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                self.at += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.at += 1;
                }
                self.digits()?;
            }
            std::str::from_utf8(&self.text[start..self.at])
                .map(|number| Value::Number(number.to_string()))
                .map_err(|_| self.error("invalid number"))
        }
    }

    /// An object whose fields a reader takes one at a time.
    pub(super) struct Object {
        context: String,
        fields: BTreeMap<String, Value>,
    }

    impl Object {
        /// The object `value`, named `context` in errors.
        pub(super) fn new(value: Value, context: &str) -> Result<Self, String> {
            match value {
                Value::Object(fields) => Ok(Self {
                    context: context.to_string(),
                    fields,
                }),
                _ => Err(format!("{context} is not an object")),
            }
        }

        /// The field `key`, taken out of the object.
        pub(super) fn take(&mut self, key: &str) -> Option<Value> {
            self.fields.remove(key)
        }

        /// The field `key`, taken out of the object; an error when it is
        /// missing.
        pub(super) fn required(&mut self, key: &str) -> Result<Value, String> {
            self.take(key)
                .ok_or_else(|| format!("{}: missing {key}", self.context))
        }

        /// The fields not taken yet.
        pub(super) fn into_fields(self) -> BTreeMap<String, Value> {
            self.fields
        }

        /// An error when a field was not taken.
        pub(super) fn finish(self) -> Result<(), String> {
            match self.fields.keys().next() {
                Some(key) => Err(format!("{}: unknown key {key}", self.context)),
                None => Ok(()),
            }
        }
    }

    pub(super) fn string(value: Value, name: &str) -> Result<String, String> {
        match value {
            Value::String(text) => Ok(text),
            _ => Err(format!("{name} is not a string")),
        }
    }

    pub(super) fn boolean(value: Value, name: &str) -> Result<bool, String> {
        match value {
            Value::Bool(flag) => Ok(flag),
            _ => Err(format!("{name} is not a boolean")),
        }
    }

    /// The `u64` of `value`: an integer of digits only.
    pub(super) fn number(value: Value, name: &str) -> Result<u64, String> {
        match value {
            Value::Number(text) if text.bytes().all(|byte| byte.is_ascii_digit()) => text
                .parse()
                .map_err(|_| format!("{name} is above {}", u64::MAX)),
            _ => Err(format!("{name} is not a count")),
        }
    }

    /// The `u64` of `value`, `None` when it is absent or null.
    pub(super) fn optional_number(value: Option<Value>, name: &str) -> Result<Option<u64>, String> {
        match value {
            None | Some(Value::Null) => Ok(None),
            Some(value) => number(value, name).map(Some),
        }
    }

    /// The percentage of `value`, a count of 1 to 100; `None` when it is
    /// absent or null.
    pub(super) fn optional_percent(value: Option<Value>, name: &str) -> Result<Option<u8>, String> {
        match optional_number(value, name)? {
            None => Ok(None),
            Some(pct) => u8::try_from(pct)
                .ok()
                .filter(|pct| (1..=100).contains(pct))
                .map(Some)
                .ok_or_else(|| format!("{name} is {pct}, outside 1 to 100")),
        }
    }

    pub(super) fn array(value: Value, name: &str) -> Result<Vec<Value>, String> {
        match value {
            Value::Array(items) => Ok(items),
            _ => Err(format!("{name} is not an array")),
        }
    }

    pub(super) fn strings(value: Value, name: &str) -> Result<Vec<String>, String> {
        array(value, name)?
            .into_iter()
            .map(|item| string(item, name))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reach::{
        AxisValue, CampaignReport, JointAxis, JointProfile, RequiredProfile, record,
    };
    use std::panic::{self, AssertUnwindSafe};

    /// Records the safety oracle for every input, the liveness verdict of
    /// its first byte (1 checked, 2 safety only) and panics on 0xff.
    fn execute(data: &[u8]) {
        assert_ne!(data.first(), Some(&0xff), "planted panic");
        record(oracle::SAFETY_MEASURED);
        match data.first() {
            Some(1) => record(oracle::LIVENESS_CHECKED),
            Some(2) => record(oracle::LIVENESS_SAFETY_ONLY),
            _ => {}
        }
    }

    fn decode(_: &[u8]) {}

    /// A target that requires both oracle labels, with the least floor.
    const fn target(name: &'static str) -> audit::Target {
        audit::Target {
            profile: RequiredProfile {
                target: name,
                prefix_len: None,
                decode_required: &[],
                execute_required: &[oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED],
                min_liveness_checked_pct: Some(1),
            },
            decode,
            execute,
        }
    }

    /// [`target`] with a liveness floor of `floor` percent.
    const fn floored(name: &'static str, floor: u8) -> audit::Target {
        let mut target = target(name);
        target.profile.min_liveness_checked_pct = Some(floor);
        target
    }

    const SIMPLEX_TOOL: &str = "/fake/simplex_reach_audit";
    const MARSHAL_TOOL: &str = "/fake/marshal_reach_audit";
    const SIMPLEX_TARGETS: [audit::Target; 2] = [floored("fake_a", 50), target("fake_b")];
    const MARSHAL_TARGETS: [audit::Target; 1] = [target("fake_joint")];

    const fn value(
        name: &'static str,
        all: &'static [&'static str],
        none: &'static [&'static str],
    ) -> AxisValue {
        AxisValue {
            name,
            all,
            any: &[],
            none,
            safety_only: false,
        }
    }

    /// A profile over the liveness verdict of a run.
    static JOINT: JointProfile = JointProfile {
        name: "fake_profile",
        axes: &[
            JointAxis {
                name: "verdict",
                values: &[
                    value("checked", &[oracle::LIVENESS_CHECKED], &[]),
                    value("plain", &[], &[oracle::LIVENESS_CHECKED]),
                ],
            },
            JointAxis {
                name: "run",
                values: &[value("any", &[], &[])],
            },
        ],
        excluded: &[],
        extra: &[],
        oracle: &[oracle::SAFETY_MEASURED],
        safety_only_oracle: &[oracle::SAFETY_MEASURED],
        shown: &[],
    };

    const JOINTS: [audit::Joint; 1] = [audit::Joint {
        target: "fake_joint",
        profile: &JOINT,
    }];

    /// The fake tools: the reach audit of the fake targets, in this process,
    /// with a panic as exit code 101.
    fn spawn(tool: &Path, args: &[String]) -> io::Result<AuditOutput> {
        let (targets, joints): (&[audit::Target], &[audit::Joint]) = match tool.to_str() {
            Some(SIMPLEX_TOOL) => (&SIMPLEX_TARGETS, &[]),
            Some(MARSHAL_TOOL) => (&MARSHAL_TARGETS, &JOINTS),
            _ => return Err(io::Error::new(io::ErrorKind::NotFound, "no such tool")),
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = panic::catch_unwind(AssertUnwindSafe(|| {
            audit::run_with(args, targets, joints, &mut stdout, &mut stderr)
        }));
        Ok(AuditOutput {
            status: Some(code.unwrap_or(101)),
            stdout,
            stderr,
            stdout_overflow: false,
            streams_open: false,
        })
    }

    /// A fresh directory for `name` under the system's temporary one.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("campaign-gate-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes the corpus of `target` under `root`.
    fn corpus(root: &Path, target: &str, files: &[(&str, &[u8])]) {
        let dir = root.join(target);
        fs::create_dir_all(&dir).unwrap();
        for (file, data) in files {
            fs::write(dir.join(file), data).unwrap();
        }
    }

    /// A campaign whose every target reaches every label and cell: the
    /// manifest under `root`, the corpora beside it.
    fn passing_campaign(name: &str) -> PathBuf {
        let root = scratch(name);
        corpus(&root, "fake_a", &[("a", &[1]), ("b", &[2])]);
        corpus(&root, "fake_b", &[("a", &[1]), ("b", &[0])]);
        corpus(
            &root,
            "fake_joint",
            &[("a", &[1]), ("b", &[0]), ("c", &[2])],
        );
        write_manifest(&root, &["fake_a", "fake_b", "fake_joint"]);
        root
    }

    /// Writes `root/manifest.json`, scheduling `scheduled` and configuring
    /// the three fake targets.
    fn write_manifest(root: &Path, scheduled: &[&str]) {
        let scheduled: Vec<String> = scheduled.iter().map(|name| json_string(name)).collect();
        let manifest = format!(
            "{{\"schema_version\":1,\"scheduled_targets\":[{}],\"targets\":[\
             {{\"suite\":\"simplex\",\"target\":\"fake_a\",\"corpus_dir\":\"fake_a\"}},\
             {{\"suite\":\"simplex\",\"target\":\"fake_b\",\"corpus_dir\":\"fake_b\",\"limit\":8}},\
             {{\"suite\":\"marshal\",\"target\":\"fake_joint\",\"corpus_dir\":\"fake_joint\",\"joint\":true}}]}}",
            scheduled.join(",")
        );
        fs::write(root.join("manifest.json"), manifest).unwrap();
    }

    /// Runs the command line `args` with the fake tools, its snapshots under
    /// `base`.
    fn gate_with(
        base: &Path,
        args: &[OsString],
        spawn: &mut dyn FnMut(&Path, &[String]) -> io::Result<AuditOutput>,
    ) -> (i32, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args, base, spawn, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn os_args(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn gate(args: &[&str]) -> (i32, String, String) {
        gate_with(&std::env::temp_dir(), &os_args(args), &mut spawn)
    }

    /// The command line of a gate run over `root/manifest.json` with both
    /// fake tools and `extra`.
    fn gate_args(root: &Path, extra: &[&str]) -> Vec<OsString> {
        let manifest = root.join("manifest.json");
        let receipt = root.join("receipt.json");
        let mut args = os_args(&[
            "--manifest",
            manifest.to_str().unwrap(),
            "--receipt",
            receipt.to_str().unwrap(),
            "--bundle-commit",
            "0123abcd",
            "--tool",
            "simplex=/fake/simplex_reach_audit",
            "--tool",
            "marshal=/fake/marshal_reach_audit",
        ]);
        args.extend(os_args(extra));
        args
    }

    /// Runs the gate over `root/manifest.json` with both fake tools, its
    /// snapshots under `root`, and checks that it leaves no snapshot.
    fn gate_on(root: &Path, extra: &[&str]) -> (i32, String, String, PathBuf) {
        let (code, out, err) = gate_with(root, &gate_args(root, extra), &mut spawn);
        let left: Vec<_> = fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("campaign-gate-"))
            .collect();
        assert!(left.is_empty(), "snapshots left: {left:?}");
        (code, out, err, root.join("receipt.json"))
    }

    fn read_receipt(path: &Path) -> CampaignReceipt {
        CampaignReceipt::parse(&fs::read_to_string(path).unwrap()).unwrap()
    }

    fn passing_receipt() -> CampaignReceipt {
        let mut executed_labels = BTreeMap::new();
        executed_labels.insert(oracle::SAFETY_MEASURED.to_string(), 3);
        executed_labels.insert(oracle::LIVENESS_CHECKED.to_string(), 2);
        CampaignReceipt {
            schema_version: SCHEMA_VERSION,
            bundle_commit: "0123abcd".to_string(),
            corpus_revision: "rev".to_string(),
            seed_range: "0..24".to_string(),
            duration_secs: 60,
            determinism_every: Some(4),
            determinism_checks: 6,
            scheduled_targets: vec!["t".to_string()],
            unaudited_targets: vec!["w".to_string()],
            passed: true,
            failures: Vec::new(),
            targets: vec![TargetReceipt {
                suite: Some("simplex".to_string()),
                target: "t".to_string(),
                joint: false,
                limit: Some(24),
                runs: 3,
                executed_labels,
                oracle_liveness_checked: 2,
                oracle_liveness_safety_only: 0,
                min_liveness_checked_pct: Some(50),
                missing_required: Vec::new(),
                missing_joint_cells: Vec::new(),
                gate_passed: true,
            }],
        }
    }

    #[test]
    fn json_reads_every_value_and_refuses_bad_text() {
        let text = format!(
            " {{\"s\":{},\"n\":-1.5e3,\"z\":0,\"b\":[true,false,null],\"o\":{{}},\"e\":[]}} ",
            json_string("q\"b\\n\nr\rt\t\u{1}\u{e9}\u{1f600}")
        );
        let json::Value::Object(fields) = json::parse(&text).unwrap() else {
            panic!("not an object");
        };
        assert_eq!(
            fields["s"],
            json::Value::String("q\"b\\n\nr\rt\t\u{1}\u{e9}\u{1f600}".to_string())
        );
        assert_eq!(fields["n"], json::Value::Number("-1.5e3".to_string()));
        assert_eq!(fields["z"], json::Value::Number("0".to_string()));
        assert_eq!(
            fields["b"],
            json::Value::Array(vec![
                json::Value::Bool(true),
                json::Value::Bool(false),
                json::Value::Null
            ])
        );
        assert_eq!(
            json::parse(r#""\ud83d\ude00\/""#).unwrap(),
            json::Value::String("\u{1f600}/".to_string())
        );
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        let at_limit = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(json::parse(&at_limit).is_ok());
        let bad = [
            "",
            "{} x",
            r#"{"a":1,"a":2}"#,
            deep.as_str(),
            r#""\ud83d""#,
            r#""\ude00""#,
            "\"a\u{1}\"",
            r#""\x""#,
            "\"open",
            "01",
            "1.",
            "-",
            "1e",
            "tru",
            "[1,]",
            "{\"a\" 1}",
            "{1:2}",
        ];
        for text in bad {
            assert!(json::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn counts_are_unsigned_integers() {
        let count = |text: &str| json::number(json::parse(text).unwrap(), "n");
        assert_eq!(count("18446744073709551615"), Ok(u64::MAX));
        for text in ["18446744073709551616", "1.0", "-1", "1e3", "\"1\"", "true"] {
            assert!(count(text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_manifest_reads_every_field() {
        let manifest = Manifest::parse(
            r#"{"schema_version":1,"scheduled_targets":["a","b"],"targets":[
                {"suite":"simplex","target":"a","corpus_dir":"/abs/a","joint":true,"limit":5},
                {"suite":"marshal","target":"b","corpus_dir":"b","limit":null}]}"#,
        )
        .unwrap();
        assert_eq!(manifest.scheduled_targets, vec!["a", "b"]);
        assert_eq!(
            manifest.entry("a"),
            Some(&Entry {
                suite: "simplex".to_string(),
                target: "a".to_string(),
                corpus_dir: PathBuf::from("/abs/a"),
                joint: true,
                limit: Some(5),
            })
        );
        let b = manifest.entry("b").unwrap();
        assert_eq!((b.joint, b.limit), (false, None));
        assert_eq!(manifest.entry("c"), None);
    }

    #[test]
    fn bad_manifests_are_refused() {
        let entry = |suite: &str, target: &str, rest: &str| {
            format!("{{\"suite\":\"{suite}\",\"target\":\"{target}\",\"corpus_dir\":\"d\"{rest}}}")
        };
        let manifest = |scheduled: &str, targets: &[String]| {
            format!(
                "{{\"schema_version\":1,\"scheduled_targets\":{scheduled},\"targets\":[{}]}}",
                targets.join(",")
            )
        };
        let a = entry("simplex", "a", "");
        let cases = [
            (
                "{\"schema_version\":2,\"scheduled_targets\":[\"a\"],\"targets\":[]}".to_string(),
                "schema_version is 2",
            ),
            (manifest("[]", &[]), "scheduled_targets is empty"),
            (manifest("[\"a\",\"a\"]", &[]), "names a twice"),
            (manifest("[\" \"]", &[]), "blank name"),
            (
                manifest("[\"a\"]", &[entry("glue", "a", "")]),
                "unknown suite glue",
            ),
            (
                manifest("[\"a\"]", &[a.clone(), entry("simplex", "b", "")]),
                "b is configured but not scheduled",
            ),
            (
                manifest("[\"a\"]", &[a.clone(), a.clone()]),
                "a is configured twice",
            ),
            (
                manifest("[\"a\"]", &[entry("simplex", "a", ",\"limit\":0")]),
                "a limit of 0",
            ),
            (
                manifest("[\"a\"]", &[entry("simplex", "a", ",\"limit\":-1")]),
                "limit is not a count",
            ),
            (
                manifest("[\"a\"]", &[entry("simplex", "a", ",\"seed\":1")]),
                "targets[0]: unknown key seed",
            ),
            (
                "{\"schema_version\":1,\"scheduled_targets\":[\"a\"],\"targets\":[{\"suite\":\"simplex\",\"target\":\"a\",\"corpus_dir\":\"\"}]}".to_string(),
                "corpus_dir is empty",
            ),
            (
                "{\"schema_version\":1,\"targets\":[]}".to_string(),
                "manifest: missing scheduled_targets",
            ),
            (
                "{\"schema_version\":1,\"scheduled_targets\":[\"a\"],\"targets\":[],\"x\":0}".to_string(),
                "manifest: unknown key x",
            ),
            ("[]".to_string(), "manifest is not an object"),
        ];
        for (text, expected) in cases {
            let problem = Manifest::parse(&text).unwrap_err();
            assert!(problem.contains(expected), "{text}: {problem}");
        }
    }

    #[test]
    fn a_receipt_round_trips_and_validates() {
        let receipt = passing_receipt();
        assert_eq!(
            CampaignReceipt::parse(&receipt.to_json()),
            Ok(receipt.clone())
        );
        assert_eq!(validate_receipt(&receipt, true), Ok(()));
        let unseeded = CampaignReceipt {
            determinism_every: None,
            determinism_checks: 0,
            seed_range: String::new(),
            ..receipt
        };
        assert_eq!(
            CampaignReceipt::parse(&unseeded.to_json()),
            Ok(unseeded.clone())
        );
        assert_eq!(validate_receipt(&unseeded, true), Ok(()));
    }

    /// The floor of a receipt entry is a percentage; an entry without the
    /// key or with `null` has none.
    #[test]
    fn a_receipt_entry_reads_its_liveness_floor() {
        let text = passing_receipt().to_json();
        let key = "\"min_liveness_checked_pct\":50,";
        assert!(text.contains(key), "{text}");
        let floorless = CampaignReceipt::parse(&text.replacen(key, "", 1)).unwrap();
        assert_eq!(floorless.targets[0].min_liveness_checked_pct, None);
        assert_eq!(validate_receipt(&floorless, true), Ok(()));
        let null = text.replacen(key, "\"min_liveness_checked_pct\":null,", 1);
        assert_eq!(CampaignReceipt::parse(&null), Ok(floorless));
        for (value, expected) in [
            ("0", "min_liveness_checked_pct is 0, outside 1 to 100"),
            ("101", "min_liveness_checked_pct is 101, outside 1 to 100"),
            ("256", "min_liveness_checked_pct is 256, outside 1 to 100"),
            ("\"50\"", "min_liveness_checked_pct is not a count"),
            ("-1", "min_liveness_checked_pct is not a count"),
        ] {
            let bad = text.replacen(key, &format!("\"min_liveness_checked_pct\":{value},"), 1);
            let problem = CampaignReceipt::parse(&bad).unwrap_err();
            assert!(problem.contains(expected), "{value}: {problem}");
        }
    }

    #[test]
    fn a_receipt_without_its_metadata_does_not_parse() {
        let text = passing_receipt().to_json();
        for key in [
            "bundle_commit",
            "corpus_revision",
            "scheduled_targets",
            "unaudited_targets",
            "targets",
        ] {
            let renamed = text.replacen(&format!("\"{key}\":"), "\"renamed\":", 1);
            assert_ne!(renamed, text, "{key}");
            let problem = CampaignReceipt::parse(&renamed).unwrap_err();
            assert!(
                problem.contains(&format!("receipt: missing {key}")),
                "{key}: {problem}"
            );
        }
        let extra = text.replacen('{', "{\"extra\":1,", 1);
        assert!(
            CampaignReceipt::parse(&extra)
                .unwrap_err()
                .contains("unknown key extra")
        );
    }

    #[test]
    fn validation_names_every_problem() {
        let check = |change: &dyn Fn(&mut CampaignReceipt), require_pass: bool, expected: &str| {
            let mut receipt = passing_receipt();
            change(&mut receipt);
            let problems = validate_receipt(&receipt, require_pass).unwrap_err();
            assert!(
                problems.iter().any(|problem| problem.contains(expected)),
                "{expected}: {problems:?}"
            );
        };
        check(&|r| r.schema_version = 2, false, "schema_version is 2");
        check(
            &|r| r.bundle_commit.clear(),
            false,
            "bundle_commit is empty",
        );
        check(
            &|r| r.bundle_commit = " \t".to_string(),
            false,
            "bundle_commit is empty",
        );
        check(
            &|r| r.corpus_revision.clear(),
            false,
            "corpus_revision is empty",
        );
        check(
            &|r| r.corpus_revision = "\n".to_string(),
            false,
            "corpus_revision is empty",
        );
        check(
            &|r| r.scheduled_targets.clear(),
            false,
            "scheduled_targets is empty",
        );
        check(
            &|r| r.scheduled_targets.push("t".to_string()),
            false,
            "names t twice",
        );
        check(
            &|r| r.scheduled_targets.push("u".to_string()),
            false,
            "scheduled target u has no entry in targets",
        );
        check(
            &|r| {
                let copy = r.targets[0].clone();
                r.targets.push(copy);
            },
            false,
            "two entries for t",
        );
        check(
            &|r| r.targets[0].target = "u".to_string(),
            false,
            "targets has u, which is not scheduled",
        );
        check(
            &|r| r.targets[0].suite = Some("glue".to_string()),
            false,
            "unknown suite glue",
        );
        check(
            &|r| r.targets[0].oracle_liveness_checked = 1,
            false,
            "oracle_liveness_checked is 1, but executed_labels has 2",
        );
        check(
            &|r| r.targets[0].oracle_liveness_safety_only = 1,
            false,
            "oracle_liveness_safety_only is 1, but executed_labels has 0",
        );
        check(&|r| r.targets[0].runs = 2, false, "has 3 runs of 2");
        check(&|r| r.targets[0].limit = Some(0), false, "t: limit is 0");
        check(
            &|r| r.targets[0].limit = Some(2),
            false,
            "t: runs is 3, above the limit 2",
        );
        check(
            &|r| r.targets[0].suite = None,
            false,
            "t: an audit result without a suite",
        );
        check(
            &|r| r.targets[0].suite = None,
            false,
            "t: gate_passed without a suite",
        );
        check(
            &|r| r.targets[0].missing_required.push("x".to_string()),
            false,
            "gate_passed with missing_required x",
        );
        check(
            &|r| {
                r.targets[0].joint = true;
                r.targets[0].missing_joint_cells.push("a x b".to_string());
            },
            false,
            "gate_passed with missing_joint_cells a x b",
        );
        check(
            &|r| r.targets[0].missing_joint_cells.push("a x b".to_string()),
            false,
            "without a joint profile",
        );
        check(
            &|r| {
                r.targets[0].runs = 0;
                r.targets[0].executed_labels.clear();
                r.targets[0].oracle_liveness_checked = 0;
            },
            false,
            "gate_passed with no run",
        );
        check(
            &|r| r.targets[0].min_liveness_checked_pct = Some(67),
            false,
            "t: gate_passed below its liveness floor, 2 of 3 runs (66.67%) reached oracle_liveness_checked, floor 67%",
        );
        check(
            &|r| r.targets[0].min_liveness_checked_pct = Some(101),
            false,
            "t: min_liveness_checked_pct is 101, outside 1 to 100",
        );
        check(
            &|r| r.targets[0].min_liveness_checked_pct = Some(0),
            false,
            "t: min_liveness_checked_pct is 0, outside 1 to 100",
        );
        check(
            &|r| {
                r.targets[0] = TargetReceipt {
                    min_liveness_checked_pct: Some(50),
                    ..TargetReceipt::unconfigured("t")
                };
                r.failures
                    .push("t: scheduled but not configured".to_string());
                r.passed = false;
            },
            false,
            "t: an audit result without a suite",
        );
        check(&|r| r.passed = false, false, "passed is false, but");
        check(
            &|r| r.failures.push("t: x".to_string()),
            false,
            "passed is true, but",
        );
        check(
            &|r| r.determinism_every = Some(0),
            false,
            "determinism_every is 0",
        );
        check(
            &|r| r.determinism_every = None,
            false,
            "determinism_checks is 6 without determinism_every",
        );
        let mut receipt = passing_receipt();
        receipt.scheduled_targets = vec!["t".to_string(), "t".to_string(), "u".to_string()];
        let problems = validate_receipt(&receipt, false).unwrap_err();
        assert!(
            problems.contains(&"scheduled_targets names t twice".to_string()),
            "{problems:?}"
        );
        assert!(
            problems.contains(&"scheduled target u has no entry in targets".to_string()),
            "{problems:?}"
        );
        assert!(
            !problems
                .iter()
                .any(|problem| problem.contains("not scheduled")),
            "{problems:?}"
        );
        let mut receipt = passing_receipt();
        receipt.scheduled_targets.push("u".to_string());
        receipt.targets.push(TargetReceipt::unconfigured("u"));
        receipt
            .failures
            .push("u: scheduled but not configured".to_string());
        receipt.passed = false;
        assert_eq!(validate_receipt(&receipt, false), Ok(()));
        assert_eq!(
            CampaignReceipt::parse(&receipt.to_json()),
            Ok(receipt.clone())
        );
        let failed = |r: &mut CampaignReceipt| {
            r.targets[0].gate_passed = false;
            r.targets[0]
                .missing_required
                .push(oracle::LIVENESS_CHECKED.to_string());
            r.failures.push("t: gate failed".to_string());
            r.passed = false;
        };
        let mut receipt = passing_receipt();
        failed(&mut receipt);
        assert_eq!(validate_receipt(&receipt, false), Ok(()));
        check(&failed, true, "passed is false");
        check(&failed, true, "t: gate_passed is false");
        check(&failed, true, "failure: t: gate failed");
        let below = |r: &mut CampaignReceipt| {
            r.targets[0].min_liveness_checked_pct = Some(67);
            r.targets[0].gate_passed = false;
            r.failures.push("t: liveness floor failed".to_string());
            r.passed = false;
        };
        let mut receipt = passing_receipt();
        below(&mut receipt);
        assert_eq!(validate_receipt(&receipt, false), Ok(()));
        check(&below, true, "t: gate_passed is false");
        check(&below, true, "failure: t: liveness floor failed");
    }

    #[test]
    fn the_corpus_hash_covers_the_audited_files() {
        let root = scratch("hash");
        let dir = root.join("corpus");
        corpus(&root, "corpus", &[("a", &[1]), ("b", &[2, 3])]);
        let hash = |limit| hash_corpus_dir(&dir, limit).unwrap();
        let first = hash(None);
        assert_eq!(first.len(), 64);
        assert_eq!(hash(None), first);
        fs::create_dir_all(dir.join("subdir")).unwrap();
        fs::write(dir.join("subdir").join("c"), [4]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a"), dir.join("link")).unwrap();
        assert_eq!(hash(None), first, "directories and links are not read");
        assert_ne!(hash(Some(1)), first);
        assert_eq!(hash(Some(2)), first);
        fs::write(dir.join("b"), [2, 4]).unwrap();
        let changed = hash(None);
        assert_ne!(changed, first);
        fs::rename(dir.join("b"), dir.join("c")).unwrap();
        assert_ne!(hash(None), changed);
        fs::write(dir.join("c"), []).unwrap();
        fs::write(dir.join("d"), [2, 4]).unwrap();
        assert_ne!(hash(None), changed, "a name and its contents stay apart");
        let limit = usize::try_from(audit::MAX_FILE_BYTES).unwrap();
        fs::write(dir.join("e"), vec![0u8; limit + 1]).unwrap();
        assert!(hash_corpus_dir(&dir, None).is_err());
        assert!(hash_corpus_dir(&root.join("absent"), None).is_err());

        let revision = corpus_revision([("x", "11"), ("y", "22")]);
        assert!(revision.starts_with(REVISION_PREFIX), "{revision}");
        assert_eq!(corpus_revision([("y", "22"), ("x", "11")]), revision);
        assert_ne!(corpus_revision([("x", "22"), ("y", "11")]), revision);
        assert_ne!(corpus_revision([("x1", "1"), ("y", "22")]), revision);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_audit_runs_the_execute_gate() {
        let mut entry = Entry {
            suite: "simplex".to_string(),
            target: "t".to_string(),
            corpus_dir: PathBuf::from("ignored"),
            joint: false,
            limit: None,
        };
        let base = [
            "--target",
            "t",
            "--corpus",
            "/c",
            "--mode",
            "execute",
            "--check-gate",
            "--json",
        ];
        assert_eq!(audit_args(&entry, Path::new("/c")), base);
        entry.joint = true;
        entry.limit = Some(7);
        assert_eq!(
            audit_args(&entry, Path::new("/c")),
            [&base[..], &["--joint", "--limit", "7"]].concat()
        );
    }

    /// The report of runs that reached `labels`, as an audit prints it, with
    /// the least floor when `required` lists [`oracle::LIVENESS_CHECKED`].
    fn report_of(target: &str, runs: &[&[&'static str]], required: &[&'static str]) -> Vec<u8> {
        let floor = required.contains(&oracle::LIVENESS_CHECKED).then_some(1);
        floored_report_of(target, runs, required, floor)
    }

    /// [`report_of`] judged against the liveness floor `floor`.
    fn floored_report_of(
        target: &str,
        runs: &[&[&'static str]],
        required: &[&'static str],
        floor: Option<u8>,
    ) -> Vec<u8> {
        let mut report = CampaignReport::new(target);
        report.liveness_floor_pct = floor;
        for labels in runs {
            let reach = labels.iter().map(|label| (*label, 1)).collect();
            report.record_run(1, None, &reach, &BTreeMap::new());
        }
        let mut json = report.format_json(required);
        json.push('\n');
        json.into_bytes()
    }

    #[test]
    fn each_tool_exit_gives_its_outcome() {
        let entry = Entry {
            suite: "marshal".to_string(),
            target: "t".to_string(),
            corpus_dir: PathBuf::from("t"),
            joint: false,
            limit: None,
        };
        let required = [oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];
        let checked = [oracle::SAFETY_MEASURED, oracle::LIVENESS_CHECKED];
        let output = |status, stdout: Vec<u8>, stderr: &str| AuditOutput {
            status,
            stdout,
            stderr: stderr.as_bytes().to_vec(),
            stdout_overflow: false,
            streams_open: false,
        };
        let outcome = target_receipt(
            &entry,
            &output(
                Some(0),
                report_of("t", &[&checked, &checked], &required),
                "",
            ),
        );
        assert_eq!((outcome.code, outcome.failures.len()), (audit::EXIT_OK, 0));
        assert!(outcome.receipt.gate_passed);
        assert_eq!(outcome.receipt.runs, 2);
        assert_eq!(outcome.receipt.oracle_liveness_checked, 2);
        assert_eq!(outcome.receipt.oracle_liveness_safety_only, 0);
        assert_eq!(
            outcome.receipt.executed_labels.get(oracle::SAFETY_MEASURED),
            Some(&2)
        );

        let inconsistent = b"{\"target\":\"t\",\"runs\":1,\"labels\":[{\"label\":\"oracle_safety_measured\",\"runs_reached\":2}],\"missing\":[]}\n";
        let cases: [(AuditOutput, i32, &str); 10] = [
            (
                AuditOutput {
                    stdout_overflow: true,
                    ..output(Some(0), report_of("t", &[&checked], &required), "")
                },
                audit::EXIT_USAGE,
                "t: the audit printed more than 4194304 bytes and was stopped",
            ),
            (
                output(Some(0), inconsistent.to_vec(), ""),
                audit::EXIT_USAGE,
                "oracle_safety_measured has 2 runs of 1",
            ),
            (
                output(
                    Some(2),
                    Vec::new(),
                    "x\nreach_audit: unknown target t\nusage: x\n",
                ),
                audit::EXIT_USAGE,
                "t: audit usage error: reach_audit: unknown target t",
            ),
            (
                output(Some(101), Vec::new(), "boom\nreach_audit: dir/f panicked\n"),
                audit::EXIT_GATE,
                "t: audit exited with code 101: reach_audit: dir/f panicked",
            ),
            (
                output(None, Vec::new(), ""),
                audit::EXIT_GATE,
                "t: audit was ended by a signal: no message",
            ),
            (
                output(Some(0), b"not json\n".to_vec(), ""),
                audit::EXIT_USAGE,
                "t: unreadable audit report: JSON",
            ),
            (
                output(Some(0), report_of("u", &[&checked], &required), ""),
                audit::EXIT_USAGE,
                "the report is of u",
            ),
            (
                output(
                    Some(1),
                    report_of("t", &[&[oracle::SAFETY_MEASURED]], &required),
                    "",
                ),
                audit::EXIT_GATE,
                "t: gate failed, missing oracle_liveness_checked",
            ),
            (
                output(Some(1), report_of("t", &[&checked], &required), ""),
                audit::EXIT_USAGE,
                "exited with code 1, which its report contradicts",
            ),
            (
                output(Some(1), report_of("t", &[], &required), ""),
                audit::EXIT_GATE,
                "t: no input ran",
            ),
        ];
        for (output, code, expected) in cases {
            let outcome = target_receipt(&entry, &output);
            assert_eq!(outcome.code, code, "{expected}: {:?}", outcome.failures);
            assert!(!outcome.receipt.gate_passed, "{expected}");
            assert!(
                outcome
                    .failures
                    .iter()
                    .any(|failure| failure.contains(expected)),
                "{expected}: {:?}",
                outcome.failures
            );
        }
        let missing = target_receipt(
            &entry,
            &output(
                Some(0),
                report_of("t", &[&[oracle::SAFETY_MEASURED]], &required),
                "",
            ),
        );
        assert_eq!(missing.code, audit::EXIT_USAGE, "{:?}", missing.failures);
        assert_eq!(
            missing.receipt.missing_required,
            vec![oracle::LIVENESS_CHECKED]
        );
        let limited = Entry {
            limit: Some(1),
            ..entry.clone()
        };
        let outcome = target_receipt(
            &limited,
            &output(
                Some(0),
                report_of("t", &[&checked, &checked], &required),
                "",
            ),
        );
        assert_eq!(outcome.code, audit::EXIT_USAGE);
        assert!(
            outcome.failures[0].contains("2 runs, above the limit 1"),
            "{:?}",
            outcome.failures
        );
        let joint = Entry {
            joint: true,
            ..entry.clone()
        };
        let outcome = target_receipt(
            &joint,
            &output(Some(0), report_of("t", &[&checked], &required), ""),
        );
        assert_eq!(outcome.code, audit::EXIT_USAGE);
        assert!(
            outcome.failures[0].contains("no joint report"),
            "{:?}",
            outcome.failures
        );

        // One checked run of three reaches every label and misses a floor of
        // a half, which only the floor fails; two of four meet it.
        let safety = [oracle::SAFETY_MEASURED, oracle::LIVENESS_SAFETY_ONLY];
        let below = floored_report_of("t", &[&checked, &safety, &safety], &required, Some(50));
        let outcome = target_receipt(&entry, &output(Some(1), below.clone(), ""));
        assert_eq!(outcome.code, audit::EXIT_GATE, "{:?}", outcome.failures);
        assert_eq!(
            outcome.failures,
            [
                "t: liveness floor failed, 1 of 3 runs (33.33%) reached oracle_liveness_checked, floor 50%"
            ]
        );
        assert!(!outcome.receipt.gate_passed);
        assert!(outcome.receipt.missing_required.is_empty());
        assert_eq!(outcome.receipt.min_liveness_checked_pct, Some(50));
        assert_eq!(
            (
                outcome.receipt.oracle_liveness_checked,
                outcome.receipt.oracle_liveness_safety_only
            ),
            (1, 2)
        );
        let outcome = target_receipt(&entry, &output(Some(0), below, ""));
        assert_eq!(outcome.code, audit::EXIT_USAGE);
        assert!(
            outcome
                .failures
                .iter()
                .any(|failure| failure.contains("exited with code 0, which its report contradicts")),
            "{:?}",
            outcome.failures
        );
        let at = floored_report_of(
            "t",
            &[&checked, &safety, &checked, &safety],
            &required,
            Some(50),
        );
        let outcome = target_receipt(&entry, &output(Some(0), at, ""));
        assert_eq!((outcome.code, outcome.failures.len()), (audit::EXIT_OK, 0));
        assert!(outcome.receipt.gate_passed);
        assert_eq!(outcome.receipt.min_liveness_checked_pct, Some(50));
    }

    #[test]
    fn a_campaign_that_reaches_every_label_passes() {
        let root = passing_campaign("pass");
        let (code, out, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_OK, "{out}{err}");
        assert_eq!(err, "");
        assert!(out.contains(&format!(
            "campaign: passed, receipt {}",
            receipt_file.display()
        )));
        let receipt = read_receipt(&receipt_file);
        assert_eq!(validate_receipt(&receipt, true), Ok(()));
        assert_eq!(receipt.bundle_commit, "0123abcd");
        assert!(receipt.corpus_revision.starts_with(REVISION_PREFIX));
        assert_eq!(
            receipt.scheduled_targets,
            ["fake_a", "fake_b", "fake_joint"]
        );
        let names: Vec<&str> = receipt.targets.iter().map(|t| t.target.as_str()).collect();
        assert_eq!(names, receipt.scheduled_targets);
        for target in &receipt.targets {
            assert_eq!(
                target
                    .executed_labels
                    .get(oracle::LIVENESS_CHECKED)
                    .copied()
                    .unwrap_or(0),
                target.oracle_liveness_checked
            );
            assert_eq!(
                target
                    .executed_labels
                    .get(oracle::LIVENESS_SAFETY_ONLY)
                    .copied()
                    .unwrap_or(0),
                target.oracle_liveness_safety_only
            );
        }
        assert_eq!(receipt.targets[0].oracle_liveness_safety_only, 1);
        let floors: Vec<Option<u8>> = receipt
            .targets
            .iter()
            .map(|target| target.min_liveness_checked_pct)
            .collect();
        assert_eq!(floors, [Some(50), Some(1), Some(1)]);
        assert_eq!(receipt.targets[1].limit, Some(8));
        assert!(receipt.targets[2].joint);
        let (again, _, _, _) = gate_on(&root, &[]);
        assert_eq!(again, audit::EXIT_OK);
        assert_eq!(read_receipt(&receipt_file), receipt);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_target_without_a_required_label_fails_the_gate() {
        let root = passing_campaign("label");
        fs::remove_file(root.join("fake_b").join("a")).unwrap();
        let (code, _, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE, "{err}");
        assert!(
            err.contains("campaign_gate: fake_b: gate failed, missing oracle_liveness_checked\n"),
            "{err}"
        );
        let receipt = read_receipt(&receipt_file);
        assert!(!receipt.passed);
        let fake_b = &receipt.targets[1];
        assert!(!fake_b.gate_passed);
        assert_eq!(fake_b.missing_required, [oracle::LIVENESS_CHECKED]);
        assert!(receipt.targets[0].gate_passed && receipt.targets[2].gate_passed);
        assert_eq!(validate_receipt(&receipt, false), Ok(()));
        let problems = validate_receipt(&receipt, true).unwrap_err();
        assert!(
            problems.contains(&"fake_b: gate_passed is false".to_string()),
            "{problems:?}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// A planted collapse of the checked share: `fake_a` keeps every required
    /// label with one checked run of three, below its floor of a half, so
    /// only the floor fails it.
    #[test]
    fn a_target_below_its_liveness_floor_fails_the_gate() {
        let root = passing_campaign("floor");
        corpus(&root, "fake_a", &[("c", &[2])]);
        let (code, _, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE, "{err}");
        assert!(
            err.contains(
                "campaign_gate: fake_a: liveness floor failed, 1 of 3 runs (33.33%) reached oracle_liveness_checked, floor 50%\n"
            ),
            "{err}"
        );
        assert!(!err.contains("missing"), "{err}");
        let receipt = read_receipt(&receipt_file);
        assert!(!receipt.passed);
        assert_eq!(
            receipt.failures,
            [
                "fake_a: liveness floor failed, 1 of 3 runs (33.33%) reached oracle_liveness_checked, floor 50%"
            ]
        );
        let fake_a = &receipt.targets[0];
        assert!(!fake_a.gate_passed);
        assert!(fake_a.missing_required.is_empty());
        assert_eq!(fake_a.min_liveness_checked_pct, Some(50));
        assert_eq!((fake_a.runs, fake_a.oracle_liveness_checked), (3, 1));
        assert!(receipt.targets[1].gate_passed && receipt.targets[2].gate_passed);
        assert_eq!(validate_receipt(&receipt, false), Ok(()));
        let path = receipt_file.to_str().unwrap();
        let (code, _, err) = gate(&["--validate-receipt", path, "--require-pass"]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(err.contains("fake_a: gate_passed is false"), "{err}");
        let mut forged = receipt.clone();
        forged.targets[0].gate_passed = true;
        forged.failures.clear();
        forged.passed = true;
        let problems = validate_receipt(&forged, false).unwrap_err();
        assert_eq!(
            problems,
            [
                "fake_a: gate_passed below its liveness floor, 1 of 3 runs (33.33%) reached oracle_liveness_checked, floor 50%"
            ]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_unconfigured_scheduled_target_fails_the_gate() {
        let root = passing_campaign("unconfigured");
        write_manifest(&root, &["fake_a", "fake_b", "fake_joint", "fake_c"]);
        let (code, _, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE, "{err}");
        assert!(
            err.contains("campaign_gate: fake_c: scheduled but not configured in the manifest\n"),
            "{err}"
        );
        assert!(!err.contains("invalid receipt"), "{err}");
        let receipt = read_receipt(&receipt_file);
        assert!(!receipt.passed);
        assert_eq!(receipt.targets.len(), 4);
        assert_eq!(receipt.targets[3], TargetReceipt::unconfigured("fake_c"));
        assert_eq!(validate_receipt(&receipt, false), Ok(()));
        let path = receipt_file.to_str().unwrap();
        let (code, _, err) = gate(&["--validate-receipt", path]);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        let (code, _, err) = gate(&["--validate-receipt", path, "--require-pass"]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(err.contains("fake_c: gate_passed is false"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_missing_joint_cell_fails_the_gate() {
        let root = passing_campaign("joint");
        // Every run left reaches the checked verdict, so none takes `plain`.
        fs::remove_file(root.join("fake_joint").join("b")).unwrap();
        fs::remove_file(root.join("fake_joint").join("c")).unwrap();
        let (code, _, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE, "{err}");
        assert!(
            err.contains("fake_joint: joint gate failed, missing plain x any (not reached)\n"),
            "{err}"
        );
        let receipt = read_receipt(&receipt_file);
        assert_eq!(
            receipt.targets[2].missing_joint_cells,
            ["plain x any (not reached)"]
        );
        assert!(receipt.targets[2].missing_required.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn usage_errors_and_crashes_are_named() {
        let root = passing_campaign("usage");
        fs::remove_dir_all(root.join("fake_a")).unwrap();
        let (code, _, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");
        assert!(
            err.contains(&format!(
                "fake_a: the corpus {} cannot be copied",
                root.join("fake_a").display()
            )),
            "{err}"
        );
        let receipt = read_receipt(&receipt_file);
        assert_eq!(receipt.corpus_revision, "");
        assert!(!receipt.targets[0].gate_passed);
        assert!(receipt.targets[1].gate_passed);

        let (code, _, err, _) = gate_on(&root, &["--corpus-revision", "tag-1"]);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");
        assert!(!err.contains("invalid receipt"), "{err}");
        assert_eq!(read_receipt(&receipt_file).corpus_revision, "tag-1");

        corpus(&root, "fake_a", &[("a", &[1]), ("z", &[0xff])]);
        let (code, _, err, _) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE, "{err}");
        assert!(
            err.contains(&format!(
                "fake_a: audit exited with code 101: reach_audit: {} panicked",
                root.join("fake_a").join("z").display()
            )),
            "{err}"
        );
        assert!(err.contains("fake_a audit stderr:"), "{err}");

        fs::remove_dir_all(root.join("fake_a")).unwrap();
        corpus(&root, "fake_a", &[]);
        let (code, _, err, _) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE, "{err}");
        assert!(err.contains("fake_a: no input ran"), "{err}");

        let mut args = gate_args(&root, &[]);
        args[7] = OsString::from("simplex=/fake/absent");
        let (code, _, err) = gate_with(&root, &args, &mut spawn);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");
        assert!(
            err.contains("fake_b: the simplex tool /fake/absent did not start"),
            "{err}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_metadata_flags_reach_the_receipt() {
        let root = passing_campaign("metadata");
        let (code, _, err, receipt_file) = gate_on(
            &root,
            &[
                "--corpus-revision",
                "corpus-tag",
                "--seed-range",
                "0..24",
                "--duration-secs",
                "600",
                "--determinism-every",
                "4",
                "--determinism-checks",
                "6",
            ],
        );
        assert_eq!(code, audit::EXIT_OK, "{err}");
        let receipt = read_receipt(&receipt_file);
        assert_eq!(receipt.corpus_revision, "corpus-tag");
        assert_eq!(receipt.seed_range, "0..24");
        assert_eq!(receipt.duration_secs, 600);
        assert_eq!(receipt.determinism_every, Some(4));
        assert_eq!(receipt.determinism_checks, 6);
        let (code, _, err, _) = gate_on(&root, &["--determinism-every", "0"]);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        let receipt = read_receipt(&receipt_file);
        assert_eq!(
            (receipt.determinism_every, receipt.determinism_checks),
            (None, 0)
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn bad_command_lines_write_no_receipt() {
        let root = passing_campaign("cli");
        let manifest = root.join("manifest.json");
        let receipt = root.join("receipt.json");
        let (m, r) = (manifest.to_str().unwrap(), receipt.to_str().unwrap());
        let bad_manifest = root.join("bad.json");
        fs::write(&bad_manifest, "{\"schema_version\":1}").unwrap();
        let bad = bad_manifest.to_str().unwrap();
        let s = "simplex=/fake/simplex_reach_audit";
        let mk = "marshal=/fake/marshal_reach_audit";
        let cases: [(&[&str], &str); 16] = [
            (&[], "--bundle-commit is required"),
            (&["--frobnicate"], "unknown argument --frobnicate"),
            (&["--manifest"], "--manifest needs a value"),
            (
                &["--manifest", m, "--receipt", r, "--tool", s, "--tool", mk],
                "--bundle-commit is required",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    " ",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                ],
                "--bundle-commit is blank",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--corpus-revision",
                    "",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                ],
                "--corpus-revision is blank",
            ),
            (
                &[
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                ],
                "--manifest is required",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                ],
                "--receipt is required",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                ],
                "no --tool for the suite marshal",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    "glue=/x",
                ],
                "unknown suite glue",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                    "--tool",
                    s,
                ],
                "--tool simplex is given twice",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    "simplex",
                ],
                "--tool takes <suite>=<path>",
            ),
            (
                &[
                    "--manifest",
                    bad,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                ],
                "missing scheduled_targets",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                    "--duration-secs",
                    "x",
                ],
                "--duration-secs takes a count",
            ),
            (
                &[
                    "--manifest",
                    m,
                    "--receipt",
                    r,
                    "--bundle-commit",
                    "c",
                    "--tool",
                    s,
                    "--tool",
                    mk,
                    "--determinism-checks",
                    "3",
                ],
                "--determinism-checks needs --determinism-every",
            ),
            (
                &["--validate-receipt", r, "--bundle-commit", "c"],
                "--validate-receipt takes only --require-pass",
            ),
        ];
        for (args, expected) in cases {
            let (code, _, err) = gate(args);
            assert_eq!(code, audit::EXIT_USAGE, "{args:?}: {err}");
            assert!(err.contains(expected), "{args:?}: {err}");
            assert!(err.contains("usage: campaign_gate"), "{args:?}: {err}");
            assert!(!receipt.exists(), "{args:?}");
        }
        let (code, _, err) = gate(&["--require-pass"]);
        assert_eq!(code, audit::EXIT_USAGE);
        assert!(
            err.contains("--require-pass needs --validate-receipt"),
            "{err}"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_receipt_check_names_each_problem() {
        let root = passing_campaign("validate");
        let (code, _, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        let path = receipt_file.to_str().unwrap();
        let (code, out, _) = gate(&["--validate-receipt", path, "--require-pass"]);
        assert_eq!(code, audit::EXIT_OK);
        assert!(out.starts_with("receipt valid: "), "{out}");
        let text = fs::read_to_string(&receipt_file).unwrap();
        let blank = text.replacen(
            "\"bundle_commit\":\"0123abcd\"",
            "\"bundle_commit\":\"\"",
            1,
        );
        let missing = text.replacen("\"corpus_revision\":", "\"corpus_revision_x\":", 1);
        for (contents, expected) in [
            (blank, "invalid receipt: bundle_commit is empty"),
            (missing, "invalid receipt: receipt: missing corpus_revision"),
            ("{".to_string(), "invalid receipt: JSON"),
        ] {
            let file = root.join("changed.json");
            fs::write(&file, contents).unwrap();
            let (code, _, err) = gate(&["--validate-receipt", file.to_str().unwrap()]);
            assert_eq!(code, audit::EXIT_GATE, "{expected}");
            assert!(err.contains(expected), "{expected}: {err}");
        }
        let absent = root.join("absent.json");
        let (code, _, err) = gate(&["--validate-receipt", absent.to_str().unwrap()]);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");

        fs::remove_file(root.join("fake_a").join("a")).unwrap();
        let (code, _, _, _) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_GATE);
        let (code, _, _) = gate(&["--validate-receipt", path]);
        assert_eq!(code, audit::EXIT_OK);
        let (code, _, err) = gate(&["--validate-receipt", path, "--require-pass"]);
        assert_eq!(code, audit::EXIT_GATE);
        assert!(err.contains("fake_a: gate_passed is false"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_receipt_writer_follows_no_link() {
        let root = passing_campaign("link");
        let sentinel = root.join("sentinel");
        fs::write(&sentinel, "keep").unwrap();
        std::os::unix::fs::symlink(&sentinel, root.join("receipt.json")).unwrap();
        let (code, _, err, _) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");
        assert!(err.contains("a link or a directory, not a file"), "{err}");
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "keep");
        fs::remove_file(root.join("receipt.json")).unwrap();
        fs::create_dir(root.join("receipt.json")).unwrap();
        let (code, _, err, _) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_snapshot_copies_the_hashed_files() {
        let root = scratch("snapshot");
        corpus(&root, "corpus", &[("b", &[2, 3]), ("a", &[1]), ("c", &[])]);
        let dir = root.join("corpus");
        fs::create_dir_all(dir.join("subdir")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a"), dir.join("link")).unwrap();
        let copy = root.join("copy");
        let hash = snapshot_corpus(&dir, None, &copy).unwrap();
        assert_eq!(hash, hash_corpus_dir(&dir, None).unwrap());
        assert_eq!(hash, hash_corpus_dir(&copy, None).unwrap());
        let mut names: Vec<String> = fs::read_dir(&copy)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(fs::read(copy.join("b")).unwrap(), [2, 3]);
        assert!(snapshot_corpus(&dir, None, &copy).is_err(), "into exists");
        let limited = root.join("limited");
        assert_eq!(
            snapshot_corpus(&dir, Some(2), &limited).unwrap(),
            hash_corpus_dir(&dir, Some(2)).unwrap()
        );
        assert_eq!(fs::read_dir(&limited).unwrap().count(), 2);
        fs::remove_dir_all(&root).unwrap();
    }

    /// A corpus file that changes while its target is audited changes neither
    /// the audit nor the corpus revision: both come from the snapshot.
    #[test]
    fn the_revision_names_the_audited_bytes() {
        let root = passing_campaign("revision");
        let hashes: Vec<(String, String)> = ["fake_a", "fake_b", "fake_joint"]
            .iter()
            .map(|target| {
                let hash = hash_corpus_dir(&root.join(target), None).unwrap();
                ((*target).to_string(), hash)
            })
            .collect();
        let expected = corpus_revision(
            hashes
                .iter()
                .map(|(target, hash)| (target.as_str(), hash.as_str())),
        );
        let planted = root.join("fake_b").join("planted");
        let mut changing = |tool: &Path, args: &[String]| {
            if args[1] == "fake_b" {
                fs::write(&planted, [0xff]).unwrap();
            }
            spawn(tool, args)
        };
        let (code, _, err) = gate_with(&root, &gate_args(&root, &[]), &mut changing);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        let receipt = read_receipt(&root.join("receipt.json"));
        assert_eq!(receipt.corpus_revision, expected);
        assert_eq!(receipt.targets[1].runs, 2);
        assert!(planted.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_receipt_path_that_names_an_input_is_refused() {
        let root = passing_campaign("inputs");
        let manifest = root.join("manifest.json");
        let before = fs::read(&manifest).unwrap();
        let tool = root.join("tool");
        fs::write(&tool, "tool").unwrap();
        let alias = root
            .join("fake_a")
            .join("..")
            .join("manifest.json")
            .to_string_lossy()
            .into_owned();
        let cases = [
            (manifest.to_string_lossy().into_owned(), "would replace"),
            (alias, "would replace"),
            (tool.to_string_lossy().into_owned(), "would replace"),
            (
                root.join("fake_a")
                    .join("receipt.json")
                    .to_string_lossy()
                    .into_owned(),
                "would be written into the corpus",
            ),
        ];
        for (receipt, expected) in cases {
            let mut args = gate_args(&root, &[]);
            args[3] = OsString::from(&receipt);
            args[7] = OsString::from(format!("simplex={}", tool.display()));
            let (code, _, err) = gate_with(&root, &args, &mut spawn);
            assert_eq!(code, audit::EXIT_USAGE, "{receipt}: {err}");
            assert!(err.contains(expected), "{receipt}: {err}");
        }
        assert_eq!(fs::read(&manifest).unwrap(), before);
        assert_eq!(fs::read_to_string(&tool).unwrap(), "tool");
        assert!(!root.join("fake_a").join("receipt.json").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_receipt_path_ends_in_a_file_beside_no_link() {
        use std::os::unix::fs::symlink;
        let root = passing_campaign("receipt-path");
        symlink(root.join("absent"), root.join("dangling")).unwrap();
        fs::create_dir(root.join("real")).unwrap();
        symlink(root.join("real"), root.join("linked")).unwrap();
        let cases = [
            (
                format!("{}/", root.join("dangling").display()),
                "not a file path",
            ),
            (
                format!("{}/.", root.join("dangling").display()),
                "not a file path",
            ),
            (
                format!("{}/", root.join("out.json").display()),
                "not a file path",
            ),
            (
                root.join("linked")
                    .join("receipt.json")
                    .to_string_lossy()
                    .into_owned(),
                "is a link or a file, not a directory",
            ),
        ];
        for (receipt, expected) in cases {
            let mut args = gate_args(&root, &[]);
            args[3] = OsString::from(&receipt);
            let (code, _, err) = gate_with(&root, &args, &mut spawn);
            assert_eq!(code, audit::EXIT_USAGE, "{receipt}: {err}");
            assert!(err.contains(expected), "{receipt}: {err}");
        }
        assert!(
            fs::symlink_metadata(root.join("dangling"))
                .unwrap()
                .is_symlink()
        );
        assert!(!root.join("out.json").exists());
        assert_eq!(fs::read_dir(root.join("real")).unwrap().count(), 0);

        let taken = root.join(format!(".receipt.json.{}.0.next", std::process::id()));
        fs::write(&taken, "keep").unwrap();
        let (code, _, err, receipt) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        assert_eq!(fs::read_to_string(&taken).unwrap(), "keep");
        assert!(read_receipt(&receipt).passed);
        let next = root.join(format!(".receipt.json.{}.1.next", std::process::id()));
        assert!(!next.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tool_streams_are_read_within_their_bounds() {
        let data: Vec<u8> = (0..=255u8).cycle().take(3 * READ_CHUNK + 7).collect();
        let mut head = Head::new(100);
        head.add(&data[..60]);
        head.add(&data[60..]);
        assert_eq!((head.kept.as_slice(), head.over), (&data[..100], true));
        let mut whole = Head::new(data.len());
        whole.add(&data);
        assert_eq!((whole.kept.as_slice(), whole.over), (&data[..], false));
        let mut tail = Tail::new(100);
        for part in data.chunks(7) {
            tail.add(part);
        }
        assert_eq!(tail.finish(), &data[data.len() - 100..]);
        let mut short = Tail::new(100);
        short.add(&data[..10]);
        assert_eq!(short.finish(), &data[..10]);

        // A stream is read to its end, and not at all once `stop` is set.
        let stop = AtomicBool::new(false);
        let mut kept = Vec::new();
        read_stream(&mut &data[..], &stop, |part| kept.extend_from_slice(part)).unwrap();
        assert_eq!(kept, data);
        stop.store(true, Ordering::Relaxed);
        let mut kept = Vec::new();
        read_stream(&mut &data[..], &stop, |part| kept.extend_from_slice(part)).unwrap();
        assert!(kept.is_empty());

        // A read that timed out or was interrupted is tried again; another
        // failure is returned.
        let stop = AtomicBool::new(false);
        let answers = [
            Err(io::ErrorKind::Interrupted),
            Err(io::ErrorKind::WouldBlock),
            Err(io::ErrorKind::TimedOut),
            Ok(&b"abc"[..]),
            Err(io::ErrorKind::ConnectionReset),
            Ok(&b"def"[..]),
        ];
        let mut next = answers.into_iter();
        let mut stream = Reads(|buf: &mut [u8]| match next.next().unwrap() {
            Ok(data) => {
                buf[..data.len()].copy_from_slice(data);
                Ok(data.len())
            }
            Err(kind) => Err(kind.into()),
        });
        let mut kept = Vec::new();
        let error = read_stream(&mut stream, &stop, |part| kept.extend_from_slice(part));
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(kept, b"abc");

        // A stream that never runs dry is left after the read during which
        // `stop` is set.
        let mut reads = 0;
        let mut endless = Reads(|buf: &mut [u8]| {
            reads += 1;
            stop.store(reads == 3, Ordering::Relaxed);
            buf.fill(7);
            Ok(buf.len())
        });
        let mut total = 0;
        read_stream(&mut endless, &stop, |part| total += part.len()).unwrap();
        assert_eq!(total, 3 * READ_CHUNK);

        // A silent socket whose reads time out is left once `stop` is set,
        // and read to its end once its writer is gone.
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            let (mut ours, mut theirs) = UnixStream::pair().unwrap();
            ours.set_read_timeout(Some(POLL_INTERVAL)).unwrap();
            let stop = AtomicBool::new(false);
            let mut kept = Vec::new();
            thread::scope(|scope| {
                scope.spawn(|| {
                    thread::sleep(5 * POLL_INTERVAL);
                    stop.store(true, Ordering::Relaxed);
                });
                read_stream(&mut ours, &stop, |part| kept.extend_from_slice(part)).unwrap();
            });
            assert!(kept.is_empty());
            theirs.write_all(b"late").unwrap();
            drop(theirs);
            stop.store(false, Ordering::Relaxed);
            read_stream(&mut ours, &stop, |part| kept.extend_from_slice(part)).unwrap();
            assert_eq!(kept, b"late");
        }
    }

    /// A scope that returns early, as when a reader does not start, or that
    /// unwinds sets the readers' flag before it joins them, so a reader of a
    /// silent open socket does not hold it.
    #[cfg(unix)]
    #[test]
    fn a_scope_that_ends_early_leaves_its_readers() {
        let (mut ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(POLL_INTERVAL)).unwrap();
        let stop = AtomicBool::new(false);
        let ended: io::Result<()> = thread::scope(|scope| {
            let _leave = SetOnDrop(&stop);
            scope.spawn(|| read_stream(&mut ours, &stop, |_| {}));
            Err(io::ErrorKind::OutOfMemory.into())
        });
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
        assert!(stop.load(Ordering::Relaxed));

        let stop = AtomicBool::new(false);
        let unwound = panic::catch_unwind(AssertUnwindSafe(|| {
            thread::scope(|scope| {
                let _leave = SetOnDrop(&stop);
                scope.spawn(|| read_stream(&mut ours, &stop, |_| {}));
                panic!("planted panic");
            })
        }));
        assert!(unwound.is_err());
        assert!(stop.load(Ordering::Relaxed));
    }

    /// A stream whose reads `self.0` answers.
    struct Reads<F>(F);

    impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for Reads<F> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (self.0)(buf)
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_tool_that_prints_too_much_is_stopped() {
        let sh = Path::new("/bin/sh");
        let args = |script: &str| vec!["-c".to_string(), script.to_string()];
        let output = spawn_tool(sh, &args("echo out; echo err >&2; exit 3")).unwrap();
        assert_eq!(
            output,
            AuditOutput {
                status: Some(3),
                stdout: b"out\n".to_vec(),
                stderr: b"err\n".to_vec(),
                stdout_overflow: false,
                streams_open: false,
            }
        );
        let output = spawn_tool(sh, &args("exec yes")).unwrap();
        assert!(output.stdout_overflow);
        assert_eq!(output.stdout.len() as u64, MAX_JSON_BYTES);
        assert_eq!(output.status, None);
        let output = spawn_tool(sh, &args("yes | head -c 1000000 >&2; echo done")).unwrap();
        assert_eq!(output.status, Some(0));
        assert_eq!(output.stdout, b"done\n");
        assert_eq!(output.stderr.len(), MAX_ECHO_BYTES);
    }

    /// A process the tool starts that keeps its streams open does not hold the
    /// gate past the drain time, and a target with such a tool fails. The
    /// gate is given a drain far below [`DRAIN_TIMEOUT`], and the first tool's
    /// process holds its streams for [`DRAIN_TIMEOUT`] and the second's for
    /// good, so a gate that waits for the streams to end, or for
    /// [`DRAIN_TIMEOUT`], returns after [`DRAIN_TIMEOUT`] or never.
    #[cfg(unix)]
    #[test]
    fn a_tool_whose_streams_stay_open_is_left() {
        let sh = Path::new("/bin/sh");
        let args = |script: &str| vec!["-c".to_string(), script.to_string()];
        let drain = Duration::from_millis(200);
        let held = format!("sleep {} & echo out; exit 0", DRAIN_TIMEOUT.as_secs());
        let start = Instant::now();
        let output = spawn_tool_with(sh, &args(&held), drain).unwrap();
        assert!(start.elapsed() < DRAIN_TIMEOUT, "{:?}", start.elapsed());
        assert_eq!(
            output,
            AuditOutput {
                status: Some(0),
                stdout: b"out\n".to_vec(),
                streams_open: true,
                ..AuditOutput::default()
            }
        );
        let entry = Entry {
            suite: "simplex".to_string(),
            target: "t".to_string(),
            corpus_dir: PathBuf::from("t"),
            joint: false,
            limit: None,
        };
        let outcome = target_receipt(&entry, &output);
        assert_eq!(outcome.code, audit::EXIT_USAGE);
        assert_eq!(
            outcome.failures,
            ["t: the audit's output stayed open 5s after it exited"]
        );
        let start = Instant::now();
        let output = spawn_tool_with(sh, &args("yes & wait"), drain).unwrap();
        assert!(start.elapsed() < DRAIN_TIMEOUT, "{:?}", start.elapsed());
        assert!(output.stdout_overflow && output.streams_open, "{output:?}");
    }

    /// After a drain that timed out, the gate holds no end of the tool's
    /// streams: a process that outlived the tool fails its next write, after
    /// each of several gate calls.
    #[cfg(unix)]
    #[test]
    fn a_left_stream_is_closed_on_return() {
        let root = scratch("left-stream");
        let sh = Path::new("/bin/sh");
        let drain = Duration::from_millis(100);
        for index in 0..3 {
            let (before, after) = (
                root.join(format!("before-{index}")),
                root.join(format!("after-{index}")),
            );
            let script = format!(
                "(sleep 1; touch '{}'; echo late && echo late >&2 && touch '{}') & exit 0",
                before.display(),
                after.display()
            );
            let output = spawn_tool_with(sh, &["-c".to_string(), script], drain).unwrap();
            assert!(output.streams_open, "{output:?}");
        }
        for index in 0..3 {
            let before = root.join(format!("before-{index}"));
            let start = Instant::now();
            while !before.exists() {
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "no {}",
                    before.display()
                );
                thread::sleep(Duration::from_millis(20));
            }
        }
        thread::sleep(Duration::from_millis(500));
        for index in 0..3 {
            assert!(!root.join(format!("after-{index}")).exists(), "{index}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn repeated_flags_empty_paths_and_bad_arguments_are_refused() {
        let root = passing_campaign("flags");
        let receipt = root.join("receipt.json");
        let repeated: &[(&[&str], &str)] = &[
            (&["--manifest", "x"], "--manifest is given twice"),
            (&["--receipt", "x"], "--receipt is given twice"),
            (&["--bundle-commit", "x"], "--bundle-commit is given twice"),
            (
                &["--corpus-root", "x", "--corpus-root", "y"],
                "--corpus-root is given twice",
            ),
            (
                &["--corpus-revision", "x", "--corpus-revision", "y"],
                "--corpus-revision is given twice",
            ),
            (
                &["--seed-range", "a", "--seed-range", "b"],
                "--seed-range is given twice",
            ),
            (
                &["--duration-secs", "1", "--duration-secs", "2"],
                "--duration-secs is given twice",
            ),
            (
                &["--determinism-every", "4", "--determinism-every", "0"],
                "--determinism-every is given twice",
            ),
            (
                &["--determinism-checks", "1", "--determinism-checks", "2"],
                "--determinism-checks is given twice",
            ),
            (&["--corpus-root", ""], "--corpus-root has an empty path"),
        ];
        for (extra, expected) in repeated {
            let (code, _, err) = gate_with(&root, &gate_args(&root, extra), &mut spawn);
            assert_eq!(code, audit::EXIT_USAGE, "{extra:?}: {err}");
            assert!(err.contains(expected), "{extra:?}: {err}");
            assert!(!receipt.exists(), "{extra:?}");
        }
        let alone: [(&[&str], &str); 5] = [
            (&["--manifest", ""], "--manifest has an empty path"),
            (&["--receipt", ""], "--receipt has an empty path"),
            (
                &["--validate-receipt", ""],
                "--validate-receipt has an empty path",
            ),
            (
                &["--validate-receipt", "a", "--validate-receipt", "b"],
                "--validate-receipt is given twice",
            ),
            (
                &["--require-pass", "--require-pass"],
                "--require-pass is given twice",
            ),
        ];
        for (args, expected) in alone {
            let (code, _, err) = gate(args);
            assert_eq!(code, audit::EXIT_USAGE, "{args:?}: {err}");
            assert!(err.contains(expected), "{args:?}: {err}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut args = gate_args(&root, &[]);
            args.push(OsString::from_vec(vec![b'-', 0xff]));
            let (code, _, err) = gate_with(&root, &args, &mut spawn);
            assert_eq!(code, audit::EXIT_USAGE, "{err}");
            assert!(err.contains("is not UTF-8"), "{err}");
            assert!(!receipt.exists());
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// A report whose `missing` lists contradict its own labels or cells is a
    /// usage failure, and a joint line names its profile.
    #[test]
    fn a_report_that_contradicts_itself_is_refused() {
        let entry = Entry {
            suite: "marshal".to_string(),
            target: "t".to_string(),
            corpus_dir: PathBuf::from("t"),
            joint: false,
            limit: None,
        };
        let joint = Entry {
            joint: true,
            ..entry.clone()
        };
        let output = |status, stdout: String| AuditOutput {
            status: Some(status),
            stdout: stdout.into_bytes(),
            ..AuditOutput::default()
        };
        let report_with = |labels: &str, keys: &str, required: &str, missing: &str| {
            format!(
                "{{\"target\":\"t\",\"runs\":2,\"labels\":[{labels}],{keys},\"required\":[{required}],\"missing\":[{missing}]}}\n"
            )
        };
        let floorless = "\"oracle_liveness_checked\":0,\"oracle_liveness_safety_only\":0,\"min_liveness_checked_pct\":null,\"liveness_floor_passed\":null";
        let report = |labels: &str, required: &str, missing: &str| {
            report_with(labels, floorless, required, missing)
        };
        let safety = "{\"label\":\"oracle_safety_measured\",\"runs_reached\":2}";
        let unreached = "{\"label\":\"oracle_liveness_checked\",\"runs_reached\":0}";
        let checked = "\"oracle_liveness_checked\"";
        let cases = [
            (
                report(safety, checked, ""),
                "required labels no run reached are [oracle_liveness_checked]",
            ),
            (
                report(&format!("{safety},{unreached}"), checked, ""),
                "no run reached are [oracle_liveness_checked]",
            ),
            (
                report(safety, "", checked),
                "missing is [oracle_liveness_checked], but",
            ),
        ];
        for (stdout, expected) in cases {
            for status in [0, 1] {
                let outcome = target_receipt(&entry, &output(status, stdout.clone()));
                assert_eq!(outcome.code, audit::EXIT_USAGE, "{stdout}");
                assert!(
                    outcome.failures[0].contains(expected),
                    "{:?}",
                    outcome.failures
                );
                assert!(!outcome.receipt.gate_passed);
            }
        }
        // Two runs, neither of them checked: the oracle counts and the floor
        // verdict must be those of the labels, and a floor comes exactly with
        // a required checked label (which then is missing).
        let counts = |checked: u64, floor: &str, passed: &str| {
            format!(
                "\"oracle_liveness_checked\":{checked},\"oracle_liveness_safety_only\":0,\"min_liveness_checked_pct\":{floor},\"liveness_floor_passed\":{passed}"
            )
        };
        let outcome = target_receipt(
            &entry,
            &output(
                1,
                report_with(safety, &counts(0, "1", "false"), checked, checked),
            ),
        );
        assert_eq!(outcome.code, audit::EXIT_GATE, "{:?}", outcome.failures);
        let cases = [
            (
                counts(1, "null", "null"),
                "",
                "oracle_liveness_checked is 1, but oracle_liveness_checked has 0 runs",
            ),
            (
                counts(0, "null", "null").replace(
                    "\"oracle_liveness_safety_only\":0",
                    "\"oracle_liveness_safety_only\":2",
                ),
                "",
                "oracle_liveness_safety_only is 2, but oracle_liveness_safety_only has 0 runs",
            ),
            (
                counts(0, "null", "null"),
                checked,
                "required lists oracle_liveness_checked and min_liveness_checked_pct is null",
            ),
            (
                counts(0, "50", "false"),
                "",
                "a floor of 50% and required does not list oracle_liveness_checked",
            ),
            (
                counts(0, "50", "null"),
                checked,
                "a floor of 50% and no liveness_floor_passed",
            ),
            (
                counts(0, "null", "false"),
                "",
                "liveness_floor_passed is a verdict without a floor",
            ),
            (
                counts(0, "50", "true"),
                checked,
                "liveness_floor_passed is true, but 0 of 2 runs (0.00%) reached oracle_liveness_checked, floor 50%",
            ),
            (
                counts(0, "0", "true"),
                checked,
                "min_liveness_checked_pct is 0, outside 1 to 100",
            ),
            (
                counts(0, "101", "false"),
                checked,
                "min_liveness_checked_pct is 101, outside 1 to 100",
            ),
            (
                counts(0, "\"50\"", "false"),
                checked,
                "min_liveness_checked_pct is not a count",
            ),
            (
                counts(0, "50", "0"),
                checked,
                "liveness_floor_passed is not a boolean",
            ),
            (
                floorless.replacen(",\"liveness_floor_passed\":null", "", 1),
                "",
                "report: missing liveness_floor_passed",
            ),
            (
                floorless.replacen("\"oracle_liveness_checked\":0,", "", 1),
                "",
                "report: missing oracle_liveness_checked",
            ),
        ];
        for (keys, required, expected) in cases {
            let stdout = report_with(safety, &keys, required, required);
            for status in [0, 1] {
                let outcome = target_receipt(&entry, &output(status, stdout.clone()));
                assert_eq!(outcome.code, audit::EXIT_USAGE, "{stdout}");
                assert!(
                    outcome.failures[0].contains(expected),
                    "{expected}: {:?}",
                    outcome.failures
                );
                assert!(!outcome.receipt.gate_passed);
            }
        }
        let outcome = target_receipt(
            &entry,
            &output(
                1,
                report_with(safety, &counts(0, "50", "false"), checked, checked),
            ),
        );
        assert_eq!(outcome.code, audit::EXIT_GATE, "{:?}", outcome.failures);
        assert_eq!(outcome.receipt.min_liveness_checked_pct, Some(50));

        let cells = "{\"values\":[\"a\",\"x\"],\"excluded\":null,\"safety_only\":false,\"runs\":2,\"executed\":2,\"witnessed\":0,\"shown\":{}},\
                     {\"values\":[\"b\",\"x\"],\"excluded\":\"never\",\"runs\":0,\"executed\":0,\"witnessed\":0},\
                     {\"values\":[\"c\",\"x\"],\"excluded\":null,\"runs\":0,\"executed\":0,\"witnessed\":0},\
                     {\"values\":[\"d\",\"x\"],\"excluded\":null,\"runs\":1,\"executed\":0,\"witnessed\":0},\
                     {\"values\":[\"e\",\"x\"],\"excluded\":null,\"runs\":1,\"executed\":1,\"witnessed\":1}";
        let gaps = "{\"values\":[\"a\",\"x\"],\"gap\":\"unwitnessed\"},\
                    {\"values\":[\"c\",\"x\"],\"gap\":\"not_reached\"},\
                    {\"values\":[\"d\",\"x\"],\"gap\":\"decoded_only\"}";
        let with_joint = |profile: &str, missing: &str| {
            format!(
                "{}{{\"joint\":{profile},\"cells\":[{cells}],\"missing\":[{missing}]}}\n",
                report(safety, "", "")
            )
        };
        let outcome = target_receipt(&joint, &output(1, with_joint("\"p\"", gaps)));
        assert_eq!(outcome.code, audit::EXIT_GATE, "{:?}", outcome.failures);
        assert_eq!(
            outcome.receipt.missing_joint_cells,
            [
                "a x x (unwitnessed)",
                "c x x (not reached)",
                "d x x (decoded only)"
            ]
        );
        let wrong_gap = gaps.replace("unwitnessed", "not_reached");
        let cases = [
            (
                with_joint("\"p\"", ""),
                "missing list (0 cells) is not the list",
            ),
            (
                with_joint("\"p\"", &wrong_gap),
                "missing list (3 cells) is not the list",
            ),
            (with_joint("null", gaps), "joint is not a string"),
            (with_joint("\" \"", gaps), "a blank profile"),
            (
                format!(
                    "{}{{\"joint\":\"p\",\"cells\":[],\"missing\":[]}}\n",
                    report(safety, "", "")
                ),
                "the joint report has no cells",
            ),
        ];
        // Cells whose counts no run can give: the report has two runs.
        let bad_cells = [
            (
                "\"runs\":0,\"executed\":0,\"witnessed\":1",
                "0 runs, 0 executed and 1 witnessed",
            ),
            (
                "\"runs\":5,\"executed\":5,\"witnessed\":5",
                "5 runs, 5 executed and 5 witnessed, of 2",
            ),
            (
                "\"runs\":1,\"executed\":2,\"witnessed\":0",
                "1 runs, 2 executed and 0 witnessed",
            ),
            (
                "\"runs\":2,\"executed\":0,\"witnessed\":1",
                "2 runs, 0 executed and 1 witnessed",
            ),
            (
                "\"runs\":2,\"executed\":1,\"witnessed\":2",
                "2 runs, 1 executed and 2 witnessed",
            ),
        ];
        for (counts, expected) in bad_cells {
            let stdout = format!(
                "{}{{\"joint\":\"p\",\"cells\":[{{\"values\":[\"a\",\"x\"],\"excluded\":null,{counts}}}],\"missing\":[]}}\n",
                report(safety, "", "")
            );
            for status in [0, 1] {
                let outcome = target_receipt(&joint, &output(status, stdout.clone()));
                assert_eq!(outcome.code, audit::EXIT_USAGE, "{stdout}");
                assert!(
                    outcome.failures[0].contains(expected),
                    "{:?}",
                    outcome.failures
                );
            }
        }
        for (stdout, expected) in cases {
            let outcome = target_receipt(&joint, &output(1, stdout.clone()));
            assert_eq!(outcome.code, audit::EXIT_USAGE, "{stdout}");
            assert!(
                outcome.failures[0].contains(expected),
                "{:?}",
                outcome.failures
            );
        }
    }

    /// The serialized size of `entry` in a receipt.
    fn entry_bytes(entry: &TargetReceipt) -> usize {
        let mut json = String::new();
        entry.write_json(&mut json);
        json.len()
    }

    #[test]
    fn the_receipt_stays_within_its_limits() {
        let long = "x".repeat(MAX_NAME_BYTES + 1);
        let names: Vec<String> = (0..=MAX_TARGETS).map(|index| format!("t{index}")).collect();
        let manifest = |names: &[String]| {
            let names: Vec<String> = names.iter().map(|name| json_string(name)).collect();
            format!(
                "{{\"schema_version\":1,\"scheduled_targets\":[{}],\"targets\":[]}}",
                names.join(",")
            )
        };
        let problem = Manifest::parse(&manifest(&names)).unwrap_err();
        assert!(
            problem.contains("257 names, above the limit 256"),
            "{problem}"
        );
        assert!(Manifest::parse(&manifest(&names[..MAX_TARGETS])).is_ok());
        let problem = Manifest::parse(&manifest(std::slice::from_ref(&long))).unwrap_err();
        assert!(problem.contains("is above 256 bytes"), "{problem}");
        for flag in ["--bundle-commit", "--corpus-revision", "--seed-range"] {
            let root = passing_campaign("long-flag");
            let mut args = gate_args(&root, &[]);
            if flag == "--bundle-commit" {
                args[5] = OsString::from(&long);
            } else {
                args.extend(os_args(&[flag, &long]));
            }
            let (code, _, err) = gate_with(&root, &args, &mut spawn);
            assert_eq!(code, audit::EXIT_USAGE, "{flag}: {err}");
            assert!(err.contains(&format!("{flag} is above 256 bytes")), "{err}");
            assert!(!root.join("receipt.json").exists());
            fs::remove_dir_all(&root).unwrap();
        }

        let long_failure = "y".repeat(3 * MAX_FAILURE_CHARS);
        let failure = cut(long_failure.clone());
        assert_eq!(failure.chars().count(), MAX_FAILURE_CHARS);
        assert!(failure.ends_with("..."));
        assert_eq!(cut("short".to_string()), "short");

        let entry = Entry {
            suite: "simplex".to_string(),
            target: "t".to_string(),
            corpus_dir: PathBuf::from("t"),
            joint: false,
            limit: None,
        };
        let labels: Vec<String> = (0..2000)
            .map(|index| {
                format!(
                    "{{\"label\":\"label_{index:04}_{}\",\"runs_reached\":1}}",
                    "z".repeat(32)
                )
            })
            .collect();
        let stdout = format!(
            "{{\"target\":\"t\",\"runs\":1,\"labels\":[{}],\"oracle_liveness_checked\":0,\"oracle_liveness_safety_only\":0,\"min_liveness_checked_pct\":null,\"liveness_floor_passed\":null,\"required\":[],\"missing\":[]}}\n",
            labels.join(",")
        );
        let outcome = target_receipt(
            &entry,
            &AuditOutput {
                status: Some(0),
                stdout: stdout.into_bytes(),
                ..AuditOutput::default()
            },
        );
        assert_eq!(outcome.code, audit::EXIT_USAGE);
        assert!(
            outcome.failures[0].contains("above 65536"),
            "{:?}",
            outcome.failures
        );
        assert_eq!(outcome.receipt, TargetReceipt::empty(&entry));

        // The largest receipt the gate can write: every string at its longest
        // and in its longest JSON form.
        let worst = "\u{1}";
        let name = |index: usize| format!("{}{index:06}", worst.repeat(MAX_NAME_BYTES - 6));
        let mut largest = TargetReceipt::unconfigured(&name(0));
        largest.suite = Some("simplex".to_string());
        largest.limit = Some(u64::MAX);
        largest.runs = u64::MAX;
        largest.oracle_liveness_checked = u64::MAX;
        largest.oracle_liveness_safety_only = u64::MAX;
        largest.min_liveness_checked_pct = Some(100);
        for index in 0.. {
            let mut next = largest.clone();
            next.executed_labels
                .insert(format!("{}{index:06}", worst.repeat(250)), u64::MAX);
            if entry_bytes(&next) > MAX_ENTRY_BYTES {
                break;
            }
            largest = next;
        }
        let failure = cut(worst.repeat(3 * MAX_FAILURE_CHARS));
        let receipt = CampaignReceipt {
            schema_version: SCHEMA_VERSION,
            bundle_commit: worst.repeat(MAX_NAME_BYTES),
            corpus_revision: worst.repeat(MAX_NAME_BYTES),
            seed_range: worst.repeat(MAX_NAME_BYTES),
            duration_secs: u64::MAX,
            determinism_every: Some(u64::MAX),
            determinism_checks: u64::MAX,
            scheduled_targets: (0..MAX_TARGETS).map(name).collect(),
            unaudited_targets: (MAX_TARGETS..2 * MAX_TARGETS).map(name).collect(),
            passed: false,
            failures: vec![failure; MAX_TARGETS * MAX_TARGET_FAILURES],
            targets: (0..MAX_TARGETS)
                .map(|index| TargetReceipt {
                    target: name(index),
                    ..largest.clone()
                })
                .collect(),
        };
        let size = receipt.to_json().len() + 1;
        assert!(size as u64 <= MAX_RECEIPT_BYTES, "{size}");
        assert!(size as u64 > MAX_JSON_BYTES, "{size}");
    }

    /// A valid receipt above the manifest limit validates.
    #[test]
    fn a_large_receipt_validates() {
        let root = scratch("large-receipt");
        let template = passing_receipt();
        let mut receipt = CampaignReceipt {
            scheduled_targets: Vec::new(),
            targets: Vec::new(),
            ..template.clone()
        };
        for index in 0..100 {
            let mut target = TargetReceipt {
                target: format!("t{index}"),
                ..template.targets[0].clone()
            };
            for label in 0..1000 {
                target
                    .executed_labels
                    .insert(format!("label_{label:04}_{}", "w".repeat(40)), 1);
            }
            receipt.scheduled_targets.push(target.target.clone());
            receipt.targets.push(target);
        }
        assert_eq!(validate_receipt(&receipt, true), Ok(()));
        let file = root.join("receipt.json");
        fs::write(&file, receipt.to_json()).unwrap();
        assert!(fs::metadata(&file).unwrap().len() > MAX_JSON_BYTES);
        let (code, out, err) = gate(&["--validate-receipt", file.to_str().unwrap()]);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        assert!(out.contains("receipt valid"), "{out}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A corpus or a tool whose path cannot be resolved fails only its own
    /// target: the gate audits the others and writes the receipt.
    #[test]
    fn an_unresolvable_input_fails_only_its_target() {
        let root = passing_campaign("unresolvable");
        let manifest = fs::read_to_string(root.join("manifest.json")).unwrap();
        let manifest = manifest.replace(
            "\"corpus_dir\":\"fake_b\"",
            "\"corpus_dir\":\"manifest.json/sub\"",
        );
        fs::write(root.join("manifest.json"), manifest).unwrap();
        let mut args = gate_args(&root, &[]);
        args[9] = OsString::from(format!(
            "marshal={}",
            root.join("manifest.json").join("tool").display()
        ));
        let (code, _, err) = gate_with(&root, &args, &mut spawn);
        assert_eq!(code, audit::EXIT_USAGE, "{err}");
        assert!(
            err.contains(&format!(
                "fake_b: the corpus {} cannot be copied",
                root.join("manifest.json/sub").display()
            )),
            "{err}"
        );
        assert!(err.contains("fake_joint: the marshal tool"), "{err}");
        let receipt = read_receipt(&root.join("receipt.json"));
        assert!(receipt.targets[0].gate_passed);
        assert!(!receipt.targets[1].gate_passed && !receipt.targets[2].gate_passed);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn one_file_follows_the_file_system() {
        let root = scratch("one-file");
        fs::create_dir(root.join("a")).unwrap();
        fs::create_dir(root.join("b")).unwrap();
        let (a, b) = (root.join("a"), root.join("b"));
        let name = OsStr::new("receipt.json");
        assert!(one_file((&a, name), (&a, name)).unwrap());
        assert!(one_file((&a, name), (&a.join("..").join("a"), name)).unwrap());
        assert!(!one_file((&a, name), (&b, name)).unwrap());
        assert!(!one_file((&a, name), (&a, OsStr::new("other.json"))).unwrap());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&a, root.join("link")).unwrap();
            assert!(one_file((&a, name), (&root.join("link"), name)).unwrap());
        }
        let twin = b.join(new_file_name(name, 0));
        fs::write(&twin, "keep").unwrap();
        assert!(!one_file((&a, name), (&b, name)).unwrap());
        assert_eq!(fs::read_to_string(&twin).unwrap(), "keep");
        assert_eq!(fs::read_dir(&a).unwrap().count(), 0);
        assert!(one_file((&root.join("absent"), name), (&b, name)).is_err());
        assert!(!one_file((&a, name), (&root.join("absent"), name)).unwrap());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn every_file_of_a_tool_name_on_the_path_counts() {
        let root = scratch("tool-files");
        for dir in ["first", "second", "third", "empty"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("first/tool"), "not run").unwrap();
        fs::write(root.join("second/tool"), "run").unwrap();
        fs::create_dir_all(root.join("third/tool")).unwrap();
        let search_path = std::env::join_paths(
            ["empty", "first", "third", "second", "first"].map(|dir| root.join(dir)),
        )
        .unwrap();
        let canonical = |file: &str| fs::canonicalize(root.join(file)).unwrap();
        assert_eq!(
            tool_files(Path::new("tool"), Some(&search_path)),
            Ok(vec![canonical("first/tool"), canonical("second/tool")])
        );
        assert_eq!(
            tool_files(Path::new("absent"), Some(&search_path)),
            Ok(Vec::new())
        );
        assert_eq!(
            tool_files(Path::new("tool"), None),
            Err("the tool tool names no directory, and PATH is not set".to_string())
        );
        // A tool named with a directory is that file, whatever the path.
        assert_eq!(
            tool_files(&root.join("second/tool"), None),
            Ok(vec![canonical("second/tool")])
        );
        assert_eq!(tool_files(&root.join("absent"), None), Ok(Vec::new()));

        // The receipt may not be any of the candidates: the system skips a
        // file it cannot run, so the later one may be the one it runs.
        corpus(&root, "fake_a", &[("a", &[1])]);
        fs::write(
            root.join("manifest.json"),
            "{\"schema_version\":1,\"scheduled_targets\":[\"fake_a\"],\"targets\":[\
             {\"suite\":\"simplex\",\"target\":\"fake_a\",\"corpus_dir\":\"fake_a\"}]}",
        )
        .unwrap();
        for receipt in ["first/tool", "second/tool"] {
            let receipt = root.join(receipt);
            let args = os_args(&[
                "--manifest",
                root.join("manifest.json").to_str().unwrap(),
                "--receipt",
                receipt.to_str().unwrap(),
                "--bundle-commit",
                "0123abcd",
                "--tool",
                "simplex=tool",
            ]);
            let before = fs::read(&receipt).unwrap();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_in(
                &args,
                &root,
                Some(&search_path),
                &mut spawn,
                &mut out,
                &mut err,
            );
            let err = String::from_utf8(err).unwrap();
            assert_eq!(code, audit::EXIT_USAGE, "{err}");
            assert!(
                err.contains(&format!(
                    "the receipt would replace tool ({})",
                    fs::canonicalize(&receipt).unwrap().display()
                )),
                "{err}"
            );
            assert_eq!(fs::read(&receipt).unwrap(), before);
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = os_args(&[
            "--manifest",
            root.join("manifest.json").to_str().unwrap(),
            "--receipt",
            root.join("receipt.json").to_str().unwrap(),
            "--bundle-commit",
            "0123abcd",
            "--tool",
            "simplex=tool",
        ]);
        let code = run_in(&args, &root, None, &mut spawn, &mut out, &mut err);
        assert_eq!(code, audit::EXIT_USAGE);
        assert!(String::from_utf8(err).unwrap().contains("PATH is not set"));
        assert!(!root.join("receipt.json").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_failed_snapshot_leaves_nothing() {
        let root = scratch("failed-snapshot");
        let into = root.join("into");
        assert!(snapshot_corpus(&root.join("absent"), None, &into).is_err());
        assert!(!into.exists());
        let big = vec![0u8; usize::try_from(audit::MAX_FILE_BYTES).unwrap() + 1];
        corpus(&root, "corpus", &[("a", &[1]), ("b", &big)]);
        assert!(snapshot_corpus(&root.join("corpus"), None, &into).is_err());
        assert!(!into.exists());
        assert!(snapshot_corpus(&root.join("corpus"), Some(1), &into).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }

    /// The checked-in manifest parses and configures every target it
    /// schedules, each in its own corpus directory.
    #[test]
    fn the_campaign_manifest_configures_what_it_schedules() {
        let manifest = Manifest::parse(CAMPAIGN_MANIFEST).unwrap();
        for name in &manifest.scheduled_targets {
            let entry = manifest.entry(name).expect(name);
            assert_eq!(entry.corpus_dir, Path::new(name));
            assert_eq!(entry.limit, None, "{name}");
        }
        assert_eq!(manifest.scheduled_targets.len(), manifest.targets.len());
        // Every fuzz target of every suite is scheduled or unaudited, and
        // every name of either list is a fuzz target.
        let suites = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut fuzz_targets = BTreeSet::new();
        for suite in SUITES {
            assert!(
                manifest.targets.iter().any(|entry| entry.suite == *suite),
                "{suite}"
            );
            for file in fs::read_dir(suites.join(suite).join("fuzz_targets")).unwrap() {
                let path = file.unwrap().path();
                if path.extension().is_some_and(|extension| extension == "rs") {
                    let name = path.file_stem().unwrap().to_string_lossy().into_owned();
                    assert!(fuzz_targets.insert(name), "{}", path.display());
                }
            }
        }
        let listed: BTreeSet<String> = manifest
            .scheduled_targets
            .iter()
            .chain(&manifest.unaudited_targets)
            .cloned()
            .collect();
        assert_eq!(
            listed.len(),
            manifest.scheduled_targets.len() + manifest.unaudited_targets.len()
        );
        assert_eq!(listed, fuzz_targets);
    }

    #[test]
    fn suite_problems_names_every_difference() {
        let manifest = Manifest::parse(
            "{\"schema_version\":1,\"scheduled_targets\":[\"a\",\"b\",\"c\",\"d\",\"e\",\"x\"],\"targets\":[\
             {\"suite\":\"simplex\",\"target\":\"a\",\"corpus_dir\":\"a\",\"joint\":true},\
             {\"suite\":\"simplex\",\"target\":\"b\",\"corpus_dir\":\"elsewhere\",\"limit\":4},\
             {\"suite\":\"marshal\",\"target\":\"c\",\"corpus_dir\":\"c\"},\
             {\"suite\":\"simplex\",\"target\":\"d\",\"corpus_dir\":\"d\"},\
             {\"suite\":\"simplex\",\"target\":\"x\",\"corpus_dir\":\"x\"}],\
             \"unaudited_targets\":[\"u\"]}",
        )
        .unwrap();
        assert_eq!(
            manifest.suite_problems("simplex", &["a", "d", "u"], &["a", "d"], &["a"]),
            [
                "b is configured in simplex, whose tool does not know it",
                "x is configured in simplex, whose tool does not know it",
            ]
        );
        assert_eq!(
            manifest.suite_problems(
                "simplex",
                &["a", "b", "c", "d", "e", "v"],
                &["a", "b", "c", "d", "e", "f"],
                &["d"]
            ),
            [
                "a has joint true, but its tool has no joint profile for it",
                "b has the corpus directory elsewhere, not b",
                "b has a limit",
                "c is in the suite marshal, not simplex",
                "d has joint false, but its tool has a joint profile for it",
                "e is not configured",
                "f is not a fuzz target of simplex",
                "f is not scheduled",
                "f is not configured",
                "x is configured in simplex, whose tool does not know it",
                "v has no reach audit and is not in unaudited_targets",
            ]
        );
    }

    #[test]
    fn unaudited_targets_are_named_and_never_gated() {
        let manifest = |unaudited: &str| {
            format!(
                "{{\"schema_version\":1,\"scheduled_targets\":[\"a\"],\"targets\":[],\"unaudited_targets\":{unaudited}}}"
            )
        };
        let parsed = Manifest::parse(&manifest("[\"u\",\"v\"]")).unwrap();
        assert_eq!(parsed.unaudited_targets, ["u", "v"]);
        let absent =
            Manifest::parse("{\"schema_version\":1,\"scheduled_targets\":[\"a\"],\"targets\":[]}")
                .unwrap();
        assert!(absent.unaudited_targets.is_empty());
        let many: Vec<String> = (0..=MAX_TARGETS)
            .map(|index| json_string(&format!("u{index}")))
            .collect();
        let long = json_string(&"u".repeat(MAX_NAME_BYTES + 1));
        let cases = [
            (manifest("[\"u\",\"u\"]"), "unaudited_targets names u twice"),
            (manifest("[\" \"]"), "unaudited_targets has a blank name"),
            (manifest("[\"a\"]"), "a is both scheduled and unaudited"),
            (manifest("[1]"), "unaudited_targets"),
            (manifest(&format!("[{}]", many.join(","))), "257 names, above the limit 256"),
            (manifest(&format!("[{long}]")), "is above 256 bytes"),
            (
                "{\"schema_version\":1,\"scheduled_targets\":[\"a\"],\"targets\":[{\"suite\":\"simplex\",\"target\":\"u\",\"corpus_dir\":\"u\"}],\"unaudited_targets\":[\"u\"]}".to_string(),
                "u is configured but not scheduled",
            ),
        ];
        for (text, expected) in cases {
            let problem = Manifest::parse(&text).unwrap_err();
            assert!(problem.contains(expected), "{expected}: {problem}");
        }

        // The gate runs the scheduled targets only, names the unaudited ones
        // in the receipt and passes.
        let root = passing_campaign("unaudited");
        let text = fs::read_to_string(root.join("manifest.json")).unwrap();
        let text = text.replacen('{', "{\"unaudited_targets\":[\"fake_u\",\"fake_v\"],", 1);
        fs::write(root.join("manifest.json"), text).unwrap();
        let (code, out, err, receipt_file) = gate_on(&root, &[]);
        assert_eq!(code, audit::EXIT_OK, "{err}");
        assert!(out.contains("unaudited targets, not gated: 2\n"), "{out}");
        let receipt = read_receipt(&receipt_file);
        assert_eq!(receipt.unaudited_targets, ["fake_u", "fake_v"]);
        assert_eq!(receipt.targets.len(), 3);
        assert_eq!(validate_receipt(&receipt, true), Ok(()));
        fs::remove_dir_all(&root).unwrap();

        let mut receipt = passing_receipt();
        receipt.unaudited_targets = vec!["t".into(), "v".into(), "v".into(), " ".into()];
        let problems = validate_receipt(&receipt, false).unwrap_err();
        for expected in [
            "t is both scheduled and unaudited",
            "unaudited_targets names v twice",
            "unaudited_targets has a blank name",
        ] {
            assert!(problems.contains(&expected.to_string()), "{problems:?}");
        }
    }
}
