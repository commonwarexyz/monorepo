//! A repeatable seed generator for the fuzz targets of a package.
//!
//! Each package registers one [`SeedTarget`] per fuzz target: a deterministic
//! constructor of `count` seeds, a decoder that reads one seed through the
//! target's real decoder and summarizes it ([`SeedSummary`]), and the library
//! entry that runs one seed. The constructors build typed values and encode
//! them with the target's own encoders, so a change of the input format
//! changes the seeds the next run writes. The command line ([`main`], [`run`])
//! writes the seeds of every selected target under `<out>/<target>/seed-NN`
//! and a manifest, and verifies them:
//!
//! - `none`: every seed lies in the target's size bounds (and holds a whole
//!   framed prefix and [`MIN_TAPE_LEN`] tape bytes for a framed target), and
//!   no two seeds are equal;
//! - `decode` (the default): also every seed decodes, no two seeds decode to
//!   the same parameters or carry the same raw bytes, and a batch of at least
//!   [`BATCH_COUNTS`]`.start()` seeds reaches every required axis;
//! - `execute`: also every seed runs through the target's library entry without
//!   a panic and within `--max-seed-secs`.
//!
//! ```text
//! <example> [--list-targets] [--out <dir>] [--target <name>[,<name>]]... [--count <N>]
//!     [--strict-count] [--verify none|decode|execute] [--max-seed-secs <S>] [--json]
//!     [--append-manifest]
//! ```
//!
//! A run writes nothing when a check fails, and follows no link in the output
//! tree: it checks the output directory, every target directory and the
//! manifest before it writes anything, and a link at any of them is an error.
//! `--count` takes 1 to [`MAX_COUNT`]; an empty `--out` or target name, or an
//! argument that is not UTF-8, is a usage error.
//!
//! The exit codes are those of [`crate::reach::audit`]: [`EXIT_OK`],
//! [`EXIT_VERIFY`] for a failed check, [`EXIT_USAGE`] for a bad command line or
//! a file system error.

use crate::{byzantine, framing::MIN_TAPE_LEN, reach};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{self, Write},
    ops::RangeInclusive,
    panic,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

/// The seeds per target when `--count` is not given.
pub const DEFAULT_COUNT: usize = 24;

/// The batch sizes of a seed upload: `--strict-count` refuses others, and a
/// batch smaller than the first is not checked for its axes.
pub const BATCH_COUNTS: RangeInclusive<usize> = 20..=30;

/// The most seeds `--count` takes: a bound on the memory and the time of one
/// run that leaves room for batches above [`BATCH_COUNTS`].
pub const MAX_COUNT: usize = 64;

/// The fewest bytes of a seed.
pub const MIN_SEED_BYTES: usize = 64;

/// The most bytes of a seed.
pub const MAX_SEED_BYTES: usize = 256;

/// The most bytes of a seed a constructor builds from typed values.
pub const CONSTRUCTED_MAX_BYTES: usize = 192;

/// The wall-clock limit of one seed in execute mode when
/// `--max-seed-secs` is not given.
pub const DEFAULT_MAX_SEED_SECS: u64 = 30;

/// The most candidates [`select`] draws for one batch.
pub const MAX_CANDIDATES: usize = 8_192;

/// The exit code of a run whose every check passed.
pub const EXIT_OK: i32 = reach::audit::EXIT_OK;

/// The exit code of a run with a failed check.
pub const EXIT_VERIFY: i32 = reach::audit::EXIT_GATE;

/// The exit code of a bad command line or a file system error.
pub const EXIT_USAGE: i32 = reach::audit::EXIT_USAGE;

/// The command line.
pub const USAGE: &str = "usage: seed_gen [--out <dir>] [--target <name>[,<name>]]... [--count <N>] [--strict-count]\n                [--verify none|decode|execute] [--max-seed-secs <S>] [--json] [--append-manifest]\n       seed_gen --list-targets\n";

/// The file that lists the targets of a run under `--out`.
pub const MANIFEST: &str = "manifest.txt";

/// The key of every seed's runtime tape.
const TAPE_DOMAIN: &[u8] = b"commonware-seed-gen-v1";

/// The key of every candidate [`select`] draws.
const CANDIDATE_DOMAIN: &[u8] = b"commonware-seed-gen-candidate-v1";

/// Axes of decoded values that no reach label names, shared by the
/// registries.
pub mod axes {
    /// The decoded input must make progress under the shared liveness table
    /// ([`crate::mode_liveness`]).
    pub const LIVENESS_BOUND: &str = "seed_liveness_bound";
    /// The decoded input checks safety only under the shared liveness table.
    pub const SAFETY_ONLY: &str = "seed_safety_only";

    /// The liveness axis of a decoded input that must make progress when
    /// `bound` holds.
    pub const fn liveness(bound: bool) -> &'static str {
        if bound { LIVENESS_BOUND } else { SAFETY_ONLY }
    }

    /// The `N` axes of `first` and then those of `second`.
    ///
    /// # Panics
    ///
    /// Panics if `N` is not `A + B`.
    pub const fn joined<const A: usize, const B: usize, const N: usize>(
        first: [&'static str; A],
        second: [&'static str; B],
    ) -> [&'static str; N] {
        assert!(A + B == N, "the joined length is the sum of the lengths");
        let mut out = [""; N];
        let mut index = 0;
        while index < A {
            out[index] = first[index];
            index += 1;
        }
        while index < N {
            out[index] = second[index - A];
            index += 1;
        }
        out
    }
}

/// What one seed decodes to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedSummary {
    /// Every decoded parameter but the runtime tape, as text. No two seeds of
    /// a batch may have the same.
    pub params: String,
    /// The decoded runtime tape or entropy, or the literal bytes of a target
    /// whose whole input is a byte stream. No two seeds of a batch may have
    /// the same.
    pub raw_bytes: Vec<u8>,
    /// The modes, fault plans and decoded values the seed selects.
    pub axes: BTreeSet<String>,
}

impl SeedSummary {
    /// The summary of `params`, `raw_bytes` and `axes`.
    pub fn new<'a>(
        params: String,
        raw_bytes: Vec<u8>,
        axes: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        Self {
            params,
            raw_bytes,
            axes: axes.into_iter().map(str::to_string).collect(),
        }
    }

    /// Adds `axes`.
    pub fn with<'a>(mut self, axes: impl IntoIterator<Item = &'a str>) -> Self {
        self.axes.extend(axes.into_iter().map(str::to_string));
        self
    }

    /// Adds one axis named by `axis`.
    pub fn with_axis(mut self, axis: impl Into<String>) -> Self {
        self.axes.insert(axis.into());
        self
    }
}

/// A fuzz target the generator knows.
#[derive(Clone, Copy)]
pub struct SeedTarget {
    /// The name of the target's `[[bin]]`, which is also its FuzzCorp lineage.
    pub name: &'static str,
    /// The input family, for reports.
    pub family: &'static str,
    /// The length of a framed target's prefix (extensions and plan slot);
    /// `None` for a target without one.
    pub prefix_len: Option<usize>,
    /// The fewest bytes of a seed.
    pub min_bytes: usize,
    /// The most bytes of a seed.
    pub max_bytes: usize,
    /// The axes a batch of at least [`BATCH_COUNTS`]`.start()` seeds must
    /// reach together.
    pub required_axes: &'static [&'static str],
    /// The first `count` seeds of the target.
    pub generate: fn(usize) -> Vec<Vec<u8>>,
    /// Decodes one seed as the target's entry does and summarizes it.
    pub inspect: fn(&[u8]) -> Result<SeedSummary, String>,
    /// Runs one seed through the target's library entry.
    pub execute: fn(&[u8]),
}

impl SeedTarget {
    /// The fewest bytes a seed of the target holds: [`Self::min_bytes`], and
    /// the prefix and [`MIN_TAPE_LEN`] tape bytes of a framed target.
    pub fn shortest(&self) -> usize {
        self.prefix_len.map_or(self.min_bytes, |prefix| {
            self.min_bytes.max(prefix.saturating_add(MIN_TAPE_LEN))
        })
    }
}

/// FNV-1a over `domain`, `target` and `index`, with a separator byte between
/// the parts.
fn salt(domain: &[u8], target: &str, index: u64) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for byte in domain
        .iter()
        .chain(&[0xff])
        .chain(target.as_bytes())
        .chain(&[0xff])
        .chain(&index.to_le_bytes())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// A SplitMix64 stream keyed by a target and an index, so sibling targets
/// that share an input type get different bytes.
#[derive(Clone, Debug)]
pub struct SeedRng {
    state: u64,
}

impl SeedRng {
    /// The stream of seed `index` of `target`.
    pub fn new(target: &str, index: usize) -> Self {
        Self {
            state: salt(TAPE_DOMAIN, target, index as u64),
        }
    }

    /// The stream of candidate `index` of `target` ([`select`]).
    fn candidate(target: &str, index: usize) -> Self {
        Self {
            state: salt(CANDIDATE_DOMAIN, target, index as u64),
        }
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `range`.
    ///
    /// # Panics
    ///
    /// Panics if `range` is empty.
    pub fn in_range(&mut self, range: RangeInclusive<usize>) -> usize {
        let (start, end) = (*range.start(), *range.end());
        assert!(start <= end, "an empty range");
        let width = (end - start) as u128 + 1;
        start + (u128::from(self.next_u64()) % width) as usize
    }

    /// `len` bytes of the stream.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

/// The value of `values` for seed `index`: each field of a constructor steps
/// through its own list, and lists of coprime lengths keep the fields out of
/// phase, so a batch reaches every value of every field and many of their
/// combinations.
pub fn pick<T: Copy>(values: &[T], index: usize) -> T {
    values[index % values.len()]
}

/// The value of `range` for seed `index` of `count`: the first value for the
/// first seed, the last for the last, evenly in between.
///
/// # Panics
///
/// Panics if `range` is empty.
pub fn spread(index: usize, count: usize, range: RangeInclusive<usize>) -> usize {
    let (start, end) = (*range.start(), *range.end());
    assert!(start <= end, "an empty range");
    if count <= 1 {
        return start;
    }
    let step = (end - start) as u128 * index.min(count - 1) as u128 / (count - 1) as u128;
    start + step as usize
}

/// The runtime tape of seed `index` of `count` of a framed target whose
/// prefix is `prefix_len` bytes: keyed bytes ([`SeedRng`]) whose length makes
/// the seeds of the batch span from [`MIN_SEED_BYTES`] (at least the prefix
/// and [`MIN_TAPE_LEN`]) to [`CONSTRUCTED_MAX_BYTES`].
pub fn framed_tape(target: &str, prefix_len: usize, index: usize, count: usize) -> Vec<u8> {
    let shortest = MIN_SEED_BYTES.max(prefix_len + MIN_TAPE_LEN);
    let len = spread(index, count, shortest..=CONSTRUCTED_MAX_BYTES.max(shortest));
    SeedRng::new(target, index).bytes(len - prefix_len)
}

/// The axes `record` records with the reach counts ([`reach::record`]),
/// restarted before and after.
pub fn reach_axes(record: impl FnOnce()) -> BTreeSet<String> {
    reach::reset();
    record();
    let axes = reach::snapshot().into_keys().map(str::to_string).collect();
    reach::reset();
    axes
}

/// `count` seeds of `target` chosen from a stream of keyed candidates of
/// `lengths` bytes ([`SeedRng`]). `summarize` decodes a candidate through the
/// target's decoder and returns `None` for one the target should not get. The
/// first picks are candidates that reach an axis of `required` no earlier
/// pick reached; the earliest other candidates fill the batch. No two picks
/// have the same parameters or raw bytes. At most [`MAX_CANDIDATES`]
/// candidates are drawn, so a batch whose axes the candidates do not reach is
/// short of them, which the axis check reports.
pub fn select(
    target: &str,
    count: usize,
    lengths: RangeInclusive<usize>,
    required: &[&str],
    summarize: impl Fn(&[u8]) -> Option<SeedSummary>,
) -> Vec<Vec<u8>> {
    let mut missing: BTreeSet<&str> = required.iter().copied().collect();
    let mut picks: Vec<(usize, Vec<u8>)> = Vec::with_capacity(count);
    let mut params = BTreeSet::new();
    let mut raw = BTreeSet::new();
    let mut spare: Vec<(usize, Vec<u8>, SeedSummary)> = Vec::new();
    let mut next = 0;
    while next < MAX_CANDIDATES && !missing.is_empty() && picks.len() < count {
        let index = next;
        next += 1;
        let mut rng = SeedRng::candidate(target, index);
        let len = rng.in_range(lengths.clone());
        let bytes = rng.bytes(len);
        let Some(summary) = summarize(&bytes) else {
            continue;
        };
        if params.contains(&summary.params) || raw.contains(&summary.raw_bytes) {
            continue;
        }
        if summary
            .axes
            .iter()
            .any(|axis| missing.contains(axis.as_str()))
        {
            for axis in &summary.axes {
                missing.remove(axis.as_str());
            }
            params.insert(summary.params);
            raw.insert(summary.raw_bytes);
            picks.push((index, bytes));
        } else if spare.len() < count {
            spare.push((index, bytes, summary));
        }
    }
    for (index, bytes, summary) in spare {
        if picks.len() == count {
            break;
        }
        if params.contains(&summary.params) || raw.contains(&summary.raw_bytes) {
            continue;
        }
        params.insert(summary.params);
        raw.insert(summary.raw_bytes);
        picks.push((index, bytes));
    }
    while picks.len() < count && next < MAX_CANDIDATES {
        let index = next;
        next += 1;
        let mut rng = SeedRng::candidate(target, index);
        let len = rng.in_range(lengths.clone());
        let bytes = rng.bytes(len);
        let Some(summary) = summarize(&bytes) else {
            continue;
        };
        if params.contains(&summary.params) || raw.contains(&summary.raw_bytes) {
            continue;
        }
        params.insert(summary.params);
        raw.insert(summary.raw_bytes);
        picks.push((index, bytes));
    }
    picks.sort_by_key(|(index, _)| *index);
    picks.into_iter().map(|(_, bytes)| bytes).collect()
}

/// How a run checks the seeds it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// Sizes and distinct files only.
    None,
    /// Also decode every seed and check its parameters, raw bytes and the
    /// batch's axes.
    Decode,
    /// Also run every seed through the target's library entry.
    Execute,
}

/// The checks of one target's batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchReport {
    /// The target.
    pub target: String,
    /// Its input family.
    pub family: String,
    /// The seeds of the batch.
    pub count: usize,
    /// The length of the shortest seed.
    pub min_bytes: usize,
    /// The length of the longest seed.
    pub max_bytes: usize,
    /// The distinct decoded parameters; zero without a decode.
    pub unique_params: usize,
    /// The distinct decoded raw bytes; zero without a decode.
    pub unique_raw_bytes: usize,
    /// The required axes no seed reached; empty without a decode or for a
    /// batch smaller than [`BATCH_COUNTS`]`.start()`.
    pub missing_axes: Vec<String>,
    /// The wall-clock time of each seed's run in milliseconds, in execute
    /// mode.
    pub exec_ms: Vec<u64>,
    /// The seeds whose run recorded [`reach::labels::oracle::LIVENESS_CHECKED`],
    /// in execute mode.
    pub liveness_checked: usize,
    /// The seeds whose run recorded
    /// [`reach::labels::oracle::LIVENESS_SAFETY_ONLY`], in execute mode.
    pub liveness_safety_only: usize,
    /// Every failed check, one line each.
    pub failures: Vec<String>,
}

impl BatchReport {
    /// Whether every check passed.
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }

    /// The shortest, median (nearest rank) and longest run in milliseconds;
    /// `None` without a run.
    pub fn exec_stats(&self) -> Option<(u64, u64, u64)> {
        let mut sorted = self.exec_ms.clone();
        sorted.sort_unstable();
        let first = *sorted.first()?;
        let last = *sorted.last()?;
        Some((first, sorted[(sorted.len() - 1) / 2], last))
    }

    /// The report as one line of text.
    pub fn format_text(&self) -> String {
        let mut out = format!(
            "{} family={} count={} bytes={}..{} unique_params={} unique_raw_bytes={} missing_axes=",
            self.target,
            self.family,
            self.count,
            self.min_bytes,
            self.max_bytes,
            self.unique_params,
            self.unique_raw_bytes
        );
        if self.missing_axes.is_empty() {
            out.push_str("none");
        } else {
            out.push_str(&self.missing_axes.join(","));
        }
        if let Some((min, median, max)) = self.exec_stats() {
            let _ = write!(
                out,
                " exec_ms={min}/{median}/{max} liveness_checked={} liveness_safety_only={}",
                self.liveness_checked, self.liveness_safety_only
            );
        }
        let _ = write!(out, " {}", if self.passed() { "ok" } else { "FAILED" });
        out
    }

    /// The report as one JSON object, with its keys in a fixed order.
    pub fn format_json(&self) -> String {
        let mut out = String::from("{");
        let _ = write!(out, "\"target\":{}", json_string(&self.target));
        let _ = write!(out, ",\"family\":{}", json_string(&self.family));
        let _ = write!(out, ",\"count\":{}", self.count);
        let _ = write!(out, ",\"min_bytes\":{}", self.min_bytes);
        let _ = write!(out, ",\"max_bytes\":{}", self.max_bytes);
        let _ = write!(out, ",\"unique_params\":{}", self.unique_params);
        let _ = write!(out, ",\"unique_raw_bytes\":{}", self.unique_raw_bytes);
        let missing: Vec<String> = self.missing_axes.iter().map(|a| json_string(a)).collect();
        let _ = write!(out, ",\"missing_axes\":[{}]", missing.join(","));
        match self.exec_stats() {
            Some((min, median, max)) => {
                let _ = write!(
                    out,
                    ",\"exec_min_ms\":{min},\"exec_median_ms\":{median},\"exec_max_ms\":{max}"
                );
                let _ = write!(
                    out,
                    ",\"liveness_checked\":{},\"liveness_safety_only\":{}",
                    self.liveness_checked, self.liveness_safety_only
                );
            }
            None => {
                out.push_str(",\"exec_min_ms\":null,\"exec_median_ms\":null,\"exec_max_ms\":null");
                out.push_str(",\"liveness_checked\":null,\"liveness_safety_only\":null");
            }
        }
        out.push('}');
        out
    }
}

/// `value` as a JSON string.
fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The file name of seed `index` of a batch of `count`: two digits, more
/// when the batch needs them, so the names sort in index order.
pub fn seed_name(index: usize, count: usize) -> String {
    let digits = count.saturating_sub(1).max(1).to_string().len().max(2);
    format!("seed-{index:0digits$}")
}

/// Checks `seeds` of `target` as `verify` asks, short of running them
/// ([`execute_batch`]).
pub fn check_batch(target: &SeedTarget, seeds: &[Vec<u8>], verify: Verify) -> BatchReport {
    let count = seeds.len();
    let mut report = BatchReport {
        target: target.name.to_string(),
        family: target.family.to_string(),
        count,
        min_bytes: seeds.iter().map(Vec::len).min().unwrap_or(0),
        max_bytes: seeds.iter().map(Vec::len).max().unwrap_or(0),
        ..BatchReport::default()
    };
    let name = |index: usize| seed_name(index, count);
    let shortest = target.shortest();
    let mut files: BTreeMap<&[u8], usize> = BTreeMap::new();
    for (index, seed) in seeds.iter().enumerate() {
        if seed.len() < shortest || seed.len() > target.max_bytes {
            report.failures.push(format!(
                "{}: {} bytes, outside {shortest}..={}",
                name(index),
                seed.len(),
                target.max_bytes
            ));
        }
        if let Some(first) = files.insert(seed, index) {
            report.failures.push(format!(
                "{}: the same bytes as {}",
                name(index),
                name(first)
            ));
        }
    }
    if verify == Verify::None {
        return report;
    }
    let mut params: BTreeMap<String, usize> = BTreeMap::new();
    let mut raw: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut reached = BTreeSet::new();
    for (index, seed) in seeds.iter().enumerate() {
        match (target.inspect)(seed) {
            Ok(summary) => {
                if let Some(first) = params.get(&summary.params) {
                    report.failures.push(format!(
                        "{}: the same parameters as {}",
                        name(index),
                        name(*first)
                    ));
                } else {
                    params.insert(summary.params, index);
                }
                if let Some(first) = raw.get(&summary.raw_bytes) {
                    report.failures.push(format!(
                        "{}: the same raw bytes as {}",
                        name(index),
                        name(*first)
                    ));
                } else {
                    raw.insert(summary.raw_bytes, index);
                }
                reached.extend(summary.axes);
            }
            Err(error) => report
                .failures
                .push(format!("{}: does not decode: {error}", name(index))),
        }
    }
    report.unique_params = params.len();
    report.unique_raw_bytes = raw.len();
    if count >= *BATCH_COUNTS.start() {
        report.missing_axes = target
            .required_axes
            .iter()
            .filter(|axis| !reached.contains(**axis))
            .map(|axis| (*axis).to_string())
            .collect();
        if !report.missing_axes.is_empty() {
            report.failures.push(format!(
                "the batch misses the axes {}",
                report.missing_axes.join(", ")
            ));
        }
    }
    report
}

/// Whether a run of `elapsed` breaks a limit of `max_secs` seconds; zero
/// sets no limit.
pub fn over_limit(elapsed: Duration, max_secs: u64) -> bool {
    max_secs > 0 && elapsed > Duration::from_secs(max_secs)
}

/// Runs every seed of `seeds` through `target`'s entry with the reach and
/// Byzantine counts restarted, records its wall-clock time in `report`, and
/// adds a failure for a seed that panics, which it names on `err`, or runs
/// longer than `max_secs` seconds (zero sets no limit).
pub fn execute_batch(
    target: &SeedTarget,
    seeds: &[Vec<u8>],
    max_secs: u64,
    report: &mut BatchReport,
    err: &mut dyn Write,
) {
    let count = seeds.len();
    for (index, seed) in seeds.iter().enumerate() {
        let name = seed_name(index, count);
        reach::reset();
        byzantine::reset();
        let start = Instant::now();
        let outcome = panic::catch_unwind(panic::AssertUnwindSafe(|| (target.execute)(seed)));
        let elapsed = start.elapsed();
        if reach::count(reach::labels::oracle::LIVENESS_CHECKED) > 0 {
            report.liveness_checked += 1;
        }
        if reach::count(reach::labels::oracle::LIVENESS_SAFETY_ONLY) > 0 {
            report.liveness_safety_only += 1;
        }
        reach::reset();
        byzantine::reset();
        report
            .exec_ms
            .push(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
        if outcome.is_err() {
            let _ = writeln!(err, "seed_gen: {}/{name} panicked", target.name);
            report.failures.push(format!("{name}: panicked"));
        }
        if over_limit(elapsed, max_secs) {
            report.failures.push(format!(
                "{name}: ran {} ms, above the {max_secs} s limit",
                elapsed.as_millis()
            ));
        }
    }
}

/// `path` without trailing separators, which would make the file system
/// resolve a final link.
fn normalized(path: &Path) -> PathBuf {
    path.components().collect()
}

/// An error unless `path` is absent or a directory that is not a link. Links
/// above it are resolved as usual.
fn refuse_linked_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(normalized(path)) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::other("a link or a file, not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Whether the manifest at `path` exists: an error unless it is absent or a
/// regular file.
fn manifest_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(normalized(path)) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other("a link or a directory, not a file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Checks every path a run writes under `out` for the targets `names` before
/// it writes any: the output directory, each target directory and the
/// manifest. Returns the first path that fails with its error.
fn check_output(out: &Path, names: &[&str]) -> Result<(), (PathBuf, io::Error)> {
    refuse_linked_dir(out).map_err(|error| (out.to_path_buf(), error))?;
    for name in names {
        let dir = out.join(name);
        refuse_linked_dir(&dir).map_err(|error| (dir, error))?;
    }
    let manifest = out.join(MANIFEST);
    manifest_exists(&manifest).map_err(|error| (manifest, error))?;
    Ok(())
}

/// Writes `bytes` to a new file at `path`, which must not exist: a link left
/// there is never followed.
fn create_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(bytes)
}

/// Writes `seeds` into `dir` as [`seed_name`] files, after removing every
/// `seed-*` file or link a run left there (a link, not its target). Other
/// files and directories stay. A `dir` that is a link is an error.
pub fn write_seeds(dir: &Path, seeds: &[Vec<u8>]) -> io::Result<()> {
    refuse_linked_dir(dir)?;
    fs::create_dir_all(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let stale = (kind.is_file() || kind.is_symlink())
            && entry.file_name().to_string_lossy().starts_with("seed-");
        if stale {
            fs::remove_file(entry.path())?;
        }
    }
    for (index, seed) in seeds.iter().enumerate() {
        create_file(&dir.join(seed_name(index, seeds.len())), seed)?;
    }
    Ok(())
}

/// The manifest line of a batch: the target, its directory under `--out`
/// (the target's name), the seeds and the shortest and longest seed.
pub fn manifest_line(report: &BatchReport) -> String {
    format!(
        "{} {} {} {} {}",
        report.target, report.target, report.count, report.min_bytes, report.max_bytes
    )
}

/// Writes `<out>/manifest.txt`: one [`manifest_line`] per report, sorted by
/// target. With `append` the lines of an earlier manifest stay, but those of
/// the targets of `reports`. Creates `out` when it is missing; an `out` that
/// is a link, or a manifest path that is a link or a directory, is an error.
/// The new manifest replaces the old one in one rename.
pub fn write_manifest(out: &Path, reports: &[BatchReport], append: bool) -> io::Result<()> {
    refuse_linked_dir(out)?;
    fs::create_dir_all(out)?;
    let path = out.join(MANIFEST);
    let existing = manifest_exists(&path)?;
    let mut lines: BTreeMap<String, String> = BTreeMap::new();
    if append && existing {
        for line in fs::read_to_string(&path)?.lines() {
            if let Some(target) = line.split_whitespace().next() {
                lines.insert(target.to_string(), line.to_string());
            }
        }
    }
    for report in reports {
        lines.insert(report.target.clone(), manifest_line(report));
    }
    let mut text = String::new();
    for line in lines.values() {
        text.push_str(line);
        text.push('\n');
    }
    // A new file renamed over the manifest: a failed write keeps the old one.
    let next = out.join(format!(".{MANIFEST}.next"));
    if fs::symlink_metadata(&next).is_ok() {
        fs::remove_file(&next)?;
    }
    create_file(&next, text.as_bytes())?;
    fs::rename(&next, &path)
}

/// The names of the fuzz targets in `dir`: its `.rs` files.
pub fn fuzz_target_names(dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "rs")
            && let Some(stem) = path.file_stem()
        {
            names.insert(stem.to_string_lossy().into_owned());
        }
    }
    Ok(names)
}

/// A parsed command line.
#[derive(Debug, PartialEq, Eq)]
struct Options {
    list_targets: bool,
    out: Option<PathBuf>,
    targets: Vec<String>,
    count: usize,
    strict_count: bool,
    verify: Verify,
    max_seed_secs: u64,
    json: bool,
    append_manifest: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            list_targets: false,
            out: None,
            targets: Vec::new(),
            count: DEFAULT_COUNT,
            strict_count: false,
            verify: Verify::Decode,
            max_seed_secs: DEFAULT_MAX_SEED_SECS,
            json: false,
            append_manifest: false,
        }
    }
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match arg.as_str() {
            "--list-targets" => options.list_targets = true,
            "--out" => {
                let out = value("--out")?;
                if out.is_empty() {
                    return Err("--out takes a directory, not an empty path".to_string());
                }
                options.out = Some(PathBuf::from(out));
            }
            "--target" => {
                for name in value("--target")?.split(',') {
                    if name.is_empty() {
                        return Err("--target takes target names, not an empty one".to_string());
                    }
                    options.targets.push(name.to_string());
                }
            }
            "--count" => {
                let count = value("--count")?;
                options.count = count
                    .parse()
                    .map_err(|_| format!("--count takes a count, not {count}"))?;
            }
            "--strict-count" => options.strict_count = true,
            "--verify" => {
                options.verify = match value("--verify")?.as_str() {
                    "none" => Verify::None,
                    "decode" => Verify::Decode,
                    "execute" => Verify::Execute,
                    other => return Err(format!("unknown verify mode {other}")),
                }
            }
            "--max-seed-secs" => {
                let secs = value("--max-seed-secs")?;
                options.max_seed_secs = secs
                    .parse()
                    .map_err(|_| format!("--max-seed-secs takes seconds, not {secs}"))?;
            }
            "--json" => options.json = true,
            "--append-manifest" => options.append_manifest = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if !(1..=MAX_COUNT).contains(&options.count) {
        return Err(format!(
            "--count takes 1..={MAX_COUNT} seeds, not {}",
            options.count
        ));
    }
    if options.strict_count && !BATCH_COUNTS.contains(&options.count) {
        return Err(format!(
            "--strict-count takes {}..={} seeds, not {}",
            BATCH_COUNTS.start(),
            BATCH_COUNTS.end(),
            options.count
        ));
    }
    if !options.list_targets && options.out.is_none() && options.verify == Verify::None {
        return Err("--out is required with --verify none".to_string());
    }
    Ok(options)
}

fn list(targets: &[SeedTarget], out: &mut dyn Write) -> io::Result<()> {
    for target in targets {
        let prefix = target
            .prefix_len
            .map_or_else(|| "none".to_string(), |prefix| prefix.to_string());
        writeln!(
            out,
            "{} family={} prefix_len={prefix} size={}..{}",
            target.name, target.family, target.min_bytes, target.max_bytes
        )?;
    }
    Ok(())
}

/// Runs the command line `args` (without the program name) over `targets`,
/// writing one report line per target to `out` and every error to `err`, and
/// returns the exit code ([`EXIT_OK`], [`EXIT_VERIFY`], [`EXIT_USAGE`]).
pub fn run(
    args: &[String],
    targets: &[SeedTarget],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let usage = |err: &mut dyn Write, message: &str| {
        let _ = write!(err, "seed_gen: {message}\n{USAGE}");
        EXIT_USAGE
    };
    let options = match parse(args) {
        Ok(options) => options,
        Err(message) => return usage(err, &message),
    };
    if options.list_targets {
        return match list(targets, out) {
            Ok(()) => EXIT_OK,
            Err(error) => usage(err, &error.to_string()),
        };
    }
    let mut selected: Vec<&SeedTarget> = Vec::new();
    if options.targets.is_empty() {
        selected.extend(targets);
    } else {
        for name in &options.targets {
            let Some(target) = targets.iter().find(|target| target.name == name.as_str()) else {
                return usage(err, &format!("unknown target {name}; see --list-targets"));
            };
            if !selected.iter().any(|known| known.name == target.name) {
                selected.push(target);
            }
        }
    }
    let mut reports = Vec::with_capacity(selected.len());
    let mut batches = Vec::with_capacity(selected.len());
    for target in selected {
        let seeds = (target.generate)(options.count);
        let mut report = check_batch(target, &seeds, options.verify);
        if seeds.len() != options.count {
            report.failures.push(format!(
                "generated {} seeds, not {}",
                seeds.len(),
                options.count
            ));
        }
        if options.verify == Verify::Execute {
            execute_batch(target, &seeds, options.max_seed_secs, &mut report, err);
        }
        for failure in &report.failures {
            let _ = writeln!(err, "seed_gen: {}: {failure}", target.name);
        }
        let line = if options.json {
            report.format_json()
        } else {
            report.format_text()
        };
        if let Err(error) = writeln!(out, "{line}") {
            return usage(err, &error.to_string());
        }
        reports.push(report);
        batches.push((target.name, seeds));
    }
    if !reports.iter().all(BatchReport::passed) {
        return EXIT_VERIFY;
    }
    if let Some(dir) = &options.out {
        let names: Vec<&str> = batches.iter().map(|(name, _)| *name).collect();
        if let Err((path, error)) = check_output(dir, &names) {
            return usage(err, &format!("{}: {error}", path.display()));
        }
        for (name, seeds) in &batches {
            let dir = dir.join(name);
            if let Err(error) = write_seeds(&dir, seeds) {
                return usage(err, &format!("{}: {error}", dir.display()));
            }
        }
        if let Err(error) = write_manifest(dir, &reports, options.append_manifest) {
            return usage(err, &format!("{}: {error}", dir.join(MANIFEST).display()));
        }
    }
    EXIT_OK
}

/// [`run`] on the process's stdout and stderr, each locked for one write at a
/// time, so that a target's worker threads can write and panic while a run
/// executes it.
fn run_on_stdio(args: &[String], targets: &[SeedTarget]) -> i32 {
    run(args, targets, &mut io::stdout(), &mut io::stderr())
}

/// The `main` of a seed generator over `targets`: an argument that is not
/// UTF-8 is a usage error.
pub fn main(targets: &[SeedTarget]) -> ExitCode {
    let code = match std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<String>, _>>()
    {
        Ok(args) => run_on_stdio(&args, targets),
        Err(arg) => {
            eprint!("seed_gen: {arg:?} is not UTF-8\n{USAGE}");
            EXIT_USAGE
        }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: usize = 4;
    const AXES: &[&str] = &["even", "odd"];

    /// Seeds of 64 to 192 bytes whose first byte is the index, so params,
    /// raw bytes and files differ.
    fn distinct(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|index| {
                let mut seed = vec![u8::try_from(index).unwrap()];
                seed.extend(framed_tape("distinct", 1, index, count));
                seed
            })
            .collect()
    }

    fn summary_of(seed: &[u8]) -> SeedSummary {
        let axis = if seed[0].is_multiple_of(2) {
            "even"
        } else {
            "odd"
        };
        SeedSummary::new(
            format!("index={}", seed[0]),
            seed[PREFIX..].to_vec(),
            [axis],
        )
    }

    fn inspect(seed: &[u8]) -> Result<SeedSummary, String> {
        if seed.is_empty() {
            return Err("empty".to_string());
        }
        Ok(summary_of(seed))
    }

    fn noop(_: &[u8]) {}

    fn target(name: &'static str) -> SeedTarget {
        SeedTarget {
            name,
            family: "Test",
            prefix_len: Some(PREFIX),
            min_bytes: MIN_SEED_BYTES,
            max_bytes: MAX_SEED_BYTES,
            required_axes: AXES,
            generate: distinct,
            inspect,
            execute: noop,
        }
    }

    fn run_args(args: &[&str], targets: &[SeedTarget]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args, targets, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("seed-gen-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn joined_axes_keep_their_order() {
        const JOINED: [&str; 3] = axes::joined::<2, 1, 3>(["a", "b"], ["c"]);
        assert_eq!(JOINED, ["a", "b", "c"]);
    }

    #[test]
    fn the_keyed_stream_depends_on_the_target_and_the_index() {
        assert_eq!(
            SeedRng::new("a", 0).bytes(32),
            SeedRng::new("a", 0).bytes(32)
        );
        assert_ne!(
            SeedRng::new("a", 0).bytes(32),
            SeedRng::new("b", 0).bytes(32)
        );
        assert_ne!(
            SeedRng::new("a", 0).bytes(32),
            SeedRng::new("a", 1).bytes(32)
        );
        assert_ne!(
            SeedRng::new("a", 0).bytes(32),
            SeedRng::candidate("a", 0).bytes(32)
        );
        assert_eq!(SeedRng::new("a", 3).bytes(13).len(), 13);
        let mut rng = SeedRng::new("a", 0);
        assert!((0..1_000).all(|_| (5..=9).contains(&rng.in_range(5..=9))));
    }

    #[test]
    fn spread_and_framed_tapes_span_the_size_band() {
        assert_eq!(spread(0, 24, 10..=33), 10);
        assert_eq!(spread(23, 24, 10..=33), 33);
        assert_eq!(spread(0, 1, 10..=33), 10);
        let lengths: Vec<usize> = (0..24)
            .map(|index| PREFIX + framed_tape("t", PREFIX, index, 24).len())
            .collect();
        assert_eq!(lengths[0], MIN_SEED_BYTES);
        assert_eq!(lengths[23], CONSTRUCTED_MAX_BYTES);
        assert!(lengths.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(framed_tape("t", 60, 0, 24).len(), MIN_TAPE_LEN);
        assert_eq!(pick(&[1, 2, 3], 4), 2);
    }

    #[test]
    fn seed_names_sort_in_index_order() {
        assert_eq!(seed_name(0, 24), "seed-00");
        assert_eq!(seed_name(23, 24), "seed-23");
        assert_eq!(seed_name(5, 100), "seed-05");
        assert_eq!(seed_name(99, 100), "seed-99");
        assert_eq!(seed_name(7, 101), "seed-007");
        let names: Vec<String> = (0..150).map(|index| seed_name(index, 150)).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    /// A pick reaches a missing axis first; the rest fill the batch without a
    /// repeated parameter or raw byte string, and the same call gives the same
    /// seeds.
    #[test]
    fn select_covers_the_axes_and_is_repeatable() {
        let summarize = |bytes: &[u8]| {
            let class = bytes[0] % 16;
            (class != 3).then(|| {
                SeedSummary::new(
                    format!("{bytes:?}"),
                    bytes.to_vec(),
                    [format!("class_{class}").as_str()],
                )
            })
        };
        let required: Vec<String> = (0..16).map(|class| format!("class_{class}")).collect();
        let required: Vec<&str> = required.iter().map(String::as_str).collect();
        let seeds = select("t", 24, 64..=96, &required, summarize);
        assert_eq!(seeds, select("t", 24, 64..=96, &required, summarize));
        assert_eq!(seeds.len(), 24);
        assert!(seeds.iter().all(|seed| (64..=96).contains(&seed.len())));
        let classes: BTreeSet<u8> = seeds.iter().map(|seed| seed[0] % 16).collect();
        assert_eq!(classes.len(), 15);
        assert!(!classes.contains(&3));
        let distinct: BTreeSet<&Vec<u8>> = seeds.iter().collect();
        assert_eq!(distinct.len(), 24);
    }

    #[test]
    fn a_distinct_batch_passes_every_check() {
        let target = target("ok");
        let seeds = distinct(24);
        let report = check_batch(&target, &seeds, Verify::Decode);
        assert!(report.passed(), "{:?}", report.failures);
        assert_eq!(report.unique_params, 24);
        assert_eq!(report.unique_raw_bytes, 24);
        assert!(report.missing_axes.is_empty());
        assert_eq!((report.min_bytes, report.max_bytes), (64, 192));
    }

    #[test]
    fn the_command_line_rejects_bad_arguments() {
        let targets = [target("ok")];
        let above = (MAX_COUNT + 1).to_string();
        for args in [
            &["--bogus"][..],
            &["--count"],
            &["--count", "zero"],
            &["--count", "0"],
            &["--count", above.as_str()],
            &["--count", "18446744073709551615"],
            &["--verify", "maybe"],
            &["--max-seed-secs", "soon"],
            &["--verify", "none"],
            &["--count", "12", "--strict-count"],
            &["--target", "missing"],
            &["--target", ""],
            &["--target", ","],
            &["--target", "ok,"],
            &["--out", ""],
        ] {
            let (code, _, err) = run_args(args, &targets);
            assert_eq!(code, EXIT_USAGE, "{args:?}");
            assert!(err.contains("usage: seed_gen"), "{args:?}: {err}");
        }
        let largest = ["--count".to_string(), MAX_COUNT.to_string()];
        assert_eq!(parse(&largest).unwrap().count, MAX_COUNT);
    }

    /// A run with a failed check writes no seed and leaves the manifest of an
    /// earlier run as it was.
    #[test]
    fn a_failed_check_writes_nothing() {
        let out = scratch("failed");
        let path = out.to_str().unwrap();
        let (code, _, err) = run_args(&["--out", path], &[target("ok")]);
        assert_eq!(code, EXIT_OK, "{err}");
        let manifest = fs::read_to_string(out.join(MANIFEST)).unwrap();
        let bad = SeedTarget {
            inspect: same_params,
            ..target("bad")
        };
        let late = SeedTarget {
            execute: panics_on_seed_four,
            ..target("late")
        };
        for (verify, targets) in [
            ("decode", [target("ok"), bad]),
            ("execute", [target("ok"), bad]),
            ("execute", [target("ok"), late]),
        ] {
            let (code, _, _) = run_args(&["--out", path, "--verify", verify], &targets);
            assert_eq!(code, EXIT_VERIFY, "{verify}");
            assert!(!out.join(targets[1].name).exists(), "{verify}");
            assert_eq!(
                fs::read_to_string(out.join(MANIFEST)).unwrap(),
                manifest,
                "{verify}"
            );
        }
        fs::remove_dir_all(&out).unwrap();
    }

    /// The keyed stream and [`spread`] take a range of every width.
    #[test]
    fn the_keyed_stream_takes_every_width() {
        let mut rng = SeedRng::new("width", 0);
        let _ = rng.in_range(0..=usize::MAX);
        let _ = rng.in_range(1..=usize::MAX);
        assert_eq!(rng.in_range(7..=7), 7);
        assert_eq!(spread(1, 2, 0..=usize::MAX), usize::MAX);
        assert_eq!(spread(1, 3, 0..=usize::MAX), usize::MAX / 2);
    }

    /// A link in the output tree is never followed: a stale seed link is
    /// replaced by a file; a linked, dangling or slash-ended output directory,
    /// target directory or manifest is an error before any write; and the
    /// files outside `--out` stay as they were.
    #[cfg(unix)]
    #[test]
    fn the_writer_follows_no_link() {
        use std::os::unix::fs::symlink;
        let root = scratch("links");
        let (out, outside) = (root.join("out"), root.join("outside"));
        fs::create_dir_all(out.join("ok")).unwrap();
        fs::create_dir_all(outside.join("ok")).unwrap();
        let sentinel = outside.join("sentinel");
        let old_seed = outside.join("ok").join("seed-00");
        fs::write(&sentinel, b"kept").unwrap();
        fs::write(&old_seed, b"old").unwrap();
        let outside_files = || {
            let mut files: Vec<_> = [&outside, &outside.join("ok")]
                .iter()
                .flat_map(|dir| fs::read_dir(dir).unwrap())
                .map(|entry| entry.unwrap().path())
                .collect();
            files.sort();
            files
        };
        let before = outside_files();
        let path = out.to_str().unwrap();

        symlink(&sentinel, out.join("ok").join("seed-00")).unwrap();
        symlink(&sentinel, out.join("ok").join("seed-99")).unwrap();
        let (code, _, err) = run_args(&["--out", path], &[target("ok")]);
        assert_eq!(code, EXIT_OK, "{err}");
        assert!(
            fs::symlink_metadata(out.join("ok").join("seed-00"))
                .unwrap()
                .is_file()
        );
        assert!(fs::symlink_metadata(out.join("ok").join("seed-99")).is_err());

        let linked_root = root.join("linked-root");
        symlink(&outside, &linked_root).unwrap();
        let slashed = format!("{}/", linked_root.display());
        symlink(&outside, out.join("linked")).unwrap();
        symlink(root.join("missing"), out.join("dangling")).unwrap();
        for (args, name) in [
            ([linked_root.to_str().unwrap()], "ok"),
            ([slashed.as_str()], "ok"),
            ([path], "linked"),
            ([path], "dangling"),
        ] {
            let (code, _, err) = run_args(&["--out", args[0]], &[target(name)]);
            assert_eq!(code, EXIT_USAGE, "{args:?} {name}: {err}");
            assert!(err.contains("a link or a file"), "{err}");
        }

        let kept = fs::read(out.join("ok").join("seed-03")).unwrap();
        fs::write(out.join("ok").join("seed-03"), b"untouched").unwrap();
        fs::remove_file(out.join(MANIFEST)).unwrap();
        symlink(&sentinel, out.join(MANIFEST)).unwrap();
        for extra in [&[][..], &["--append-manifest"]] {
            let args = [&["--out", path][..], extra].concat();
            let (code, _, err) = run_args(&args, &[target("ok")]);
            assert_eq!(code, EXIT_USAGE, "{err}");
            assert!(err.contains("a link or a directory"), "{err}");
        }
        assert_eq!(
            fs::read(out.join("ok").join("seed-03")).unwrap(),
            b"untouched"
        );
        assert_ne!(kept, b"untouched");
        assert_eq!(fs::read(&sentinel).unwrap(), b"kept");
        assert_eq!(fs::read(&old_seed).unwrap(), b"old");
        assert_eq!(outside_files(), before);
        fs::remove_dir_all(&root).unwrap();
    }

    /// The manifest writer creates a missing output directory.
    #[test]
    fn the_manifest_writer_creates_its_directory() {
        let out = scratch("manifest-dir").join("nested");
        write_manifest(&out, &[], false).unwrap();
        assert_eq!(fs::read_to_string(out.join(MANIFEST)).unwrap(), "");
        fs::remove_dir_all(out.parent().unwrap()).unwrap();
    }

    #[test]
    #[should_panic(expected = "an empty range")]
    fn spread_refuses_an_empty_range() {
        let (start, end) = (5, 4);
        let _ = spread(0, 2, start..=end);
    }

    #[test]
    fn the_command_line_parses_every_flag() {
        let args: Vec<String> = [
            "--out",
            "dir",
            "--target",
            "a,b",
            "--target",
            "c",
            "--count",
            "21",
            "--strict-count",
            "--verify",
            "execute",
            "--max-seed-secs",
            "0",
            "--json",
            "--append-manifest",
        ]
        .iter()
        .map(|arg| (*arg).to_string())
        .collect();
        assert_eq!(
            parse(&args).unwrap(),
            Options {
                list_targets: false,
                out: Some(PathBuf::from("dir")),
                targets: vec!["a".into(), "b".into(), "c".into()],
                count: 21,
                strict_count: true,
                verify: Verify::Execute,
                max_seed_secs: 0,
                json: true,
                append_manifest: true,
            }
        );
        assert_eq!(parse(&[]).unwrap(), Options::default());
    }

    #[test]
    fn the_target_list_names_every_target() {
        let (code, out, _) = run_args(&["--list-targets"], &[target("one"), target("two")]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            out,
            "one family=Test prefix_len=4 size=64..256\ntwo family=Test prefix_len=4 size=64..256\n"
        );
    }

    /// A run writes `seed-00..` per target and a sorted manifest, removes
    /// stale seeds of an earlier, larger batch, keeps other files, and with
    /// `--append-manifest` keeps the lines of other targets.
    #[test]
    fn the_output_layout_and_the_manifest() {
        let out = scratch("layout");
        let path = out.to_str().unwrap();
        let targets = [target("beta"), target("alpha")];
        let (code, _, err) = run_args(&["--out", path, "--count", "30"], &targets);
        assert_eq!(code, EXIT_OK, "{err}");
        fs::write(out.join("alpha").join("notes"), b"kept").unwrap();
        let (code, stdout, err) = run_args(&["--out", path, "--count", "24"], &targets);
        assert_eq!(code, EXIT_OK, "{err}");
        assert!(
            stdout.starts_with("beta family=Test count=24 bytes=64..192"),
            "{stdout}"
        );
        for name in ["alpha", "beta"] {
            let files: BTreeSet<String> = fs::read_dir(out.join(name))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|file| file.starts_with("seed-"))
                .collect();
            let expected: BTreeSet<String> = (0..24).map(|index| seed_name(index, 24)).collect();
            assert_eq!(files, expected, "{name}");
            assert_eq!(
                fs::read(out.join(name).join("seed-03")).unwrap(),
                distinct(24)[3]
            );
        }
        assert!(out.join("alpha").join("notes").is_file());
        assert_eq!(
            fs::read_to_string(out.join(MANIFEST)).unwrap(),
            "alpha alpha 24 64 192\nbeta beta 24 64 192\n"
        );

        let (code, _, _) = run_args(
            &[
                "--out",
                path,
                "--target",
                "beta",
                "--count",
                "20",
                "--append-manifest",
            ],
            &targets,
        );
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            fs::read_to_string(out.join(MANIFEST)).unwrap(),
            "alpha alpha 24 64 192\nbeta beta 20 64 192\n"
        );
        let (code, _, _) = run_args(&["--out", path, "--target", "beta"], &targets);
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            fs::read_to_string(out.join(MANIFEST)).unwrap(),
            "beta beta 24 64 192\n"
        );
        fs::remove_dir_all(&out).unwrap();
    }

    #[test]
    fn the_json_report_has_every_key() {
        let (code, out, _) = run_args(&["--json", "--verify", "execute"], &[target("ok")]);
        assert_eq!(code, EXIT_OK);
        assert!(
            out.starts_with(
                "{\"target\":\"ok\",\"family\":\"Test\",\"count\":24,\"min_bytes\":64,\"max_bytes\":192,\"unique_params\":24,\"unique_raw_bytes\":24,\"missing_axes\":[],\"exec_min_ms\":"
            ),
            "{out}"
        );
        assert!(
            out.contains("\"exec_median_ms\":") && out.ends_with("}\n"),
            "{out}"
        );
        let (_, out, _) = run_args(&["--json"], &[target("ok")]);
        assert!(out.ends_with(
            "\"exec_min_ms\":null,\"exec_median_ms\":null,\"exec_max_ms\":null,\"liveness_checked\":null,\"liveness_safety_only\":null}\n"
        ));
    }

    /// A panicking seed fails the check, and stdout still holds one JSON
    /// object per target and nothing else.
    #[test]
    fn a_panicking_seed_leaves_json_lines() {
        let late = SeedTarget {
            execute: panics_on_seed_four,
            ..target("late")
        };
        let (code, out, err) = run_args(&["--json", "--verify", "execute"], &[target("ok"), late]);
        assert_eq!(code, EXIT_VERIFY);
        assert!(err.contains("seed_gen: late/seed-04 panicked"), "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        for (line, name) in lines.iter().zip(["ok", "late"]) {
            let start = format!("{{\"target\":\"{name}\",");
            assert!(line.starts_with(&start) && line.ends_with('}'), "{line}");
        }
    }

    /// Writes to stderr from a worker thread, which panics on seed 4.
    fn writes_from_a_worker(seed: &[u8]) {
        let index = seed[0];
        let worker = std::thread::spawn(move || {
            let _ = writeln!(io::stderr(), "worker of seed {index}");
            assert_ne!(index, 4, "planted worker panic");
        });
        if let Err(payload) = worker.join() {
            panic::resume_unwind(payload);
        }
    }

    /// A worker thread of a target may write to the process's stderr, and
    /// panic, while a run on the process's stdout and stderr executes it.
    #[test]
    fn a_worker_thread_writes_during_a_run() {
        let target = SeedTarget {
            execute: writes_from_a_worker,
            ..target("worker")
        };
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let args = ["--count", "8", "--verify", "execute"].map(String::from);
            let _ = done.send(run_on_stdio(&args, &[target]));
        });
        assert_eq!(wait.recv_timeout(Duration::from_secs(60)), Ok(EXIT_VERIFY));
    }

    fn checks_liveness(_: &[u8]) {
        reach::record(reach::labels::oracle::LIVENESS_CHECKED);
    }

    /// Execute mode counts the seeds whose run recorded each liveness regime.
    #[test]
    fn execute_counts_the_liveness_regimes() {
        let target = SeedTarget {
            execute: checks_liveness,
            ..target("live")
        };
        let (code, out, _) = run_args(&["--verify", "execute"], &[target]);
        assert_eq!(code, EXIT_OK);
        assert!(
            out.contains(" liveness_checked=24 liveness_safety_only=0 ok"),
            "{out}"
        );
        let (_, out, _) = run_args(&["--json", "--verify", "execute"], &[target]);
        assert!(
            out.ends_with(",\"liveness_checked\":24,\"liveness_safety_only\":0}\n"),
            "{out}"
        );
    }

    fn same_params(seed: &[u8]) -> Result<SeedSummary, String> {
        Ok(SeedSummary {
            params: "fixed".to_string(),
            ..summary_of(seed)
        })
    }

    fn same_raw(seed: &[u8]) -> Result<SeedSummary, String> {
        Ok(SeedSummary {
            raw_bytes: Vec::new(),
            ..summary_of(seed)
        })
    }

    fn only_even(seed: &[u8]) -> Result<SeedSummary, String> {
        Ok(SeedSummary {
            axes: BTreeSet::from(["even".to_string()]),
            ..summary_of(seed)
        })
    }

    fn undecodable(_: &[u8]) -> Result<SeedSummary, String> {
        Err("bad".to_string())
    }

    fn short(count: usize) -> Vec<Vec<u8>> {
        let mut seeds = distinct(count);
        seeds[2].truncate(MIN_SEED_BYTES - 1);
        seeds
    }

    fn repeated(count: usize) -> Vec<Vec<u8>> {
        let mut seeds = distinct(count);
        seeds[5] = seeds[1].clone();
        seeds
    }

    fn panics_on_seed_four(seed: &[u8]) {
        assert_ne!(seed[0], 4, "planted panic");
    }

    #[test]
    fn every_failed_check_exits_with_the_verify_code() {
        let base = target("bad");
        let cases = [
            (
                SeedTarget {
                    inspect: same_params,
                    ..base
                },
                "seed-01: the same parameters as seed-00",
            ),
            (
                SeedTarget {
                    inspect: same_raw,
                    ..base
                },
                "seed-01: the same raw bytes as seed-00",
            ),
            (
                SeedTarget {
                    inspect: only_even,
                    ..base
                },
                "the batch misses the axes odd",
            ),
            (
                SeedTarget {
                    inspect: undecodable,
                    ..base
                },
                "seed-00: does not decode: bad",
            ),
            (
                SeedTarget {
                    generate: short,
                    ..base
                },
                "seed-02: 63 bytes, outside 64..=256",
            ),
            (
                SeedTarget {
                    generate: repeated,
                    ..base
                },
                "seed-05: the same bytes as seed-01",
            ),
            (
                SeedTarget {
                    prefix_len: Some(MAX_SEED_BYTES),
                    ..base
                },
                "seed-00: 64 bytes, outside 264..=256",
            ),
        ];
        for (target, message) in cases {
            let (code, out, err) = run_args(&[], &[target]);
            assert_eq!(code, EXIT_VERIFY, "{message}");
            assert!(err.contains(message), "{message}: {err}");
            assert!(out.ends_with("FAILED\n"), "{out}");
        }

        let target = SeedTarget {
            execute: panics_on_seed_four,
            ..base
        };
        let (code, _, err) = run_args(&["--verify", "execute"], &[target]);
        assert_eq!(code, EXIT_VERIFY);
        assert!(err.contains("seed_gen: bad/seed-04 panicked"), "{err}");
        let (code, _, _) = run_args(&["--verify", "decode"], &[target]);
        assert_eq!(code, EXIT_OK);
    }

    /// Below the batch counts the axes are not checked; the size checks hold
    /// in every mode.
    #[test]
    fn small_batches_skip_the_axis_check() {
        let target = SeedTarget {
            inspect: only_even,
            ..target("small")
        };
        let (code, _, _) = run_args(&["--count", "3"], &[target]);
        assert_eq!(code, EXIT_OK);
        let short = SeedTarget {
            generate: short,
            ..target
        };
        let (code, _, err) = run_args(
            &[
                "--count",
                "3",
                "--verify",
                "none",
                "--out",
                scratch("none").to_str().unwrap(),
            ],
            &[short],
        );
        assert_eq!(code, EXIT_VERIFY, "{err}");
        let _ = fs::remove_dir_all(scratch("none"));
    }

    #[test]
    fn the_time_limit() {
        assert!(!over_limit(Duration::from_secs(30), 30));
        assert!(over_limit(Duration::from_millis(30_001), 30));
        assert!(!over_limit(Duration::from_secs(3_600), 0));
    }

    #[test]
    fn reach_axes_restart_the_counts() {
        reach::record("stale");
        let axes = reach_axes(|| reach::record("fresh"));
        assert_eq!(axes, BTreeSet::from(["fresh".to_string()]));
        assert_eq!(reach::count("fresh"), 0);
    }

    #[test]
    fn fuzz_target_names_are_the_rust_files() {
        let dir = scratch("names");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.rs"), "").unwrap();
        fs::write(dir.join("b.txt"), "").unwrap();
        assert_eq!(
            fuzz_target_names(&dir).unwrap(),
            BTreeSet::from(["a".to_string()])
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
