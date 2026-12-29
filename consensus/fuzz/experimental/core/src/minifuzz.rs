//! An unsanitized command-line runner over [`commonware_invariants::minifuzz`]
//! for the fuzz targets of a package's seed registry ([`SeedTarget`]).
//!
//! One run searches one target. `minifuzz` draws byte buffers; the runner skips
//! a buffer shorter than the target's [`SeedTarget::shortest`] (so `minifuzz`
//! grows it) and hands the target's library entry ([`SeedTarget::execute`])
//! every other one, cut to at most `max(max_bytes, shortest)` bytes. A panic
//! ends the search. The search has no coverage feedback, so the list of a
//! package skips the targets that only add coverage feedback or run real
//! cryptography ([`is_fast_target`]).
//!
//! ```text
//! <example> --list-targets [--all-targets]
//! <example> --target <name> [--budget <secs>] [--limit <N>] [--min-iterations <N>]
//!           [--seed <u64>] [--partition <k>/<total>] [--reproduce <hex-branch>]
//!           [--determinism-every <N>] [--replay-file <path>] [--crash-out <path>]
//!           [--report-json <path>]
//! ```
//!
//! - `--list-targets` prints one target name per line: the fast targets, or
//!   with `--all-targets` every target of the registry. Nothing else goes to
//!   stdout; every log line goes to stderr.
//! - `--target` names any target of the registry, fast or not.
//! - `--budget` (default [`DEFAULT_BUDGET_SECS`], at least 1) bounds the
//!   search time, and `--min-iterations` (default [`DEFAULT_MIN_ITERATIONS`])
//!   the inputs a search runs even past it. A budget the platform's clock
//!   cannot add to the current time is refused. `--limit` bounds the inputs
//!   instead and takes no `--budget`; under it `--min-iterations` has no effect.
//! - `--seed` sets the base seed of the search. Without it the runner draws one
//!   from the operating system, logs it and reports it.
//! - `--partition <k>/<total>` searches every `total`-th branch from branch
//!   `k`, so `total` runs with one seed search disjoint branches.
//! - `--reproduce` starts the search at the branch token of a failure
//!   (`MINIFUZZ_BRANCH = 0x` and 24 hex digits) and takes no `--seed` or
//!   `--partition`. `--replay-file` runs the bytes of a file (at most
//!   [`MAX_REPLAY_BYTES`]) through the target once and takes no search option.
//! - `--determinism-every <N>` (default [`DEFAULT_DETERMINISM_EVERY`], 0 for
//!   off) runs every `N`-th input of a search twice in a row in this process
//!   and captures the run digests of each run ([`crate::run_digest`]): the
//!   auditor digest of every deterministic runtime the run drives, in order.
//!   When one of the two runs panics and the other does not, or both pass
//!   with different digests, the search fails with a panic message that
//!   starts with [`DETERMINISM_MISMATCH`]; when both panic, it fails as the
//!   first run did. The re-run does not count as an input. For a target that
//!   records no digest the check compares only whether each run panicked.
//! - On a failure, `--crash-out` receives the bytes of the failing input, which
//!   `--replay-file` and `cargo fuzz run` replay.
//! - `--report-json` receives one JSON object on a pass and on a failure, with
//!   the keys `target`, `status` (`"pass"` or `"fail"`), `iterations` (the inputs
//!   the target ran), `elapsed_ms`, `seed` (`null` with `--reproduce` and
//!   `--replay-file`), `branch` (the failure's token, else `null`), `crash_file`
//!   (the `--crash-out` path when it was written, else `null`), `error` (the
//!   panic message on one line of at most [`MAX_ERROR_CHARS`] characters, else
//!   `null`), `determinism_every` (the `N` of `--determinism-every`, 0 for
//!   `--replay-file`) and `determinism_checks` (the inputs that ran twice).
//!
//! The runner checks both output paths before the search and writes each file
//! through a new file of its own renamed over it: a link at the file or at its
//! directory, a directory at the file, a path that does not end in its file
//! name (a trailing separator or `.`), two output paths that the file system
//! takes for one file (a new file created beside one shows up beside the other
//! and goes away with it) and a `--report-json` that names the `--replay-file`
//! are refused. Arguments are UTF-8 and each option is given once. The
//! `MINIFUZZ_BRANCH` environment variable has no effect; `--reproduce` takes
//! the token. Exit codes: [`EXIT_OK`] for a pass, [`EXIT_FAILURE`] for a
//! failure, [`EXIT_USAGE`] for a bad command line, an unknown target, or a file
//! the runner cannot read or write.

use crate::{
    reach::audit::MAX_FILE_BYTES,
    run_digest::{self, panic_message},
    seed_gen::SeedTarget,
};
use commonware_invariants::minifuzz::Builder;
use rand::rngs::SysRng;
use rand_core::TryRng as _;
use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs,
    io::{self, Read as _, Write},
    panic::{self, AssertUnwindSafe},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

/// The exit code of a run that found no failure.
pub const EXIT_OK: u8 = 0;

/// The exit code of a run whose target panicked.
pub const EXIT_FAILURE: u8 = 1;

/// The exit code of a bad command line, an unknown target, or a file the run
/// cannot read or write.
pub const EXIT_USAGE: u8 = 2;

/// The search time of a run without `--budget` or `--limit`, in seconds.
pub const DEFAULT_BUDGET_SECS: u64 = 600;

/// The inputs a budgeted search runs even past its budget, without
/// `--min-iterations`.
pub const DEFAULT_MIN_ITERATIONS: u64 = 1;

/// The most characters of the `error` of a report.
pub const MAX_ERROR_CHARS: usize = 512;

/// The largest `--replay-file`, as for a corpus file of the activation audit.
pub const MAX_REPLAY_BYTES: u64 = MAX_FILE_BYTES;

/// The command line.
pub const USAGE: &str = "usage: minifuzz --list-targets [--all-targets]\n       minifuzz --target <name> [--budget <secs>] [--limit <N>] [--min-iterations <N>]\n                [--seed <u64>] [--partition <k>/<total>] [--reproduce <hex-branch>]\n                [--determinism-every <N>] [--replay-file <path>] [--crash-out <path>]\n                [--report-json <path>]\n";

/// The `--determinism-every` of a search without the option: one input in
/// this many runs twice.
pub const DEFAULT_DETERMINISM_EVERY: u64 = 50;

/// The start of the panic message of an input whose two runs disagree on
/// whether it panics or, when both pass, on their run digests
/// (`--determinism-every`).
pub use crate::run_digest::DETERMINISM_MISMATCH;

/// Name endings of the targets that add happens-before or state-coverage
/// feedback to a libFuzzer target, which a search without coverage feedback
/// runs as a slower copy of that target.
const COVERAGE_SUFFIXES: [&str; 2] = ["_hb", "_state_cov"];

/// Name parts of the coverage-feedback targets with a suffix after the
/// feedback (`_hb_state_cov`) and of the targets that run real cryptography.
const SLOW_PARTS: [&str; 5] = ["_hb_", "bls12381", "wots_c", "ed25519", "secp256r1"];

/// The time a budget leaves on the platform's clock past its end, for the time
/// between the check of `--budget` and the start of the search.
const CLOCK_SPARE: Duration = Duration::from_secs(24 * 60 * 60);

/// The names a run tries for the new file of an output before it gives up.
const NEW_FILE_ATTEMPTS: u32 = 100;

/// The key before the branch token in `minifuzz`'s failure message.
const BRANCH_KEY: &str = "MINIFUZZ_BRANCH = ";

/// The hex digits of a branch token after its `0x`.
const BRANCH_DIGITS: usize = 24;

/// Whether `--list-targets` lists target `name` without `--all-targets`: the
/// target adds no coverage feedback (a name ending in `_hb` or `_state_cov`, or
/// holding `_hb_`) and runs no real cryptography (a name holding `bls12381`,
/// `wots_c`, `ed25519` or `secp256r1`).
pub fn is_fast_target(name: &str) -> bool {
    !COVERAGE_SUFFIXES
        .iter()
        .any(|suffix| name.ends_with(suffix))
        && !SLOW_PARTS.iter().any(|part| name.contains(part))
}

/// A parsed command line.
#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    list_targets: bool,
    all_targets: bool,
    target: Option<String>,
    budget: Option<u64>,
    limit: Option<u64>,
    min_iterations: Option<u64>,
    seed: Option<u64>,
    partition: Option<(u32, u32)>,
    reproduce: Option<String>,
    determinism_every: Option<u64>,
    replay_file: Option<PathBuf>,
    crash_out: Option<PathBuf>,
    report_json: Option<PathBuf>,
}

/// Sets the value of `flag` once.
fn set<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("{flag} is given twice"));
    }
    Ok(())
}

/// Sets the flag `name` once.
fn set_flag(slot: &mut bool, name: &str) -> Result<(), String> {
    if std::mem::replace(slot, true) {
        return Err(format!("{name} is given twice"));
    }
    Ok(())
}

/// A count of at least one.
fn positive(flag: &str, value: &str) -> Result<u64, String> {
    match value.parse::<u64>() {
        Ok(count) if count >= 1 => Ok(count),
        _ => Err(format!(
            "{flag} takes a whole number of at least 1, not {value}"
        )),
    }
}

/// A non-empty path.
fn path(flag: &str, value: String) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!("{flag} takes a path, not an empty one"));
    }
    Ok(PathBuf::from(value))
}

/// `k/total` with `total >= 1` and `k < total`.
fn partition(value: &str) -> Result<(u32, u32), String> {
    let error = || format!("--partition takes <k>/<total> with k < total, not {value}");
    let (k, total) = value.split_once('/').ok_or_else(error)?;
    let (k, total) = (
        k.parse::<u32>().map_err(|_| error())?,
        total.parse::<u32>().map_err(|_| error())?,
    );
    if k >= total {
        return Err(error());
    }
    Ok((k, total))
}

/// Whether `value` is a branch token: `0x` and [`BRANCH_DIGITS`] hex digits.
fn is_branch_token(value: &str) -> bool {
    value.strip_prefix("0x").is_some_and(|digits| {
        digits.len() == BRANCH_DIGITS && digits.bytes().all(|b| b.is_ascii_hexdigit())
    })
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
            "--list-targets" => set_flag(&mut options.list_targets, "--list-targets")?,
            "--all-targets" => set_flag(&mut options.all_targets, "--all-targets")?,
            "--target" => {
                let name = value("--target")?;
                if name.is_empty() {
                    return Err("--target takes a target name, not an empty one".to_string());
                }
                set(&mut options.target, "--target", name)?;
            }
            "--budget" => {
                let secs = positive("--budget", &value("--budget")?)?;
                // `minifuzz` adds the budget to the current time and panics on
                // an overflow.
                let fits = Instant::now()
                    .checked_add(Duration::from_secs(secs))
                    .and_then(|end| end.checked_add(CLOCK_SPARE))
                    .is_some();
                if !fits {
                    return Err(format!(
                        "--budget {secs} overflows the clock of this platform"
                    ));
                }
                set(&mut options.budget, "--budget", secs)?;
            }
            "--limit" => {
                let limit = positive("--limit", &value("--limit")?)?;
                set(&mut options.limit, "--limit", limit)?;
            }
            "--min-iterations" => {
                let count = positive("--min-iterations", &value("--min-iterations")?)?;
                set(&mut options.min_iterations, "--min-iterations", count)?;
            }
            "--seed" => {
                let seed = value("--seed")?;
                let seed = seed
                    .parse::<u64>()
                    .map_err(|_| format!("--seed takes an unsigned 64-bit number, not {seed}"))?;
                set(&mut options.seed, "--seed", seed)?;
            }
            "--partition" => {
                let parts = partition(&value("--partition")?)?;
                set(&mut options.partition, "--partition", parts)?;
            }
            "--reproduce" => {
                let token = value("--reproduce")?;
                if !is_branch_token(&token) {
                    return Err(format!(
                        "--reproduce takes 0x and {BRANCH_DIGITS} hex digits, not {token}"
                    ));
                }
                set(&mut options.reproduce, "--reproduce", token)?;
            }
            "--determinism-every" => {
                let every = value("--determinism-every")?;
                let every = every.parse::<u64>().map_err(|_| {
                    format!("--determinism-every takes a whole number, not {every}")
                })?;
                set(&mut options.determinism_every, "--determinism-every", every)?;
            }
            "--replay-file" => {
                let file = path("--replay-file", value("--replay-file")?)?;
                set(&mut options.replay_file, "--replay-file", file)?;
            }
            "--crash-out" => {
                let file = path("--crash-out", value("--crash-out")?)?;
                set(&mut options.crash_out, "--crash-out", file)?;
            }
            "--report-json" => {
                let file = path("--report-json", value("--report-json")?)?;
                set(&mut options.report_json, "--report-json", file)?;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    validate(&options)?;
    Ok(options)
}

/// Refuses the combinations of options the runner does not take.
fn validate(options: &Options) -> Result<(), String> {
    let search = options.budget.is_some()
        || options.limit.is_some()
        || options.min_iterations.is_some()
        || options.seed.is_some()
        || options.partition.is_some()
        || options.reproduce.is_some()
        || options.determinism_every.is_some();
    if options.list_targets {
        let run = options.target.is_some()
            || search
            || options.replay_file.is_some()
            || options.crash_out.is_some()
            || options.report_json.is_some();
        if run {
            return Err("--list-targets takes no option but --all-targets".to_string());
        }
        return Ok(());
    }
    if options.all_targets {
        return Err("--all-targets needs --list-targets".to_string());
    }
    if options.target.is_none() {
        return Err("--target or --list-targets is required".to_string());
    }
    if options.limit.is_some() && options.budget.is_some() {
        return Err("--limit takes no --budget".to_string());
    }
    if options.reproduce.is_some() && (options.seed.is_some() || options.partition.is_some()) {
        return Err("--reproduce takes no --seed or --partition".to_string());
    }
    if options.replay_file.is_some() && search {
        return Err(
            "--replay-file takes no --budget, --limit, --min-iterations, --seed, --partition, --reproduce or --determinism-every"
                .to_string(),
        );
    }
    Ok(())
}

/// The failure of a run: the branch token of a search and the panic message.
struct Failure {
    branch: Option<String>,
    message: String,
}

/// The result of a run: the inputs the target ran, the last of them, the
/// failure, and the inputs that ran twice.
struct Outcome {
    iterations: u64,
    last_input: Vec<u8>,
    failure: Option<Failure>,
    determinism_checks: u64,
}

/// The branch token of `minifuzz`'s failure `message`.
fn branch_token(message: &str) -> Option<String> {
    let (_, rest) = message.split_once(BRANCH_KEY)?;
    let token = rest.get(..2 + BRANCH_DIGITS)?;
    is_branch_token(token).then(|| token.to_string())
}

/// The target's panic message within `minifuzz`'s failure `message`: the text
/// after its first line.
fn inner_message(message: &str) -> &str {
    message.split_once('\n').map_or(message, |(_, inner)| inner)
}

/// `message` on one line of at most [`MAX_ERROR_CHARS`] characters: each
/// control character becomes a space.
fn error_line(message: &str) -> String {
    message
        .chars()
        .take(MAX_ERROR_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Searches `target` with `builder`, running every `determinism_every`-th
/// input twice (none for 0).
fn search(target: &SeedTarget, builder: Builder, determinism_every: u64) -> Outcome {
    let min_len = target.shortest();
    let max_len = target.max_bytes.max(min_len);
    let mut last_input = Vec::with_capacity(max_len);
    let mut iterations = 0u64;
    let mut determinism_checks = 0u64;
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        builder.test(|u| {
            if u.len() < min_len {
                return Err(arbitrary::Error::NotEnoughData);
            }
            let bytes = u.bytes(u.len().min(max_len))?;
            last_input.clear();
            last_input.extend_from_slice(bytes);
            iterations += 1;
            if determinism_every > 0 && iterations.is_multiple_of(determinism_every) {
                determinism_checks += 1;
                run_digest::run_twice(|| (target.execute)(bytes));
            } else {
                (target.execute)(bytes);
            }
            Ok(())
        });
    }));
    let failure = result.err().map(|payload| {
        let message = panic_message(&*payload);
        Failure {
            branch: branch_token(&message),
            message: inner_message(&message).to_string(),
        }
    });
    Outcome {
        iterations,
        last_input,
        failure,
        determinism_checks,
    }
}

/// Runs `bytes` through `target` once.
fn replay(target: &SeedTarget, bytes: Vec<u8>) -> Outcome {
    let result = panic::catch_unwind(AssertUnwindSafe(|| (target.execute)(&bytes)));
    Outcome {
        iterations: 1,
        failure: result.err().map(|payload| Failure {
            branch: None,
            message: panic_message(&*payload),
        }),
        last_input: bytes,
        determinism_checks: 0,
    }
}

/// The bytes of `file`, `None` when it holds more than [`MAX_REPLAY_BYTES`].
fn read_bounded(file: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    fs::File::open(file)?
        .take(MAX_REPLAY_BYTES + 1)
        .read_to_end(&mut data)?;
    Ok((data.len() as u64 <= MAX_REPLAY_BYTES).then_some(data))
}

/// A base seed from the operating system.
fn os_seed() -> io::Result<u64> {
    SysRng.try_next_u64().map_err(io::Error::other)
}

/// The file name and the directory of the output path `file`, after checking
/// that `file` is absent or a regular file and that its directory is a
/// directory, neither of them a link. Links above the directory are resolved
/// as usual.
fn output_parts(file: &Path) -> io::Result<(PathBuf, OsString)> {
    // A path that does not end in its file name (a trailing separator or `.`)
    // names a directory to the file system, so the report would name a file
    // that does not open, and a trailing separator resolves a final link.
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
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() {
        return Err(io::Error::other(format!(
            "{} is a link or a file, not a directory",
            dir.display()
        )));
    }
    Ok((dir, name))
}

/// Writes `bytes` to `file` through a new file in its directory renamed over
/// it, after the checks of [`output_parts`].
fn write_output(file: &Path, bytes: &[u8]) -> io::Result<()> {
    let (dir, name) = output_parts(file)?;
    let (next, mut out, _) = new_file(&dir, &name)?;
    let written = out.write_all(bytes);
    drop(out);
    let written = written.and_then(|()| fs::rename(&next, dir.join(&name)));
    if written.is_err() {
        let _ = fs::remove_file(&next);
    }
    written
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
    for attempt in 0..NEW_FILE_ATTEMPTS {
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
        "{NEW_FILE_ATTEMPTS} names for a new file beside it are taken"
    )))
}

/// Whether the file system takes `a` and `b`, each a directory and a file
/// name, for one file: a new file created beside `a` shows up under the
/// matching name beside `b` and goes away with it. This holds for equal paths,
/// for links above the directories and for file systems that fold case or
/// normalize names. An unrelated file at the matching name stays, unopened.
/// Only the directory of `a` is written to.
fn one_file(a: (&Path, &OsStr), b: (&Path, &OsStr)) -> io::Result<bool> {
    let (probe, file, attempt) = new_file(a.0, a.1)?;
    drop(file);
    let twin = b.0.join(new_file_name(b.1, attempt));
    let found = exists(&twin);
    fs::remove_file(&probe)?;
    Ok(found? && !exists(&twin)?)
}

/// Whether a file, link or directory is at `path`, without following a link.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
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

/// `value` as a JSON string, or `null`.
fn json_or_null(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_string(), json_string)
}

/// The report of a run as one JSON object, with its keys in a fixed order;
/// `determinism_every` is the `--determinism-every` of the run.
fn report(
    target: &str,
    outcome: &Outcome,
    elapsed: Duration,
    seed: Option<u64>,
    crash_file: Option<&str>,
    determinism_every: u64,
) -> String {
    let failure = outcome.failure.as_ref();
    let status = if failure.is_some() { "fail" } else { "pass" };
    let seed = seed.map_or_else(|| "null".to_string(), |seed| seed.to_string());
    let error = failure.map(|failure| error_line(&failure.message));
    format!(
        "{{\"target\":{},\"status\":\"{status}\",\"iterations\":{},\"elapsed_ms\":{},\"seed\":{seed},\"branch\":{},\"crash_file\":{},\"error\":{},\"determinism_every\":{determinism_every},\"determinism_checks\":{}}}\n",
        json_string(target),
        outcome.iterations,
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        json_or_null(failure.and_then(|failure| failure.branch.as_deref())),
        json_or_null(crash_file),
        json_or_null(error.as_deref()),
        outcome.determinism_checks,
    )
}

/// Runs the command line `args` (without the program name) over `targets`,
/// writing the target list to `out` and every log line to `err`, and returns
/// the exit code.
fn run_with(
    targets: &[SeedTarget],
    args: &[OsString],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let usage = |err: &mut dyn Write, message: &str| {
        let _ = write!(err, "minifuzz: {message}\n{USAGE}");
        EXIT_USAGE
    };
    let args = match args
        .iter()
        .map(|arg| arg.clone().into_string())
        .collect::<Result<Vec<String>, _>>()
    {
        Ok(args) => args,
        Err(arg) => return usage(err, &format!("{arg:?} is not UTF-8")),
    };
    let options = match parse(&args) {
        Ok(options) => options,
        Err(message) => return usage(err, &message),
    };
    if options.list_targets {
        let listed = targets
            .iter()
            .filter(|target| options.all_targets || is_fast_target(target.name));
        for target in listed {
            if let Err(error) = writeln!(out, "{}", target.name) {
                return usage(err, &error.to_string());
            }
        }
        return EXIT_OK;
    }
    let name = options.target.as_deref().unwrap_or_default();
    let Some(target) = targets.iter().find(|target| target.name == name) else {
        return usage(err, &format!("unknown target {name}; see --list-targets"));
    };
    let mut outputs = [None, None];
    for (parts, file) in outputs
        .iter_mut()
        .zip([&options.crash_out, &options.report_json])
    {
        let Some(file) = file else { continue };
        match output_parts(file) {
            Ok(found) => *parts = Some(found),
            Err(error) => return usage(err, &format!("{}: {error}", file.display())),
        }
    }
    let [crash, json] = &outputs;
    // The replay file with its links resolved; a missing one is the read's
    // error below. The probe goes beside the report, never beside the replay
    // file, whose directory may be read-only.
    let replay_file = options
        .replay_file
        .as_ref()
        .and_then(|file| fs::canonicalize(file).ok());
    let replay_parts = replay_file
        .as_ref()
        .and_then(|file| Some((file.parent()?, file.file_name()?)));
    if let (Some((crash_dir, crash_name)), Some((json_dir, json_name))) = (crash, json) {
        match one_file((crash_dir, crash_name), (json_dir, json_name)) {
            Ok(false) => {}
            Ok(true) => return usage(err, "--crash-out and --report-json name one file"),
            Err(error) => {
                let file = options.crash_out.as_deref().unwrap_or(Path::new(""));
                return usage(err, &format!("{}: {error}", file.display()));
            }
        }
    }
    if let (Some((json_dir, json_name)), Some(replay_parts)) = (json, replay_parts) {
        match one_file((json_dir, json_name), replay_parts) {
            Ok(false) => {}
            Ok(true) => return usage(err, "--report-json names the --replay-file"),
            Err(error) => {
                let file = options.report_json.as_deref().unwrap_or(Path::new(""));
                return usage(err, &format!("{}: {error}", file.display()));
            }
        }
    }

    // A replay runs its one input once.
    let determinism_every = if options.replay_file.is_some() {
        0
    } else {
        options
            .determinism_every
            .unwrap_or(DEFAULT_DETERMINISM_EVERY)
    };
    let start = Instant::now();
    let (outcome, seed) = if let Some(file) = &options.replay_file {
        match read_bounded(file) {
            Ok(Some(bytes)) => (replay(target, bytes), None),
            Ok(None) => {
                return usage(
                    err,
                    &format!("{}: more than {MAX_REPLAY_BYTES} bytes", file.display()),
                );
            }
            Err(error) => return usage(err, &format!("{}: {error}", file.display())),
        }
    } else {
        let mut builder = Builder::default();
        let seed = match &options.reproduce {
            Some(token) => {
                builder = builder.with_reproduce(token);
                None
            }
            None => {
                let seed = match options.seed {
                    Some(seed) => seed,
                    None => match os_seed() {
                        Ok(seed) => seed,
                        Err(error) => return usage(err, &format!("no OS entropy: {error}")),
                    },
                };
                builder = builder.with_seed(seed);
                if let Some((k, total)) = options.partition {
                    builder = builder.with_partition(k, total);
                }
                Some(seed)
            }
        };
        // The limit caps the minimum, so it is set after it.
        builder =
            builder.with_min_iterations(options.min_iterations.unwrap_or(DEFAULT_MIN_ITERATIONS));
        builder = match options.limit {
            Some(limit) => builder.with_search_limit(limit),
            None => builder.with_search_time(Duration::from_secs(
                options.budget.unwrap_or(DEFAULT_BUDGET_SECS),
            )),
        };
        let _ = writeln!(
            err,
            "minifuzz: {name}: seed {}",
            seed.map_or_else(|| "none (--reproduce)".to_string(), |s| s.to_string())
        );
        (search(target, builder, determinism_every), seed)
    };
    let elapsed = start.elapsed();

    let mut code = if outcome.failure.is_some() {
        EXIT_FAILURE
    } else {
        EXIT_OK
    };
    let mut crash_file = None;
    if let (Some(_), Some(file)) = (&outcome.failure, &options.crash_out) {
        match write_output(file, &outcome.last_input) {
            Ok(()) => crash_file = file.to_str(),
            Err(error) => {
                let _ = writeln!(err, "minifuzz: {}: {error}", file.display());
                code = EXIT_USAGE;
            }
        }
    }
    if let Some(file) = &options.report_json {
        let json = report(name, &outcome, elapsed, seed, crash_file, determinism_every);
        if let Err(error) = write_output(file, json.as_bytes()) {
            let _ = writeln!(err, "minifuzz: {}: {error}", file.display());
            code = EXIT_USAGE;
        }
    }
    match &outcome.failure {
        Some(failure) => {
            let _ = writeln!(
                err,
                "minifuzz: {name}: FAIL after {} inputs (MINIFUZZ_BRANCH = {}, crash file {}): {}",
                outcome.iterations,
                failure.branch.as_deref().unwrap_or("none"),
                crash_file.unwrap_or("none"),
                failure.message.lines().next().unwrap_or_default(),
            );
        }
        None => {
            let checks = if determinism_every > 0 {
                format!(", {} of them run twice", outcome.determinism_checks)
            } else {
                String::new()
            };
            let _ = writeln!(
                err,
                "minifuzz: {name}: pass, {} inputs in {} ms{checks}",
                outcome.iterations,
                elapsed.as_millis()
            );
        }
    }
    code
}

/// Runs the command line `args` (without the program name) over `targets` on
/// the process's stdout and stderr, and returns the exit code: [`EXIT_OK`],
/// [`EXIT_FAILURE`] or [`EXIT_USAGE`].
pub fn run(targets: &[SeedTarget], args: &[OsString]) -> ExitCode {
    ExitCode::from(run_with(
        targets,
        args,
        &mut io::stdout(),
        &mut io::stderr(),
    ))
}

/// The `main` of a runner over `targets`.
pub fn main(targets: &[SeedTarget]) -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    run(targets, &args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_digest::RecordedRunner as _, seed_gen::SeedSummary};
    use commonware_runtime::{Spawner as _, Supervisor as _, deterministic};
    use commonware_utils::FuzzRng;
    use std::cell::{Cell, RefCell};

    const MIN_BYTES: usize = 64;
    const MAX_BYTES: usize = 128;

    thread_local! {
        static LENGTHS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
        static COUNT: Cell<u64> = const { Cell::new(0) };
        static CALLS: Cell<u64> = const { Cell::new(0) };
    }

    fn record(bytes: &[u8]) {
        LENGTHS.with(|lengths| lengths.borrow_mut().push(bytes.len()));
    }

    fn take_lengths() -> Vec<usize> {
        LENGTHS.with(|lengths| std::mem::take(&mut *lengths.borrow_mut()))
    }

    /// Counts its inputs and keeps nothing else, for runs with many inputs.
    fn count(_: &[u8]) {
        COUNT.with(|count| count.set(count.get() + 1));
    }

    fn take_count() -> u64 {
        COUNT.with(|count| count.replace(0))
    }

    fn panics(_: &[u8]) {
        panic!("planted failure on every input");
    }

    /// Planted state that leaks from one run into the next: panics on every
    /// second call on this thread, whatever the input.
    fn flips(bytes: &[u8]) {
        record(bytes);
        let call = CALLS.with(|calls| calls.replace(calls.get() + 1));
        assert!(call.is_multiple_of(2), "planted failure on a second call");
    }

    /// Panics on about one input in four: those whose last byte is a multiple
    /// of four.
    fn fails_on_last_byte(bytes: &[u8]) {
        record(bytes);
        assert!(
            !bytes.last().is_some_and(|b| b % 4 == 0),
            "planted failure\nsecond line"
        );
    }

    /// Records one run digest of its input.
    fn digests_input(bytes: &[u8]) {
        record(bytes);
        run_digest::record(|| format!("{bytes:02x?}"));
    }

    /// Planted state that leaks from one run into the next without a panic:
    /// records one run digest that counts the earlier calls on this thread.
    fn digests_calls(bytes: &[u8]) {
        record(bytes);
        let call = CALLS.with(|calls| calls.replace(calls.get() + 1));
        run_digest::record(|| format!("call {call}"));
    }

    /// Runs one deterministic runtime seeded by the input and records its
    /// digest. With `leak`, every second call on this thread spawns one more
    /// task, so the runtime's events depend on an earlier run.
    fn runtime(bytes: &[u8], leak: bool) {
        record(bytes);
        let call = CALLS.with(|calls| calls.replace(calls.get() + 1));
        let planted = leak && !call.is_multiple_of(2);
        let config = deterministic::Config::new().with_rng(FuzzRng::new(bytes.to_vec()));
        deterministic::Runner::new(config).start_recorded(move |context| async move {
            context.child("work").spawn(|_| async {}).await.unwrap();
            if planted {
                context.child("planted").spawn(|_| async {}).await.unwrap();
            }
        });
    }

    fn runtime_healthy(bytes: &[u8]) {
        runtime(bytes, false);
    }

    fn runtime_leaks(bytes: &[u8]) {
        runtime(bytes, true);
    }

    fn no_seeds(_: usize) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn no_summary(_: &[u8]) -> Result<SeedSummary, String> {
        Err("unused".to_string())
    }

    fn target(name: &'static str, execute: fn(&[u8])) -> SeedTarget {
        SeedTarget {
            name,
            family: "synthetic",
            prefix_len: None,
            min_bytes: MIN_BYTES,
            max_bytes: MAX_BYTES,
            required_axes: &[],
            generate: no_seeds,
            inspect: no_summary,
            execute,
        }
    }

    /// A framed target whose shortest input exceeds its `min_bytes` and its
    /// `max_bytes`.
    fn framed() -> SeedTarget {
        SeedTarget {
            prefix_len: Some(100),
            min_bytes: 10,
            max_bytes: 50,
            ..target("framed", record)
        }
    }

    fn targets() -> [SeedTarget; 7] {
        [
            target("exp_simplex_cert_mock_fast", record),
            target("exp_simplex_cert_mock_hb", record),
            target("counts", count),
            target("fails", fails_on_last_byte),
            framed(),
            target("panics", panics),
            target("passes", record),
        ]
    }

    /// Runs the command line `args` with an empty record of inputs.
    fn cli(args: &[&str]) -> (u8, String, String) {
        cli_over(&targets(), args)
    }

    /// Runs the command line `args` over `targets` with an empty record of
    /// inputs and calls.
    fn cli_over(targets: &[SeedTarget], args: &[&str]) -> (u8, String, String) {
        take_lengths();
        take_count();
        CALLS.with(|calls| calls.set(0));
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(targets, &args, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("minifuzz-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The sorted names in `dir`.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn arg(path: &Path) -> &str {
        path.to_str().unwrap()
    }

    /// The value of `key` in the one-line JSON object `json`, as written.
    fn field<'a>(json: &'a str, key: &str) -> &'a str {
        let start = json.find(&format!("\"{key}\":")).unwrap() + key.len() + 3;
        let rest = &json[start..];
        let end = match rest.strip_prefix('"') {
            Some(text) => text.find('"').unwrap() + 2,
            None => rest.find([',', '}']).unwrap(),
        };
        &rest[..end]
    }

    #[test]
    fn the_filter_skips_coverage_feedback_and_real_cryptography() {
        for name in [
            "exp_simplex_cert_mock_hb",
            "exp_simplex_cert_mock_state_cov",
            "exp_simplex_cert_mock_hb_state_cov",
            "exp_simplex_cert_mock_twins_mutator_hb",
            "exp_simplex_cert_mock_twins_campaign_state_cov",
            "exp_simplex_bls12381_vrf_audit",
            "exp_simplex_wots_c_blackout",
            "exp_simplex_ed25519_equivocation_evidence",
            "exp_simplex_secp256r1_proposal_switch",
        ] {
            assert!(!is_fast_target(name), "{name}");
        }
        for name in [
            "exp_simplex_cert_mock",
            "exp_simplex_cert_mock_fast",
            "exp_marshal_e2e_standard_deferred_cert_mock_compound",
            "exp_marshal_ancestry_stream",
            "stateful_db_sync",
            "stateful_probe",
            "transfers_invariants",
        ] {
            assert!(is_fast_target(name), "{name}");
        }
    }

    #[test]
    fn the_branch_token_is_read_from_the_failure_message() {
        let token = "0x0000000700000009000000a0";
        assert_eq!(
            branch_token(&format!("failure (MINIFUZZ_BRANCH = {token}):\nboom")).as_deref(),
            Some(token)
        );
        assert_eq!(
            branch_token(&format!(
                "failure (MINIFUZZ_BRANCH = {token}) (while sampling):\nboom"
            ))
            .as_deref(),
            Some(token)
        );
        assert_eq!(
            branch_token("failure (MINIFUZZ_BRANCH = 0x12):\nboom"),
            None
        );
        assert_eq!(branch_token("boom"), None);
        assert_eq!(inner_message("failure (x):\nboom\nmore"), "boom\nmore");
    }

    #[test]
    fn the_error_is_one_bounded_line() {
        assert_eq!(error_line("a\nb\tc"), "a b c");
        let long = "é".repeat(MAX_ERROR_CHARS + 10);
        assert_eq!(error_line(&long).chars().count(), MAX_ERROR_CHARS);
        assert_eq!(json_string("a\"b\\c\u{1}"), "\"a\\\"b\\\\c\\u0001\"");
    }

    #[test]
    fn list_targets_prints_only_target_names() {
        assert_eq!(
            cli(&["--list-targets"]),
            (
                EXIT_OK,
                "exp_simplex_cert_mock_fast\ncounts\nfails\nframed\npanics\npasses\n".to_string(),
                String::new()
            )
        );
        assert_eq!(
            cli(&["--list-targets", "--all-targets"]),
            (
                EXIT_OK,
                "exp_simplex_cert_mock_fast\nexp_simplex_cert_mock_hb\ncounts\nfails\nframed\npanics\npasses\n"
                    .to_string(),
                String::new()
            )
        );
    }

    #[test]
    fn bad_command_lines_are_usage_errors() {
        for args in [
            &[][..],
            &["--all-targets"],
            &["--list-targets", "--list-targets"],
            &["--list-targets", "--all-targets", "--all-targets"],
            &["--list-targets", "--target", "passes"],
            &["--target", "nope", "--limit", "1"],
            &["--target", ""],
            &["--target", "passes", "--target", "passes"],
            &["--target", "passes", "--budget", "5", "--limit", "5"],
            &["--target", "passes", "--budget", "0"],
            &["--target", "passes", "--budget", "18446744073709551615"],
            &["--target", "passes", "--limit", "0"],
            &["--target", "passes", "--min-iterations", "0"],
            &["--target", "passes", "--seed", "-1"],
            &["--target", "passes", "--partition", "2/2"],
            &["--target", "passes", "--partition", "0/0"],
            &["--target", "passes", "--partition", "1"],
            &["--target", "passes", "--reproduce", "0x12"],
            &[
                "--target",
                "passes",
                "--reproduce",
                "0000000700000009000000a0",
            ],
            &[
                "--target",
                "passes",
                "--reproduce",
                "0x0000000700000009000000a0",
                "--seed",
                "1",
            ],
            &[
                "--target",
                "passes",
                "--reproduce",
                "0x0000000700000009000000a0",
                "--partition",
                "0/2",
            ],
            &["--target", "passes", "--replay-file", "x", "--limit", "1"],
            &["--target", "passes", "--crash-out", ""],
            &["--target", "passes", "--limit"],
            &["--target", "passes", "--bogus"],
        ] {
            let (code, out, err) = cli(args);
            assert_eq!(code, EXIT_USAGE, "{args:?}");
            assert!(out.is_empty(), "{args:?}");
            assert!(err.contains("usage: minifuzz"), "{args:?}: {err}");
            assert!(take_lengths().is_empty(), "{args:?}");
        }
    }

    #[test]
    fn a_long_budget_and_a_limit_with_a_minimum_are_taken() {
        let args = ["--target", "passes", "--budget", "2592001"].map(String::from);
        assert_eq!(parse(&args).unwrap().budget, Some(2_592_001));
        for (limit, min, runs) in [("5", "2", 5), ("2", "5", 2)] {
            let (code, _, err) = cli(&[
                "--target",
                "passes",
                "--limit",
                limit,
                "--min-iterations",
                min,
                "--seed",
                "7",
            ]);
            assert_eq!(code, EXIT_OK, "{err}");
            assert_eq!(
                take_lengths().len(),
                runs,
                "--limit {limit} --min-iterations {min}"
            );
        }
    }

    #[test]
    fn a_framed_target_gets_exactly_its_shortest_input() {
        let framed = framed();
        let shortest = framed.shortest();
        assert!(shortest > framed.min_bytes && shortest > framed.max_bytes);
        let (code, _, err) = cli(&["--target", "framed", "--limit", "5", "--seed", "7"]);
        assert_eq!(code, EXIT_OK, "{err}");
        assert_eq!(take_lengths(), [shortest; 5]);
    }

    #[test]
    fn partitions_of_one_seed_start_at_their_own_branches() {
        let dir = scratch("partition");
        let json = dir.join("report.json");
        let branch = |partition: &str| {
            let (code, _, err) = cli(&[
                "--target",
                "panics",
                "--limit",
                "3",
                "--seed",
                "7",
                "--partition",
                partition,
                "--report-json",
                arg(&json),
            ]);
            assert_eq!(code, EXIT_FAILURE, "{partition}: {err}");
            let report = fs::read_to_string(&json).unwrap();
            let token = field(&report, "branch").trim_matches('"').to_string();
            assert!(is_branch_token(&token), "{partition}: {report}");
            token
        };
        let first = branch("0/2");
        assert_eq!(branch("0/2"), first);
        assert_ne!(branch("1/2"), first);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_passing_target_gets_inputs_within_its_bounds() {
        let dir = scratch("pass");
        let json = dir.join("report.json");
        let (code, out, _) = cli(&[
            "--target",
            "passes",
            "--limit",
            "10",
            "--seed",
            "7",
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_OK);
        assert!(out.is_empty());
        let lengths = take_lengths();
        assert_eq!(lengths.len(), 10);
        assert!(
            lengths
                .iter()
                .all(|len| (MIN_BYTES..=MAX_BYTES).contains(len)),
            "{lengths:?}"
        );
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "target"), "\"passes\"");
        assert_eq!(field(&report, "status"), "\"pass\"");
        assert_eq!(field(&report, "iterations"), "10");
        assert_eq!(field(&report, "seed"), "7");
        for key in ["branch", "crash_file", "error"] {
            assert_eq!(field(&report, key), "null", "{key}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_run_without_a_seed_reports_the_seed_it_drew() {
        let dir = scratch("seed");
        let json = dir.join("report.json");
        let (code, _, err) = cli(&[
            "--target",
            "passes",
            "--limit",
            "1",
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_OK);
        let report = fs::read_to_string(&json).unwrap();
        let seed = field(&report, "seed");
        assert!(seed.parse::<u64>().is_ok(), "{report}");
        assert!(err.contains(&format!("seed {seed}")), "{err}");
        assert_eq!(take_lengths().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_budget_runs_at_least_the_minimum_inputs() {
        let dir = scratch("budget");
        let json = dir.join("report.json");
        let (code, _, _) = cli(&[
            "--target",
            "counts",
            "--budget",
            "1",
            "--min-iterations",
            "3",
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_OK);
        let report = fs::read_to_string(&json).unwrap();
        let iterations: u64 = field(&report, "iterations").parse().unwrap();
        assert!(iterations >= 3, "{report}");
        let checks: u64 = field(&report, "determinism_checks").parse().unwrap();
        assert_eq!(checks, iterations / DEFAULT_DETERMINISM_EVERY, "{report}");
        assert_eq!(take_count(), iterations + checks);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failure_is_written_and_replays() {
        let dir = scratch("fail");
        let (crash, json) = (dir.join("crash.bin"), dir.join("report.json"));
        let (code, out, err) = cli(&[
            "--target",
            "fails",
            "--limit",
            "500",
            "--seed",
            "7",
            "--crash-out",
            arg(&crash),
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_FAILURE);
        assert!(out.is_empty());
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "status"), "\"fail\"");
        let branch = field(&report, "branch").trim_matches('"').to_string();
        assert!(is_branch_token(&branch), "{report}");
        assert_eq!(field(&report, "crash_file"), json_string(arg(&crash)));
        assert_eq!(
            field(&report, "error"),
            "\"planted failure second line\"",
            "{report}"
        );
        assert!(err.contains(&branch), "{err}");
        let bytes = fs::read(&crash).unwrap();
        assert!((MIN_BYTES..=MAX_BYTES).contains(&bytes.len()));
        assert_eq!(bytes.last().map(|b| b % 4), Some(0));
        let iterations: usize = field(&report, "iterations").parse().unwrap();
        let checks: usize = field(&report, "determinism_checks").parse().unwrap();
        assert_eq!(iterations + checks, take_lengths().len(), "{report}");

        let again = dir.join("again.json");
        let (code, _, _) = cli(&[
            "--target",
            "fails",
            "--reproduce",
            &branch,
            "--limit",
            "500",
            "--report-json",
            arg(&again),
        ]);
        assert_eq!(code, EXIT_FAILURE);
        let report = fs::read_to_string(&again).unwrap();
        assert_eq!(field(&report, "branch"), json_string(&branch));
        assert_eq!(field(&report, "seed"), "null");

        let replayed = dir.join("replayed.json");
        let (code, _, _) = cli(&[
            "--target",
            "fails",
            "--replay-file",
            arg(&crash),
            "--report-json",
            arg(&replayed),
        ]);
        assert_eq!(code, EXIT_FAILURE);
        let report = fs::read_to_string(&replayed).unwrap();
        assert_eq!(field(&report, "status"), "\"fail\"");
        assert_eq!(field(&report, "iterations"), "1");
        assert_eq!(field(&report, "branch"), "null");
        assert_eq!(take_lengths(), [bytes.len()]);
        assert_eq!(
            names(&dir),
            ["again.json", "crash.bin", "replayed.json", "report.json"]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_at_the_output_paths_are_refused_before_the_run() {
        use std::os::unix::fs::symlink;

        let dir = scratch("links");
        let sentinel = dir.join("sentinel");
        fs::write(&sentinel, b"keep").unwrap();
        let link = dir.join("link");
        symlink(&sentinel, &link).unwrap();
        let real = dir.join("real");
        fs::create_dir(&real).unwrap();
        let linked_dir = dir.join("linked");
        symlink(&real, &linked_dir).unwrap();
        for flag in ["--crash-out", "--report-json"] {
            for file in [
                link.clone(),
                linked_dir.join("out"),
                linked_dir.join(".").join("out"),
                PathBuf::from(format!("{}/", link.display())),
                real.clone(),
            ] {
                let (code, _, err) =
                    cli(&["--target", "fails", "--limit", "500", flag, arg(&file)]);
                assert_eq!(code, EXIT_USAGE, "{flag} {}: {err}", file.display());
                assert!(take_lengths().is_empty(), "{flag} {}", file.display());
            }
        }
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
        assert!(fs::read_dir(&real).unwrap().next().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_replay_file_runs_once_within_its_bound() {
        let dir = scratch("replay");
        let (input, json) = (dir.join("input.bin"), dir.join("report.json"));
        for len in [70, MAX_REPLAY_BYTES as usize] {
            fs::write(&input, vec![1u8; len]).unwrap();
            let (code, _, err) = cli(&[
                "--target",
                "passes",
                "--replay-file",
                arg(&input),
                "--report-json",
                arg(&json),
            ]);
            assert_eq!(code, EXIT_OK, "{len}: {err}");
            assert_eq!(take_lengths(), [len]);
            let report = fs::read_to_string(&json).unwrap();
            assert_eq!(field(&report, "status"), "\"pass\"");
            assert_eq!(field(&report, "iterations"), "1");
            assert_eq!(field(&report, "seed"), "null");
            assert_eq!(field(&report, "determinism_every"), "0");
            assert_eq!(field(&report, "determinism_checks"), "0");
        }
        fs::write(&input, vec![1u8; MAX_REPLAY_BYTES as usize + 1]).unwrap();
        let missing = dir.join("missing.bin");
        for file in [&input, &missing] {
            let (code, _, err) = cli(&["--target", "passes", "--replay-file", arg(file)]);
            assert_eq!(code, EXIT_USAGE, "{}: {err}", file.display());
            assert!(err.contains(arg(file)), "{err}");
            assert!(take_lengths().is_empty(), "{}", file.display());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn paths_that_do_not_end_in_a_file_name_are_refused() {
        let dir = scratch("trailing");
        for flag in ["--crash-out", "--report-json"] {
            for end in ["crash.bin/", "crash.bin/.", "."] {
                let file = format!("{}/{end}", dir.display());
                let (code, _, err) = cli(&["--target", "fails", "--limit", "500", flag, &file]);
                assert_eq!(code, EXIT_USAGE, "{flag} {file}: {err}");
                assert!(take_lengths().is_empty(), "{flag} {file}");
            }
        }
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn two_names_of_one_file_are_refused_before_the_run() {
        let dir = scratch("alias");
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        let input = dir.join("input.bin");
        fs::write(&input, b"keep").unwrap();
        let crash = dir.join("crash.bin");
        let failing = |crash: &Path, json: &Path| {
            cli(&[
                "--target",
                "fails",
                "--limit",
                "500",
                "--crash-out",
                arg(crash),
                "--report-json",
                arg(json),
            ])
        };
        let pairs = vec![
            (crash.clone(), crash.clone()),
            (crash.clone(), dir.join(".").join("crash.bin")),
            (crash.clone(), sub.join("..").join("crash.bin")),
        ];
        #[cfg(unix)]
        let pairs = {
            let up = dir.join("up");
            std::os::unix::fs::symlink(&dir, &up).unwrap();
            let mut pairs = pairs;
            pairs.push((sub.join("crash.bin"), up.join("sub").join("crash.bin")));
            pairs
        };
        for (crash, json) in &pairs {
            let (code, _, err) = failing(crash, json);
            assert_eq!(
                code,
                EXIT_USAGE,
                "{} {}: {err}",
                crash.display(),
                json.display()
            );
            assert!(take_lengths().is_empty(), "{}", json.display());
        }
        let json = sub.join("..").join("input.bin");
        let (code, _, err) = cli(&[
            "--target",
            "fails",
            "--replay-file",
            arg(&input),
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_USAGE, "{err}");
        assert!(take_lengths().is_empty());
        assert_eq!(fs::read(&input).unwrap(), b"keep");
        assert!(names(&sub).is_empty());
        let expected: &[&str] = if cfg!(unix) {
            &["input.bin", "sub", "up"]
        } else {
            &["input.bin", "sub"]
        };
        assert_eq!(names(&dir), expected);

        // Names that differ only in case are one file where the file system
        // folds case and two files where it does not.
        fs::write(dir.join("probe"), b"").unwrap();
        let folds = dir.join("PROBE").exists();
        fs::remove_file(dir.join("probe")).unwrap();
        let upper = dir.join("CRASH.bin");
        let (code, _, err) = failing(&crash, &upper);
        if folds {
            assert_eq!(code, EXIT_USAGE, "{err}");
            assert!(take_lengths().is_empty());
        } else {
            assert_eq!(code, EXIT_FAILURE, "{err}");
            let report = fs::read_to_string(&upper).unwrap();
            assert_eq!(field(&report, "status"), "\"fail\"");
            let last = take_lengths().last().copied();
            assert_eq!(Some(fs::read(&crash).unwrap().len()), last);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writing_an_output_keeps_the_files_beside_it() {
        let dir = scratch("beside");
        let pid = std::process::id();
        let (crash, json) = (dir.join("crash.bin"), dir.join("report.json"));
        // `.report.json.<pid>.0.next` is the name the probe beside the crash
        // file looks for and the report's first new-file name.
        let beside = [
            dir.join(".report.json.next"),
            dir.join(format!(".report.json.{pid}.0.next")),
        ];
        for file in &beside {
            fs::write(file, b"keep").unwrap();
        }
        let (code, _, err) = cli(&[
            "--target",
            "fails",
            "--limit",
            "500",
            "--seed",
            "7",
            "--crash-out",
            arg(&crash),
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_FAILURE, "{err}");
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "status"), "\"fail\"");
        assert_eq!(field(&report, "crash_file"), json_string(arg(&crash)));
        assert_eq!(
            Some(fs::read(&crash).unwrap().len()),
            take_lengths().last().copied()
        );
        for file in &beside {
            assert_eq!(fs::read(file).unwrap(), b"keep", "{}", file.display());
        }
        assert_eq!(names(&dir).len(), 4, "{:?}", names(&dir));

        // The name the probe beside the report looks for beside the replay file.
        let input = dir.join("input.bin");
        fs::write(&input, [1u8; 70]).unwrap();
        let twin = dir.join(format!(".input.bin.{pid}.0.next"));
        fs::write(&twin, b"keep").unwrap();
        let replayed = dir.join("replayed.json");
        let (code, _, err) = cli(&[
            "--target",
            "passes",
            "--replay-file",
            arg(&input),
            "--report-json",
            arg(&replayed),
        ]);
        assert_eq!(code, EXIT_OK, "{err}");
        assert_eq!(take_lengths(), [70]);
        assert_eq!(fs::read(&twin).unwrap(), b"keep");
        assert_eq!(names(&dir).len(), 7, "{:?}", names(&dir));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bad_determinism_options_are_usage_errors() {
        for args in [
            &["--target", "passes", "--determinism-every", "-1"][..],
            &["--target", "passes", "--determinism-every", "x"],
            &["--target", "passes", "--determinism-every"],
            &[
                "--target",
                "passes",
                "--determinism-every",
                "1",
                "--determinism-every",
                "1",
            ],
            &[
                "--target",
                "passes",
                "--replay-file",
                "x",
                "--determinism-every",
                "1",
            ],
            &["--list-targets", "--determinism-every", "1"],
        ] {
            let (code, out, err) = cli(args);
            assert_eq!(code, EXIT_USAGE, "{args:?}");
            assert!(out.is_empty(), "{args:?}");
            assert!(err.contains("usage: minifuzz"), "{args:?}: {err}");
            assert!(take_lengths().is_empty(), "{args:?}");
        }
    }

    /// Without `--determinism-every` one input in
    /// [`DEFAULT_DETERMINISM_EVERY`] runs twice; with `--determinism-every 0`
    /// none does. The report names the rate and the checks
    /// either way, and the log line counts the checks only when the rate is
    /// above 0.
    #[test]
    fn determinism_checks_sample_inputs_by_default() {
        let dir = scratch("determinism-default");
        let json = dir.join("report.json");
        let limit = 2 * DEFAULT_DETERMINISM_EVERY;
        let limit_arg = limit.to_string();
        for (extra, every, checks) in [
            (&[][..], DEFAULT_DETERMINISM_EVERY, 2),
            (&["--determinism-every", "0"], 0, 0),
        ] {
            let mut args = vec![
                "--target",
                "passes",
                "--limit",
                &limit_arg,
                "--seed",
                "7",
                "--report-json",
                arg(&json),
            ];
            args.extend_from_slice(extra);
            let (code, _, err) = cli(&args);
            assert_eq!(code, EXIT_OK, "{extra:?}: {err}");
            assert_eq!(take_lengths().len() as u64, limit + checks, "{extra:?}");
            let report = fs::read_to_string(&json).unwrap();
            assert_eq!(field(&report, "iterations"), limit_arg, "{report}");
            assert!(
                report.ends_with(&format!(
                    ",\"error\":null,\"determinism_every\":{every},\"determinism_checks\":{checks}}}\n"
                )),
                "{extra:?}: {report}"
            );
            assert!(
                err.contains(&format!("minifuzz: passes: pass, {limit} inputs in ")),
                "{err}"
            );
            let end = if every > 0 {
                format!(" ms, {checks} of them run twice\n")
            } else {
                " ms\n".to_string()
            };
            assert!(err.ends_with(&end), "{extra:?}: {err}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// Every third input runs twice with the same bytes; the re-runs count as
    /// checks, not as inputs.
    #[test]
    fn determinism_checks_run_every_nth_input_twice() {
        let dir = scratch("determinism-every");
        let json = dir.join("report.json");
        let (code, _, err) = cli(&[
            "--target",
            "passes",
            "--limit",
            "10",
            "--seed",
            "7",
            "--determinism-every",
            "3",
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_OK, "{err}");
        let lengths = take_lengths();
        assert_eq!(lengths.len(), 13, "{lengths:?}");
        for pair in [2, 6, 10] {
            assert_eq!(lengths[pair], lengths[pair + 1], "{lengths:?}");
        }
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "iterations"), "10");
        assert_eq!(field(&report, "determinism_checks"), "3");
        assert!(
            report.ends_with(",\"determinism_every\":3,\"determinism_checks\":3}\n"),
            "{report}"
        );
        assert!(err.contains("pass, 10 inputs in "), "{err}");
        assert!(err.ends_with(" ms, 3 of them run twice\n"), "{err}");
        fs::remove_dir_all(dir).unwrap();
    }

    /// Planted nondeterminism: a target whose state leaks from one run into
    /// the next fails the check on its first input, and the failure's branch
    /// with the option reproduces it. Without the option the same target fails
    /// only on its second input, as an ordinary failure. Checking every second
    /// input, the second one panics on its first run and passes on the next.
    #[test]
    fn a_determinism_check_catches_a_target_that_keeps_state() {
        let dir = scratch("determinism-planted");
        let (crash, json) = (dir.join("crash.bin"), dir.join("report.json"));
        let flipping = [target("flips", flips)];
        let (code, _, err) = cli_over(
            &flipping,
            &[
                "--target",
                "flips",
                "--limit",
                "5",
                "--seed",
                "7",
                "--determinism-every",
                "1",
                "--crash-out",
                arg(&crash),
                "--report-json",
                arg(&json),
            ],
        );
        assert_eq!(code, EXIT_FAILURE, "{err}");
        let lengths = take_lengths();
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "status"), "\"fail\"");
        assert!(
            field(&report, "error").starts_with(&format!("\"{DETERMINISM_MISMATCH}: ")),
            "{report}"
        );
        assert_eq!(field(&report, "iterations"), "1");
        assert_eq!(field(&report, "determinism_checks"), "1");
        assert_eq!(lengths.len(), 2, "{lengths:?}");
        assert_eq!(fs::read(&crash).unwrap().len(), lengths[0]);
        assert!(err.contains(DETERMINISM_MISMATCH), "{err}");
        let branch = field(&report, "branch").trim_matches('"').to_string();
        assert!(is_branch_token(&branch), "{report}");

        let again = dir.join("again.json");
        let (code, _, err) = cli_over(
            &flipping,
            &[
                "--target",
                "flips",
                "--reproduce",
                &branch,
                "--limit",
                "5",
                "--determinism-every",
                "1",
                "--report-json",
                arg(&again),
            ],
        );
        assert_eq!(code, EXIT_FAILURE, "{err}");
        let report = fs::read_to_string(&again).unwrap();
        assert!(
            field(&report, "error").starts_with(&format!("\"{DETERMINISM_MISMATCH}: ")),
            "{report}"
        );

        let plain = dir.join("plain.json");
        let (code, _, err) = cli_over(
            &flipping,
            &[
                "--target",
                "flips",
                "--limit",
                "5",
                "--seed",
                "7",
                "--report-json",
                arg(&plain),
            ],
        );
        assert_eq!(code, EXIT_FAILURE, "{err}");
        let report = fs::read_to_string(&plain).unwrap();
        assert_eq!(field(&report, "iterations"), "2");
        assert_eq!(
            field(&report, "error"),
            "\"planted failure on a second call\"",
            "{report}"
        );

        let second = dir.join("second.json");
        let (code, _, err) = cli_over(
            &flipping,
            &[
                "--target",
                "flips",
                "--limit",
                "5",
                "--seed",
                "7",
                "--determinism-every",
                "2",
                "--report-json",
                arg(&second),
            ],
        );
        assert_eq!(code, EXIT_FAILURE, "{err}");
        let report = fs::read_to_string(&second).unwrap();
        assert!(
            field(&report, "error").starts_with(&format!(
                "\"{DETERMINISM_MISMATCH}: the input panicked, then passed when it ran again: "
            )),
            "{report}"
        );
        assert_eq!(field(&report, "iterations"), "2");
        assert_eq!(field(&report, "determinism_checks"), "1");
        fs::remove_dir_all(dir).unwrap();
    }

    /// Deterministic targets keep their verdicts under the check: one that
    /// passes passes with every input run twice, and one that panics fails
    /// with its own message, not a mismatch.
    #[test]
    fn a_determinism_check_keeps_the_verdict_of_a_deterministic_target() {
        let dir = scratch("determinism-healthy");
        let json = dir.join("report.json");
        let (code, _, err) = cli(&[
            "--target",
            "passes",
            "--limit",
            "5",
            "--seed",
            "7",
            "--determinism-every",
            "1",
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_OK, "{err}");
        let lengths = take_lengths();
        assert_eq!(lengths.len(), 10, "{lengths:?}");
        assert!(
            lengths.chunks(2).all(|pair| pair[0] == pair[1]),
            "{lengths:?}"
        );
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "determinism_checks"), "5");

        let (code, _, err) = cli(&[
            "--target",
            "fails",
            "--limit",
            "500",
            "--seed",
            "7",
            "--determinism-every",
            "1",
            "--report-json",
            arg(&json),
        ]);
        assert_eq!(code, EXIT_FAILURE, "{err}");
        let lengths = take_lengths();
        assert_eq!(lengths.len() % 2, 0, "{lengths:?}");
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(
            field(&report, "error"),
            "\"planted failure second line\"",
            "{report}"
        );
        assert_eq!(
            field(&report, "determinism_checks"),
            field(&report, "iterations")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// Two passing runs of one input that record different run digests fail
    /// the check. A target whose
    /// digests depend only on its input passes, and without the check the
    /// leaking target passes too.
    #[test]
    fn a_determinism_check_compares_the_run_digests() {
        let dir = scratch("determinism-digests");
        let json = dir.join("report.json");
        let targets = [
            target("digests_input", digests_input),
            target("digests_calls", digests_calls),
        ];
        let run = |name: &str, every: &str| {
            cli_over(
                &targets,
                &[
                    "--target",
                    name,
                    "--limit",
                    "5",
                    "--seed",
                    "7",
                    "--determinism-every",
                    every,
                    "--report-json",
                    arg(&json),
                ],
            )
        };
        let (code, _, err) = run("digests_input", "1");
        assert_eq!(code, EXIT_OK, "{err}");
        assert_eq!(take_lengths().len(), 10);
        let report = fs::read_to_string(&json).unwrap();
        assert_eq!(field(&report, "determinism_checks"), "5", "{report}");

        let (code, _, err) = run("digests_calls", "1");
        assert_eq!(code, EXIT_FAILURE, "{err}");
        assert_eq!(take_lengths().len(), 2);
        let report = fs::read_to_string(&json).unwrap();
        assert!(
            field(&report, "error")
                .starts_with(&format!("\"{DETERMINISM_MISMATCH}: run digests differed: ")),
            "{report}"
        );
        assert_eq!(field(&report, "iterations"), "1", "{report}");
        assert_eq!(field(&report, "determinism_checks"), "1", "{report}");

        let (code, _, err) = run("digests_calls", "0");
        assert_eq!(code, EXIT_OK, "{err}");
        assert_eq!(take_lengths().len(), 5);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Planted nondeterminism in a deterministic runtime: a target that spawns
    /// one more task on every second run changes its run digest without a
    /// panic and fails the check. The same target without the planted task
    /// records one digest per run and passes.
    #[test]
    fn a_determinism_check_catches_a_runtime_that_depends_on_an_earlier_run() {
        let dir = scratch("determinism-runtime");
        let json = dir.join("report.json");
        let targets = [
            target("runtime_healthy", runtime_healthy),
            target("runtime_leaks", runtime_leaks),
        ];
        let ((), digests) = run_digest::capture(|| runtime_healthy(&[1; MIN_BYTES]));
        assert_eq!(digests.len(), 1, "{digests:?}");
        take_lengths();
        for (name, code) in [
            ("runtime_healthy", EXIT_OK),
            ("runtime_leaks", EXIT_FAILURE),
        ] {
            let (found, _, err) = cli_over(
                &targets,
                &[
                    "--target",
                    name,
                    "--limit",
                    "3",
                    "--seed",
                    "7",
                    "--determinism-every",
                    "1",
                    "--report-json",
                    arg(&json),
                ],
            );
            assert_eq!(found, code, "{name}: {err}");
            let report = fs::read_to_string(&json).unwrap();
            if code == EXIT_FAILURE {
                assert!(
                    field(&report, "error").starts_with(&format!("\"{DETERMINISM_MISMATCH}: ")),
                    "{report}"
                );
            } else {
                assert_eq!(field(&report, "determinism_checks"), "3", "{report}");
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
