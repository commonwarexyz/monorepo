//! Write one trace file per seed.
//!
//! Usage: commonware-differential <out-dir> <first-seed> <count> [main|edges] [max-ops-per-run]
//!        commonware-differential pure <out-dir> <seed> <count-per-function>
//!        commonware-differential std <out-dir> <seed> <count>
//!        commonware-differential forward <out-dir> <seed> <count>
//!        commonware-differential raw <out-dir> <seed> <count>
//!        commonware-differential async <out-dir> <seed> <count>
//!        commonware-differential search <metadata|journal|paged|metadata-shrink> <seed> <count>
//!            [all|one|one-all] [adversary]
//!        commonware-differential search-check <expected-classes-file>

use commonware_differential::{
    Mode, check_classes, crash_search_at, empty_limits, removed_resize, trace, write_async_cases,
    write_cases, write_forward_cases, write_raw_cases, write_std_cases,
};
use std::{env, fs, path::PathBuf};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("pure") {
        assert!(
            args.len() == 5,
            "usage: {} pure <out-dir> <seed> <count>",
            args[0]
        );
        let seed: u64 = args[3].parse().expect("seed");
        let count: usize = args[4].parse().expect("count");
        write_cases(&PathBuf::from(&args[2]), seed, count);
        return;
    }
    if args.get(1).map(String::as_str) == Some("forward") {
        assert!(
            args.len() == 5,
            "usage: {} forward <out-dir> <seed> <count>",
            args[0]
        );
        let seed: u64 = args[3].parse().expect("seed");
        let count: usize = args[4].parse().expect("count");
        write_forward_cases(&PathBuf::from(&args[2]), seed, count);
        return;
    }
    if args.get(1).map(String::as_str) == Some("raw") {
        assert!(
            args.len() == 5,
            "usage: {} raw <out-dir> <seed> <count>",
            args[0]
        );
        let seed: u64 = args[3].parse().expect("seed");
        let count: usize = args[4].parse().expect("count");
        write_raw_cases(&PathBuf::from(&args[2]), seed, count);
        return;
    }
    if args.get(1).map(String::as_str) == Some("async") {
        assert!(
            args.len() == 5,
            "usage: {} async <out-dir> <seed> <count>",
            args[0]
        );
        let seed: u64 = args[3].parse().expect("seed");
        let count: usize = args[4].parse().expect("count");
        write_async_cases(&PathBuf::from(&args[2]), seed, count);
        return;
    }
    if args.get(1).map(String::as_str) == Some("search") {
        let usage = format!(
            "usage: {} search <metadata|journal|paged|metadata-shrink> <seed> <count> \
             [all|one|one-all] [adversary]",
            args[0]
        );
        assert!((5..=7).contains(&args.len()), "{usage}");
        let seed: u64 = args[3].parse().expect("seed");
        let count: usize = args[4].parse().expect("count");
        // all: every script, no stop at the first broken promise. one: one crash before the
        // checked open, no second crash of the open. one-all: both. adversary: the adversary
        // of the checksum runs, and its classes read "outside scope: checksum coincidence".
        let flags: Vec<&str> = args[5..].iter().map(String::as_str).collect();
        for f in &flags {
            assert!(
                matches!(*f, "all" | "one" | "one-all" | "adversary"),
                "unknown flag {f}: {usage}"
            );
        }
        let depth = if flags.iter().any(|f| matches!(*f, "one" | "one-all")) {
            1
        } else {
            2
        };
        let stop = !flags.iter().any(|f| matches!(*f, "all" | "one-all"));
        let adversary = flags.contains(&"adversary");
        let r = crash_search_at(&args[2], seed, count, stop, depth, adversary);
        println!(
            "{}: {} scripts, {} lives, {} checked opens, {} complements, {} discarded \
             (checksum coincidence), adversary {} candidates, {} solved, {} reruns \
             ({} diverged), {:.1} s",
            args[2],
            r.scripts,
            r.stats.lives,
            r.stats.checks,
            r.stats.pairs,
            r.stats.discarded,
            r.stats.candidates,
            r.stats.solved,
            r.stats.reruns,
            r.stats.diverged,
            r.seconds
        );
        if let Some(first) = &r.stats.first_discarded {
            println!("first discarded run: {first}");
        }
        for f in &r.findings {
            println!(
                "FINDING {} (first at script {}):\n{}",
                f.class, f.script, f.text
            );
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("search-check") {
        assert!(
            args.len() == 3,
            "usage: {} search-check <expected-classes-file>",
            args[0]
        );
        let expected = fs::read_to_string(&args[2]).expect("read the expected classes");
        let (summary, diff) = check_classes(&expected);
        for line in summary.iter().chain(&diff) {
            println!("{line}");
        }
        if !diff.is_empty() {
            eprintln!(
                "the crash search differs from {}: + a class no line lists, - a listed class \
                 not shown",
                args[2]
            );
            std::process::exit(1);
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("std") {
        assert!(
            args.len() == 5,
            "usage: {} std <out-dir> <seed> <count>",
            args[0]
        );
        let seed: u64 = args[3].parse().expect("seed");
        let count: usize = args[4].parse().expect("count");
        write_std_cases(&PathBuf::from(&args[2]), seed, count);
        return;
    }
    assert!(
        args.len() >= 4,
        "usage: {} <out-dir> <first-seed> <count> [main|edges]",
        args[0]
    );
    let dir = PathBuf::from(&args[1]);
    let first: u64 = args[2].parse().expect("first seed");
    let count: u64 = args[3].parse().expect("count");
    let mode = match args.get(4).map(String::as_str) {
        None | Some("main") => Mode::Main,
        Some("edges") => Mode::Edges,
        Some(other) => panic!("unknown mode {other}"),
    };
    let max_ops: usize = args.get(5).map_or(40, |s| s.parse().expect("max ops"));
    fs::create_dir_all(&dir).expect("create output directory");
    if mode == Mode::Edges {
        let path = dir.join("scenario-removed-resize.txt");
        fs::write(&path, removed_resize(3)).expect("write trace");
        let path = dir.join("scenario-empty-limits.txt");
        fs::write(&path, empty_limits(3)).expect("write trace");
    }
    for seed in first..first + count {
        let path = dir.join(format!("trace-{seed}.txt"));
        fs::write(&path, trace(seed, mode, max_ops)).expect("write trace");
    }
}
