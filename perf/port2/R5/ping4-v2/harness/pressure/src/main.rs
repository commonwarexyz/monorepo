mod network;
mod sched2;
mod scheduler;
mod storage;

use commonware_runtime::iouring;
use serde_json::Value;
use std::{env, process::ExitCode, time::Duration};

const RING_SIZE: u32 = 1024;
const STORAGE_DEPTH: u32 = 1024;

const CASES: &[(&str, fn() -> Value)] = &[
    ("idle-conns-2000", || network::idle(2000, 4)),
    ("idle-conns-8000", || network::idle(8000, 8)),
    ("io-storm-4096", network::storm),
    ("storage-cold-4096", storage::cold),
    ("fan-out", scheduler::fan_out),
    ("yield", scheduler::yield_tasks),
    ("global-transfer", scheduler::global_transfer),
    ("timer-heavy", scheduler::timer_heavy),
];

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.as_slice() == ["--list"] || args.as_slice() == ["--list-scheduler"] {
        if args[0] == "--list" {
            for (name, _) in CASES {
                println!("{name}");
            }
        }
        for name in sched2::list() {
            println!("{name}");
        }
        return ExitCode::SUCCESS;
    }
    let result = match args.as_slice() {
        [case] => CASES
            .iter()
            .find(|(name, _)| name == case)
            .map(|(_, run)| run())
            .or_else(|| sched2::run(case, 8)),
        [case, flag, value] if flag == "--workers" => value
            .parse::<usize>()
            .ok()
            .filter(|n| matches!(n, 2 | 4 | 8 | 16))
            .and_then(|workers| sched2::run(case, workers)),
        _ => None,
    };
    if let Some(mut result) = result {
        result["case"] = args[0].as_str().into();
        result["metric"] = "ns/op".into();
        result["ring_size"] = RING_SIZE.into();
        println!("{result}");
        return ExitCode::SUCCESS;
    }
    eprintln!("Usage: perf-pressure CASE [--workers 2|4|8|16] | --list | --list-scheduler");
    ExitCode::from(2)
}

fn config(workers: usize) -> iouring::Config {
    iouring::Config::new()
        .with_worker_threads(workers)
        .with_ring_size(RING_SIZE)
        .with_storage_queue_depth(STORAGE_DEPTH)
}

fn nanos(duration: Duration) -> u64 {
    duration
        .as_nanos()
        .try_into()
        .expect("duration exceeds u64 nanoseconds")
}

fn p99(samples: &mut [u64]) -> u64 {
    let index = (99 * samples.len()).div_ceil(100) - 1;
    *samples.select_nth_unstable(index).1
}
