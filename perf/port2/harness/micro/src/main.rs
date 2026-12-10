//! Single-process io_uring microbenchmark sample.

mod connect_accept;
mod foreign_wake;
mod network;
mod parked_wake;
mod ping_pong;
mod self_wake;
mod spawn_join;
mod support;
mod timer_cancel;
mod timer_latency;

use commonware_runtime::iouring;
use ping_pong::PayloadShape;
use std::{env, process::ExitCode, time::Duration};

struct Workload {
    name: &'static str,
    iterations: u64,
    ops_per_iteration: u64,
    operation: &'static str,
    run: fn(u64) -> Duration,
}

const WORKLOADS: &[Workload] = &[
    Workload {
        name: "spawn_join_1",
        iterations: 524_288,
        ops_per_iteration: 1,
        operation: "task",
        run: |iters| spawn_join::measure(iters, 1, iouring_runner),
    },
    Workload {
        name: "spawn_join_64",
        iterations: 8_192,
        ops_per_iteration: 64,
        operation: "task",
        run: |iters| spawn_join::measure(iters, 64, iouring_runner),
    },
    Workload {
        name: "spawn_join_1024",
        iterations: 512,
        ops_per_iteration: 1024,
        operation: "task",
        run: |iters| spawn_join::measure(iters, 1024, iouring_runner),
    },
    Workload {
        name: "self_wake_1",
        iterations: 64,
        ops_per_iteration: self_wake::TOTAL_WAKES as u64,
        operation: "wake",
        run: |iters| self_wake::measure(iters, 1, iouring_runner),
    },
    Workload {
        name: "self_wake_64",
        iterations: 64,
        ops_per_iteration: self_wake::TOTAL_WAKES as u64,
        operation: "wake",
        run: |iters| self_wake::measure(iters, 64, iouring_runner),
    },
    Workload {
        name: "self_wake_1024",
        iterations: 64,
        ops_per_iteration: self_wake::TOTAL_WAKES as u64,
        operation: "wake",
        run: |iters| self_wake::measure(iters, 1024, iouring_runner),
    },
    Workload {
        name: "foreign_wake_1",
        iterations: 2,
        ops_per_iteration: foreign_wake::TOTAL_HANDOFFS as u64,
        operation: "handoff",
        run: |iters| foreign_wake::measure(iters, 1, iouring_runner),
    },
    Workload {
        name: "foreign_wake_64",
        iterations: 12,
        ops_per_iteration: foreign_wake::TOTAL_HANDOFFS as u64,
        operation: "handoff",
        run: |iters| foreign_wake::measure(iters, 64, iouring_runner),
    },
    Workload {
        name: "parked_wake",
        iterations: 128,
        ops_per_iteration: 1,
        operation: "wake",
        run: |iters| parked_wake::measure(iters, iouring_runner),
    },
    Workload {
        name: "timer_cancel",
        iterations: 64,
        ops_per_iteration: timer_cancel::TOTAL_SLEEPS as u64,
        operation: "timer",
        run: timer_cancel::measure,
    },
    Workload {
        name: "timer_latency",
        iterations: 256,
        ops_per_iteration: 1,
        operation: "timer",
        run: |iters| timer_latency::measure(iters, iouring_runner),
    },
    Workload {
        name: "ping_pong_contiguous",
        iterations: 32_768,
        ops_per_iteration: 1,
        operation: "round_trip",
        run: |iters| ping_pong::run(iters, PayloadShape::Contiguous),
    },
    Workload {
        name: "ping_pong_vectored",
        iterations: 32_768,
        ops_per_iteration: 1,
        operation: "round_trip",
        run: |iters| ping_pong::run(iters, PayloadShape::Vectored),
    },
    Workload {
        name: "connect_accept",
        iterations: 8_192,
        ops_per_iteration: 1,
        operation: "connection",
        run: connect_accept::run,
    },
];

fn iouring_config() -> iouring::Config {
    iouring::Config::default().with_worker_threads(1)
}

fn iouring_runner() -> iouring::Runner {
    iouring::Runner::new(iouring_config())
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    if let (Some(arg), None) = (args.next(), args.next()) {
        if arg == "--list" {
            for workload in WORKLOADS {
                println!("{}", workload.name);
            }
            return ExitCode::SUCCESS;
        }

        if let Some(workload) = WORKLOADS.iter().find(|workload| arg == workload.name) {
            let elapsed = (workload.run)(workload.iterations);
            let elapsed_ns = elapsed.as_nanos();
            let ops = workload.ops_per_iteration * workload.iterations;
            let value = elapsed_ns as f64 / ops as f64;
            let name = workload.name;
            let operation = workload.operation;
            let iterations = workload.iterations;
            println!(
                r#"{{"metric":"ns/op","value":{value:.6},"case":"{name}","operation":"{operation}","ops":{ops},"iterations":{iterations},"elapsed_ns":{elapsed_ns}}}"#
            );
            return ExitCode::SUCCESS;
        }
    }

    eprintln!("usage: perf-micro CASE | perf-micro --list");
    ExitCode::from(2)
}
