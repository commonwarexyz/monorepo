//! Runs one marshal fuzz target without sanitizers under `minifuzz`, for a
//! time budget or a number of inputs, with a crash file and a JSON report
//! (`commonware_consensus_fuzz_core::minifuzz`). `--list-targets` prints the
//! fast targets.
//!
//! ```text
//! RUSTFLAGS="--cfg commonware_stability_WIP -C debug-assertions=yes" \
//!     cargo build --release -p commonware-consensus-fuzz-marshal --example marshal_minifuzz \
//!     --features mocks,minifuzz
//! marshal_minifuzz --list-targets [--all-targets]
//! marshal_minifuzz --target <name> [--budget <secs>] [--limit <N>] [--min-iterations <N>]
//!     [--seed <u64>] [--partition <k>/<total>] [--reproduce <hex-branch>]
//!     [--replay-file <path>] [--crash-out <path>] [--report-json <path>]
//! ```
#![recursion_limit = "256"]

fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_marshal::marshal::end_to_end::seed_gen::TARGETS;
    commonware_consensus_fuzz_core::minifuzz::main(&TARGETS)
}
