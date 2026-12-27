//! Runs one Simplex fuzz target without sanitizers under `minifuzz`, for a
//! time budget or a number of inputs, with a crash file and a JSON report
//! (`commonware_consensus_fuzz_core::minifuzz`). `--list-targets` prints the
//! fast targets.
//!
//! ```text
//! RUSTFLAGS="--cfg commonware_stability_WIP -C debug-assertions=yes" \
//!     cargo build --release -p commonware-consensus-fuzz-simplex --example simplex_minifuzz \
//!     --features mocks,minifuzz
//! simplex_minifuzz --list-targets [--all-targets]
//! simplex_minifuzz --target <name> [--budget <secs>] [--limit <N>] [--min-iterations <N>]
//!     [--seed <u64>] [--partition <k>/<total>] [--reproduce <hex-branch>]
//!     [--replay-file <path>] [--crash-out <path>] [--report-json <path>]
//! ```

fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_simplex::seed_gen::TARGETS;
    commonware_consensus_fuzz_core::minifuzz::main(&TARGETS)
}
