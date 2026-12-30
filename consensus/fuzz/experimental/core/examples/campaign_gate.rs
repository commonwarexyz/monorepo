//! Gates a fuzz campaign on executed reach counts: runs the execute-mode
//! reach audit of every scheduled target of a campaign manifest through its
//! suite's `reach_audit` tool and writes a campaign receipt
//! (`commonware_consensus_fuzz_core::campaign_gate`).
//!
//! ```text
//! cargo run --release -p commonware-consensus-fuzz-core --example campaign_gate -- \
//!     --manifest <file> --receipt <file> --bundle-commit <id> \
//!     --tool simplex=<simplex_reach_audit> --tool marshal=<marshal_reach_audit> \
//!     [--corpus-root <dir>] [--corpus-revision <id>] [--seed-range <text>] \
//!     [--duration-secs <N>] [--determinism-every <N>] [--determinism-checks <N>]
//! cargo run --release -p commonware-consensus-fuzz-core --example campaign_gate -- \
//!     --validate-receipt <file> [--require-pass]
//! ```

fn main() -> std::process::ExitCode {
    commonware_consensus_fuzz_core::campaign_gate::main()
}
