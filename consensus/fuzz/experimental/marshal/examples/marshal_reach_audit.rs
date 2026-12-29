//! Audits a marshal fuzz corpus offline: decodes each input, or runs it with
//! `--mode execute`, and checks the activation labels the corpus reached
//! against its target's required labels (`--list-targets`).
//!
//! ```text
//! cargo run --release -p commonware-consensus-fuzz-marshal --example marshal_reach_audit -- \
//!     --target <name> --corpus <dir> [--mode decode|execute] [--limit <N>] [--check-gate] [--json]
//!     [--joint]
//! ```
//!
//! `--joint` prints the Marshal pair matrix of a disrupter target's corpus
//! (`reach_audit::JOINTS`).
#![recursion_limit = "256"]

#[cfg(feature = "mocks")]
fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_marshal::marshal::end_to_end::reach_audit::{JOINTS, TARGETS};
    commonware_consensus_fuzz_core::reach::audit::main_with(&TARGETS, &JOINTS)
}

#[cfg(not(feature = "mocks"))]
fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_core::reach::audit::EXIT_USAGE;
    eprintln!("reach_audit: the targets need the `mocks` feature");
    std::process::ExitCode::from(u8::try_from(EXIT_USAGE).unwrap_or(u8::MAX))
}
