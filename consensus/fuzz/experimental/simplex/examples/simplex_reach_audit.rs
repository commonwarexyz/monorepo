//! Audits a Simplex fuzz corpus offline: decodes each input, or runs it with
//! `--mode execute`, and checks the activation labels the corpus reached
//! against its target's required labels (`--list-targets`).
//!
//! ```text
//! cargo run --release -p commonware-consensus-fuzz-simplex --example simplex_reach_audit -- \
//!     --target <name> --corpus <dir> [--mode decode|execute] [--limit <N>] [--check-gate] [--json]
//! ```

#[cfg(feature = "mocks")]
fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_simplex::reach_audit::{JOINTS, TARGETS};
    commonware_consensus_fuzz_core::reach::audit::main_with(&TARGETS, &JOINTS)
}

#[cfg(not(feature = "mocks"))]
fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_core::reach::audit::EXIT_USAGE;
    eprintln!("reach_audit: the targets need the `mocks` feature");
    std::process::ExitCode::from(u8::try_from(EXIT_USAGE).unwrap_or(u8::MAX))
}
