//! Audits a Glue stateful fuzz corpus offline: decodes each input, or runs it
//! with `--mode execute`, and checks the activation labels the corpus reached
//! against its target's required labels (`--list-targets`), and with
//! `--joint` the cells of the target's joint profile it witnessed.
//!
//! ```text
//! cargo run --release -p commonware-glue-fuzz --example glue_reach_audit -- \
//!     --target <name> --corpus <dir> [--mode decode|execute] [--limit <N>] [--check-gate] \
//!     [--json] [--joint]
//! ```
#![recursion_limit = "256"]

#[cfg(feature = "stateful-all")]
fn main() -> std::process::ExitCode {
    use commonware_glue_fuzz::reach_audit::{JOINTS, TARGETS};
    commonware_consensus_fuzz_core::reach::audit::main_with(&TARGETS, &JOINTS)
}

/// The usage exit code of `commonware_consensus_fuzz_core::reach::audit`,
/// which this build does not link.
#[cfg(not(feature = "stateful-all"))]
const EXIT_USAGE: u8 = 2;

#[cfg(not(feature = "stateful-all"))]
fn main() -> std::process::ExitCode {
    eprintln!("reach_audit: the targets need the `stateful-all` feature");
    std::process::ExitCode::from(EXIT_USAGE)
}
