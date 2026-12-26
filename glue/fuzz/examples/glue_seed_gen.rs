//! Writes and checks the seeds of every Glue fuzz target: 24 per target by
//! default under `<out>/<target>/seed-NN`, with a manifest, after checking
//! that they decode to distinct parameters and raw bytes and reach every
//! required axis (`--verify execute` also runs each one).
//!
//! ```text
//! cargo run --release -p commonware-glue-fuzz --example glue_seed_gen -- \
//!     [--list-targets] [--out <dir>] [--target <name>] [--count <N>] [--strict-count] \
//!     [--verify none|decode|execute] [--max-seed-secs <S>] [--json] [--append-manifest]
//! ```
#![recursion_limit = "256"]

#[cfg(feature = "stateful-all")]
fn main() -> std::process::ExitCode {
    use commonware_glue_fuzz::seed_gen::TARGETS;
    commonware_consensus_fuzz_core::seed_gen::main(&TARGETS)
}

/// The usage exit code of `commonware_consensus_fuzz_core::seed_gen`, which
/// this build does not link.
#[cfg(not(feature = "stateful-all"))]
const EXIT_USAGE: u8 = 2;

#[cfg(not(feature = "stateful-all"))]
fn main() -> std::process::ExitCode {
    eprintln!("seed_gen: the targets need the `stateful-all` feature");
    std::process::ExitCode::from(EXIT_USAGE)
}
