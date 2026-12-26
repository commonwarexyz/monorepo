//! Writes and checks the seeds of every Simplex fuzz target: 24 per target by
//! default under `<out>/<target>/seed-NN`, with a manifest, after checking
//! that they decode to distinct parameters and raw bytes and reach every
//! required axis (`--verify execute` also runs each one).
//!
//! ```text
//! cargo run --release -p commonware-consensus-fuzz-simplex --example simplex_seed_gen -- \
//!     [--list-targets] [--out <dir>] [--target <name>] [--count <N>] [--strict-count] \
//!     [--verify none|decode|execute] [--max-seed-secs <S>] [--json] [--append-manifest]
//! ```

#[cfg(feature = "mocks")]
fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_simplex::seed_gen::TARGETS;
    commonware_consensus_fuzz_core::seed_gen::main(&TARGETS)
}

#[cfg(not(feature = "mocks"))]
fn main() -> std::process::ExitCode {
    use commonware_consensus_fuzz_core::seed_gen::EXIT_USAGE;
    eprintln!("seed_gen: the targets need the `mocks` feature");
    std::process::ExitCode::from(u8::try_from(EXIT_USAGE).unwrap_or(u8::MAX))
}
