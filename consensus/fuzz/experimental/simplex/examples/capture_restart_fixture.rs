//! Captures the Simplex restart fixture of the current code.
//!
//! ```text
//! cargo run -p commonware-consensus-fuzz-simplex --example capture_restart_fixture -- <release> [<root>]
//! ```
//!
//! Writes the fixture of scenario `simplex_chaos` into
//! `<root>/<release>/simplex_chaos`, which must not exist yet. `<root>`
//! defaults to this crate's `fixtures/restarting`. Run it on the commit of
//! the release it names, so the fixture holds the storage that release
//! writes.

use std::process::ExitCode;

#[cfg(feature = "mocks")]
fn main() -> ExitCode {
    use commonware_consensus_fuzz_core::storage_fixture::is_token;
    use commonware_consensus_fuzz_simplex::release::{SCENARIO, capture};
    use std::{env, path::PathBuf};

    const USAGE: &str = "usage: capture_restart_fixture <release> [<root>]";
    let args: Vec<String> = env::args().skip(1).collect();
    let (release, root) = match args.as_slice() {
        [release] => (
            release,
            PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/restarting")),
        ),
        [release, root] => (release, PathBuf::from(root)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    if !is_token(release) {
        eprintln!("capture_restart_fixture: {release:?} is not a release name\n{USAGE}");
        return ExitCode::FAILURE;
    }
    let dir = root.join(release).join(SCENARIO);
    if dir.exists() {
        eprintln!("capture_restart_fixture: {} exists", dir.display());
        return ExitCode::FAILURE;
    }
    let fixture = capture(release);
    if let Err(error) = fixture.write(&dir) {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    let bytes: usize = fixture.blobs.iter().map(|blob| blob.bytes.len()).sum();
    println!(
        "{}: {} blobs, {bytes} bytes, frontier {}",
        dir.display(),
        fixture.blobs.len(),
        fixture.fact("frontier").unwrap_or("?")
    );
    ExitCode::SUCCESS
}

#[cfg(not(feature = "mocks"))]
fn main() -> ExitCode {
    eprintln!("capture_restart_fixture: the capture needs the `mocks` feature");
    ExitCode::FAILURE
}
