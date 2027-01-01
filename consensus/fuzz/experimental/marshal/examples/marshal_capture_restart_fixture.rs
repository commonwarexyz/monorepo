//! Captures the Marshal restart fixture of the current code.
//!
//! ```text
//! cargo run -p commonware-consensus-fuzz-marshal --example marshal_capture_restart_fixture -- <release> [<root>]
//! ```
//!
//! Writes the fixture of scenario `marshal_standard_deferred` into
//! `<root>/<release>/marshal_standard_deferred`, which must not exist yet.
//! `<root>` defaults to this crate's `fixtures/restarting`. Run it on the
//! production code of the release it names, so the fixture holds the storage
//! that release writes.
#![recursion_limit = "256"]

use std::process::ExitCode;

#[cfg(feature = "mocks")]
fn main() -> ExitCode {
    use commonware_consensus_fuzz_core::storage_fixture::is_token;
    use commonware_consensus_fuzz_marshal::marshal::end_to_end::release::{SCENARIO, capture};
    use std::{env, path::PathBuf};

    const USAGE: &str = "usage: marshal_capture_restart_fixture <release> [<root>]";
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
        eprintln!("marshal_capture_restart_fixture: {release:?} is not a release name\n{USAGE}");
        return ExitCode::FAILURE;
    }
    let dir = root.join(release).join(SCENARIO);
    if dir.exists() {
        eprintln!("marshal_capture_restart_fixture: {} exists", dir.display());
        return ExitCode::FAILURE;
    }
    let fixture = capture(release);
    if let Err(error) = fixture.write(&dir) {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    let bytes: usize = fixture.blobs.iter().map(|blob| blob.bytes.len()).sum();
    println!(
        "{}: {} blobs, {bytes} bytes, {} partitions, frontier {}",
        dir.display(),
        fixture.blobs.len(),
        fixture.partitions().len(),
        fixture.fact("frontier").unwrap_or("?")
    );
    ExitCode::SUCCESS
}

#[cfg(not(feature = "mocks"))]
fn main() -> ExitCode {
    eprintln!("marshal_capture_restart_fixture: the capture needs the `mocks` feature");
    ExitCode::FAILURE
}
