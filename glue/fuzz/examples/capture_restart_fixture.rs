//! Captures the Glue restart fixtures of the current code.
//!
//! ```text
//! cargo run -p commonware-glue-fuzz --example capture_restart_fixture -- <release> [<root>]
//! ```
//!
//! Writes the fixture of every scenario of `stateful::release::SCENARIOS`
//! into `<root>/<release>/<scenario>`, none of which may exist yet. `<root>`
//! defaults to this crate's `fixtures/restarting`. Run it on the commit of
//! the release it names, so the fixtures hold the storage that release
//! writes.

use std::process::ExitCode;

#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
fn main() -> ExitCode {
    use commonware_consensus_fuzz_core::storage_fixture::is_token;
    use commonware_glue_fuzz::stateful::release::{SCENARIOS, capture};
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
    for (scenario, _) in SCENARIOS {
        let dir = root.join(release).join(scenario);
        if dir.exists() {
            eprintln!("capture_restart_fixture: {} exists", dir.display());
            return ExitCode::FAILURE;
        }
    }
    for (scenario, kind) in SCENARIOS {
        let dir = root.join(release).join(scenario);
        let fixture = capture(kind, release);
        if let Err(error) = fixture.write(&dir) {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
        let bytes: usize = fixture.blobs.iter().map(|blob| blob.bytes.len()).sum();
        println!(
            "{}: {} blobs, {bytes} bytes, {} signatures, {} certificates",
            dir.display(),
            fixture.blobs.len(),
            fixture.fact("ledger.signatures").unwrap_or("?"),
            fixture.fact("ledger.certificates").unwrap_or("?"),
        );
    }
    ExitCode::SUCCESS
}

#[cfg(not(feature = "stateful-cert-mock-restarts-db-clog"))]
fn main() -> ExitCode {
    eprintln!(
        "capture_restart_fixture: the capture needs the `stateful-cert-mock-restarts-db-clog` \
         feature"
    );
    ExitCode::FAILURE
}
