//! Replay inputs of the `iobuf` fuzz target through its `fuzz` entry, as an ordinary test.
//!
//! The fuzzer runs the target under AddressSanitizer, which reports accesses outside a live
//! allocation. It does not report an aliasing violation, a read of uninitialized memory or a
//! misaligned access that stays inside one. An interpreter that checks those rules, such as
//! Miri, cannot run the fuzzer, but it can run this test on the inputs the fuzzer found:
//!
//! ```text
//! IOBUF_REPLAY_DIR=<corpus> MIRIFLAGS=-Zmiri-disable-isolation \
//!     cargo miri test -p commonware-runtime-fuzz --test iobuf_replay -- --nocapture
//! ```
//!
//! Without `IOBUF_REPLAY_DIR` only the built-in [`SEEDS`] run. Every input, even an empty one,
//! decodes to a whole operation sequence, so the seeds alone drive the buffers.

// The target's crate-level attribute has no effect in a module.
#[allow(unused_attributes)]
#[path = "../fuzz_targets/iobuf.rs"]
mod target;

use arbitrary::{Arbitrary as _, Unstructured};
use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Write as _},
    path::PathBuf,
    time::Instant,
};
use target::FuzzInput;

/// Names a directory of input files, such as a libFuzzer corpus, to replay after [`SEEDS`].
const DIR_VAR: &str = "IOBUF_REPLAY_DIR";

/// Inputs replayed on every run.
const SEEDS: [&[u8]; 3] = [b"", b"\x01", b"\xff\xff\xff\xff\xff\xff\xff\xff\x00"];

/// Decodes `bytes` as libFuzzer's entry does and runs the target on the result.
fn replay(name: &str, bytes: &[u8]) {
    print!("replay {name} len={}", bytes.len());
    io::stdout().flush().expect("stdout is writable");
    let start = Instant::now();
    let Ok(input) = FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)) else {
        println!(" rejected");
        return;
    };
    let decoded = start.elapsed();
    target::fuzz(input);
    let total = start.elapsed();
    println!(
        " decode_ms={} run_ms={}",
        decoded.as_millis(),
        (total - decoded).as_millis()
    );
}

/// The files of the directory [`DIR_VAR`] names, in name order.
fn stored_inputs() -> Vec<PathBuf> {
    let Some(dir) = env::var_os(DIR_VAR) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{DIR_VAR}={dir:?} is not a readable directory: {err}"))
        .map(|entry| entry.expect("directory entry is readable").path())
        .filter(|path| path.is_file())
        .collect();
    // File names compare as plain bytes, which an interpreter runs far faster than the
    // component-wise comparison of whole paths.
    paths.sort_by_cached_key(|path| path.file_name().map(OsStr::to_os_string));
    paths
}

#[test]
fn replay_seeds() {
    for (index, seed) in SEEDS.iter().enumerate() {
        replay(&format!("seed-{index}"), seed);
    }
}

#[test]
fn replay_stored_inputs() {
    for path in stored_inputs() {
        let bytes = fs::read(&path).expect("input file is readable");
        replay(&path.display().to_string(), &bytes);
    }
}
