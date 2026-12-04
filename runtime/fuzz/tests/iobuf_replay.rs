//! Replay inputs of the `iobuf` and `iobuf_ops` fuzz targets through their `fuzz` entries, as an
//! ordinary test.
//!
//! The fuzzer runs the target under AddressSanitizer, which reports accesses outside a live
//! allocation. It does not report an aliasing violation, a read of uninitialized memory or a
//! misaligned access that stays inside one. An interpreter that checks those rules, such as
//! Miri, cannot run the fuzzer, but it can run this test on the inputs the fuzzer found:
//!
//! ```text
//! IOBUF_REPLAY_DIR=<iobuf corpus> IOBUF_OPS_REPLAY_DIR=<iobuf_ops corpus> \
//!     MIRIFLAGS=-Zmiri-disable-isolation \
//!     cargo miri test -p commonware-runtime-fuzz --test iobuf_replay -- --nocapture
//! ```
//!
//! Without the two variables only the built-in [`SEEDS`] run, through both targets. Every input,
//! even an empty one, decodes to a whole operation sequence, so the seeds alone drive the buffers.

use arbitrary::{Arbitrary, Unstructured};
use commonware_runtime_fuzz::{iobuf, iobuf_ops};
use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Write as _},
    path::PathBuf,
    time::Instant,
};

/// Names a directory of `iobuf` input files, such as a libFuzzer corpus, to replay after
/// [`SEEDS`].
const DIR_VAR: &str = "IOBUF_REPLAY_DIR";

/// Names a directory of `iobuf_ops` input files to replay after [`SEEDS`].
const OPS_DIR_VAR: &str = "IOBUF_OPS_REPLAY_DIR";

/// Inputs replayed on every run.
const SEEDS: [&[u8]; 3] = [b"", b"\x01", b"\xff\xff\xff\xff\xff\xff\xff\xff\x00"];

/// Decodes `bytes` as libFuzzer's entry does and runs `fuzz` on the result.
fn replay<'a, T: Arbitrary<'a>>(name: &str, bytes: &'a [u8], fuzz: fn(T)) {
    print!("replay {name} len={}", bytes.len());
    io::stdout().flush().expect("stdout is writable");
    let start = Instant::now();
    let Ok(input) = T::arbitrary_take_rest(Unstructured::new(bytes)) else {
        println!(" rejected");
        return;
    };
    let decoded = start.elapsed();
    fuzz(input);
    let total = start.elapsed();
    println!(
        " decode_ms={} run_ms={}",
        decoded.as_millis(),
        (total - decoded).as_millis()
    );
}

/// The files of the directory the variable `var` names, in name order.
fn stored_inputs(var: &str) -> Vec<PathBuf> {
    let Some(dir) = env::var_os(var) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{var}={dir:?} is not a readable directory: {err}"))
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
        replay(&format!("iobuf seed-{index}"), seed, iobuf::fuzz);
        replay(&format!("iobuf_ops seed-{index}"), seed, iobuf_ops::fuzz);
    }
}

#[test]
fn replay_stored_inputs() {
    for path in stored_inputs(DIR_VAR) {
        let bytes = fs::read(&path).expect("input file is readable");
        replay(&path.display().to_string(), &bytes, iobuf::fuzz);
    }
    for path in stored_inputs(OPS_DIR_VAR) {
        let bytes = fs::read(&path).expect("input file is readable");
        replay(&path.display().to_string(), &bytes, iobuf_ops::fuzz);
    }
}
