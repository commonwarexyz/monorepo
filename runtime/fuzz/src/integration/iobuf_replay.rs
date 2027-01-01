//! Replay fixed inputs of the `iobuf` and `iobuf_ops` fuzz targets through their `fuzz` entries,
//! as an ordinary test.
//!
//! The fuzzer runs the target under AddressSanitizer, which reports accesses outside a live
//! allocation. It does not report an aliasing violation, a read of uninitialized memory or a
//! misaligned access that stays inside one. An interpreter that checks those rules, such as
//! Miri, cannot run the fuzzer, but it can run this test:
//!
//! ```text
//! MIRIFLAGS=-Zmiri-disable-isolation \
//!     cargo miri test -p commonware-runtime-fuzz --lib integration::iobuf_replay:: -- --nocapture
//! ```
//!
//! The test runs the built-in [`SEEDS`] through both targets. Every input, even an empty one,
//! decodes to a whole operation sequence, so the seeds alone drive the buffers.

use crate::{iobuf, iobuf_ops};
use arbitrary::{Arbitrary, Unstructured};
use std::{
    io::{self, Write as _},
    time::Instant,
};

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

#[test]
fn replay_seeds() {
    for (index, seed) in SEEDS.iter().enumerate() {
        replay(&format!("iobuf seed-{index}"), seed, iobuf::fuzz);
        replay(&format!("iobuf_ops seed-{index}"), seed, iobuf_ops::fuzz);
    }
}
