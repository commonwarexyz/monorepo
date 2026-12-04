//! Fuzz the public behaviour of `runtime/src/iobuf/` that the `iobuf` target does not reach,
//! together with the operations of `iobuf`, against one model.
//!
//! The harness lives in [`commonware_runtime_fuzz::iobuf_ops`].

#![no_main]

use commonware_runtime_fuzz::iobuf_ops::{FuzzInput, fuzz};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
