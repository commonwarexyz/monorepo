//! Fuzz `IoBufMut`, `IoBuf`, `IoBufs`, `IoBufsMut` and `IoBufsBuilder` against byte-level models.
//!
//! The harness and its model live in [`commonware_runtime_fuzz::iobuf`].

#![no_main]

use commonware_runtime_fuzz::iobuf::{FuzzInput, fuzz};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
