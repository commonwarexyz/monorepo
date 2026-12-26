#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

// The formally verified claims of the Reed-Solomon scheme, on production's hash, commitment and
// codec, and the model's decode compared with production's.
fuzz_target!(|data: &[u8]| {
    let _ = commonware_coding::fuzz_formal(&mut Unstructured::new(data));
});
