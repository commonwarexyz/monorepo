#![no_main]

//! Runs the SAKE claims on arbitrary and honest inputs, and compares production's public steps
//! with the hashed instance; see `cryptography/src/handshake/sake/formal/fuzz.rs`.

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    commonware_cryptography::handshake::sake::fuzz_formal(input);
});
