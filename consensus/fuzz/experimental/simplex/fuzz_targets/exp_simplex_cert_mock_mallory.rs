#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, MalloryContainer, MalloryFuzzInput, fuzz_cert_mock, mallory_mutate,
        mallory_observe_input,
    };
    use libfuzzer_sys::{fuzz_mutator, fuzz_target};

    // Takes the raw bytes, which every byte string decodes from, because the
    // mutator keys its per-input traces by them.
    fuzz_target!(|data: &[u8]| {
        let input = MalloryFuzzInput::decode_raw(data);
        mallory_observe_input(data);
        fuzz_cert_mock::<MalloryContainer, CodeCoverage>(input.0);
    });

    fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
        mallory_mutate(data, size, max_size, seed)
    });
}
