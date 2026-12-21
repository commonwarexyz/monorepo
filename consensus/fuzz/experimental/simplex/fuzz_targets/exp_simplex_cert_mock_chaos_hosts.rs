#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{FuzzInput, SimplexCertificateMock, fuzz_chaos_hosts};
    use libfuzzer_sys::fuzz_target;

    fn fuzz(input: FuzzInput) {
        fuzz_chaos_hosts::<SimplexCertificateMock>(input);
    }

    fuzz_target!(|input: FuzzInput| {
        fuzz(input);
    });
}
