#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        CodeCoverage, Standard, fuzz_cert_mock,
        inputs::{ClogInput, clogged},
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: ClogInput| {
        clogged(input).run(fuzz_cert_mock::<Standard, CodeCoverage>);
    });
}
