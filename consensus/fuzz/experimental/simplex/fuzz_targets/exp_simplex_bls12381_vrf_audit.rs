#![no_main]

#[cfg(feature = "mocks")]
mod fuzz {
    use commonware_consensus_fuzz_simplex::{
        SimplexBls12381ThresholdVrf, fuzz_audit_with, inputs::VrfAuditInput,
    };
    use libfuzzer_sys::fuzz_target;

    fuzz_target!(|input: VrfAuditInput| {
        fuzz_audit_with::<SimplexBls12381ThresholdVrf>(input.into_fuzz_input(), false);
    });
}
