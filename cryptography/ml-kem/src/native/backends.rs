//! Runs an operation on every backend, for tests.

/// Runs the operation `$operation` on every emulated backend and on the backend that
/// [commonware_simd::dispatch] selects for this CPU, checks that all of them agree, and returns
/// their output.
///
/// `$operation` is a reference to a value whose references implement [commonware_simd::Operation]
/// for every backend, so each backend runs on the same input.
macro_rules! run {
    ($operation:expr) => {{
        let operation = $operation;
        commonware_simd::check_consistent(|| operation);
        let output = commonware_simd::dispatch(operation);
        assert_eq!(
            output,
            commonware_simd::test_dispatch(operation),
            "the backend selected for this CPU must agree with the scalar backend"
        );
        output
    }};
}

pub(crate) use run;
