//! Runs a kernel on every backend, for tests.

use commonware_simd::{Operation, Simd, check_consistent, dispatch, test_dispatch};
use core::fmt::Debug;

/// A computation that runs on any backend.
///
/// A closure cannot be generic over its backend, so a test captures its inputs in a type that
/// implements this trait.
pub trait Kernel {
    /// Output of the computation, which every backend must compute alike.
    type Output: PartialEq + Debug;

    /// Runs the computation on `simd`.
    fn run<S: Simd>(&self, simd: S) -> Self::Output;
}

/// Runs `kernel` on every emulated backend and on the backend that [dispatch] selects for this CPU,
/// checks that all of them agree, and returns their output.
pub fn run<K: Kernel>(kernel: &K) -> K::Output {
    struct OnBackend<'a, K>(&'a K);

    impl<S: Simd, K: Kernel> Operation<S> for OnBackend<'_, K> {
        type Output = K::Output;

        fn portable(self, simd: S) -> K::Output {
            self.0.run(simd)
        }
    }

    check_consistent(|| OnBackend(kernel));
    let output = dispatch(OnBackend(kernel));
    assert_eq!(
        output,
        test_dispatch(OnBackend(kernel)),
        "the backend selected for this CPU must agree with the scalar backend"
    );
    output
}
