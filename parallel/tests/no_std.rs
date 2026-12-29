#![cfg(not(feature = "std"))]

use commonware_parallel::{Sequential, Strategy};
#[cfg(target_arch = "x86_64")]
use core::{arch::x86_64::__m256i, hint::black_box};

/// A result can use a vector type even when the target does not enable AVX.
#[cfg(target_arch = "x86_64")]
#[test]
fn vector_result_without_avx() {
    let value = core::mem::MaybeUninit::<__m256i>::zeroed();
    let job = Sequential.spawn(1, move |_| black_box(value));
    black_box(Sequential.block_on(job));
}

/// Unit tests build the library with std. Exercise the no_std boundary as a caller.
#[cfg(unix)]
#[test]
#[cfg_attr(miri, ignore)]
fn escaping_job_panic_aborts() {
    commonware_invariants::assert_aborts("sequential", "no_std job failed", || {
        drop(Sequential.spawn(1, |_| panic!("no_std job failed")));
    });
}
