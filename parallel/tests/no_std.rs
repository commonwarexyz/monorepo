#![cfg(all(target_arch = "x86_64", not(feature = "std")))]
use commonware_parallel::{Sequential, Strategy};
use core::{arch::x86_64::__m256i, hint::black_box};

/// A result can use a vector type even when the target does not enable AVX.
#[test]
fn vector_result_without_avx() {
    let value = core::mem::MaybeUninit::<__m256i>::zeroed();
    let job = Sequential.spawn(1, move |_| black_box(value));
    black_box(Sequential.block_on(job));
}
