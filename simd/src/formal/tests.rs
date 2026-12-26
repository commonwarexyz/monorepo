//! Unit tests exercising the formal SIMD claims on production code.

use super::claims::{inputs::XorOneConsistent, terms::XorOne, xor_one_consistent};
use crate::check_consistent;

#[test]
fn xor_one_consistent_samples() {
    for value in [0, 1, 2, 42, u32::MAX - 1, u32::MAX] {
        assert!(xor_one_consistent(&XorOneConsistent { value }));
        check_consistent(|| XorOne(value));
    }
}
