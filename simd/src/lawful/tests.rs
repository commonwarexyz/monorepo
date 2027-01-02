//! Unit tests exercising the lawful SIMD laws on production code.

use super::laws::{
    inputs::XorOneConsistent,
    terms::{XorOne, contract_dispatch_xor_one},
    xor_one_consistent, xor_one_functional_contract,
};
use crate::check_consistent;

#[test]
fn xor_one_consistent_samples() {
    for value in [0, 1, 2, 42, u32::MAX - 1, u32::MAX] {
        assert!(xor_one_consistent(&XorOneConsistent { value }));
        assert!(xor_one_functional_contract(&XorOneConsistent { value }));
        assert!(contract_dispatch_xor_one(value));
        check_consistent(|| XorOne(value));
    }
}
