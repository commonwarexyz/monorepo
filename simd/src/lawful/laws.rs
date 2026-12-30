//! Laws about cross-backend SIMD equivalence.

#[path = "laws/inputs.rs"]
pub(crate) mod inputs;
#[path = "laws/terms.rs"]
pub(crate) mod terms;

use crate::emulated::{EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C};
use terms::{XorOne, xor_one_allows, xor_one_domain, xor_one_run};

/// **`XorOne` agrees across all five emulated SIMD backends.** (Relational property.)
/// Mirrors `check_consistent` over `EmulatedScalar`, `EmulatedX86V3`, `EmulatedX86V4C`,
/// `EmulatedArmV9`, and `EmulatedNeon`, exercising the `portable`, `x86_v4c`, `arm_v9`,
/// and `neon` paths.
pub(crate) fn xor_one_consistent(input: &inputs::XorOneConsistent) -> bool {
    let op = XorOne(input.value);
    let expected = op.run_portable(EmulatedScalar);
    op.run_portable(EmulatedX86V3) == expected
        && op.run_x86_v4c(EmulatedX86V4C) == expected
        && op.run_arm_v9(EmulatedArmV9) == expected
        && op.run_neon(EmulatedNeon) == expected
}

/// **`XorOne::run_portable` computes `value ^ 1` on every `u32`.** (Functional contract.)
/// Checks `XorOne::run_portable` on `EmulatedScalar` against the independent specification
/// `output == input.value ^ 1` over the total `u32` domain. Combined with `xor_one_consistent`,
/// this pins down the exact output of all five emulated SIMD backends.
pub(crate) fn xor_one_functional_contract(input: &inputs::XorOneConsistent) -> bool {
    if !xor_one_domain(input) {
        return true;
    }
    let out = xor_one_run(input);
    xor_one_allows(input, &out)
}
