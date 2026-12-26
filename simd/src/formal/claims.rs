//! Claims about cross-backend SIMD equivalence.

#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use crate::emulated::{EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C};
use terms::XorOne;

/// **`XorOne` agrees across all five emulated SIMD backends.** (Safety.)
/// Mirrors `check_consistent` over `EmulatedScalar`, `EmulatedX86V3`, `EmulatedX86V4C`,
/// `EmulatedArmV9`, and `EmulatedNeon`, exercising the `portable`, `x86_v4c`, `arm_v9`,
/// and `neon` paths.
/// Link to production: no proved link (calls the five Emulated* Simd impls directly; runtime dispatch and Native* backends use unsafe intrinsics).
/// Depends 2% on formal code (statement 2%, assumptions 0%, plumbing 0%) of 1622 lines.
pub(crate) fn xor_one_consistent(input: &inputs::XorOneConsistent) -> bool {
    let op = XorOne(input.value);
    let expected = op.run_portable(EmulatedScalar);
    op.run_portable(EmulatedX86V3) == expected
        && op.run_x86_v4c(EmulatedX86V4C) == expected
        && op.run_arm_v9(EmulatedArmV9) == expected
        && op.run_neon(EmulatedNeon) == expected
}
