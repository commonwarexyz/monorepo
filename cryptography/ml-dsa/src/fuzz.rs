//! Fuzzing operations for this crate.

use arbitrary::{Arbitrary, Unstructured};

/// A fuzzing operation.
#[derive(Debug, Arbitrary)]
pub enum Plan {
    /// Exercise the SHAKE functions.
    Keccak(crate::native::keccak::fuzz::Plan),
    /// Exercise the number-theoretic transform.
    Ntt(crate::native::ntt::fuzz::Plan),
}

impl Plan {
    /// Runs the fuzzing operation using the remaining input.
    pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
        match self {
            Self::Keccak(plan) => plan.run(u),
            Self::Ntt(plan) => plan.run(u),
        }
    }
}
