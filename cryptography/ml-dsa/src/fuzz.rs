//! Fuzzing operations for this crate.

use arbitrary::{Arbitrary, Unstructured};

/// A fuzzing operation.
#[derive(Debug, Arbitrary)]
pub enum Plan {
    /// Exercise key generation, signing, and verification.
    Dsa(crate::native::dsa::fuzz::Plan),
    /// Exercise the encodings of polynomials and hints.
    Encode(crate::native::encode::fuzz::Plan),
    /// Exercise the SHAKE functions.
    Keccak(crate::native::keccak::fuzz::Plan),
    /// Exercise the number-theoretic transform.
    Ntt(crate::native::ntt::fuzz::Plan),
    /// Exercise polynomial arithmetic.
    Poly(crate::native::poly::fuzz::Plan),
    /// Exercise the splits of coefficients into high and low bits.
    Round(crate::native::round::fuzz::Plan),
    /// Exercise the expansions of seeds.
    Sample(crate::native::sample::fuzz::Plan),
}

impl Plan {
    /// Runs the fuzzing operation using the remaining input.
    pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
        match self {
            Self::Dsa(plan) => plan.run(u),
            Self::Encode(plan) => plan.run(u),
            Self::Keccak(plan) => plan.run(u),
            Self::Ntt(plan) => plan.run(u),
            Self::Poly(plan) => plan.run(u),
            Self::Round(plan) => plan.run(u),
            Self::Sample(plan) => plan.run(u),
        }
    }
}
