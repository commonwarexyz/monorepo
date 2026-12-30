//! Fuzzing operations for this crate.

use arbitrary::{Arbitrary, Unstructured};

/// A fuzzing operation.
#[derive(Debug, Arbitrary)]
pub enum Plan {
    /// Exercise the encodings of polynomials and the modulus check.
    Encode(crate::native::encode::fuzz::Plan),
    /// Exercise the states of the SHA-3 and SHAKE functions.
    Keccak(crate::native::keccak::fuzz::Plan),
    /// Exercise key generation, encapsulation, and decapsulation.
    Kem(crate::native::kem::fuzz::Plan),
    /// Exercise the number-theoretic transform.
    Ntt(crate::native::ntt::fuzz::Plan),
    /// Exercise polynomial arithmetic.
    Poly(crate::native::poly::fuzz::Plan),
    /// Exercise the kernels that expand the matrix and the noise.
    Sample(crate::native::sample::fuzz::Plan),
    /// Exercise computations that share permutations.
    Stream(crate::native::stream::fuzz::Plan),
}

impl Plan {
    /// Runs the fuzzing operation using the remaining input.
    pub fn run(self, u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
        match self {
            Self::Encode(plan) => plan.run(u),
            Self::Keccak(plan) => plan.run(u),
            Self::Kem(plan) => plan.run(u),
            Self::Ntt(plan) => plan.run(u),
            Self::Poly(plan) => plan.run(u),
            Self::Sample(plan) => plan.run(u),
            Self::Stream(plan) => plan.run(u),
        }
    }
}

/// The secret operations without their scrub, which show how much stack a scrub has to cover.
pub mod bare {
    pub use crate::scheme::{
        decapsulate_unscrubbed as decapsulate, encapsulate_unscrubbed as encapsulate,
        generate_unscrubbed as generate, public, stacks,
    };
}
