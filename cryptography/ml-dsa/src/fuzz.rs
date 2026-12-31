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

/// The secret operations without their scrub, which show what a call leaves behind without one.
pub mod bare {
    pub use crate::scheme::bare::*;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub use crate::scheme::{
        MlDsa44RustCrypto as RustCrypto44, MlDsa65RustCrypto as RustCrypto65,
        MlDsa87RustCrypto as RustCrypto87,
    };
    // The variants that run the `ml-dsa` crate. Targets without aws-lc ship them under the root
    // names.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub use crate::{MlDsa44 as RustCrypto44, MlDsa65 as RustCrypto65, MlDsa87 as RustCrypto87};
}
