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

/// The secret operations without their scrub, which show what a call leaves behind without one.
pub mod bare {
    pub use crate::scheme::{public, stacks};
    use crate::{
        Ciphertext, DecapsulationKey, EncapsulationKey, Variant,
        scheme::{decapsulate_in, encapsulate_in, generate_in},
    };
    use commonware_cryptography::{
        Kem, Secret,
        secret::{Stack, scrubbed},
    };
    use rand_core::CryptoRng;

    /// Runs [Kem::generate].
    pub fn generate<V: Variant>(
        rng: &mut impl CryptoRng,
    ) -> (DecapsulationKey<V>, EncapsulationKey<V>) {
        scrubbed(Stack::none(), |scrub| generate_in::<V>(scrub, rng))
    }

    /// Runs [Kem::encapsulate].
    pub fn encapsulate<V: Variant>(
        rng: &mut impl CryptoRng,
        ek: &EncapsulationKey<V>,
    ) -> Option<(Ciphertext<V>, Secret<<V as Kem>::SharedSecret>)> {
        scrubbed(Stack::none(), |scrub| encapsulate_in::<V>(scrub, rng, ek))
    }

    /// Runs [Kem::decapsulate].
    pub fn decapsulate<V: Variant>(
        dk: DecapsulationKey<V>,
        ct: &Ciphertext<V>,
    ) -> Option<Secret<<V as Kem>::SharedSecret>> {
        scrubbed(Stack::none(), |scrub| decapsulate_in::<V>(scrub, dk, ct))
    }
}
