//! The parameter sets of FIPS 203 (Table 2).

use super::encode;
use crate::{MlKem512Simd, MlKem768Simd, MlKem1024Simd};

/// A parameter set.
///
/// The names of FIPS 203 are in parentheses.
pub trait Parameters: 'static {
    /// Rows and columns of the matrix `A` (`k`).
    const K: usize;

    /// Bound on the coefficients of `s` and `e` of a key and of `y` of a ciphertext (`eta1`).
    const ETA1: usize;

    /// Bound on the coefficients of `e1` and `e2` of a ciphertext (`eta2`).
    const ETA2: usize;

    /// Bits of a compressed coefficient of the vector `u` of a ciphertext (`d_u`).
    const DU: u32;

    /// Bits of a compressed coefficient of the polynomial `v` of a ciphertext (`d_v`).
    const DV: u32;

    /// Length in bytes of an encoded encapsulation key.
    const ENCAPSULATION_KEY: usize = encode::bytes(12) * Self::K + 32;

    /// Length in bytes of a ciphertext.
    const CIPHERTEXT: usize = encode::bytes(Self::DU) * Self::K + encode::bytes(Self::DV);
}

impl Parameters for MlKem512Simd {
    const K: usize = 2;
    const ETA1: usize = 3;
    const ETA2: usize = 2;
    const DU: u32 = 10;
    const DV: u32 = 4;
}

impl Parameters for MlKem768Simd {
    const K: usize = 3;
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: u32 = 10;
    const DV: u32 = 4;
}

impl Parameters for MlKem1024Simd {
    const K: usize = 4;
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: u32 = 11;
    const DV: u32 = 5;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ciphertext, EncapsulationKey};
    use commonware_codec::FixedSize as _;

    /// Checks the sizes derived from each parameter set against the sizes of the public types.
    #[test]
    fn derived() {
        assert_eq!(
            MlKem512Simd::ENCAPSULATION_KEY,
            EncapsulationKey::<MlKem512Simd>::SIZE
        );
        assert_eq!(
            MlKem768Simd::ENCAPSULATION_KEY,
            EncapsulationKey::<MlKem768Simd>::SIZE
        );
        assert_eq!(
            MlKem1024Simd::ENCAPSULATION_KEY,
            EncapsulationKey::<MlKem1024Simd>::SIZE
        );
        assert_eq!(MlKem512Simd::CIPHERTEXT, Ciphertext::<MlKem512Simd>::SIZE);
        assert_eq!(MlKem768Simd::CIPHERTEXT, Ciphertext::<MlKem768Simd>::SIZE);
        assert_eq!(MlKem1024Simd::CIPHERTEXT, Ciphertext::<MlKem1024Simd>::SIZE);
    }
}
