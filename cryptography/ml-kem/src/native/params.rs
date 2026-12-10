//! The parameter sets of FIPS 203 (Table 2).

use super::encode;
use crate::{MlKem512, MlKem768, MlKem1024};

/// A parameter set.
///
/// The names of FIPS 203 are in parentheses.
pub trait Parameters: 'static {
    /// Rows and columns of the matrix `A` (`k`).
    const K: usize;

    /// Bound on the coefficients of the secret and the noise of a key, and of the randomness of a
    /// ciphertext (`eta1`).
    const ETA1: usize;

    /// Bound on the coefficients of the noise of a ciphertext (`eta2`).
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

impl Parameters for MlKem512 {
    const K: usize = 2;
    const ETA1: usize = 3;
    const ETA2: usize = 2;
    const DU: u32 = 10;
    const DV: u32 = 4;
}

impl Parameters for MlKem768 {
    const K: usize = 3;
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: u32 = 10;
    const DV: u32 = 4;
}

impl Parameters for MlKem1024 {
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
            MlKem512::ENCAPSULATION_KEY,
            EncapsulationKey::<MlKem512>::SIZE
        );
        assert_eq!(
            MlKem768::ENCAPSULATION_KEY,
            EncapsulationKey::<MlKem768>::SIZE
        );
        assert_eq!(
            MlKem1024::ENCAPSULATION_KEY,
            EncapsulationKey::<MlKem1024>::SIZE
        );
        assert_eq!(MlKem512::CIPHERTEXT, Ciphertext::<MlKem512>::SIZE);
        assert_eq!(MlKem768::CIPHERTEXT, Ciphertext::<MlKem768>::SIZE);
        assert_eq!(MlKem1024::CIPHERTEXT, Ciphertext::<MlKem1024>::SIZE);
    }
}
