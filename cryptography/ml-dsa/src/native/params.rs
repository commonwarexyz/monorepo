//! The parameter sets of FIPS 204 (Table 1).

use super::field::Q;
use crate::{MlDsa44Simd, MlDsa65Simd, MlDsa87Simd};

/// Number of low bits that key generation drops from each coefficient of `t` (`d`).
pub const D: u32 = 13;

/// A parameter set.
///
/// The names of FIPS 204 are in parentheses.
pub trait Parameters: 'static {
    /// Rows of the matrix `A` (`k`).
    const K: usize;

    /// Columns of the matrix `A` (`l`).
    const L: usize;

    /// Bound on the coefficients of the private vectors `s1` and `s2` (`eta`).
    const ETA: u32;

    /// Number of nonzero coefficients of a challenge (`tau`).
    const TAU: usize;

    /// Length in bytes of the challenge hash `c~` (`lambda / 4`).
    const CHALLENGE: usize;

    /// Base two logarithm of the bound on the coefficients of the mask `y` (`gamma1`).
    const GAMMA1_BITS: u32;

    /// Half the width of the range that the low bits of a coefficient span (`gamma2`).
    const GAMMA2: u32;

    /// Largest number of coefficients that the hint of a signature marks (`omega`).
    const OMEGA: usize;

    /// Bound on the coefficients of the mask `y` (`gamma1`).
    const GAMMA1: u32 = 1 << Self::GAMMA1_BITS;

    /// Bound on the coefficients of `c * s1` and `c * s2` (`beta`).
    const BETA: u32 = Self::TAU as u32 * Self::ETA;

    /// Number of values that the high bits of a coefficient take (`(q - 1) / (2 * gamma2)`).
    const HIGH_VALUES: u32 = (Q - 1) / (2 * Self::GAMMA2);

    /// Bits of an encoded coefficient of `z`.
    const Z_BITS: u32 = Self::GAMMA1_BITS + 1;

    /// Bits of an encoded coefficient of `w1`.
    const W1_BITS: u32 = (Self::HIGH_VALUES - 1).ilog2() + 1;

    /// Length in bytes of an encoded public key.
    const PUBLIC_KEY: usize = 32 + 32 * 10 * Self::K;

    /// Length in bytes of an encoded signature.
    const SIGNATURE: usize =
        Self::CHALLENGE + 32 * Self::Z_BITS as usize * Self::L + Self::OMEGA + Self::K;
}

impl Parameters for MlDsa44Simd {
    const K: usize = 4;
    const L: usize = 4;
    const ETA: u32 = 2;
    const TAU: usize = 39;
    const CHALLENGE: usize = 32;
    const GAMMA1_BITS: u32 = 17;
    const GAMMA2: u32 = (Q - 1) / 88;
    const OMEGA: usize = 80;
}

impl Parameters for MlDsa65Simd {
    const K: usize = 6;
    const L: usize = 5;
    const ETA: u32 = 4;
    const TAU: usize = 49;
    const CHALLENGE: usize = 48;
    const GAMMA1_BITS: u32 = 19;
    const GAMMA2: u32 = (Q - 1) / 32;
    const OMEGA: usize = 55;
}

impl Parameters for MlDsa87Simd {
    const K: usize = 8;
    const L: usize = 7;
    const ETA: u32 = 2;
    const TAU: usize = 60;
    const CHALLENGE: usize = 64;
    const GAMMA1_BITS: u32 = 19;
    const GAMMA2: u32 = (Q - 1) / 32;
    const OMEGA: usize = 75;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PublicKey, Signature};
    use commonware_codec::FixedSize as _;

    /// Checks the sizes derived from each parameter set against the sizes of the public types and
    /// against Table 1 of FIPS 204.
    #[test]
    fn derived() {
        assert_eq!(MlDsa44Simd::PUBLIC_KEY, PublicKey::<MlDsa44Simd>::SIZE);
        assert_eq!(MlDsa65Simd::PUBLIC_KEY, PublicKey::<MlDsa65Simd>::SIZE);
        assert_eq!(MlDsa87Simd::PUBLIC_KEY, PublicKey::<MlDsa87Simd>::SIZE);
        assert_eq!(MlDsa44Simd::SIGNATURE, Signature::<MlDsa44Simd>::SIZE);
        assert_eq!(MlDsa65Simd::SIGNATURE, Signature::<MlDsa65Simd>::SIZE);
        assert_eq!(MlDsa87Simd::SIGNATURE, Signature::<MlDsa87Simd>::SIZE);
        assert_eq!(
            [MlDsa44Simd::BETA, MlDsa65Simd::BETA, MlDsa87Simd::BETA],
            [78, 196, 120]
        );
        assert_eq!(
            [
                MlDsa44Simd::W1_BITS,
                MlDsa65Simd::W1_BITS,
                MlDsa87Simd::W1_BITS
            ],
            [6, 4, 4]
        );
    }
}
