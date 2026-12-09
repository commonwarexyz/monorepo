//! The parameter sets of FIPS 204 (Table 1).

use super::field::Q;
use crate::{MlDsa44, MlDsa65, MlDsa87};

/// Number of low bits that key generation drops from each coefficient of `t` (`d`).
pub const D: u32 = 13;

/// A parameter set.
///
/// The names of FIPS 204 are in parentheses.
pub trait Parameters: 'static {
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

    /// Bound on the coefficients of the mask `y` (`gamma1`).
    const GAMMA1: u32 = 1 << Self::GAMMA1_BITS;

    /// Number of values that the high bits of a coefficient take (`(q - 1) / (2 * gamma2)`).
    const HIGH_VALUES: u32 = (Q - 1) / (2 * Self::GAMMA2);

    /// Bits of an encoded coefficient of `z`.
    const Z_BITS: u32 = Self::GAMMA1_BITS + 1;
}

impl Parameters for MlDsa44 {
    const ETA: u32 = 2;
    const TAU: usize = 39;
    const CHALLENGE: usize = 32;
    const GAMMA1_BITS: u32 = 17;
    const GAMMA2: u32 = (Q - 1) / 88;
}

impl Parameters for MlDsa65 {
    const ETA: u32 = 4;
    const TAU: usize = 49;
    const CHALLENGE: usize = 48;
    const GAMMA1_BITS: u32 = 19;
    const GAMMA2: u32 = (Q - 1) / 32;
}

impl Parameters for MlDsa87 {
    const ETA: u32 = 2;
    const TAU: usize = 60;
    const CHALLENGE: usize = 64;
    const GAMMA1_BITS: u32 = 19;
    const GAMMA2: u32 = (Q - 1) / 32;
}
