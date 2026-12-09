//! The parameter sets of FIPS 204 (Table 1).

use super::field::Q;
use crate::{MlDsa44, MlDsa65, MlDsa87};

/// Number of low bits that key generation drops from each coefficient of `t` (`d`).
pub const D: u32 = 13;

/// A parameter set.
///
/// The names of FIPS 204 are in parentheses.
pub trait Parameters: 'static {
    /// Half the width of the range that the low bits of a coefficient span (`gamma2`).
    const GAMMA2: u32;

    /// Number of values that the high bits of a coefficient take (`(q - 1) / (2 * gamma2)`).
    const HIGH_VALUES: u32 = (Q - 1) / (2 * Self::GAMMA2);
}

impl Parameters for MlDsa44 {
    const GAMMA2: u32 = (Q - 1) / 88;
}

impl Parameters for MlDsa65 {
    const GAMMA2: u32 = (Q - 1) / 32;
}

impl Parameters for MlDsa87 {
    const GAMMA2: u32 = (Q - 1) / 32;
}
