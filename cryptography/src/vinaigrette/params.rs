//! Classic Unbalanced Oil and Vinegar (UOV) parameter sets over `GF(256)` for Vinaigrette.
//!
//! Uses official NIST Additional Signatures Round 3 UOV parameters (Version 3.0, August 30, 2026)
//! over `GF(256)` (`x^8 + x^4 + x^3 + x + 1`):
//!
//! - [`UovIII`]: NIST Security Level 3 (`n = 193, m = 72, v = 121, o = 72`, 209 B signature,
//!   189,232 B compact public key). Recommended default for Simplex consensus.
//! - [`UovIp`]: NIST Security Level 1 (`n = 119, m = 45, v = 74, o = 45`, 135 B signature,
//!   46,591 B compact public key). Compact/fast L1 option.
//!
//! Operating natively over `GF(256)` without MAYO whipping (`k = 1`) avoids subfield lifting,
//! eliminates the kernel dimension (`o == m`), shrinks certificates to 135-209 bytes, and
//! reduces offline threshold MPC matrix work by 8x-33x compared to whipped MAYO parameter sets.

use core::fmt::Debug;

/// Compile-time parameter specification for a UOV instantiation over `GF(256)`.
pub trait Params: Copy + Debug + Default + Eq + Send + Sync + 'static {
    /// Human-readable parameter set name (e.g. `"UOV_III"`).
    const NAME: &'static str;
    /// NIST security category (1 or 3).
    const SECURITY_LEVEL: u8;
    /// Total number of variables `n = v + o`.
    const N: usize;
    /// Number of quadratic equations `m` (equals `o` in UOV).
    const M: usize;
    /// Dimension of the secret oil subspace `o`.
    const O: usize;
    /// Number of vinegar variables `v = n - o`.
    const V: usize = Self::N - Self::O;
    /// Number of upper-triangular entries in `P1`: `v * (v + 1) / 2`.
    const P1_TRI: usize = Self::V * (Self::V + 1) / 2;
    /// Number of bilinear entries in `P2` and `L`: `v * o`.
    const P2_LEN: usize = Self::V * Self::O;
    /// Number of upper-triangular entries in `P3`: `o * (o + 1) / 2`.
    const P3_TRI: usize = Self::O * (Self::O + 1) / 2;
    /// Bytes for `P1` (`P1_TRI * M`, `M` bytes per `(i, j)` pair).
    const P1_BYTES: usize = Self::P1_TRI * Self::M;
    /// Bytes for `P2` and `L` (`P2_LEN * M`).
    const P2_BYTES: usize = Self::P2_LEN * Self::M;
    /// Bytes for `P3` (`P3_TRI * M`).
    const P3_BYTES: usize = Self::P3_TRI * Self::M;
    /// Bytes for the per-signature salt.
    const SALT_BYTES: usize = 16;
    /// Bytes for the public key seed `seed_pk`.
    const PK_SEED_BYTES: usize = 16;
    /// Bytes for the compact secret key `seed_sk`.
    const SK_SEED_BYTES: usize = 32;
    /// Compact public key size in bytes: `PK_SEED_BYTES + P3_BYTES`.
    const CPK_BYTES: usize = Self::PK_SEED_BYTES + Self::P3_BYTES;
    /// Expanded public key size in bytes: `P1_BYTES + P2_BYTES + P3_BYTES`.
    const EPK_BYTES: usize = Self::P1_BYTES + Self::P2_BYTES + Self::P3_BYTES;
    /// Signature vector `s` size in bytes (`N`).
    const S_BYTES: usize = Self::N;
    /// Total signature size in bytes: `N + SALT_BYTES`.
    const SIG_BYTES: usize = Self::S_BYTES + Self::SALT_BYTES;
}

/// UOV-Ip (NIST Round 3 Level 1 over `GF(256)`: 46,591 B compact public key, 135 B signature).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UovIp;

impl Params for UovIp {
    const NAME: &'static str = "UOV_Ip";
    const SECURITY_LEVEL: u8 = 1;
    const N: usize = 119;
    const M: usize = 45;
    const O: usize = 45;
}

/// UOV-III (NIST Round 3 Level 3 over `GF(256)`: 189,232 B compact public key, 209 B signature).
///
/// Recommended conservative default for Vinaigrette threshold signing on Simplex.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UovIII;

impl Params for UovIII {
    const NAME: &'static str = "UOV_III";
    const SECURITY_LEVEL: u8 = 3;
    const N: usize = 193;
    const M: usize = 72;
    const O: usize = 72;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_sizes_match_uov_specification() {
        assert_eq!(UovIp::V, 74);
        assert_eq!(UovIp::P1_BYTES, 124_875);
        assert_eq!(UovIp::P2_BYTES, 149_850);
        assert_eq!(UovIp::P3_BYTES, 46_575);
        assert_eq!(UovIp::CPK_BYTES, 46_591);
        assert_eq!(UovIp::EPK_BYTES, 321_300);
        assert_eq!(UovIp::SIG_BYTES, 135);

        assert_eq!(UovIII::V, 121);
        assert_eq!(UovIII::P1_BYTES, 531_432);
        assert_eq!(UovIII::P2_BYTES, 627_264);
        assert_eq!(UovIII::P3_BYTES, 189_216);
        assert_eq!(UovIII::CPK_BYTES, 189_232);
        assert_eq!(UovIII::EPK_BYTES, 1_347_912);
        assert_eq!(UovIII::SIG_BYTES, 209);
    }
}
