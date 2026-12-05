//! Classic Unbalanced Oil and Vinegar (UOV) parameter sets over `GF(256)` for Vinaigrette.
//!
//! Uses official NIST Additional Signatures Round 2 UOV parameters over `GF(256)` (`x^8 + x^4 + x^3 + x + 1`):
//!
//! - [`UovIII`]: NIST Security Level 3 (`n = 184, m = 72, v = 112, o = 72`, 200 B signature,
//!   189,232 B compact public key). Recommended default for Simplex consensus.
//! - [`UovIp`]: NIST Security Level 1 (`n = 112, m = 44, v = 68, o = 44`, 128 B signature,
//!   43,576 B compact public key). Compact/fast L1 option.
//!
//! Operating natively over `GF(256)` without MAYO whipping (`k = 1`) avoids subfield lifting,
//! eliminates the kernel dimension (`o == m`), shrinks certificates to 128-200 bytes, and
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

/// UOV-Ip (NIST Level 1 over `GF(256)`: 43,576 B compact public key, 128 B signature).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UovIp;

impl Params for UovIp {
    const NAME: &'static str = "UOV_Ip";
    const SECURITY_LEVEL: u8 = 1;
    const N: usize = 112;
    const M: usize = 44;
    const O: usize = 44;
}

/// UOV-III (NIST Level 3 over `GF(256)`: 189,232 B compact public key, 200 B signature).
///
/// Recommended conservative default for Vinaigrette threshold signing on Simplex.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UovIII;

impl Params for UovIII {
    const NAME: &'static str = "UOV_III";
    const SECURITY_LEVEL: u8 = 3;
    const N: usize = 184;
    const M: usize = 72;
    const O: usize = 72;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_sizes_match_uov_specification() {
        assert_eq!(UovIp::V, 68);
        assert_eq!(UovIp::P1_BYTES, 103_224);
        assert_eq!(UovIp::P2_BYTES, 131_648);
        assert_eq!(UovIp::P3_BYTES, 43_560);
        assert_eq!(UovIp::CPK_BYTES, 43_576);
        assert_eq!(UovIp::EPK_BYTES, 278_432);
        assert_eq!(UovIp::SIG_BYTES, 128);

        assert_eq!(UovIII::V, 112);
        assert_eq!(UovIII::P1_BYTES, 455_616);
        assert_eq!(UovIII::P2_BYTES, 580_608);
        assert_eq!(UovIII::P3_BYTES, 189_216);
        assert_eq!(UovIII::CPK_BYTES, 189_232);
        assert_eq!(UovIII::EPK_BYTES, 1_225_440);
        assert_eq!(UovIII::SIG_BYTES, 200);
    }
}
