//! MAYO parameter sets used by Vinaigrette.
//!
//! All four NIST Round-2 parameter sets (`MAYO_1`, `MAYO_2`, `MAYO_3`, `MAYO_5`)
//! are represented as zero-sized marker types implementing [`Params`]. Using
//! compile-time constants enables full monomorphization and SIMD unrolling across
//! key generation, signing, verification, and threshold MPC operations.

use core::fmt::Debug;

/// Compile-time parameter specification for a MAYO instantiation over `GF(16)`.
pub trait Params: Clone + Copy + Debug + Default + PartialEq + Eq + Send + Sync + 'static {
    /// Human-readable parameter set name (e.g. `"MAYO_1"`).
    const NAME: &'static str;
    /// NIST security category (1, 3, or 5).
    const SECURITY_LEVEL: u8;
    /// Total number of variables `n`.
    const N: usize;
    /// Number of quadratic equations `m` (always even in standard parameter sets).
    const M: usize;
    /// Dimension of the secret oil subspace `o`.
    const O: usize;
    /// Whipping parameter `k`.
    const K: usize;
    /// Number of vinegar variables `v = n - o`.
    const V: usize = Self::N - Self::O;
    /// Bytes to store an `m`-element `GF(16)` vector (`m / 2`).
    const M_BYTES: usize = Self::M.div_ceil(2);
    /// Bytes to store the `v x o` secret matrix `O`.
    const O_BYTES: usize = (Self::V * Self::O).div_ceil(2);
    /// Bytes to store one vinegar vector `v_i in GF(16)^v`.
    const V_BYTES: usize = Self::V.div_ceil(2);
    /// Bytes to store the randomizer `r in GF(16)^(k*o)`.
    const R_BYTES: usize = (Self::K * Self::O).div_ceil(2);
    /// Number of upper-triangular entries in `P1`: `v * (v + 1) / 2`.
    const P1_TRI: usize = Self::V * (Self::V + 1) / 2;
    /// Number of entries in `P2` and `L`: `v * o`.
    const P2_LEN: usize = Self::V * Self::O;
    /// Number of upper-triangular entries in `P3`: `o * (o + 1) / 2`.
    const P3_TRI: usize = Self::O * (Self::O + 1) / 2;
    /// Bytes for `P1`.
    const P1_BYTES: usize = Self::P1_TRI * Self::M_BYTES;
    /// Bytes for `P2` (and `L`).
    const P2_BYTES: usize = Self::P2_LEN * Self::M_BYTES;
    /// Bytes for `P3`.
    const P3_BYTES: usize = Self::P3_TRI * Self::M_BYTES;
    /// Bytes for the salt.
    const SALT_BYTES: usize;
    /// Bytes for the message hash digest.
    const DIGEST_BYTES: usize;
    /// Bytes for the public key seed `seed_pk`.
    const PK_SEED_BYTES: usize = 16;
    /// Bytes for the compact secret key `seed_sk`.
    const SK_SEED_BYTES: usize = Self::SALT_BYTES;
    /// Compact public key size in bytes: `pk_seed_bytes + P3_bytes`.
    const CPK_BYTES: usize = Self::PK_SEED_BYTES + Self::P3_BYTES;
    /// Expanded public key size in bytes: `P1_bytes + P2_bytes + P3_bytes`.
    const EPK_BYTES: usize = Self::P1_BYTES + Self::P2_BYTES + Self::P3_BYTES;
    /// Signature vector `s` size in bytes: `ceil(k * n / 2)`.
    const S_BYTES: usize = (Self::K * Self::N).div_ceil(2);
    /// Total signature size in bytes: `ceil(k * n / 2) + salt_bytes`.
    const SIG_BYTES: usize = Self::S_BYTES + Self::SALT_BYTES;
    /// Number of whipping pairs `k * (k + 1) / 2`.
    const K_PAIRS: usize = Self::K * (Self::K + 1) / 2;
    /// Number of columns `k * o` in the standard linear system `A`.
    const KO: usize = Self::K * Self::O;
    /// Number of variables `k * n` in a signature.
    const KN: usize = Self::K * Self::N;
    /// Number of vinegar variables `k * v` across all `k` blocks.
    const KV: usize = Self::K * Self::V;
    /// Low-degree tail coefficients `[c_0, c_1, c_2, c_3]` of the irreducible polynomial
    /// `f(z) = z^m + c_3 z^3 + c_2 z^2 + c_1 z + c_0` over `GF(16)`.
    const F_TAIL: [u8; 4];
}

/// MAYO-1 (NIST Security Level 1, compact public key: 1,420 B pk, 454 B sig).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mayo1;

impl Params for Mayo1 {
    const NAME: &'static str = "MAYO_1";
    const SECURITY_LEVEL: u8 = 1;
    const N: usize = 86;
    const M: usize = 78;
    const O: usize = 8;
    const K: usize = 10;
    const SALT_BYTES: usize = 24;
    const DIGEST_BYTES: usize = 32;
    // f_78(z) = z^78 + z^2 + z + x^3
    const F_TAIL: [u8; 4] = [8, 1, 1, 0];
}

/// MAYO-2 (NIST Security Level 1, compact signature: 4,912 B pk, 186 B sig).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mayo2;

impl Params for Mayo2 {
    const NAME: &'static str = "MAYO_2";
    const SECURITY_LEVEL: u8 = 1;
    const N: usize = 81;
    const M: usize = 64;
    const O: usize = 17;
    const K: usize = 4;
    const SALT_BYTES: usize = 24;
    const DIGEST_BYTES: usize = 32;
    // f_64(z) = z^64 + x^3 z^3 + x z^2 + x^3
    const F_TAIL: [u8; 4] = [8, 0, 2, 8];
}

/// MAYO-3 (NIST Security Level 3: 2,986 B pk, 681 B sig).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mayo3;

impl Params for Mayo3 {
    const NAME: &'static str = "MAYO_3";
    const SECURITY_LEVEL: u8 = 3;
    const N: usize = 118;
    const M: usize = 108;
    const O: usize = 10;
    const K: usize = 11;
    const SALT_BYTES: usize = 32;
    const DIGEST_BYTES: usize = 48;
    // f_108(z) = z^108 + (x^2 + x + 1) z^3 + z^2 + x^3
    const F_TAIL: [u8; 4] = [8, 0, 1, 7];
}

/// MAYO-5 (NIST Security Level 5: 5,554 B pk, 964 B sig).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mayo5;

impl Params for Mayo5 {
    const NAME: &'static str = "MAYO_5";
    const SECURITY_LEVEL: u8 = 5;
    const N: usize = 154;
    const M: usize = 142;
    const O: usize = 12;
    const K: usize = 12;
    const SALT_BYTES: usize = 40;
    const DIGEST_BYTES: usize = 64;
    // f_142(z) = z^142 + z^3 + x^3 z^2 + x^2
    const F_TAIL: [u8; 4] = [4, 0, 8, 1];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_sizes_match_specification() {
        assert_eq!(Mayo1::CPK_BYTES, 1420);
        assert_eq!(Mayo1::SIG_BYTES, 454);
        assert_eq!(Mayo1::SK_SEED_BYTES, 24);

        assert_eq!(Mayo2::CPK_BYTES, 4912);
        assert_eq!(Mayo2::SIG_BYTES, 186);
        assert_eq!(Mayo2::SK_SEED_BYTES, 24);

        assert_eq!(Mayo3::CPK_BYTES, 2986);
        assert_eq!(Mayo3::SIG_BYTES, 681);
        assert_eq!(Mayo3::SK_SEED_BYTES, 32);

        assert_eq!(Mayo5::CPK_BYTES, 5554);
        assert_eq!(Mayo5::SIG_BYTES, 964);
        assert_eq!(Mayo5::SK_SEED_BYTES, 40);
    }
}
