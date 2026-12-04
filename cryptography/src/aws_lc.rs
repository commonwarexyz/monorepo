//! Derandomized aws-lc functions missing from the aws-lc-sys bindings this workspace builds.
//!
//! Without its `all-bindings` feature, aws-lc-sys generates bindings that leave out aws-lc's
//! experimental deterministic KEM functions, and no aws-lc-sys bindings include the internal
//! ML-DSA signers. The library it links exports all of them.

use aws_lc_sys::{EVP_PKEY, EVP_PKEY_CTX};
use core::ffi::c_int;

/// aws-lc's FIPS 204 `ML-DSA.Sign_internal` for one parameter set.
///
/// Signs `pre || message` with the private key at `private_key` and the 32 bytes of signing
/// randomness at `rnd`. Writes the signature to `sig` and its length to `*sig_len`. Returns 1 on
/// success. The arguments are, in order, `private_key`, `sig`, `sig_len`, `message`,
/// `message_len`, `pre`, `pre_len`, and `rnd`.
pub(crate) type SignInternal = unsafe extern "C" fn(
    *const u8,
    *mut u8,
    *mut usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
) -> c_int;

// aws-lc-sys builds aws-lc with every symbol prefixed by the aws-lc-sys version, so these names
// resolve only against aws-lc-sys 0.46.0. The workspace pins that version exactly, and any other
// version fails at link time until these names change with it.
unsafe extern "C" {
    /// Derives a key pair for the KEM configured in `ctx` from `*seed_len` bytes at `seed` (FIPS
    /// 203 `d || z` for ML-KEM). When `*out_pkey` is null, stores a new key there on success and
    /// leaves it null on failure. Returns 1 on success.
    ///
    /// Declared in `include/openssl/experimental/kem_deterministic_api.h`.
    #[link_name = "aws_lc_0_46_0_EVP_PKEY_keygen_deterministic"]
    pub(crate) fn evp_pkey_keygen_deterministic(
        ctx: *mut EVP_PKEY_CTX,
        out_pkey: *mut *mut EVP_PKEY,
        seed: *const u8,
        seed_len: *mut usize,
    ) -> c_int;

    /// Encapsulates to the public key of `ctx` with `*seed_len` bytes of randomness at `seed`
    /// (FIPS 203 `m` for ML-KEM). `*ciphertext_len` and `*shared_secret_len` give the size of
    /// each output buffer and receive the number of bytes written. `*seed_len` must equal the
    /// seed length of the KEM. Returns 1 on success and 0 if the key or a size is rejected.
    ///
    /// Declared in `include/openssl/experimental/kem_deterministic_api.h`.
    #[link_name = "aws_lc_0_46_0_EVP_PKEY_encapsulate_deterministic"]
    pub(crate) fn evp_pkey_encapsulate_deterministic(
        ctx: *mut EVP_PKEY_CTX,
        ciphertext: *mut u8,
        ciphertext_len: *mut usize,
        shared_secret: *mut u8,
        shared_secret_len: *mut usize,
        seed: *const u8,
        seed_len: *mut usize,
    ) -> c_int;

    /// [SignInternal] for ML-DSA-44. Reads a 2560 byte private key and writes 2420 bytes to `sig`.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
    #[link_name = "aws_lc_0_46_0_ml_dsa_44_sign_internal"]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ml_dsa_44_sign_internal(
        private_key: *const u8,
        sig: *mut u8,
        sig_len: *mut usize,
        message: *const u8,
        message_len: usize,
        pre: *const u8,
        pre_len: usize,
        rnd: *const u8,
    ) -> c_int;

    /// [SignInternal] for ML-DSA-65. Reads a 4032 byte private key and writes 3309 bytes to `sig`.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
    #[link_name = "aws_lc_0_46_0_ml_dsa_65_sign_internal"]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ml_dsa_65_sign_internal(
        private_key: *const u8,
        sig: *mut u8,
        sig_len: *mut usize,
        message: *const u8,
        message_len: usize,
        pre: *const u8,
        pre_len: usize,
        rnd: *const u8,
    ) -> c_int;

    /// [SignInternal] for ML-DSA-87. Reads a 4896 byte private key and writes 4627 bytes to `sig`.
    ///
    /// Declared in `crypto/fipsmodule/ml_dsa/ml_dsa.h`.
    #[link_name = "aws_lc_0_46_0_ml_dsa_87_sign_internal"]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn ml_dsa_87_sign_internal(
        private_key: *const u8,
        sig: *mut u8,
        sig_len: *mut usize,
        message: *const u8,
        message_len: usize,
        pre: *const u8,
        pre_len: usize,
        rnd: *const u8,
    ) -> c_int;
}
