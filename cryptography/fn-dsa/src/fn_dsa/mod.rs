//! Vendored version of [`fn-dsa`] 0.4.0, an implementation of FN-DSA (Falcon).
//!
//! Signing computes over IEEE-754 binary64 values with integer operations only, so it gives the
//! same result on every target.
//!
//! # Changes vs. Upstream
//!
//! - Merged the `fn-dsa-comm`, `fn-dsa-kgen`, `fn-dsa-sign`, and `fn-dsa-vrfy` crates into this
//!   module. The items of `fn-dsa-comm` are at its root and the other crates are the [`kgen`],
//!   [`sign`], and [`vrfy`] submodules. Rewrote `fn_dsa_comm::` and `crate::` paths accordingly
//!   and replaced the re-exports of `fn-dsa-comm` items with imports. The `fn-dsa` crate
//!   re-exports the other four, and its tests are in `tests.rs`.
//! - Added the `LICENSE` file of the upstream repository.
//! - SHA-3 and SHAKE use the shared `commonware-cryptography-keccak` permutation.
//! - Signing always uses the integer backend for floating point (`sign/flr_emu.rs`). Removed the
//!   hardware backend (`flr_native.rs`) with its `div_emu` and `sqrt_emu` features, and the SSE2
//!   and NEON code paths of signing.
//! - Removed the AVX2 implementations (`mq_avx2.rs`, `shake256x4_avx2.rs`, `ntru_avx2.rs`,
//!   `poly_avx2.rs`, `vect_avx2.rs`, `zint31_avx2.rs`, `sampler_avx2.rs`, `sign_avx2.rs`), the
//!   runtime check for AVX2, and the `no_avx2` feature.
//! - Resolved every other choice by `target_arch` or `target_feature` to the branch upstream
//!   compiles for a target it does not name. The exceptions are in `sign/flr_emu.rs`, and each
//!   branch returns the same values as the portable one:
//!   - `lzcnt_nz` keeps upstream's choice between the CPU's count of leading zeros and a
//!     portable search.
//!   - `ursh`, `ulsh` and `irsh` shift natively on 64-bit targets, which shift a 64-bit word
//!     in constant time for every count.
//!   - `umulh` and `mul_sticky50` (the mantissa product of `FLR::set_mul`) use a 64x64->128
//!     product on x86-64, whose multiplier runs in constant time, and 32-bit products elsewhere.
//! - Marked `FLR::set_add` and `FLR::set_mul` as `#[inline(always)]`. They dominate signing.
//! - Removed the `small_context` feature. A signing key always holds its precomputed basis.
//! - Key generation takes its 32 byte seed and signing its 40 byte `rnd` as arguments rather
//!   than reading them from a `rand_core` generator. Removed the `rand_core` re-exports.
//! - Signing keys implement `Clone`, so a caller can sign with a copy of a decoded key.
//! - Dropped the `Clone` bound of the `PRNG` trait, which its `Copy` bound implies.
//! - Removed the usage examples of the crates and the disabled test that compares the integer
//!   backend with `f64`.
//! - Uses [`commonware_formatting::from_hex`] rather than `hex` in tests.
//! - Added a test that the reference and assignment forms of the `FLR` operators return what
//!   the by-value forms return.
//! - Allows the lints below for the whole module in place of `flr_emu.rs`'s own `dead_code`
//!   allowance. Trimmed the comments about removed branches and removed the tests that compare
//!   the AVX2 implementations with the portable ones.
//! - Widened `kgen`/`sign` submodules, `decode_inner`, `FLR.0`, and `INV_SIGMA` to `pub(crate)`
//!   so the `commonware-simd` kernels can share vendored helpers and test bit-identity
//!   against the scalar reference.
//! - Split `sign::sampler::leaf_params` and `Sampler::next_with` out of `Sampler::next`, and
//!   replaced `FLR::expm_p63` with `FLR::expm_p63_scaled`, which takes `ccs` in the fixed-point
//!   form of `FLR::expm_scale`. A signer that keeps the LDL tree of its key computes these
//!   per-leaf values once.
//! - The sampler multiplies the small integer factors of the Gaussian
//!   correction and the log(2) reduction before rounding to 53 bits.
//!   The exponential consumes the reduced argument in fixed-point form.
//! - The roots for integer signature reconstruction use the same generator
//!   as key generation, evaluated at compile time.
//! - Added `SigningKey::sign_shared`, which signs without modifying the key.
//! - `SHAKE::extract` copies aligned output words whole, and the `SHAKE256_PRNG` reads are
//!   `#[inline]`.
//! - Formatted with the workspace `rustfmt` configuration.
//!
//! [`fn-dsa`]: https://crates.io/crates/fn-dsa

#![allow(
    dead_code,
    elided_lifetimes_in_paths,
    unused_parens,
    clippy::complexity,
    clippy::perf,
    clippy::style,
    clippy::missing_const_for_fn,
    clippy::option_if_let_else,
    clippy::use_self,
    reason = "Keep the vendored implementation aligned with its upstream layout."
)]

/// Encoding/decoding primitives.
pub mod codec;

/// Computations with polynomials modulo X^n+1 and modulo q = 12289.
pub mod mq;

/// SHAKE implementation.
pub mod shake;

pub mod kgen;
pub mod sign;
pub mod vrfy;

#[cfg(test)]
mod tests;

use shake::SHAKE256;

/// Symbolic constant for FN-DSA with degree 512 (`logn = 9`).
pub const FN_DSA_LOGN_512: u32 = 9;

/// Symbolic constant for FN-DSA with degree 1024 (`logn = 10`).
pub const FN_DSA_LOGN_1024: u32 = 10;

/// Get the size (in bytes) of a signing key for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn sign_key_size(logn: u32) -> usize {
    let n = 1usize << logn;
    let nbits_fg = match logn {
        2..=5 => 8,
        6..=7 => 7,
        8..=9 => 6,
        _ => 5,
    };
    65 + (nbits_fg << (logn - 2)) + n
}

/// Get the size (in bytes) of a verifying key for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn vrfy_key_size(logn: u32) -> usize {
    1 + (7 << (logn - 2))
}

/// Get the size (in bytes) of a signature for the provided degree
/// (degree is `n = 2^logn`, with `2 <= logn <= 10`).
pub const fn signature_size(logn: u32) -> usize {
    // logn   n      size
    //   2      4      47
    //   3      8      52
    //   4     16      63
    //   5     32      82
    //   6     64     122
    //   7    128     200
    //   8    256     356
    //   9    512     666
    //  10   1024    1280
    44 + 3 * (256 >> (10 - logn))
        + 2 * (128 >> (10 - logn))
        + 3 * (64 >> (10 - logn))
        + 2 * (16 >> (10 - logn))
        - 2 * (2 >> (10 - logn))
        - 8 * (1 >> (10 - logn))
}

/// Get the hash of the public (verifying) key from the private (signing) key.
///
/// This is a 64-byte value obtained with SHAKE256. It is used for computing
/// message representatives (`mu`).
pub fn hashed_vrfykey_from_signkey(sk: &[u8]) -> [u8; 64] {
    assert!(sk.len() >= 65);
    let mut r = [0u8; 64];
    r.copy_from_slice(&sk[sk.len() - 64..]);
    r
}

/// Get the hash of the pubblic (verifying) key from the key itself.
///
/// This function computes the hash of the provided key, with SHAKE256 and
/// an output size of 64 bytes. This hash value is used for computing
/// message representatives (`mu`).
pub fn hashed_vrfykey_from_vrfykey(vk: &[u8]) -> [u8; 64] {
    let mut r = [0u8; 64];
    let mut sh = SHAKE256::new();
    sh.inject(vk);
    sh.flip();
    sh.extract(&mut r);
    r
}

/// The message for which a signature is to be generated or verified is
/// pre-hashed by the caller and provided as a hash value along with
/// an identifier of the used hash function. The identifier is normally
/// an encoded ASN.1 OID. A special identifier is used for "raw" messages
/// (i.e. not pre-hashed at all); it uses a single byte of value 0x00.
pub struct HashIdentifier<'a>(pub &'a [u8]);

/// Hash function identifier: none.
///
/// This is the identifier used internally to specify that signature
/// generation and verification are performed over a raw message, without
/// pre-hashing.
pub const HASH_ID_RAW: HashIdentifier = HashIdentifier(&[0x00]);

/// Hash function identifier: external mu.
///
/// With this identifier, the message representative `mu` (64 bytes) is
/// expected as message input; the provided context string is ignored.
/// The computation of `mu` can be performed externally; see functions
/// `compute_mu()` and `compute_mu_start()`.
pub const HASH_ID_EXTMU: HashIdentifier = HashIdentifier(&[0xFE]);

/// Hash function identifier: SHA-256
pub const HASH_ID_SHA256: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
]);

/// Hash function identifier: SHA-384
pub const HASH_ID_SHA384: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
]);

/// Hash function identifier: SHA-512
pub const HASH_ID_SHA512: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
]);

/// Hash function identifier: SHA-512-256
pub const HASH_ID_SHA512_256: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06,
]);

/// Hash function identifier: SHA3-256
pub const HASH_ID_SHA3_256: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
]);

/// Hash function identifier: SHA3-384
pub const HASH_ID_SHA3_384: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
]);

/// Hash function identifier: SHA3-512
pub const HASH_ID_SHA3_512: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A,
]);

/// Hash function identifier: SHAKE128
pub const HASH_ID_SHAKE128: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B,
]);

/// Hash function identifier: SHAKE256
pub const HASH_ID_SHAKE256: HashIdentifier = HashIdentifier(&[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C,
]);

/// When a message is signed or verified, it is accompanied with a domain
/// separation context, which is an arbitrary sequence of bytes of length
/// at most 255. Such a context is wrapped in a `DomainContext` structure.
pub struct DomainContext<'a>(pub &'a [u8]);

/// Empty domain separation context.
pub const DOMAIN_NONE: DomainContext = DomainContext(b"");

/// Compute a message representative `mu`.
///
/// Parameters are:
///
///  - `hashed_vrfy_key`:  SHAKE256 hash of public (verifying) key (64 bytes)
///  - `ctx`:              domain separation context
///  - `id`:               identifier for pre-hash function
///  - `hv`:               message (pre-hashed)
///
/// If `id` is `HASH_ID_RAW`, then no-prehashing is applied and the message
/// itself should be provided as `hv`. Otherwise, the caller is responsible
/// for applying the pre-hashing, and `hv` shall be the hashed message. The
/// hashed verifying key uses SHAKE256 with a 64-byte output; see
/// `hashed_vrfykey_from_signkey()` and `hashed_vrfykey_from_vrfykey()`
/// for functions that can yield that value from the signing and verifying
/// keys, respectively.
pub fn compute_mu(
    hashed_vrfy_key: &[u8],
    ctx: &DomainContext,
    id: &HashIdentifier,
    hv: &[u8],
) -> [u8; 64] {
    // Input order:
    //   With pre-hashing:
    //     nonce || hashed_vrfy_key || 0x01 || len(ctx) || ctx || id || hv
    //   Without pre-hashing:
    //     nonce || hashed_vrfy_key || 0x00 || len(ctx) || ctx || message
    // 'len(ctx)' is the length of the context over one byte (0 to 255).

    assert!(hashed_vrfy_key.len() == 64);
    assert!(ctx.0.len() <= 255);
    assert!(!(id.0.len() == 1 && id.0[0] == 0xFE));
    let raw_message = id.0.len() == 1 && id.0[0] == 0x00;
    let mut sh = SHAKE256::new();
    sh.inject(hashed_vrfy_key);
    sh.inject(&[if raw_message { 0u8 } else { 1u8 }]);
    sh.inject(&[ctx.0.len() as u8]);
    sh.inject(ctx.0);
    if !raw_message {
        sh.inject(id.0);
    }
    sh.inject(hv);
    sh.flip();
    let mut r = [0u8; 64];
    sh.extract(&mut r);
    r
}

/// Start a computation of a message representative `mu`.
///
/// This function is meant for processing long messages in a streamed
/// fashion (i.e. by successive chunks). One way to support streaming is
/// to use pre-hashing (HashFN-DSA); if use of raw messages (not pre-hashed)
/// is mandated for some compatibility reason, then this function can be
/// used. Parameters are:
///
///  - `hashed_vrfy_key`:  SHAKE256 hash of public (verifying) key (64 bytes)
///  - `ctx`:              domain separation context
///
/// Returned value is a newly initialized SHAKE256 context, with the hashed
/// public key and context string already injected. The caller should then
/// inject the message itself into the SHAKE256 instance, and then obtain
/// from it a 64-byte output, which is the `mu` value. The message
/// representative `mu` can be used as input message to the signing and
/// verifying functions, using `HASH_ID_EXTMU` as hash function identifier.
/// The hashed verifying key uses SHAKE256 with a 64-byte output; see
/// `hashed_vrfykey_from_signkey()` and `hashed_vrfykey_from_vrfykey()`
/// for functions that can yield that value from the signing and verifying
/// keys, respectively.
pub fn compute_mu_start(hashed_vrfy_key: &[u8], ctx: &DomainContext) -> SHAKE256 {
    assert!(hashed_vrfy_key.len() == 64);
    assert!(ctx.0.len() <= 255);
    let mut sh = SHAKE256::new();
    sh.inject(hashed_vrfy_key);
    sh.inject(&[0u8]);
    sh.inject(&[ctx.0.len() as u8]);
    sh.inject(ctx.0);
    sh
}

/// Hash a message into a polynomial modulo q = 12289.
///
/// Parameters are:
///
///  - `nonce`:            40-byte random nonce
///  - `mu`:               message representative (64 bytes)
pub fn hash_to_point(nonce: &[u8], mu: &[u8], c: &mut [u16]) {
    assert!(nonce.len() == 40);
    assert!(mu.len() == 64);
    let mut sh = SHAKE256::new();
    sh.inject(nonce);
    sh.inject(mu);
    sh.flip();
    let mut buf = [0u8; 136];
    let mut i = 0;
    let len = c.len();
    while i < len {
        sh.extract(&mut buf);
        for pair in buf.chunks_exact(2) {
            let w = u16::from_le_bytes([pair[0], pair[1]]);
            if w < 61445 {
                // Exact floor(w / 12289) for all 0 <= w < 61445 (= 5 * 12289).
                let q = ((w as u64) * 349_497) >> 32;
                c[i] = w - (q as u16) * 12289;
                i += 1;
                if i == len {
                    return;
                }
            }
        }
    }
}

/// Trait for a deterministic pseudorandom generator.
///
/// The trait `PRNG` characterizes a stateful object that produces
/// pseudorandom bytes (and larger values) in a cryptographically secure
/// way; the object is created with a source seed, and the output is
/// indistinguishable from uniform randomness up to exhaustive enumeration
/// of the possible values of the seed.
///
/// `PRNG` instances must also implement `Copy` and `Clone` so that they
/// may be embedded in clonable structures. This implies that copying a
/// `PRNG` instance is supposed to clone its internal state, and the copy
/// will output the same values as the original.
pub trait PRNG: Copy {
    /// Create a new instance over the provided seed.
    fn new(seed: &[u8]) -> Self;
    /// Get the next byte from the PRNG.
    fn next_u8(&mut self) -> u8;
    /// Get the 16-bit value from the PRNG.
    fn next_u16(&mut self) -> u16;
    /// Get the 64-bit value from the PRNG.
    fn next_u64(&mut self) -> u64;
    /// Get some bytes from the PRNG.
    fn next_bytes(&mut self, dst: &mut [u8]);
}
