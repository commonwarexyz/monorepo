//! FN-DSA (Falcon) implementations of [commonware_cryptography::Signer] and
//! [commonware_cryptography::Verifier] compatible with [fn-dsa](https://crates.io/crates/fn-dsa)
//! 0.4.0.
//!
//! Every type takes its parameter set as a [Variant]. Sizes are in bytes:
//!
//! ```text
//!   variant     NIST category   private key   public key   signature
//!   ---------   -------------   -----------   ----------   ---------
//!   FnDsa512                1            32          897         666
//!   FnDsa1024               5            32         1793        1280
//! ```
//!
//! FN-DSA (FIPS 206) is not yet a NIST standard. Keys and signatures are the ones fn-dsa 0.4.0
//! defines and may not interoperate with the final FIPS 206.
//!
//! A private key encodes as a 32 byte seed and is expanded by fn-dsa's key generation when decoded.
//! A public key encodes as a header byte and the number-theoretic transform of `h`, packed in 14
//! bits per value, and is checked when decoded. A signature encodes as a header byte, a 40 byte
//! salt, and the compressed `s2` padded with zeros to a fixed size. It is checked when verified,
//! and the verifier accepts one encoding of a signature only.
//!
//! Signatures are over [commonware_utils::union_unique] of the namespace and message, with
//! fn-dsa's empty domain context and no pre-hashing.
//!
//! # Randomness
//!
//! Key generation requires a cryptographically secure and unpredictable RNG. A weak or
//! predictable RNG may compromise security.
//!
//! # Determinism
//!
//! A private key draws its seed from the supplied RNG. Signing draws no randomness. fn-dsa
//! derives the salt and the sampler's coins from the private key, the message, and 40 bytes
//! `rnd`:
//!
//! ```text
//!   mu   = SHAKE256(hashed public key || 0x00 || 0x00 || message)    no pre-hash, empty context
//!   seed = SHAKE256(hashed signing key || mu || rnd)
//!   attempt k = 0, 1, ...: PRNG(seed || k) -> salt, then the sampler's coins
//! ```
//!
//! This crate passes 40 zero bytes as `rnd`, as `commonware_cryptography_ml_dsa` passes 32, so
//! a key always produces the same signature for a message.
//!
//! Two signers that round differently can expose the private key when they sign the same message
//! with the same coins. See [Do Not Disturb a Sleeping Falcon](https://eprint.iacr.org/2024/1709).
//!
//! The signer implements binary64 arithmetic with integer operations. Its rounding is independent
//! of the hardware floating-point mode and must match the vendored scalar implementation bit for
//! bit.
//!
//! # Warning
//!
//! Two versions of this crate must also sign alike. The conformance tests of this crate pin
//! the keys and signatures it produces. A change that changes signatures must not sign under
//! existing keys with the same `rnd`. Change the `rnd` constant in the same commit, so that the
//! new signer signs other hash targets than the old one. A validator that signs a vote again
//! across that upgrade then sends other bytes for it, which a peer that holds the first ones
//! treats as a conflicting vote. A change that alters key generation changes public keys, and
//! every key it changes must be registered again.
//!
//! # Zeroization
//!
//! Clones of a private key share one expansion, and the last clone to drop zeroizes it with the seed.
//!
//! Key generation and signing zeroize the buffers that hold the seed, the basis, hash states, the
//! sampler, and the values of every attempt, on every way out. Nothing of a rejected attempt reaches
//! the signature that the signer returns. A message can be secret, so signing makes no copy of it and
//! also zeroizes its hash. Verification treats the message as public and leaves its hash on the stack.
//!
//! Vectors that a kernel works on, temporaries that the compiler spills on the stack and values left
//! in registers are not cleared.
//!
//! # Example
//! ```rust
//! # #[cfg(not(any(
//! #     commonware_stability_BETA,
//! #     commonware_stability_GAMMA,
//! #     commonware_stability_DELTA,
//! #     commonware_stability_EPSILON,
//! #     commonware_stability_RESERVED
//! # )))] // ALPHA
//! # {
//! use commonware_cryptography::{Signer as _, Verifier as _};
//! use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = PrivateKey::<FnDsa512>::random(&mut rng);
//!
//! // Create a message to sign
//! let namespace = b"demo";
//! let msg = b"hello, world!";
//!
//! // Sign the message
//! let signature = signer.sign(namespace, msg);
//!
//! // Verify the signature
//! assert!(signer.public_key().verify(namespace, msg, &signature));
//! # }
//! ```

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

// Modules containing #[macro_export] macros must use verbose cfg.
// See rust-lang/rust#52234: macro-expanded macro_export macros cannot be referenced by absolute paths.
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
pub mod certificate;
commonware_macros::stability_mod!(ALPHA, mod fn_dsa);
commonware_macros::stability_mod!(ALPHA, mod simd);
commonware_macros::stability_mod!(ALPHA, mod scheme);

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    pub use scheme::{FnDsa512, FnDsa1024, PrivateKey, PublicKey, Signature, Variant};
});
