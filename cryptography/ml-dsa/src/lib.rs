//! ML-DSA (FIPS 204) implementation of the [commonware_cryptography::Verifier] and
//! [commonware_cryptography::Signer] traits.
//!
//! The crate implements FIPS 204 itself, on the vector instructions of `commonware-simd`. With the
//! `std` feature it detects the CPU when it runs. On x86-64 it uses 512-bit vectors if the CPU has
//! AVX-512 with GFNI, AVX-512IFMA, and SHA-NI, as Intel Ice Lake and AMD Zen 4 do, and 256-bit
//! vectors if the CPU has AVX2. On AArch64 it uses SVE2 or NEON. On any other CPU it uses scalar
//! words. Without `std` it uses the instructions that the build enables. All of them give the same
//! keys and signatures for the same inputs.
//!
//! Each type is generic over a [Variant], which selects the parameter set. Sizes are in bytes:
//!
//! ```text
//!   variant   NIST category   private key   public key   signature
//!   -------   -------------   -----------   ----------   ---------
//!   MlDsa44               2            32         1312        2420
//!   MlDsa65               3            32         1952        3309
//!   MlDsa87               5            32         2592        4627
//! ```
//!
//! A private key encodes as the FIPS 204 seed `xi`, and decoding expands it. A public key encodes
//! as `rho || t1`, and any bytes of its size decode. A signature encodes as `c~ || z || h`. Any
//! bytes of its size decode, and verification rejects the ones that are not a signature.
//!
//! Signatures are pure ML-DSA with an empty context string over [commonware_utils::union_unique] of
//! the namespace and message, so any FIPS 204 verifier accepts them.
//!
//! # Randomness
//!
//! Key generation draws the seed of a private key from the supplied RNG, which must be
//! cryptographically secure. Signing uses the deterministic variant of FIPS 204 (`rnd` is 32 zero
//! bytes), so it draws no randomness and a key always produces the same signature for a message.
//!
//! # Timing
//!
//! Key generation and signing compute on a private key and on the masks of a signature with
//! arithmetic whose time does not depend on their values. Key generation samples the private
//! vectors by rejection, and its time depends on how many candidates it rejects, not on the ones it
//! keeps. Signing draws masks until one passes the checks of FIPS 204, and its time depends on how
//! many masks it rejects, on which check rejects each, and on the challenge of each attempt.
//!
//! Verification reads only public values, and its time depends on them.
//!
//! # Zeroization
//!
//! Clones of a private key share one expansion, and the last clone to drop zeroizes the seed and
//! the secret parts of the expansion. Key generation and signing zeroize the buffers that hold
//! seeds, private vectors, masks, and values computed from a mask. Signing leaves only what a
//! signature reveals: the `z` and the hint of the attempt that passed, which the signature holds,
//! and the `w1` of that attempt, which any verifier recomputes. Temporaries that the compiler
//! spills on the stack and values left in vector registers are not cleared.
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
//! use commonware_cryptography_ml_dsa::{MlDsa65, PrivateKey};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = PrivateKey::<MlDsa65>::random(&mut rng);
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

#[cfg(not(feature = "std"))]
extern crate alloc;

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

commonware_macros::stability_scope!(ALPHA {
    mod native;
    mod scheme;
    pub use scheme::{MlDsa44, MlDsa65, MlDsa87, PrivateKey, PublicKey, Signature, Variant};

    // Tests compare this crate's implementation with aws-lc and with the `ml-dsa` crate.
    #[cfg(all(
        test,
        feature = "std",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod aws_lc;
    #[cfg(test)]
    mod rustcrypto;

    #[cfg(feature = "fuzz")]
    pub mod fuzz;
});
