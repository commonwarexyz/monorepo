//! ML-DSA (FIPS 204) implementation of the [commonware_cryptography::Verifier] and
//! [commonware_cryptography::Signer] traits.
//!
//! Three implementations of FIPS 204 back the crate, and the type of a [Variant] names the one it
//! runs. All of them derive the same keys and signatures from the same inputs and accept the same
//! signatures, and the encodings of keys and signatures are the same for every variant of a
//! parameter set.
//!
//! ```text
//!   variants                                            target              implementation     builds
//!   -------------------------------------------------   -----------------   ----------------   -----------------
//!   MlDsa44, MlDsa65, MlDsa87                           x86_64 or aarch64   aws-lc             BETA, with std
//!   MlDsa44, MlDsa65, MlDsa87                           any other           the ml-dsa crate   BETA, with alloc
//!   native::MlDsa44, native::MlDsa65, native::MlDsa87   any                 this crate         WIP, with alloc
//! ```
//!
//! The `ml-dsa` crate is RustCrypto's pure Rust implementation. The [certificate] module and
//! [impl_certificate_ml_dsa!] macro are available at `BETA`. Builds inside this repository include
//! `WIP`. Dependents include `ALPHA` and higher levels by default.
//!
//! The native implementation uses the [CPU profiles of commonware-simd](commonware_simd). With
//! `commonware-simd/std`, it selects a profile at runtime. Otherwise it uses the CPU features
//! enabled at compile time. If no profile matches, it uses scalar arithmetic. All profiles produce
//! the same keys and signatures for the same inputs.
//!
//! Each type is generic over a [Variant], which selects the parameter set and its implementation.
//! Sizes are in bytes:
//!
//! ```text
//!   parameter set   NIST category   private key   public key   signature
//!   -------------   -------------   -----------   ----------   ---------
//!   ML-DSA-44                   2            32         1312        2420
//!   ML-DSA-65                   3            32         1952        3309
//!   ML-DSA-87                   5            32         2592        4627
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
//! On x86_64 and AArch64, key generation and signing in the implementation of this crate compute on
//! a private key and on the masks of a signature with arithmetic whose time does not depend on
//! their values. Key generation samples the private vectors by rejection, and its time depends on
//! how many candidates it rejects, not on the ones it keeps. Signing draws masks until one passes
//! the checks of FIPS 204, and its time depends on how many masks it rejects, on which check
//! rejects each, and on the challenge of each attempt.
//!
//! On other targets, such as 32-bit RISC-V and microcontrollers, the compiler may implement a
//! minimum or a comparison of secret values with a branch, so the time of key generation and
//! signing may depend on secrets there.
//!
//! Verification reads only public values, and its time depends on them.
//!
//! # Zeroization
//!
//! Clones of a private key share one expansion, and the last clone to drop zeroizes the seed and
//! the secret parts of the expansion. The `ml-dsa` crate does not wipe the intermediate values
//! of key generation and signing from the stack.
//!
//! In the implementation of this crate, key generation and signing also zeroize the buffers that
//! hold seeds, private vectors, masks, and values computed from a mask. Signing leaves only what a
//! signature reveals: the `z` and the hint of the attempt that passed, which the signature holds,
//! and the `w1` of that attempt, which any verifier recomputes. A kernel does not clear the copies
//! that it works on, such as a Keccak state while it permutes it or the coefficients that it packs.
//! Temporaries that the compiler spills on the stack and values left in vector registers are not
//! cleared either.
//!
//! # Example
//! ```rust
//! # #[cfg(all(
//! #     any(
//! #         feature = "std",
//! #         not(any(target_arch = "x86_64", target_arch = "aarch64"))
//! #     ),
//! #     not(any(
//! #         commonware_stability_BETA,
//! #         commonware_stability_GAMMA,
//! #         commonware_stability_DELTA,
//! #         commonware_stability_EPSILON,
//! #         commonware_stability_RESERVED
//! #     ))
//! # ))] // ALPHA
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

commonware_macros::stability_scope!(WIP {
    pub mod native;

    #[cfg(feature = "fuzz")]
    pub mod fuzz;
});

// Modules containing #[macro_export] macros must use verbose cfg.
// See rust-lang/rust#52234: macro-expanded macro_export macros cannot be referenced by absolute paths.
#[cfg(all(
    any(
        feature = "std",
        test,
        not(any(target_arch = "x86_64", target_arch = "aarch64")),
        all(
            commonware_stability_WIP,
            not(any(commonware_stability_ALPHA, commonware_stability_BETA))
        )
    ),
    not(any(
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
))] // BETA
pub mod certificate;

// The shared types are available whenever at least one backend is enabled.
commonware_macros::stability_scope!(BETA, cfg(any(
    feature = "std",
    test,
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    all(
        commonware_stability_WIP,
        not(any(commonware_stability_ALPHA, commonware_stability_BETA))
    )
)) {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    mod aws_lc;

    // Tests also exercise RustCrypto on the targets that use AWS-LC.
    #[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    mod rustcrypto;

    mod scheme;
    pub use scheme::{PrivateKey, PublicKey, Signature, Variant};

    #[cfg(any(feature = "std", not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    pub use scheme::{MlDsa44, MlDsa65, MlDsa87};
});
