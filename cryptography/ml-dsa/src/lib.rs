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
//!   native::MlDsa44, native::MlDsa65, native::MlDsa87   any                 this crate         ALPHA, with alloc
//! ```
//!
//! The crate root exposes the platform variants, [certificate] and [impl_certificate_ml_dsa!] at
//! `BETA`. RustCrypto supplies the `ml-dsa` backend. Default builds also include the `ALPHA` native
//! variants. Use `native::MlDsa65` to select the native implementation of ML-DSA-65.
//!
//! [commonware-simd](commonware_simd) selects the SIMD or scalar backend for native variants.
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
//! Verification treats all of its inputs as public, also the message, and its time depends on them.
//!
//! # Zeroization
//!
//! Clones of a private key share one expansion, and the last clone to drop zeroizes the seed and
//! the secret parts of the expansion. The `ml-dsa` crate does not wipe the intermediate values
//! of key generation and signing from the stack.
//!
//! A message can be secret, for example the summary of a transcript. Signing in the implementation
//! of this crate makes no copy of the message, and signing in the others zeroizes the copy that
//! they need. Verification treats the message as public. It leaves hashes of the message on the
//! stack, and with aws-lc and the `ml-dsa` crate also a freed copy of the message.
//!
//! In the implementation of this crate, key generation and signing also zeroize the buffers that
//! hold seeds, hash states, masks, and values computed from a mask, on every way out. A kernel does
//! not clear the vectors that it works on, such as those of a Keccak permutation, or the bytes that
//! it packs. Temporaries that the compiler spills on the stack and values left in vector registers
//! are not cleared either.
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

commonware_macros::stability_scope!(ALPHA {
    pub mod native;

    #[cfg(feature = "fuzz")]
    pub mod fuzz;
});

// Gate the module directly so the exported certificate macro remains accessible by absolute path.
#[cfg(all(
    any(
        feature = "std",
        test,
        not(any(target_arch = "x86_64", target_arch = "aarch64")),
        not(commonware_stability_BETA)
    ),
    not(any(
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
))] // BETA
pub mod certificate;

// The backends share their key and signature types. Expose them when any backend is enabled.
commonware_macros::stability_scope!(BETA, cfg(any(
    feature = "std",
    test,
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    not(commonware_stability_BETA)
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
