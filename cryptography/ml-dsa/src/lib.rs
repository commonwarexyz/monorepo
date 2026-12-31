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
//! Generating, decoding, encoding, and comparing a private key and signing with it clear the stack
//! that they used when they return or unwind. No seed, private vector, mask, or copy that the
//! compiler made of one remains there. This holds for builds with `opt-level` 1 and above. A thread
//! needs as much free stack as an operation clears:
//!
//! ```text
//!   implementation   key generation, decoding   signing
//!   --------------   ------------------------   -------
//!   this crate            at most  61 KiB          92 KiB
//!   aws-lc                at most 140 KiB         156 KiB
//!   ml-dsa crate          at most 664 KiB         182 KiB
//! ```
//!
//! The sizes are measured on Linux for x86_64 and AArch64, and they are not verified on other
//! targets. The sizes of aws-lc are measured with aws-lc built by GCC and by Clang, and a build
//! with another C compiler or for another operating system can use more stack. The sizes of the
//! `ml-dsa` crate are measured with builds for x86_64 and AArch64, which do not ship it. They are
//! not verified on the targets that do. On WebAssembly, an operation can clear only the stack in
//! linear memory. The engine keeps other local variables where no program can clear them.
//!
//! The caller chooses the random number generator and the buffers, so only the caller can bound the
//! stack that they use. The cleared part includes the first
//! [GENERATOR_STACK](commonware_cryptography::secret::GENERATOR_STACK) bytes below each call to a
//! generator and [BUFFER_STACK](commonware_cryptography::secret::BUFFER_STACK) bytes below each
//! call to a buffer. A generator or buffer that uses more clears the rest itself. A generator keeps
//! its state, which can hold the seed that it produced.
//!
//! The caller owns the bytes that a key encodes to or decodes from. A private key holds its secrets
//! on the heap, so moving it copies none. Clones share one expansion, and the last clone to drop
//! zeroizes the seed and the secret parts of the expansion. The `ml-dsa` crate also computes in
//! heap blocks of its own, which this crate cannot clear.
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
    #[cfg(any(
        test,
        feature = "fuzz",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    mod rustcrypto;

    mod scheme;
    pub use scheme::{PrivateKey, PublicKey, Signature, Variant};

    #[cfg(any(feature = "std", not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    pub use scheme::{MlDsa44, MlDsa65, MlDsa87};
});
