//! ML-KEM (FIPS 203) implementation of the [commonware_cryptography::Kem] trait.
//!
//! Each [Variant] implements [commonware_cryptography::Kem] for one parameter set, on one
//! implementation of FIPS 203 (see [Implementations](#implementations)). Sizes are in bytes:
//!
//! ```text
//!   parameter set   NIST category   encapsulation key   ciphertext   shared secret
//!   -------------   -------------   -----------------   ----------   -------------
//!   ML-KEM-512                  1                 800          768              32
//!   ML-KEM-768                  3                1184         1088              32
//!   ML-KEM-1024                 5                1568         1568              32
//! ```
//!
//! An encapsulation key encodes as the FIPS 203 `ek` and a ciphertext as the FIPS 203 `c`, and any
//! bytes of their size decode. Encapsulation returns `None` for a key that fails the modulus check
//! of FIPS 203, which every key from [commonware_cryptography::Kem::generate] passes.
//!
//! Decapsulation returns a secret for every ciphertext. If encapsulation to the key does not give
//! the ciphertext, the secret is a hash of the ciphertext and of a seed that only the
//! decapsulation key holds, so it differs from the secret of any sender except with negligible
//! probability. Decapsulation does not report which of the two it returned, so a protocol must
//! confirm that both sides hold the same secret. Decapsulation returns `None` only with aws-lc, if
//! aws-lc rejects the key or cannot allocate memory, and aws-lc accepts every key from
//! [commonware_cryptography::Kem::generate].
//!
//! A decapsulation key has no encoding, so it cannot be stored or loaded, and decapsulation
//! consumes it. With aws-lc it holds the FIPS 203 `dk`, of 1632, 2400, or 3168 bytes. With the
//! implementation of this crate it holds the key expanded for decapsulation, which takes about 5,
//! 9, or 14 KiB.
//!
//! # Implementations
//!
//! Two implementations of FIPS 203 back the crate, and the type of a variant names the one it
//! runs. Both derive the same keys, ciphertexts, and shared secrets from the same inputs, and the
//! two variants of a parameter set share their encapsulation key and ciphertext types.
//!
//! ```text
//!   variants                                                implementation   builds
//!   -----------------------------------------------------   --------------   ----------------------------------
//!   MlKem512, MlKem768, MlKem1024                           aws-lc           BETA, x86_64 or aarch64, with std
//!   native::MlKem512, native::MlKem768, native::MlKem1024   this crate       ALPHA, with alloc
//! ```
//!
//! Default builds include the `ALPHA` native variants on every target with `alloc`. Use
//! `native::MlKem768` to select the native implementation of ML-KEM-768. The crate root exposes
//! the `BETA` aws-lc variants on x86_64 and AArch64 with `std`.
//!
//! The native implementation uses the [CPU profiles of commonware-simd](commonware_simd). With
//! `commonware-simd/std`, it selects a profile at runtime. Otherwise it uses the CPU features
//! enabled at compile time. If no profile matches, it uses scalar arithmetic.
//!
//! # Randomness
//!
//! Key generation draws the 64-byte seed `d || z` of FIPS 203 from the supplied RNG, and
//! encapsulation draws the 32-byte seed `m`. The RNG must be cryptographically secure. Neither
//! operation draws anything else, and decapsulation draws nothing, so an RNG that repeats its
//! output reproduces every key, ciphertext, and shared secret.
//!
//! # Timing
//!
//! On x86_64 and AArch64, key generation, encapsulation, and decapsulation in the implementation
//! of this crate take time that does not depend on the seeds, on the decapsulation key, or on
//! anything derived from them, with one exception. Key generation and encapsulation expand the
//! matrix of a key from the seed `rho` in the encapsulation key, by drawing candidates until 256
//! for each polynomial are below `q`, so their time depends on `rho`. Key generation derives
//! `rho` from the secret seed `d` and publishes it in the encapsulation key. Decapsulation takes
//! the same time whether it returns the secret of the sender or the hash for a ciphertext that it
//! rejects.
//!
//! On other targets, such as 32-bit RISC-V and microcontrollers, the compiler may implement a
//! minimum or a comparison of secret values with a branch, so the time of these operations may
//! depend on secrets there.
//!
//! The aws-lc variants have the timing of aws-lc.
//!
//! # Zeroization
//!
//! Key generation, encapsulation, and decapsulation clear the stack that they used when they return
//! or unwind. No seed, polynomial, message, or copy that the compiler made of one remains there.
//! This holds on every implementation, for builds with `opt-level` 1 and above. A thread needs as
//! much free stack as an operation clears, which is at most 47 KiB.
//!
//! The cleared sizes are measured on Linux for x86_64 and AArch64, and they are not verified on
//! other targets. The sizes of aws-lc are measured with aws-lc built by GCC and by Clang, and a
//! build with another C compiler or for another operating system can use more stack.
//!
//! The caller chooses the random number generator, so only the caller can bound the stack that it
//! uses. The cleared part includes the first
//! [GENERATOR_STACK](commonware_cryptography::secret::GENERATOR_STACK) bytes below each call to it.
//! A generator that uses more clears the rest itself. The generator keeps its state, which can hold
//! the seed that it produced.
//!
//! The caller owns what an operation returns. A shared secret is a
//! [commonware_cryptography::Secret], which is zeroized on drop. It and a decapsulation key hold
//! their secrets on the heap, so moving one copies none. Dropping a decapsulation key zeroizes the
//! whole FIPS 203 `dk` with aws-lc, and the secret vector and the seed `z` with the implementation
//! of this crate. aws-lc also cleanses the copy of a key that it makes for an operation when it
//! frees that copy.
//!
//! # Example
//! ```rust
//! # #[cfg(all(
//! #     feature = "std",
//! #     any(target_arch = "x86_64", target_arch = "aarch64"),
//! #     not(any(
//! #         commonware_stability_BETA,
//! #         commonware_stability_GAMMA,
//! #         commonware_stability_DELTA,
//! #         commonware_stability_EPSILON,
//! #         commonware_stability_RESERVED
//! #     ))
//! # ))] // ALPHA
//! # {
//! use commonware_cryptography::{
//!     Kem,
//!     secret::{Stack, scrubbed},
//! };
//! use commonware_cryptography_ml_kem::MlKem768;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // The initiator generates a key pair and sends the encapsulation key
//! let (dk, ek) = MlKem768::generate(&mut rng);
//!
//! // The responder encapsulates a fresh secret and sends the ciphertext
//! let (ct, sent) = MlKem768::encapsulate(&mut rng, &ek).unwrap();
//!
//! // The initiator decapsulates the same secret
//! let received = MlKem768::decapsulate(dk, &ct).unwrap();
//!
//! // This scrub covers only a comparison of 32 bytes
//! scrubbed(Stack::bytes::<4096>(), |scrub| assert!(sent.eq_in(scrub, &received)));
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

commonware_macros::stability_scope!(BETA, cfg(all(
    any(feature = "std", test),
    any(target_arch = "x86_64", target_arch = "aarch64")
)) {
    mod aws_lc;
    pub use scheme::{MlKem512, MlKem768, MlKem1024};
});

// The shared types are available whenever at least one backend is enabled.
commonware_macros::stability_scope!(BETA, cfg(any(
    all(
        any(feature = "std", test),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    not(commonware_stability_BETA)
)) {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    mod scheme;
    pub use scheme::{Ciphertext, DecapsulationKey, EncapsulationKey, Variant};
});

commonware_macros::stability_scope!(ALPHA, cfg(all(
    test,
    feature = "arbitrary",
    any(target_arch = "x86_64", target_arch = "aarch64")
)) {
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<EncapsulationKey<MlKem512>>,
            CodecConformance<Ciphertext<MlKem512>>,
            CodecConformance<EncapsulationKey<MlKem768>>,
            CodecConformance<Ciphertext<MlKem768>>,
            CodecConformance<EncapsulationKey<MlKem1024>>,
            CodecConformance<Ciphertext<MlKem1024>>,
        }
    }
});
