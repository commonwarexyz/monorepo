//! ML-KEM (FIPS 203) implementation of the [commonware_cryptography::Kem] trait.
//!
//! [MlKem512], [MlKem768], and [MlKem1024] each implement [commonware_cryptography::Kem] for one
//! parameter set ([Variant]). Key generation and encapsulation draw their randomness from the
//! supplied RNG and pass it to aws-lc's derandomized FIPS 203 functions, so a deterministic RNG
//! reproduces every key, ciphertext, and shared secret. Sizes are in bytes:
//!
//! ```text
//!   KEM         NIST category   encapsulation key   decapsulation key   ciphertext
//!   ---------   -------------   -----------------   -----------------   ----------
//!   MlKem512                1                 800                1632          768
//!   MlKem768                3                1184                2400         1088
//!   MlKem1024               5                1568                3168         1568
//! ```
//!
//! Every parameter set draws a 64 byte key seed `d || z` and a 32 byte encapsulation seed `m` from
//! the RNG and zeroizes each after use. The decapsulation key is zeroized on drop, and the shared
//! secret is 32 bytes.
//!
//! Encapsulation rejects a key that fails the FIPS 203 modulus check. Decapsulation rejects
//! implicitly by yielding an unrelated shared secret for a well-formed but invalid ciphertext.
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
//! use commonware_cryptography::Kem;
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
//! sent.expose(|sent| received.expose(|received| assert_eq!(sent, received)));
//! # }
//! ```

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

// The implementation of this crate. Nothing outside its tests runs it yet. It names the parameter
// sets, so it builds where they do.
commonware_macros::stability_scope!(WIP, cfg(all(
    any(feature = "std", test),
    any(target_arch = "x86_64", target_arch = "aarch64")
)) {
    #[allow(dead_code)]
    mod native;
});

commonware_macros::stability_scope!(ALPHA, cfg(all(
    any(feature = "std", test),
    any(target_arch = "x86_64", target_arch = "aarch64")
)) {
    mod aws_lc;
    mod scheme;
    use aws_lc::AwsLc as Selected;
    pub use scheme::{
        Ciphertext, DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024, Variant,
    };
});

commonware_macros::stability_scope!(ALPHA, cfg(all(
    test,
    feature = "arbitrary",
    feature = "std",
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
