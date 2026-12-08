//! ML-DSA (FIPS 204) implementation of the [crate::Verifier] and [crate::Signer] traits.
//!
//! Two implementations of FIPS 204 back the module, chosen by target. Both derive the same keys
//! and signatures from the same inputs and accept the same signatures.
//!
//! ```text
//!   target               backend                                      needs
//!   ------------------   ------------------------------------------   -----
//!   x86_64, aarch64      aws-lc                                       std
//!   every other target   the pure Rust ml-dsa crate (RustCrypto)       alloc
//! ```
//!
//! Both zeroize a private key when it drops. The pure Rust backend does not wipe the intermediate
//! values of key generation and signing from the stack.
//!
//! Every type takes its parameter set as a [Variant]. Sizes are in bytes:
//!
//! ```text
//!   variant   NIST category   private key   public key   signature
//!   -------   -------------   -----------   ----------   ---------
//!   MlDsa44               2            32         1312        2420
//!   MlDsa65               3            32         1952        3309
//!   MlDsa87               5            32         2592        4627
//! ```
//!
//! A private key encodes as the FIPS 204 seed `xi` and is expanded when decoded. A public key
//! encodes as `rho || t1`, and any bytes of its size decode. A signature encodes as
//! `c~ || z || h` and is checked when verified.
//!
//! A private key draws its seed from the supplied RNG. Signing uses the deterministic variant of
//! FIPS 204 (`rnd` is 32 zero bytes), so it draws no randomness and a key always produces the same
//! signature for a message. Signatures are pure ML-DSA with an empty context string over
//! [commonware_utils::union_unique] of the namespace and message, so any FIPS 204 verifier accepts
//! them.
//!
//! # Example
//! ```rust
//! use commonware_cryptography::{ml_dsa::{self, MlDsa65}, Signer as _, Verifier as _};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = ml_dsa::PrivateKey::<MlDsa65>::random(&mut rng);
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
//! ```

pub mod certificate;
mod scheme;

cfg_if::cfg_if! {
    if #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))] {
        mod aws_lc;
        use aws_lc::AwsLc as Selected;

        // The tests compare the two backends
        #[cfg(test)]
        mod rustcrypto;
    } else {
        mod rustcrypto;
        use rustcrypto::RustCrypto as Selected;
    }
}

pub use scheme::{MlDsa44, MlDsa65, MlDsa87, PrivateKey, PublicKey, Signature, Variant};
