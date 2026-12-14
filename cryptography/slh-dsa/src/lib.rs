//! SLH-DSA (FIPS 205 and PQC Suite B BLAKE3) implementation of the
//! [commonware_cryptography::Verifier] and [commonware_cryptography::Signer] traits.
//!
//! Every type takes its parameter set as a [Variant], parameterized over a [HashFamily]
//! ([Sha2], [Shake], or [Blake3]) and a security/speed level ([L128s], [L128f], [L192s],
//! [L192f], [L256s], [L256f]):
//!
//! ```text
//!   level   NIST category   private key   public key   signature
//!   -----   -------------   -----------   ----------   ---------
//!   L128s               1            48           32        7856
//!   L128f               1            48           32       17088
//!   L192s               3            72           48       16224
//!   L192f               3            72           48       35664
//!   L256s               5            96           64       29792
//!   L256f               5            96           64       49856
//! ```
//!
//! - [Sha2] and [Shake] implement the 12 standardized parameter sets of NIST FIPS 205.
//! - [Blake3] implements the 6 `SLH-DSA-B` parameter sets from PQC Suite B, swapping the
//!   internal hash functions to unkeyed BLAKE3 XOF with full 32-byte addresses and
//!   `commonware-simd` multi-lane batching.
//!
//! A private key encodes as `SK.seed || SK.prf || PK.seed` (`3 * n` bytes) and expands `PK.root`
//! once on decode. A public key encodes as `PK.seed || PK.root` (`2 * n` bytes). Signing uses
//! deterministic pure SLH-DSA (`opt_rand = PK.seed`, empty context) over
//! [commonware_utils::union_unique] of the namespace and message.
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
//! use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaBlake3_128f};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = PrivateKey::<SlhDsaBlake3_128f>::random(&mut rng);
//!
//! // Sign a message
//! let namespace = b"demo";
//! let msg = b"hello, world!";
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

#[cfg(test)]
mod backends;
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
commonware_macros::stability_mod!(ALPHA, mod scheme);
commonware_macros::stability_mod!(ALPHA, mod slh_dsa);

commonware_macros::stability_scope!(ALPHA {
    pub use scheme::{
        Blake3, HashFamily, L128f, L128s, L192f, L192s, L256f, L256s, Parameters, PrivateKey,
        PublicKey, Sha2, Shake, Signature, SlhDsa, SlhDsaBlake3_128f, SlhDsaBlake3_128s,
        SlhDsaBlake3_192f, SlhDsaBlake3_192s, SlhDsaBlake3_256f, SlhDsaBlake3_256s,
        SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
        SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s,
        SlhDsaShake256f, SlhDsaShake256s, Variant,
    };
});
