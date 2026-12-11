//! FAEST v3.0 (NIST Round 3) implementation of the [commonware_cryptography::Verifier] and
//! [commonware_cryptography::Signer] traits.
//!
//! Every type takes its parameter set as a [Variant], covering all 12 NIST Round 3 parameter sets
//! across standard AES ([Faest128s]..[Faest256f]) and Even-Mansour ([FaestEm128s]..[FaestEm256f]):
//!
//! ```text
//!   variant        NIST category   private key   public key   signature
//!   -----------    -------------   -----------   ----------   ---------
//!   Faest128s                  1            32           32       4,066
//!   Faest128f                  1            32           32       5,170
//!   FaestEm128s                1            32           32       3,466
//!   FaestEm128f                1            32           32       4,170
//!   Faest192s                  3            40           48       9,410
//!   Faest192f                  3            40           48      11,738
//!   FaestEm192s                3            48           48       7,874
//!   FaestEm192f                3            48           48       9,818
//!   Faest256s                  5            48           48      16,626
//!   Faest256f                  5            48           48      20,856
//!   FaestEm256s                5            64           64      14,554
//!   FaestEm256f                5            64           64      18,084
//! ```
//!
//! A private key encodes as `owf_input || owf_key` (subject to `(owf_key[0] & 0x03) != 0x03`) and
//! expands its public key and extended witness once on decode. A public key encodes as
//! `owf_input || owf_output`. Signatures are over [commonware_utils::union_unique] of the
//! namespace and message, and verify under any standard FAEST v3.0 verifier.
//!
//! # Randomness
//!
//! Key generation requires a cryptographically secure and unpredictable RNG. A weak or
//! predictable RNG may compromise security.
//!
//! # Determinism
//!
//! Signing draws no randomness. To derive `(root_key, iv_pre) = H3(owf_key || mu || rho)`, each
//! variant passes a distinct, fixed, non-zero `lambda / 8`-byte `rho` tag so signatures remain
//! deterministic while preventing seed-tree collisions if the same raw key bytes are ever
//! imported under both the `s` and `f` variants of an OWF. Verification does not depend on `rho`.
//!
//! # Warning
//!
//! In deterministic VOLE-in-the-Head signatures, producing two different challenges over the same
//! BAVC seed tree for one key and message reveals the hidden VOLE mask and recovers the private
//! key. Never reuse a raw FAEST private key across different parameter sets or across another
//! implementation that signs the same message with a different challenge or seed-tree layout.
//! Any change that alters signature output must not re-sign under existing keys with the same
//! `rho` tag.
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
//! use commonware_cryptography_faest::{FaestEm128f, PrivateKey};
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // Generate a new private key
//! let signer = PrivateKey::<FaestEm128f>::random(&mut rng);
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
commonware_macros::stability_mod!(ALPHA, mod faest);
commonware_macros::stability_mod!(ALPHA, mod scheme);

commonware_macros::stability_scope!(ALPHA {
    extern crate alloc;

    pub use scheme::{
        Faest128f, Faest128s, Faest192f, Faest192s, Faest256f, Faest256s, FaestEm128f,
        FaestEm128s, FaestEm192f, FaestEm192s, FaestEm256f, FaestEm256s, PrivateKey, PublicKey,
        Signature, Variant,
    };
});
