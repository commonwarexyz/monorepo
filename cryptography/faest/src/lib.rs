//! FAEST v3.0 implementations of [commonware_cryptography::Signer] and
//! [commonware_cryptography::Verifier].
//!
//! Choose a [Variant] from the AES family ([Faest128s] through [Faest256f]) or the Even-Mansour
//! family ([FaestEm128s] through [FaestEm256f]). Sizes are in bytes.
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
//! A FAEST v3.0 verifier must check the signature over [commonware_utils::union_unique] of the
//! namespace and message. The encodings of `PrivateKey` and `PublicKey` depend on the variant.
//!
//! # Key generation and signing
//!
//! Generate keys with an unpredictable, cryptographically secure random number generator. Signing
//! is deterministic. Each variant supplies a distinct fixed, nonzero `lambda / 8`-byte tag `rho` to
//! separate its seed derivation from other variants, including `s` and `f` variants that accept the
//! same key bytes.
//!
//! ```text
//! H3(owf_key || mu || rho) -> root_key || iv_pre
//! ```
//!
//! Verification needs no `rho` tag.
//!
//! # Warning
//!
//! Opening the same seed tree under two different challenges for one key and message can reveal the
//! hidden VOLE mask and the private key.
//!
//! Never reuse a raw FAEST private key across parameter sets or with another implementation that
//! can produce a different challenge or seed tree layout for the same message. If a change alters
//! signature output, rotate the key or change the `rho` tag before signing again.
//!
//! # Zeroization
//!
//! Clones of a private key share its witness, which starts with the OWF key. The last clone to drop
//! zeroizes it.
//!
//! Key generation and signing zeroize their copies of the seed of a key, the seed tree, the VOLE
//! masks, the values of the prover, and the hash states that absorb the OWF key, the message or the
//! proof. They do so on every way out. A message can be secret, so signing makes no copy of it and
//! also zeroizes its hash. Verification treats the message as public, and this crate zeroizes
//! nothing there. The AES kernel that expands the seeds clears its own buffers after each batch, for
//! a verifier too.
//!
//! Anyone with the message and the signature can compute the IV of the seed tree, the hash key that
//! follows from it, the evaluation points of the VOLE hash, the hashes of the commitments and the
//! candidates for the last challenge. Signing does not zeroize the arrays that these are computed
//! in.
//!
//! Field elements that are passed by value, vectors that a kernel works on, temporaries that the
//! compiler spills on the stack and values left in registers are not cleared. The AES and Keccak
//! kernels also keep values of their own that this crate cannot clear.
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
//! let signer = PrivateKey::<FaestEm128f>::random(&mut rng);
//!
//! let namespace = b"demo";
//! let msg = b"hello, world!";
//! let signature = signer.sign(namespace, msg);
//!
//! assert!(signer.public_key().verify(namespace, msg, &signature));
//! # }
//! ```

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

// Gate the module directly so its exported macro remains accessible by absolute path.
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
