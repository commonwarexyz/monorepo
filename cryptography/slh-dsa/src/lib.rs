//! SLH-DSA implementations of [commonware_cryptography::Signer] and
//! [commonware_cryptography::Verifier].
//!
//! A [Variant] combines a [HashFamily] with a security and speed profile. The `s` profiles
//! ([L128s], [L192s], [L256s]) favor compact signatures. The `f` profiles ([L128f], [L192f],
//! [L256f]) favor signing speed. Key and signature sizes are in bytes.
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
//! [Sha2] and [Shake] provide the 12 parameter sets in FIPS 205. [Blake3] provides six `SLH-DSA-B`
//! variants from PQC Suite B using unkeyed BLAKE3 with full 32-byte addresses.
//!
//! The private key encoding contains the three seeds. Decoding recomputes the public root. Signing
//! uses deterministic pure SLH-DSA with `opt_rand = PK.seed` and an empty context over
//! [commonware_utils::union_unique] of the namespace and message.
//!
//! # Zeroization
//!
//! A [PrivateKey] zeroizes its seeds when the last clone drops. On every way out, key generation and
//! signing zeroize the buffers that hold seeds, secret values of the trees, the chains that start from
//! them, the state of the hashes that read a seed or the message, and the digest of the message.
//! Signing does not join the namespace and the message in a buffer of its own. A message can be
//! secret, for example the summary of a transcript.
//!
//! A hash kernel does not zeroize its registers, or its working memory on the stack, which can hold
//! its last inputs. The state that a Keccak permutation leaves determines its input. Nor are copies
//! zeroized that the compiler makes on the stack, or the addresses of the hashes, which hold the tree
//! and the leaf that the digest of the message selects.
//!
//! A BLAKE3 hash of more than 1 KiB leaves chaining values in buffers of the BLAKE3 crate, and a
//! block of its input each time an update closes a chunk that is already buffered. For a signer the
//! input includes the message, and in one hash also a seed.
//!
//! Verification treats all of its inputs as public, also the message, and zeroizes nothing.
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
//! let signer = PrivateKey::<SlhDsaBlake3_128f>::random(&mut rng);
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

#[cfg(not(feature = "std"))]
extern crate alloc;

// Gate the module directly so its exported macro remains accessible by absolute path.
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
