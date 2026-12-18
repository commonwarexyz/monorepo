//! Hashing, signatures, certificates, authenticated encryption and key exchange.
//!
//! Generic code can depend on `commonware-cryptography-traits` alone. This crate re-exports
//! the same traits alongside the implementations. The type selects the backend.
//!
//! ```
//! use commonware_cryptography::{Hasher, Sha256, sha2::native};
//!
//! let parts: &[&[u8]] = &[b"hello", b" world"];
//! assert_eq!(Sha256::hash(parts), native::Sha256::hash(parts));
//! ```
//!
//! The native hashers are ALPHA. The platform `Blake3` and `Sha256` types use the same
//! implementations and digest formats at ALPHA and BETA.
//!
//! # Randomness
//!
//! Cryptographic operations that accept an RNG require a cryptographically secure and
//! unpredictable source unless documented otherwise. A weak or predictable RNG may compromise
//! security.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(BETA {
    pub use commonware_cryptography_traits::{
        BatchEntry, BatchVerifier, Cipher, Committable, Digest, DigestOf, Digestible, Digested, Hasher,
        Kem, PrivateKey, PublicKey, Recoverable, Secret, Signature, Signer, StridedLayout, Verifier,
        secret,
    };

    pub use commonware_cryptography_blake3 as blake3;
    pub use commonware_cryptography_blake3::{Blake3, CoreBlake3};
    pub use commonware_cryptography_sha2 as sha2;
    pub use commonware_cryptography_sha2::{CoreSha256, Sha256, sha256};
    #[cfg(feature = "std")]
    pub use commonware_cryptography_crc::{self as crc, Crc32, crc32};

    pub use commonware_cryptography_ml_dsa as ml_dsa;
    pub use commonware_cryptography_ml_kem as ml_kem;

    pub use commonware_cryptography_legacy::{
        X25519, certificate, cfg_mocks, ed25519, impl_certificate_ed25519,
        impl_certificate_individual, reed_solomon, transcript, x25519,
    };
    #[cfg(feature = "bls12381")]
    pub use commonware_cryptography_legacy::{
        bls12381, impl_certificate_bls12381_multisig, impl_certificate_bls12381_threshold,
    };
    #[cfg(feature = "std")]
    pub use commonware_cryptography_legacy::{
        ChaCha20Poly1305, chacha20_poly1305, handshake, impl_certificate_indexed,
    };
    #[cfg(feature = "mocks")]
    pub use commonware_cryptography_legacy::{certificate_tests, impl_certificate_mock};
});

commonware_macros::stability_scope!(ALPHA {
    pub use commonware_cryptography_traits::hash;
    pub use commonware_cryptography_keccak::{
        self as keccak, CoreKeccak256, CoreSha3_256, Keccak256, Sha3_256, keccak256, sha3_256,
    };
    pub use commonware_cryptography_sha2::{CoreSha512, Sha512, sha512};

    pub use commonware_cryptography_aes as aes;
    pub use commonware_cryptography_curve25519 as curve25519;
    pub use commonware_cryptography_faest as faest;
    pub use commonware_cryptography_fn_dsa as fn_dsa;
    pub use commonware_cryptography_slh_dsa as slh_dsa;
    pub use commonware_cryptography_wots_c as wots_c;

    pub use commonware_cryptography_legacy::{
        BloomFilter, LtHash, bloomfilter, impl_certificate_secp256r1, lthash, secp256r1, zk,
    };
    #[cfg(feature = "std")]
    pub use commonware_cryptography_legacy::banderwagon;

    #[cfg(any(test, feature = "fuzz"))]
    pub mod fuzz;
});

#[cfg(test)]
mod tests;
