//! SHA-256 and SHA-512 (FIPS 180-4) with runtime or compile-time SIMD dispatch.
//!
//! Both modules hash contiguous messages, borrowed parts and batches without allocating.
//! Choose the module by digest size. An incremental hasher can be finalized repeatedly.
//! [Sha256] and [Sha512] implement [commonware_cryptography::Hasher] with the same digest
//! types as the corresponding hashers in `commonware-cryptography`.
//!
//! ```
//! use commonware_cryptography_sha2::{sha256, sha512};
//!
//! let parts: &[&[u8]] = &[b"ab", b"c"];
//! assert_eq!(sha256::hash_parts(parts), sha256::hash(b"abc"));
//! assert_eq!(sha512::hash_parts(parts), sha512::hash(b"abc"));
//! ```

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    mod batch;
    mod scheme;
    pub use scheme::{Sha256, Sha512};
    pub mod sha256;
    pub mod sha512;
});
