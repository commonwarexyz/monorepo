//! SHA-256 and SHA-512 (FIPS 180-4) with runtime or compile-time SIMD dispatch.
//!
//! Both modules hash contiguous messages, borrowed parts and batches without allocating.
//! Choose the module by digest size. An incremental hasher can be finalized repeatedly.
//!
//! ```
//! use commonware_cryptography_sha2::native::{sha256, sha512};
//!
//! let parts: &[&[u8]] = &[b"ab", b"c"];
//! assert_eq!(sha256::hash_parts(parts), sha256::hash(b"abc"));
//! assert_eq!(sha512::hash_parts(parts), sha512::hash(b"abc"));
//! ```

mod batch;
mod scheme;
pub mod sha256;
pub mod sha512;

pub use scheme::{Sha256, Sha512};
