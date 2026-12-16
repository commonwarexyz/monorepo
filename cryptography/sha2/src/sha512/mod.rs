//! SHA-512 (FIPS 180-4) on `commonware-simd`.
//!
//! [hash] takes a byte slice. [hash_parts] hashes the concatenation of borrowed slices.
//! [hash_pair_parts] and [hash_many] hash independent messages on one thread.
//! [Hasher] accepts incremental updates and can finish many suffixes from one prefix.
//!
//! ```
//! use commonware_cryptography_sha2::sha512::{Hasher, hash, hash_many, hash_parts};
//!
//! let mut h = Hasher::new();
//! h.update(b"ab").update(b"c");
//! assert_eq!(h.finalize(), hash_parts(&[b"a", b"bc"]));
//!
//! let mut out = [[0; 64]; 2];
//! hash_many(&[b"abc", b"xyz"], &mut out);
//! assert_eq!(out, [hash(b"abc"), hash(b"xyz")]);
//! ```

mod arm;
mod batch;
mod compress;
mod message;
mod x86;

#[cfg(test)]
mod tests;

pub use batch::{hash_many, hash_pair_parts};
pub use compress::{IV, compress_many};
pub use message::{Hasher, hash, hash_parts};
