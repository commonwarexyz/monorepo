//! SHA-512 (FIPS 180-4) on `commonware-simd`.
//!
//! [hash] takes a byte slice. [hash_parts] hashes the concatenation of borrowed slices.
//! [hash_pair_parts] and [hash_many] hash independent messages on one thread.
//! [Hasher] accepts incremental updates and can finish many suffixes from one prefix.
//!
//! ```
//! use commonware_cryptography_sha2::native::sha512::{Hasher, hash, hash_many, hash_parts};
//!
//! let mut h = Hasher::new();
//! h.update(b"ab").update(b"c");
//! assert_eq!(h.finalize(), hash_parts(&[b"a", b"bc"]));
//!
//! let mut out = [[0; 64]; 2];
//! hash_many(&[b"abc", b"xyz"], &mut out);
//! assert_eq!(out, [hash(b"abc"), hash(b"xyz")]);
//! ```
//!
//! # Reusing a shared prefix
//!
//! At a 128-byte block boundary, eight chaining words and a byte count are enough to resume
//! hashing. `Hasher::finalize_many` starts each suffix from that saved state.
//!
//! In SLH-DSA with SHA-512 and 32-byte nodes, every parent hash starts with the same public seed
//! padded with zeros to 128 bytes. Each suffix holds a 22-byte address and two 32-byte children.
//! Starting from the initial value (IV), two parents need three block compressions in total.
//!
//! ```text
//!                                        +-- [suffix A | pad | 1712] --> digest A
//! IV --> [128-byte prefix] --> state ----+
//!                                        +-- [suffix B | pad | 1712] --> digest B
//! ```
//!
//! Both final blocks encode the full length, `(128 + 86) * 8 = 1712` bits. A tail of 112 bytes or
//! more needs another block to fit the delimiter and the 16-byte length. If the prefix ends partway
//! through a block, each suffix gets a copy of the state and the buffered bytes.
//!
//! Equal-length neighbors share a padding layout. Armv9 interleaves pairs. For groups of two to
//! eight messages, the AVX-512 kernel transposes the inputs so each vector holds the same word from
//! every message. It repeats the first input in spare lanes and discards those results. A single
//! message needs no transpose.

mod arm;
mod batch;
mod compress;
mod message;
mod x86;

#[cfg(test)]
mod tests;

pub use super::scheme::Sha512;
pub use batch::{hash_many, hash_pair_parts};
pub use compress::{IV, compress_many};
pub use message::{Hasher, hash, hash_parts};
