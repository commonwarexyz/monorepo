//! Commonware implementations of [Hasher](crate::Hasher).
//!
//! The import selects the backend for streaming, one-shot and batched hashing. The digest
//! type is shared with the corresponding crate-root hasher. SHA3-256 and CRC-32C already
//! use Commonware at the crate root, so both paths name the same type.
//!
//! ```
//! use commonware_cryptography::{Hasher, blake3::Digest, native::Blake3};
//!
//! let digest: Digest = Blake3::hash(&[b"hello", b" world"]);
//! assert_eq!(digest, commonware_cryptography::Blake3::hash(&[b"hello world"]));
//! ```

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_parallel::Strategy;

mod blake3;
mod keccak256;
mod sha2;

#[cfg(test)]
mod tests;

#[cfg(feature = "std")]
pub use crate::Crc32;
pub use crate::Sha3_256;
pub use blake3::Blake3;
pub use keccak256::Keccak256;
pub use sha2::{Sha256, Sha512};

/// Let each worker fill a batch of raw digests before wrapping them in the public digest type.
pub(super) fn hash_many_bytes<D, M, const BYTES: usize>(
    messages: &[M],
    lanes: usize,
    strategy: &impl Strategy,
    hash: impl Fn(&[M], &mut [[u8; BYTES]]) + Sync,
) -> Vec<D>
where
    D: Clone + Send + From<[u8; BYTES]>,
    M: AsRef<[u8]> + Sync,
{
    crate::hash_batches(messages, lanes, strategy, |batch| {
        let mut out = vec![[0; BYTES]; batch.len()];
        hash(batch, &mut out);
        out.into_iter().map(Into::into).collect()
    })
}
