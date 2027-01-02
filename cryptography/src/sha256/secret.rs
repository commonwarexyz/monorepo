//! One-shot SHA-256 of a secret.

use super::{BLOCK_LENGTH, DIGEST_LENGTH, Digest, IV};
use crate::secret::WipeOnDrop;
use sha2::block_api::compress256;
use zeroize::{Zeroize, optimization_barrier};

/// The chaining state and the padded message of [hash_secret].
struct SecretScratch<const BLOCKS: usize> {
    state: [u32; 8],
    message: [[u8; BLOCK_LENGTH]; BLOCKS],
}

impl<const BLOCKS: usize> Zeroize for SecretScratch<BLOCKS> {
    fn zeroize(&mut self) {
        *self = Self {
            state: [0; 8],
            message: [[0; BLOCK_LENGTH]; BLOCKS],
        };
        optimization_barrier(self);
    }
}

impl<const BLOCKS: usize> SecretScratch<BLOCKS> {
    const fn new() -> Self {
        Self {
            state: IV,
            message: [[0; BLOCK_LENGTH]; BLOCKS],
        }
    }

    /// Computes [hash_secret] in this scratch, which must be new, and wipes it on return and unwind.
    fn hash(&mut self, parts: &[&[u8]]) -> Digest {
        let mut scratch = WipeOnDrop::new(self);
        let Self { state, message } = &mut *scratch;
        let message = message.as_flattened_mut();
        let mut len = 0;
        for part in parts {
            message[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }

        // The delimiter and the bit length must end in the last block.
        assert_eq!((len + 9).div_ceil(BLOCK_LENGTH), BLOCKS);
        message[len] = 0x80;
        let end = message.len();
        message[end - 8..].copy_from_slice(&(len as u64 * 8).to_be_bytes());
        compress256(state, message.as_chunks().0);

        // Serialize from the guarded words, so that no second copy of the state exists.
        let mut digest = [0; DIGEST_LENGTH];
        for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
            *bytes = word.to_be_bytes();
        }
        Digest(digest)
    }
}

/// Computes the digest of [Hasher::hash](crate::Hasher::hash) and wipes the buffers that it was
/// computed in.
///
/// The `sha2` crate compresses the blocks. Its working memory is not wiped.
///
/// # Panics
///
/// Panics if the padded message does not fill exactly `BLOCKS` blocks.
pub(crate) fn hash_secret<const BLOCKS: usize>(parts: &[&[u8]]) -> Digest {
    SecretScratch::<BLOCKS>::new().hash(parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Hasher as _, Sha256};

    #[test]
    fn secret_hash_matches_and_wipes_its_scratch() {
        // Cover the shortest and the longest message of one and of three blocks.
        let message: [u8; 3 * BLOCK_LENGTH] = core::array::from_fn(|i| i as u8);
        for (len, one) in [(0, true), (1, true), (55, true), (120, false), (183, false)] {
            let (left, right) = message[..len].split_at(len / 3);
            let parts = [left, &[], right];
            let digest = if one {
                hash_secret::<1>(&parts)
            } else {
                hash_secret::<3>(&parts)
            };
            assert_eq!(digest, Sha256::hash(&parts));
        }

        let mut scratch = SecretScratch::<1>::new();
        assert_eq!(scratch.hash(&[b"secret"]), Sha256::hash(&[b"secret"]));
        assert_eq!(scratch.state, [0; 8]);
        assert_eq!(scratch.message, [[0; BLOCK_LENGTH]]);
    }
}
