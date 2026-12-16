//! SHA-256 backed by `commonware-simd`. Independent messages can run in parallel through
//! the caller's [Strategy]. Blocks of a single message share one chaining state.

use super::Digest;
use crate::Hasher;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_cryptography_sha256 as sha256;
use commonware_parallel::Strategy;

/// Hashes messages with the same [Digest] as [super::Sha256].
#[derive(Debug, Default)]
pub struct Sha256(sha256::Hasher);

impl Hasher for Sha256 {
    type Digest = Digest;

    #[inline(always)]
    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(sha256::hash_parts(parts))
    }

    #[inline(always)]
    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        let (a, b) = sha256::hash_pair_parts(left, right);
        (Digest(a), Digest(b))
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
        crate::hash_batches(messages, 1, strategy, |batch| {
            let mut out = vec![[0; 32]; batch.len()];
            sha256::hash_many(batch, &mut out);
            out.into_iter().map(Digest).collect()
        })
    }

    #[inline]
    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    #[inline]
    fn finalize(self) -> (Self, Digest) {
        (Self::default(), Digest(self.0.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Sha256 as Reference;
    use commonware_parallel::mocks::explore;

    #[test]
    fn matches_existing_hasher() {
        // Verify the shared digest type, segmentation and reset contract.
        let bytes: [u8; 4200] = core::array::from_fn(|i| (i % 251) as u8);
        let parts = [&bytes[..8], &bytes[8..40], &bytes[40..72]];
        let mut h = Sha256::default();
        for part in &parts {
            h.update(part);
        }
        let (fresh, d) = h.finalize();
        assert_eq!(d, Reference::hash(&parts));
        assert_eq!(fresh.finalize().1, Reference::hash(&[]));

        // Strategy may divide the batch at any message boundary.
        let mut messages: [&[u8]; 65] = core::array::from_fn(|i| &bytes[i..i + 72]);
        messages[18] = &bytes[..4096];
        messages[33] = &[];
        let expected: Vec<_> = messages.iter().map(|m| Reference::hash(&[m])).collect();
        explore(|strategy| {
            assert_eq!(Sha256::hash_across(&parts, strategy), d);
            assert_eq!(
                Sha256::hash_pair(&parts, &parts[1..], strategy),
                (d, Reference::hash(&parts[1..]))
            );
            assert_eq!(Sha256::hash_many(&messages, strategy), expected);
            assert!(Sha256::hash_many::<&[u8]>(&[], strategy).is_empty());
        });
    }
}
