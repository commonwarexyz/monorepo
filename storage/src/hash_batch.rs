//! Hash groups of two-part messages that end in a digest.

use alloc::vec::Vec;
use commonware_cryptography::{Digest, Hasher, StridedLayout};
use commonware_parallel::Strategy;

/// The first part can be a position, a child digest or a bitmap chunk.
pub(crate) struct HashBatch {
    len: usize,
    layout: StridedLayout,
}

impl HashBatch {
    pub(crate) fn new<H: Hasher>(first: usize, count: usize) -> Option<Self> {
        if count < 2 {
            return None;
        }
        let len = first.checked_add(H::Digest::EMPTY.as_ref().len())?;
        let layout = H::strided_pair_layout(len).filter(|l| l.stride() != 0)?;

        // Only plan for inputs that can fill a group.
        (count >= layout.width().get()).then_some(Self { len, layout })
    }

    pub(crate) const fn fits(&self, count: usize) -> bool {
        count >= self.layout.min_width().get()
    }

    /// Each message can read its own destination before that slot is overwritten.
    /// The caller may reuse the scratch buffer for the next level.
    pub(crate) fn hash<H: Hasher, A: AsRef<[u8]>>(
        &self,
        strategy: &impl Strategy,
        scratch: &mut Vec<u8>,
        out: &mut [H::Digest],
        parts: impl Fn(usize, H::Digest) -> (A, H::Digest),
    ) {
        // Pack full groups and any tail that is faster than pairs.
        let mut start = 0;
        let layout = self.layout;
        let stride = layout.stride();
        while out.len() - start >= layout.min_width().get() {
            // Sparse inputs can leave fewer active messages than the plan allowed.
            // Allocate for a full group and reuse that buffer for smaller tails.
            let count = layout.width().get().min(out.len() - start);
            if count < layout.width().get() && scratch.is_empty() {
                break;
            }
            let group = &mut out[start..start + count];
            let bytes = count * stride;
            if scratch.len() < bytes {
                scratch.resize(bytes, 0);
            }
            let slots = &mut scratch[..bytes];

            // The hash uses the byte views, which may differ from the codec representation.
            let fits = slots.chunks_exact_mut(stride).enumerate().all(|(i, slot)| {
                let (a, b) = parts(start + i, group[i]);
                let (a, b) = (a.as_ref(), b.as_ref());
                if a.len().checked_add(b.len()) != Some(self.len) {
                    return false;
                }
                slot[..a.len()].copy_from_slice(a);
                slot[a.len()..self.len].copy_from_slice(b);
                true
            });
            if !fits {
                break;
            }
            H::hash_strided(slots, stride, self.len, group);
            start += count;
        }

        // Hash any remaining messages in pairs, then handle an odd tail.
        for pair in out[start..].chunks_mut(2) {
            let (a, b) = parts(start, pair[0]);
            let left = &[a.as_ref(), b.as_ref()];
            if let [first, second] = pair {
                let (c, d) = parts(start + 1, *second);
                (*first, *second) = H::hash_pair(left, &[c.as_ref(), d.as_ref()], strategy);
            } else {
                pair[0] = H::hash(left);
            }
            start += pair.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::hasher::{HINTED_PAIRS, HINTED_SLOTS, Usable};
    use commonware_cryptography::Sha256;
    use commonware_parallel::Sequential;

    #[test]
    fn width_mismatch_restarts_the_unfinished_group() {
        // The last pair has the expected total length but needs different slot widths.
        //
        //   prefix bytes   2 2 2 2 | 2 2   1 3 | 2
        //   execution      packed  | pair pair | single
        let prefixes: [&[u8]; 9] = [
            b"aa", b"bb", b"cc", b"dd", b"ee", b"ff", b"g", b"hhh", b"ii",
        ];
        let mut out = prefixes.map(|prefix| Sha256::hash(&[prefix]));
        let expected: [_; 9] =
            core::array::from_fn(|i| Sha256::hash(&[prefixes[i], out[i].as_ref()]));

        // Restarting the group must use the original digests of its first two slots.
        let batch = HashBatch::new::<Usable>(2, out.len()).unwrap();
        HINTED_SLOTS.set(0);
        HINTED_PAIRS.set(0);
        batch.hash::<Usable, _>(&Sequential, &mut Vec::new(), &mut out, |i, digest| {
            (prefixes[i], digest)
        });
        assert_eq!(out, expected);
        assert_eq!(HINTED_SLOTS.get(), 4);
        assert_eq!(HINTED_PAIRS.get(), 2);
    }
}
