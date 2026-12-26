//! Hash independent two-part messages into a level of typed digests.

use alloc::vec::Vec;
use commonware_cryptography::{Digest, Hasher, StridedLayout};
use commonware_parallel::Sequential;

/// The first part is a big-endian position, a count, or the left child.
/// The second part is always a digest.
pub(super) struct Batch {
    len: usize,
    layout: Option<StridedLayout>,
}

impl Batch {
    pub(super) fn new<H: Hasher>(first: usize) -> Self {
        let len = first.saturating_add(H::Digest::EMPTY.as_ref().len());
        Self {
            len,
            layout: H::strided_pair_layout(len).filter(|layout| layout.stride() != 0),
        }
    }

    pub(super) const fn has_layout(&self) -> bool {
        self.layout.is_some()
    }

    /// Each message can read its own destination before that slot is overwritten.
    /// Reuse the same scratch space across levels and message shapes.
    #[inline(always)]
    pub(super) fn hash<H: Hasher, A: AsRef<[u8]>>(
        &self,
        scratch: &mut Vec<u8>,
        out: &mut [H::Digest],
        parts: impl Fn(usize, H::Digest) -> (A, H::Digest),
    ) {
        // Pack full groups and any tail that is faster than pairs.
        let mut start = 0;
        if let Some(layout) = self.layout {
            let stride = layout.stride();
            while out.len() - start >= layout.min_width().get() {
                let count = layout.width().get().min(out.len() - start);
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
        }

        // Keep interleaving independent messages even when there is no wide layout.
        for pair in out[start..].chunks_mut(2) {
            let (a, b) = parts(start, pair[0]);
            let left = &[a.as_ref(), b.as_ref()];
            if let [first, second] = pair {
                let (c, d) = parts(start + 1, *second);
                (*first, *second) = H::hash_pair(left, &[c.as_ref(), d.as_ref()], &Sequential);
            } else {
                pair[0] = H::hash(left);
            }
            start += pair.len();
        }
    }
}
