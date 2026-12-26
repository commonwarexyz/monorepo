//! Hash independent two-part messages into a level of typed digests.

use alloc::vec::Vec;
use commonware_cryptography::{Digest, Hasher, StridedLayout};
use commonware_parallel::Sequential;

/// The first part is a big-endian position or the left child.
/// The second part is always a digest.
pub(super) struct Batch {
    len: usize,
    layout: StridedLayout,
}

impl Batch {
    pub(super) fn new<H: Hasher>(first: usize, count: usize) -> Option<Self> {
        if count < 2 {
            return None;
        }
        let len = first.checked_add(H::Digest::EMPTY.as_ref().len())?;
        let layout = H::strided_pair_layout(len).filter(|l| l.stride() != 0)?;

        // Start with a full group to cover the scratch allocation. Later
        // groups may reuse the same buffer down to the hasher's minimum.
        (count >= layout.width().get()).then_some(Self { len, layout })
    }

    /// At most two parents fit a single call to the direct pair kernel.
    pub(super) fn parents<H: Hasher>(children: usize) -> Option<Self> {
        let count = children.div_ceil(2);
        if count <= 2 {
            return None;
        }
        Self::new::<H>(H::Digest::EMPTY.as_ref().len(), count)
    }

    const fn fits(&self, count: usize) -> bool {
        count >= self.layout.min_width().get()
    }

    /// Each message can read its own destination before that slot is overwritten.
    /// The caller may reuse the scratch buffer for the next level.
    pub(super) fn hash<H: Hasher, A: AsRef<[u8]>>(
        &self,
        scratch: &mut Vec<u8>,
        out: &mut [H::Digest],
        parts: impl Fn(usize, H::Digest) -> (A, H::Digest),
    ) {
        // Pack full groups and any tail that is faster than pairs.
        let mut start = 0;
        let layout = self.layout;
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

        // Hash any remaining messages in pairs, then handle an odd tail.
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

#[inline(always)]
pub(super) fn parents<H: Hasher>(
    batch: Option<&Batch>,
    scratch: &mut Vec<u8>,
    children: &[H::Digest],
    out: &mut Vec<H::Digest>,
) {
    // At a wide level, fill one slot per parent. Duplicate an odd last child.
    let n = children.len().div_ceil(2);
    if let Some(batch) = batch.filter(|group| group.fits(n)) {
        out.resize(n, H::Digest::EMPTY);
        batch.hash::<H, _>(scratch, out, |i, _| {
            let left = children[2 * i];
            (left, children.get(2 * i + 1).copied().unwrap_or(left))
        });
    } else {
        pairs::<H>(children, out);
    }
}

#[inline(always)]
pub(super) fn pairs<H: Hasher>(children: &[H::Digest], out: &mut Vec<H::Digest>) {
    // Borrow both sibling pairs directly so the hasher can interleave them.
    // The last parent may have only one child, which is paired with itself.
    //
    //    A B C D    ->   H(A,B) H(C,D)
    //    A B C      ->   H(A,B) H(C,C)
    //    A B        ->   H(A,B)
    //    A          ->   H(A,A)
    for group in children.chunks(4) {
        match group {
            [a, b, c, d] => {
                let (left, right) = H::hash_pair(
                    &[a.as_ref(), b.as_ref()],
                    &[c.as_ref(), d.as_ref()],
                    &Sequential,
                );
                out.push(left);
                out.push(right);
            }
            [a, b, c] => {
                let (left, right) = H::hash_pair(
                    &[a.as_ref(), b.as_ref()],
                    &[c.as_ref(), c.as_ref()],
                    &Sequential,
                );
                out.push(left);
                out.push(right);
            }
            [a, b] => out.push(H::hash(&[a.as_ref(), b.as_ref()])),
            [a] => out.push(H::hash(&[a.as_ref(), a.as_ref()])),
            _ => unreachable!("chunks(4) yields at most 4 elements"),
        }
    }
}
