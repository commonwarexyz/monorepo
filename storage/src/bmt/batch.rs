//! Reduce binary Merkle levels, duplicating a missing right child.

use crate::hash_batch::HashBatch;
use alloc::vec::Vec;
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Sequential;

/// At most two parents fit a single call to the direct pair kernel.
pub(super) fn parent_batch<H: Hasher>(children: usize) -> Option<HashBatch> {
    let count = children.div_ceil(2);
    if count <= 2 {
        return None;
    }
    HashBatch::new::<H>(H::Digest::EMPTY.as_ref().len(), count)
}

#[inline(always)]
pub(super) fn parents<H: Hasher>(
    batch: Option<&HashBatch>,
    scratch: &mut Vec<u8>,
    children: &[H::Digest],
    out: &mut Vec<H::Digest>,
) {
    // At a wide level, fill one slot per parent. Duplicate an odd last child.
    let n = children.len().div_ceil(2);
    if let Some(batch) = batch.filter(|group| group.fits(n)) {
        out.resize(n, H::Digest::EMPTY);
        batch.hash::<H, _>(&Sequential, scratch, out, |i, _| {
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
