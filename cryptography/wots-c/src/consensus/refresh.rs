//! Single-owner signing over replaceable, externally authenticated forests.
//!
//! Each [`Forest`] owns a fixed number of one-time WOTS+C keys grouped into
//! Merkle subtrees (`EpochRoots`). The caller is responsible for authenticating
//! a forest's roots under an external authority and committing an exclusive
//! slot limit (`end`) to non-rollback storage before calling [`Forest::take`].
//!
//! # Durability and recovery
//!
//! - A seed and label belong to exactly one registered forest and one writer.
//! - Persist `end` before calling [`Forest::take(end)`](Forest::take). Dropping
//!   a [`Permit`] burns its slot permanently without rewinding the cursor.
//! - After a crash, reopen with [`Forest::resume`] at the persisted `end` so
//!   every issued, dropped or unsubmitted attempt below that limit is skipped.
//! - [`Forest::resume`] rebuilds and checks only the current subtree so signing
//!   can resume promptly. Call [`Forest::rebuild`] and [`Forest::install`] on a
//!   worker thread to reconstruct remaining leaf pages incrementally.
//! - Before activating a cached page, [`Forest::take`] recomputes its Merkle
//!   root and compares it with [`EpochRoots`]. Any mismatch permanently fences
//!   all remaining slots in the forest.
//!
//! # Example
//!
//! ```
//! use commonware_cryptography::{Signer as _, ed25519};
//! use commonware_cryptography_wots_c::{
//!     TreeLayout, WotsCSha256W512,
//!     consensus::refresh,
//! };
//! use commonware_parallel::Sequential;
//!
//! type Layout = TreeLayout<2, 3>;
//!
//! let mut forest = refresh::Forest::<WotsCSha256W512, Layout>::build(
//!     [7u8; 32],
//!     [3u8; 16],
//!     &Sequential,
//! );
//! let signer = ed25519::PrivateKey::from_seed(1).public_key();
//! let forest_id = [9u8; 32];
//! let digest = refresh::digest::<WotsCSha256W512, Layout>(
//!     &forest_id,
//!     &signer,
//!     b"votes",
//!     b"hello",
//! );
//!
//! // Persist the exclusive lease end (1) before checking out a permit.
//! let permit = forest.take(1).expect("slot below lease end");
//! let vote = permit.sign(&digest);
//! assert_eq!(
//!     refresh::verify(&[(forest.roots().as_ref(), digest, &vote)], &Sequential),
//!     [true],
//! );
//! ```

use super::{
    EpochConfig, EpochRoots, FlatSubtree, VoteSignature, map_vote_batches, slots_per_root,
    verify_votes_chunk, vote_message_digest,
};
use crate::{Label, PreparedKey, SEED_LEN, Variant};
use commonware_cryptography::{Hasher as _, PublicKey, Secret};
use commonware_parallel::Strategy;
use core::marker::PhantomData;
use std::sync::Arc;

/// Domain separator binding a refreshed forest ID to a consensus vote digest.
const DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_REFRESH_VOTE";

/// Computes the signing digest bound to `id`, `signer`, `namespace` and `message`.
///
/// Pass the returned digest to [`Permit::sign`] and to [`verify`]. Binding the
/// authenticated forest `id` prevents a signature produced under one forest
/// from verifying under another forest with identical parameters.
pub fn digest<V: Variant, E: EpochConfig>(
    id: &[u8; 32],
    signer: &impl PublicKey,
    namespace: &[u8],
    message: &[u8],
) -> V::Digest {
    let original = vote_message_digest::<_, V, E>(namespace, message, signer);
    V::Hasher::hash(&[DOMAIN, id, &original])
}

/// Checked-out authentication path and secret handle for one signing attempt.
///
/// Calling [`Permit::sign`] consumes the permit once, independently of other
/// workers and the owning [`Forest`]'s cursor. Dropping a permit without
/// signing burns its slot permanently.
pub struct Permit<V: Variant, E: EpochConfig> {
    seed: Arc<Secret<[u8; SEED_LEN]>>,
    label: Label,
    slot: u32,
    path: E::Path<crate::PublicKey<V>>,
}

impl<V: Variant, E: EpochConfig> Permit<V, E> {
    /// Signs `digest` with this one-time key and consumes the permit.
    ///
    /// Produce `digest` with [`digest`] using the matching forest ID, signer
    /// identity, namespace and message.
    pub fn sign(self, digest: &V::Digest) -> VoteSignature<V, E> {
        let signature = self.seed.expose(|seed| {
            PreparedKey::<V>::sign_stateless_digest(seed, self.label, u64::from(self.slot), digest)
        });
        VoteSignature {
            slot: self.slot,
            path: self.path,
            signature,
            _epoch: PhantomData,
        }
    }
}

/// Consecutive batch of reconstructed public leaf pages produced by [`Forest::rebuild`].
///
/// Pages contain only public one-time keys and carry no signing authority.
/// Install them into the originating [`Forest`] via [`Forest::install`].
pub struct Pages<V: Variant, E: EpochConfig> {
    roots: Arc<EpochRoots<V, E>>,
    start: usize,
    leaves: Vec<Vec<u8>>,
}

/// Single-owner signing forest that caches public leaf pages for fast path construction.
///
/// Each cached page holds the public leaves of one subtree (`slots_per_root * V::N`
/// bytes). Only the currently active subtree materializes its internal Merkle
/// nodes. A full `W512` forest with `2^23` leaves caches 128 MiB of public leaves.
/// Pages never contain secret key material.
pub struct Forest<V: Variant, E: EpochConfig> {
    seed: Arc<Secret<[u8; SEED_LEN]>>,
    roots: Arc<EpochRoots<V, E>>,
    pages: Vec<Vec<u8>>,
    current: Option<FlatSubtree<V, E>>,
    next: usize,
}

impl<V: Variant, E: EpochConfig> Forest<V, E> {
    /// Builds all subtrees in parallel and caches their public leaf pages.
    ///
    /// Generate fresh random `seed` and `label` values for every new forest.
    /// Reconstructing a forest from an existing seed is permitted only via
    /// [`Self::resume`] with its durable exclusive cursor.
    pub fn build(seed: [u8; SEED_LEN], label: Label, strategy: &impl Strategy) -> Self {
        let indices: Vec<_> = (0..E::NUM_ROOTS).collect();
        let subtrees = strategy.map_collect_vec(&indices, |&index| {
            let tree = FlatSubtree::<V, E>::build(&seed, label, index);
            let root = tree.root();
            let leaves = tree.nodes[..slots_per_root::<E>() * V::N].to_vec();
            (root, leaves)
        });
        let (roots, pages) = subtrees.into_iter().unzip();
        let roots = EpochRoots::new(label, roots).expect("one root per subtree");
        Self {
            seed: Arc::new(Secret::new(seed)),
            roots: Arc::new(roots),
            pages,
            current: None,
            next: 0,
        }
    }

    /// Restores a previously registered forest at durable exclusive cursor `next`.
    ///
    /// Rebuilds and verifies only the subtree containing `next` (or the final
    /// subtree when `next == E::SLOTS`). Remaining unspent subtrees can be
    /// reconstructed asynchronously via [`Self::rebuild`] and [`Self::install`]
    /// and are checked against `roots` before use.
    ///
    /// Returns `None` if `next > E::SLOTS` or the rebuilt subtree root does
    /// not match `roots`. Never supply a `next` cursor from a stale backup
    /// that may precede any prior signing attempt.
    pub fn resume(seed: [u8; SEED_LEN], roots: Arc<EpochRoots<V, E>>, next: usize) -> Option<Self> {
        if next > E::SLOTS {
            return None;
        }
        let index = next.min(E::SLOTS - 1) / slots_per_root::<E>();
        let tree = FlatSubtree::build(&seed, roots.label, index);
        if tree.root() != roots.roots[index] {
            return None;
        }
        Some(Self {
            seed: Arc::new(Secret::new(seed)),
            roots,
            pages: vec![Vec::new(); index + 1],
            current: Some(tree),
            next,
        })
    }

    /// Returns the exclusive slot index up to which leaf pages are already prepared.
    ///
    /// Slots at or above this index require calling [`Self::rebuild`] and
    /// [`Self::install`] before [`Self::take`] can issue permits for them.
    pub const fn prepared(&self) -> usize {
        self.pages.len() * slots_per_root::<E>()
    }

    /// Detaches a worker closure that rebuilds up to `count` unbuilt subtrees.
    ///
    /// Returns `None` if all subtrees are already prepared (or `count == 0`).
    /// The returned closure holds no mutable access to the cursor and cannot
    /// issue signing permits. Pass its [`Pages`] output back to [`Self::install`].
    pub fn rebuild<T: Strategy>(
        &self,
        count: usize,
        strategy: T,
    ) -> Option<impl FnOnce() -> Pages<V, E> + Send + use<V, E, T>> {
        let start = self.pages.len();
        let end = start.saturating_add(count).min(E::NUM_ROOTS);
        if start == end {
            return None;
        }
        let seed = Arc::clone(&self.seed);
        let roots = Arc::clone(&self.roots);
        Some(move || {
            let indices: Vec<_> = (start..end).collect();
            let leaves = strategy.map_collect_vec(&indices, |&index| {
                let tree = seed.expose(|seed| FlatSubtree::<V, E>::build(seed, roots.label, index));
                tree.nodes[..slots_per_root::<E>() * V::N].to_vec()
            });
            Pages {
                roots,
                start,
                leaves,
            }
        })
    }

    /// Appends the next contiguous batch of reconstructed leaf pages.
    ///
    /// Returns `false` and ignores `batch` if it was built for a different
    /// forest instance or its starting subtree index no longer matches
    /// `self.prepared()`.
    pub fn install(&mut self, batch: Pages<V, E>) -> bool {
        if batch.start != self.pages.len() || !Arc::ptr_eq(&batch.roots, &self.roots) {
            return false;
        }
        self.pages.extend(batch.leaves);
        true
    }

    /// Returns the public [`EpochRoots`] committing to all subtrees in this forest.
    pub const fn roots(&self) -> &Arc<EpochRoots<V, E>> {
        &self.roots
    }

    /// Returns the first unissued slot index, including any skipped during recovery.
    pub const fn next(&self) -> usize {
        self.next
    }

    /// Advances the cursor monotonically to at least `end`.
    ///
    /// Returns `false` without modifying the cursor if `end > E::SLOTS`.
    /// Values at or below [`Self::next`] succeed as a no-op so the cursor can
    /// never rewind.
    pub fn skip_to(&mut self, end: usize) -> bool {
        if end > E::SLOTS {
            return false;
        }
        self.next = self.next.max(end);
        true
    }

    /// Checks out one [`Permit`] below the caller's durable exclusive limit `end`.
    ///
    /// Returns `None` if `self.next() >= end.min(E::SLOTS)`, if the target
    /// subtree has not yet been prepared via [`Self::install`], or if the
    /// cached leaf page fails verification against [`Self::roots`]. On a root
    /// or length mismatch, all remaining slots in this forest are permanently
    /// fenced (`self.next() == E::SLOTS`).
    pub fn take(&mut self, end: usize) -> Option<Permit<V, E>> {
        if self.next >= end.min(E::SLOTS) {
            return None;
        }
        let size = slots_per_root::<E>();
        let index = self.next / size;
        if self
            .current
            .as_ref()
            .is_none_or(|tree| tree.root_idx != index)
        {
            let leaves = core::mem::take(self.pages.get_mut(index)?);
            if leaves.len() != size * V::N {
                self.next = E::SLOTS;
                return None;
            }
            let tree = FlatSubtree::from_leaves(&self.roots.label, index, leaves);
            if tree.root() != self.roots.roots[index] {
                self.next = E::SLOTS;
                return None;
            }
            self.current = Some(tree);
        }
        let slot = self.next;
        self.next += 1;
        Some(Permit {
            seed: Arc::clone(&self.seed),
            label: self.roots.label,
            slot: slot as u32,
            path: self.current.as_ref()?.merkle_path(slot % size),
        })
    }
}

/// Batch-verifies vote signatures against their authenticated roots and digests.
///
/// Each entry pairs the signer's authenticated [`EpochRoots`], the
/// digest computed by [`digest`], and the candidate [`VoteSignature`].
/// Returned booleans preserve input order.
pub fn verify<V: Variant, E: EpochConfig>(
    items: &[super::VoteCheckItem<'_, V, E>],
    strategy: &impl Strategy,
) -> Vec<bool> {
    map_vote_batches::<V, _, _>(items, verify_votes_chunk, strategy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TreeLayout, WotsCSha256W512 as W, consensus::EpochTree};
    use commonware_cryptography::{Signer as _, ed25519, sha256::Digest};
    use commonware_parallel::Sequential;
    use std::collections::BTreeSet;

    type E = TreeLayout<2, 3>;

    #[test]
    fn cached_paths_match_fixed_tree_and_cannot_rewind() {
        let seed = [42; 32];
        let label = [13; 16];
        let mut forest = Forest::<W, E>::build(seed, label, &Sequential);
        let original = EpochTree::<W, E>::build(seed, label).roots();
        assert_eq!(forest.roots().as_ref(), &original);
        let signer = ed25519::PrivateKey::from_seed(1).public_key();
        let digest = digest::<W, E>(&[1; 32], &signer, b"votes", b"test");
        let mut signatures = Vec::new();
        for i in 0..E::SLOTS {
            assert!(forest.take(i).is_none());
            let permit = forest.take(i + 1).unwrap();
            assert!(forest.skip_to(0));
            assert_eq!(forest.next(), i + 1);
            if i % 3 == 1 {
                continue;
            }
            signatures.push(permit.sign(&digest));
        }
        assert!(forest.take(usize::MAX).is_none());
        assert_eq!(
            signatures
                .iter()
                .map(|s| s.slot)
                .collect::<BTreeSet<_>>()
                .len(),
            signatures.len()
        );
        let mut batch = signatures
            .iter()
            .map(|vote| (&original, digest, vote))
            .collect::<Vec<_>>();
        batch.reverse();
        batch[2].1 = Digest([0; 32]);
        let mut expected = vec![true; batch.len()];
        expected[2] = false;
        assert_eq!(verify(&batch, &Sequential), expected);
    }

    #[test]
    fn restart_checks_each_rebuilt_subtree_before_signing() {
        let built = Forest::<W, E>::build([9; 32], [17; 16], &Sequential);
        let roots = Arc::clone(built.roots());
        assert!(Forest::<W, E>::resume([0; 32], Arc::clone(&roots), 7).is_none());
        assert!(Forest::<W, E>::resume([9; 32], Arc::clone(&roots), E::SLOTS + 1).is_none());
        let mut resumed = Forest::<W, E>::resume([9; 32], Arc::clone(&roots), 7).unwrap();
        assert_eq!(resumed.prepared(), 8);
        let build = resumed.rebuild(4, Sequential).unwrap();
        let stale = resumed.rebuild(4, Sequential).unwrap();
        assert_eq!(
            resumed.take(E::SLOTS).unwrap().sign(&Digest([0; 32])).slot,
            7
        );
        assert!(resumed.take(E::SLOTS).is_none());
        assert_eq!(resumed.next(), 8);
        assert!(resumed.install(build()));
        assert!(!resumed.install(stale()));
        assert!(resumed.rebuild(1, Sequential).is_none());
        for slot in 8..E::SLOTS {
            let vote = resumed.take(E::SLOTS).unwrap().sign(&Digest([0; 32]));
            assert_eq!(vote.slot as usize, slot);
            assert_eq!(
                verify(&[(roots.as_ref(), Digest([0; 32]), &vote)], &Sequential),
                [true]
            );
        }
        assert!(resumed.take(E::SLOTS).is_none());
    }

    #[test]
    fn resume_at_slot_limit_is_exhausted() {
        let built = Forest::<W, E>::build([5; 32], [11; 16], &Sequential);
        let mut resumed =
            Forest::<W, E>::resume([5; 32], Arc::clone(built.roots()), E::SLOTS).unwrap();
        assert_eq!(resumed.next(), E::SLOTS);
        assert_eq!(resumed.prepared(), E::SLOTS);
        assert!(resumed.rebuild(1, Sequential).is_none());
        assert!(resumed.take(E::SLOTS).is_none());
    }

    #[test]
    fn corrupted_or_truncated_page_fences_all_remaining_leaves() {
        let mut forest = Forest::<W, E>::build([1; 32], [3; 16], &Sequential);
        forest.pages[1][0] ^= 1;
        assert!(forest.skip_to(8));
        assert!(forest.take(16).is_none());
        assert_eq!(forest.next(), 16);
        assert!(forest.take(16).is_none());

        let mut truncated = Forest::<W, E>::build([2; 32], [4; 16], &Sequential);
        truncated.pages[1].truncate(4);
        assert!(truncated.skip_to(8));
        assert!(truncated.take(16).is_none());
        assert_eq!(truncated.next(), 16);
    }
}
