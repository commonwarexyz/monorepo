//! Single-owner signing over replaceable, externally authenticated forests.
//!
//! The owner commits an exclusive slot limit to durable storage before issuing
//! permits. Reopening must skip to that limit, including all unfinished attempts.
//! A seed and label belong to exactly one registered forest and one writer.

use super::{
    EpochConfig, EpochRoots, FlatSubtree, VoteSignature, map_vote_batches, slots_per_root,
    verify_votes_chunk, vote_message_digest,
};
use crate::{Label, PreparedKey, SEED_LEN, Variant, scheme::private::HashSuite};
use commonware_cryptography::{PublicKey, Secret};
use commonware_parallel::Strategy;
use core::marker::PhantomData;
use std::sync::Arc;

const DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_REFRESH_VOTE";

/// Binds the existing identity, suite and subject digest to an authenticated forest ID.
pub fn digest<V: Variant, E: EpochConfig>(
    id: &[u8; 32],
    signer: &impl PublicKey,
    namespace: &[u8],
    message: &[u8],
) -> [u8; 32] {
    let original = vote_message_digest::<_, V, E>(namespace, message, signer);
    V::Suite::hash_32(&[DOMAIN, id, &original])
}

/// A checked-out path for one private signing attempt. Dropping it burns the slot.
pub struct Permit<V: Variant, E: EpochConfig> {
    seed: Arc<Secret<[u8; SEED_LEN]>>,
    label: Label,
    slot: u32,
    path: E::Path<crate::PublicKey<V>>,
}

impl<V: Variant, E: EpochConfig> Permit<V, E> {
    /// Consumes this key once, independently of other workers and the owner's cursor.
    pub fn sign(self, digest: &[u8; 32]) -> VoteSignature<V, E> {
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

/// A consecutive batch of reconstructed public leaf pages. The original
/// forest checks each page against its registered root before use.
pub struct Pages<V: Variant, E: EpochConfig> {
    roots: Arc<EpochRoots<V, E>>,
    start: usize,
    leaves: Vec<Vec<u8>>,
}

/// A forest that keeps public leaf pages for path construction.
///
/// A full W512 forest with 2^23 leaves keeps 128 MiB of pages. Only the
/// current subtree needs its internal nodes. Pages never contain signing keys.
pub struct Forest<V: Variant, E: EpochConfig> {
    seed: Arc<Secret<[u8; SEED_LEN]>>,
    roots: Arc<EpochRoots<V, E>>,
    pages: Vec<Vec<u8>>,
    current: Option<FlatSubtree<V, E>>,
    next: usize,
}

impl<V: Variant, E: EpochConfig> Forest<V, E> {
    /// Builds independent subtrees in parallel and caches their public leaves.
    ///
    /// Generate fresh seed material for every new forest. Rebuilding from an
    /// existing seed is permitted only for recovery with its durable cursor.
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

    /// Restores a registered forest at a durable exclusive lease end.
    ///
    /// Rebuild and check just the current subtree. Other unspent subtrees
    /// are checked as they are reached. Never supply a cursor from a backup
    /// that may precede a signing attempt.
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

    /// Exclusive end of the slots available without building more leaves.
    pub const fn prepared(&self) -> usize {
        self.pages.len() * slots_per_root::<E>()
    }

    /// Detaches a batch of up to `count` unbuilt subtrees for a CPU worker.
    /// The returned job carries no cursor or authorization to issue permits.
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
        let seed = self.seed.clone();
        let roots = self.roots.clone();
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

    /// Appends the next prepared batch, rejecting stale or foreign work.
    pub fn install(&mut self, batch: Pages<V, E>) -> bool {
        if batch.start != self.pages.len() || !Arc::ptr_eq(&batch.roots, &self.roots) {
            return false;
        }
        self.pages.extend(batch.leaves);
        true
    }

    /// The validator's public registration.
    pub const fn roots(&self) -> &Arc<EpochRoots<V, E>> {
        &self.roots
    }

    /// First unissued slot, including slots permanently skipped in recovery.
    pub const fn next(&self) -> usize {
        self.next
    }

    /// Advances past every slot that might have entered signing before a crash.
    pub fn skip_to(&mut self, end: usize) -> bool {
        if end > E::SLOTS {
            return false;
        }
        self.next = self.next.max(end);
        true
    }

    /// Burns one slot below the caller's durable exclusive limit. Returns
    /// `None` if no slots are available or a cached page fails its root check.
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
            seed: self.seed.clone(),
            label: self.roots.label,
            slot: slot as u32,
            path: self.current.as_ref()?.merkle_path(slot % size),
        })
    }
}

/// Checks digests from [digest] against their respective authenticated roots.
/// Results preserve input order, including invalid entries.
pub fn verify<V: Variant, E: EpochConfig>(
    items: &[super::VoteCheckItem<'_, V, E>],
    strategy: &impl Strategy,
) -> Vec<bool> {
    map_vote_batches::<V, _, _>(items, verify_votes_chunk, strategy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        WotsCSha256W512 as W,
        consensus::{Epoch2p4Roots2 as E, EpochTree},
    };
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_parallel::Sequential;
    use std::collections::BTreeSet;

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
        batch[2].1[0] ^= 1;
        let mut expected = vec![true; batch.len()];
        expected[2] = false;
        assert_eq!(verify(&batch, &Sequential), expected);
    }

    #[test]
    fn restart_checks_each_rebuilt_subtree_before_signing() {
        let built = Forest::<W, E>::build([9; 32], [17; 16], &Sequential);
        let roots = built.roots().clone();
        assert!(Forest::<W, E>::resume([0; 32], roots.clone(), 7).is_none());
        assert!(Forest::<W, E>::resume([9; 32], roots.clone(), E::SLOTS + 1).is_none());
        let mut resumed = Forest::<W, E>::resume([9; 32], roots.clone(), 7).unwrap();
        assert_eq!(resumed.prepared(), 8);
        let build = resumed.rebuild(4, Sequential).unwrap();
        let stale = resumed.rebuild(4, Sequential).unwrap();
        assert_eq!(resumed.take(E::SLOTS).unwrap().sign(&[0; 32]).slot, 7);
        assert!(resumed.take(E::SLOTS).is_none());
        assert_eq!(resumed.next(), 8);
        assert!(resumed.install(build()));
        assert!(!resumed.install(stale()));
        assert!(resumed.rebuild(1, Sequential).is_none());
        for slot in 8..E::SLOTS {
            let vote = resumed.take(E::SLOTS).unwrap().sign(&[0; 32]);
            assert_eq!(vote.slot as usize, slot);
            assert_eq!(
                verify(&[(roots.as_ref(), [0; 32], &vote)], &Sequential),
                [true]
            );
        }
        assert!(resumed.take(E::SLOTS).is_none());
    }

    #[test]
    fn corrupted_page_fences_all_remaining_leaves() {
        let mut forest = Forest::<W, E>::build([1; 32], [3; 16], &Sequential);
        forest.pages[1][0] ^= 1;
        assert!(forest.skip_to(8));
        assert!(forest.take(16).is_none());
        assert_eq!(forest.next(), 16);
        assert!(forest.take(16).is_none());
    }
}
