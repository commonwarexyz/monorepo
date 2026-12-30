//! Witness paths can stop below the grafting height. Only the immutable
//! subtree digests travel with sync. Their parents are ordinary MMB nodes.

use super::{Error, Policy};
use crate::{
    merkle::{Family as _, hasher::Hasher as _},
    mmb::{Family, Location, MerkleizedBatch},
    qmdb::{self, current::grafting},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use std::ops::Range;

const SHORT_HEIGHT: u32 = 8;
const PER_CHUNK: u64 = 16;

impl Policy {
    pub(super) fn proof_height<const N: usize>(self, loc: u64) -> u32 {
        if self
            .short_witnesses_from
            .is_some_and(|first| loc / 4096 >= first)
        {
            SHORT_HEIGHT
        } else {
            grafting::height::<N>()
        }
    }

    // Number of ordinary roots and short roots in a prefix of whole chunks.
    fn split(self, chunks: u64) -> (u64, u64) {
        let wide = self.short_witnesses_from.unwrap_or(chunks).min(chunks);
        (wide, (chunks - wide) * PER_CHUNK)
    }

    pub(super) fn root_count(self, chunks: u64) -> u64 {
        let (wide, short) = self.split(chunks);
        wide + short
    }
}

pub(super) struct Roots {
    // Chunks already inactive and pruned from Current at activation.
    pub start: u64,
    // Keep the parent as well so clearing a bit never rehashes the 16 children.
    pub chunks: Vec<Digest>,
    short: Vec<Digest>,
    policy: Policy,
}

impl Roots {
    /// Reconstruct the normal graft inputs from the supplied proof roots.
    /// Summary::rebuild authenticates these inputs against the Current root.
    pub fn restore(
        policy: Policy,
        range: Range<u64>,
        mut roots: Vec<Digest>,
    ) -> Result<Self, Error> {
        let start = range.start;
        if range.end < start
            || roots.len() as u64 != policy.root_count(range.end) - policy.root_count(start)
        {
            return Err(Error::Snapshot);
        }
        let wide = policy.split(range.end).0 - policy.split(start).0;
        let short = if wide == 0 {
            std::mem::take(&mut roots)
        } else {
            roots.split_off(wide as usize)
        };
        let hasher = qmdb::hasher::<Sha256>();
        for &group in short.as_chunks::<{ PER_CHUNK as usize }>().0 {
            let loc_start = (start + roots.len() as u64) * 4096;
            let mut nodes = group;
            let mut len = nodes.len();
            let mut height = SHORT_HEIGHT;
            while len > 1 {
                len /= 2;
                height += 1;
                for i in 0..len {
                    let loc = Location::new(loc_start + ((i as u64) << height));
                    let pos = Family::subtree_root_position(loc, height);
                    nodes[i] = hasher.node_digest(pos, &nodes[2 * i], &nodes[2 * i + 1]);
                }
            }
            roots.push(nodes[0]);
        }
        Ok(Self {
            start,
            chunks: roots,
            short,
            policy,
        })
    }

    pub const fn end(&self) -> u64 {
        self.start + self.chunks.len() as u64
    }

    pub fn get(&self, idx: u64) -> Option<&Digest> {
        self.chunks
            .get(usize::try_from(idx.checked_sub(self.start)?).ok()?)
    }

    /// Capture nodes when MMB creates them, before pruning the operation frontier.
    /// The last omitted subtree may still be pending at the replay boundary.
    pub fn capture(
        &mut self,
        start: u64,
        ops: &MerkleizedBatch<Digest, Sequential>,
    ) -> Result<(), Error> {
        let Some(first) = self.policy.short_witnesses_from else {
            return Ok(());
        };
        let base = first.max(self.start) * PER_CHUNK;
        let before = grafting::graftable_chunks::<Family>(start, SHORT_HEIGHT);
        let after = grafting::graftable_chunks::<Family>(*ops.leaves(), SHORT_HEIGHT);
        for idx in before.max(base)..after {
            let loc = Location::new(idx << SHORT_HEIGHT);
            let root = ops
                .get_node(Family::subtree_root_position(loc, SHORT_HEIGHT))
                .ok_or(Error::Snapshot)?;
            let offset = usize::try_from(idx - base).map_err(|_| Error::Size)?;
            if offset == self.short.len() {
                self.short.push(root);
            } else if self.short.get(offset) != Some(&root) {
                return Err(Error::Snapshot);
            }
        }
        Ok(())
    }

    pub fn range(&self, chunks: Range<u64>) -> impl Iterator<Item = &Digest> {
        let (a, b) = self.policy.split(chunks.start);
        let (c, d) = self.policy.split(chunks.end);
        let (wide, short) = self.policy.split(self.start);
        self.chunks[(a - wide) as usize..(c - wide) as usize]
            .iter()
            .chain(&self.short[(b - short) as usize..(d - short) as usize])
    }

    pub fn witness_root<const N: usize>(&self, loc: u64) -> Option<&Digest> {
        let idx = loc >> grafting::height::<N>();
        let parent = self.get(idx)?;
        if let Some(first) = self.policy.short_witnesses_from
            && idx >= first
        {
            let offset = (loc >> SHORT_HEIGHT) - first.max(self.start) * PER_CHUNK;
            self.short.get(usize::try_from(offset).ok()?)
        } else {
            Some(parent)
        }
    }
}
