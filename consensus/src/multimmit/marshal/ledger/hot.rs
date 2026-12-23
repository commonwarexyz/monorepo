//! Block bodies held in memory ahead of delivery or a reply.

use crate::multimmit::{
    marshal::store::blocks::Block,
    types::{BlockRef, Body},
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::Hasher;
use std::collections::{HashMap, HashSet, VecDeque};

/// Who a body is read for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reader {
    /// The next positions to dispatch.
    Delivery,
    /// A subscription, a lookup or a publication.
    Caller,
}

/// What a running read holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reading {
    /// Bytes of the bound.
    Bounded(usize),
    /// The one read allowed beyond the bound.
    Extra,
}

/// Bodies by reference, each with the sequence number of its insertion.
type Bodies<H, B> = HashMap<BlockRef<<H as Hasher>::Digest>, (u64, Block<H, B>)>;

/// Block bodies held in memory ahead of delivery or a reply.
///
/// Bodies are evicted oldest first beyond the byte bound. The pinned bodies of the next positions
/// to dispatch are kept, so other inserts never evict what delivery is about to need. At most as
/// many bodies are pinned as maximum-size blocks fit the bound (at least one), so pinned bodies
/// alone exceed it only when the bound is below one maximum-size block. Bodies being read from
/// storage count too. One read for a caller is always allowed beyond the bound, so neither pinned
/// bodies nor a delivery that reads all the time can keep callers from their blocks. Removal is
/// O(1) and leaves a stale queue entry that eviction skips.
pub(super) struct Hot<H: Hasher, B: Body<H>> {
    pub(super) blocks: Bodies<H, B>,
    pub(super) order: VecDeque<(u64, BlockRef<H::Digest>)>,
    pinned: HashSet<BlockRef<H::Digest>>,
    max_pinned: usize,
    next: u64,
    /// Bytes of the bodies being read within the bound.
    reading: usize,
    /// Whether a caller's read beyond the bound is running.
    extra: bool,
    pub(super) bytes: usize,
    max_bytes: usize,
}

impl<H: Hasher, B: Body<H>> Hot<H, B> {
    /// Creates a cache of at most `max_bytes` of bodies, each at most `max_block_bytes`.
    pub(super) fn new(max_bytes: usize, max_block_bytes: usize) -> Self {
        Self {
            blocks: HashMap::new(),
            order: VecDeque::new(),
            pinned: HashSet::new(),
            max_pinned: (max_bytes / max_block_bytes.max(1)).max(1),
            next: 0,
            reading: 0,
            extra: false,
            bytes: 0,
            max_bytes,
        }
    }

    pub(super) fn get(&self, reference: BlockRef<H::Digest>) -> Option<&Block<H, B>> {
        self.blocks.get(&reference).map(|(_, block)| block)
    }

    /// Holds `block`, evicting the oldest unpinned bodies beyond the byte bound.
    pub(super) fn insert(&mut self, block: Block<H, B>) {
        let reference = block.reference();
        if self.blocks.contains_key(&reference) {
            return;
        }
        self.bytes += block.encode_size();
        self.next += 1;
        self.blocks.insert(reference, (self.next, block));
        self.order.push_back((self.next, reference));
        self.shrink(self.max_bytes.saturating_sub(self.reading), 1);
    }

    /// Makes room for a read of a body of `bytes`, returning what it holds if it may start. The
    /// caller returns that with [`Self::finish_read`].
    pub(super) fn start_read(&mut self, bytes: usize, reader: Reader) -> Option<Reading> {
        let pinned = self
            .pinned
            .iter()
            .filter_map(|block| self.blocks.get(block));
        let pinned = pinned.map(|(_, block)| block.encode_size()).sum::<usize>();
        let held = pinned + self.reading;
        if held > 0 && held + bytes > self.max_bytes {
            if reader == Reader::Delivery || self.extra {
                return None;
            }
            self.extra = true;
            return Some(Reading::Extra);
        }
        self.reading += bytes;
        self.shrink(self.max_bytes.saturating_sub(self.reading), 0);
        Some(Reading::Bounded(bytes))
    }

    /// Ends a read.
    pub(super) const fn finish_read(&mut self, reading: Reading) {
        match reading {
            Reading::Bounded(bytes) => self.reading -= bytes,
            Reading::Extra => self.extra = false,
        }
    }

    /// Evicts the oldest unpinned bodies beyond `max_bytes`, down to `keep` of them.
    fn shrink(&mut self, max_bytes: usize, keep: usize) {
        // Visit each queued entry at most once, since pinned entries return to the back.
        let mut budget = self.order.len();
        while self.bytes > max_bytes && self.blocks.len() > keep && budget > 0 {
            budget -= 1;
            let (seq, oldest) = self
                .order
                .pop_front()
                .expect("the eviction queue must hold an entry for every visit");
            if self
                .blocks
                .get(&oldest)
                .is_none_or(|(held, _)| *held != seq)
            {
                continue;
            }
            if self.pinned.contains(&oldest) {
                self.order.push_back((seq, oldest));
                continue;
            }
            let (_, evicted) = self
                .blocks
                .remove(&oldest)
                .expect("a current queue entry must name a held body");
            self.bytes -= evicted.encode_size();
        }

        // Drop stale entries once they far outnumber held bodies, so removals cannot grow the
        // queue without bound.
        if self.order.len() > 2 * self.blocks.len() + 16 {
            let blocks = &self.blocks;
            self.order
                .retain(|(seq, block)| blocks.get(block).is_some_and(|(held, _)| held == seq));
        }
    }

    /// Returns the most bodies [`Self::pin`] holds.
    pub(super) const fn max_pinned(&self) -> usize {
        self.max_pinned
    }

    /// Pins exactly the bodies of the first [`Self::max_pinned`] of `blocks` (the next
    /// positions to dispatch).
    pub(super) fn pin(&mut self, blocks: impl IntoIterator<Item = BlockRef<H::Digest>>) {
        self.pinned.clear();
        self.pinned.extend(blocks.into_iter().take(self.max_pinned));
    }

    /// Keeps only the bodies of blocks `keep` admits.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Block<H, B>) -> bool) {
        let mut freed = 0;
        self.blocks.retain(|_, (_, block)| {
            let kept = keep(block);
            if !kept {
                freed += block.encode_size();
            }
            kept
        });
        self.bytes -= freed;
    }

    /// Releases a delivered block's body. The dispatched update holds its own reference.
    pub(super) fn remove(&mut self, reference: BlockRef<H::Digest>) {
        if let Some((_, block)) = self.blocks.remove(&reference) {
            self.bytes -= block.encode_size();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Hot, Reader, Reading};
    use crate::{
        multimmit::{
            testing::TestBody,
            types::{ChainId, TransactionBlock, TransactionBlockHeader},
        },
        types::{Epoch, Height},
    };
    use commonware_codec::EncodeSize as _;
    use commonware_cryptography::{Digestible as _, Hasher as _, Sha256};
    use std::sync::Arc;

    type Block = Arc<TransactionBlock<Sha256, TestBody>>;

    fn block(height: u64) -> Block {
        let body = TestBody::new(Sha256::hash(&[b"app"]), Height::new(height), 0);
        let header = TransactionBlockHeader::new(
            Epoch::new(1),
            ChainId::new(0),
            Height::new(height),
            Sha256::hash(&[&height.to_be_bytes()]),
            body.digest(),
        )
        .unwrap();
        Arc::new(TransactionBlock::new(header, body).unwrap())
    }

    #[test]
    fn the_oldest_unpinned_bodies_are_evicted_beyond_the_bound() {
        let blocks = (1..=4).map(block).collect::<Vec<_>>();
        let size = blocks[0].encode_size();
        let mut hot = Hot::<Sha256, TestBody>::new(2 * size, size);
        hot.insert(Arc::clone(&blocks[0]));
        hot.insert(Arc::clone(&blocks[1]));

        // Pinning the next delivery's body makes the second oldest body the one evicted.
        hot.pin([blocks[0].reference()]);
        hot.insert(Arc::clone(&blocks[2]));
        assert!(hot.get(blocks[0].reference()).is_some());
        assert!(hot.get(blocks[1].reference()).is_none());
        assert!(hot.get(blocks[2].reference()).is_some());
        assert_eq!(hot.bytes, 2 * size);

        // A delivered body leaves at once. Eviction skips its stale queue entry later.
        hot.remove(blocks[0].reference());
        assert_eq!(hot.bytes, size);
        hot.insert(Arc::clone(&blocks[3]));
        assert!(hot.get(blocks[2].reference()).is_some());
        assert!(hot.get(blocks[3].reference()).is_some());
        assert_eq!(hot.bytes, 2 * size);
    }

    #[test]
    fn pinned_bodies_never_exceed_the_byte_bound() {
        let blocks = (1..=4).map(block).collect::<Vec<_>>();
        let size = blocks[0].encode_size();
        let mut hot = Hot::<Sha256, TestBody>::new(2 * size, size);
        assert_eq!(hot.max_pinned(), 2);

        // Asking to pin more bodies than fit pins only the first ones.
        hot.pin(blocks.iter().map(|block| block.reference()));
        for block in &blocks {
            hot.insert(Arc::clone(block));
            assert!(hot.bytes <= 2 * size);
        }
        assert!(hot.get(blocks[0].reference()).is_some());
        assert!(hot.get(blocks[1].reference()).is_some());

        // A bound below one block still pins the next body.
        let hot = Hot::<Sha256, TestBody>::new(size / 2, size);
        assert_eq!(hot.max_pinned(), 1);
    }

    #[test]
    fn reads_share_the_byte_bound_but_one_caller_always_starts() {
        let blocks = (1..=3).map(block).collect::<Vec<_>>();
        let size = blocks[0].encode_size();
        let mut hot = Hot::<Sha256, TestBody>::new(2 * size, size);
        hot.insert(Arc::clone(&blocks[0]));
        hot.insert(Arc::clone(&blocks[1]));

        // A read takes the room of the oldest unpinned body, and a second one does not fit
        // beside the pinned body.
        hot.pin([blocks[1].reference()]);
        let bounded = hot.start_read(size, Reader::Delivery).unwrap();
        assert_eq!(bounded, Reading::Bounded(size));
        assert_eq!(hot.bytes, size);
        assert_eq!(hot.start_read(size, Reader::Delivery), None);

        // Whether reads or pinned bodies fill the bound, one read for a caller still starts.
        for full in [false, true] {
            if full {
                hot.finish_read(bounded);
                hot.insert(Arc::clone(&blocks[2]));
                hot.pin(blocks[1..].iter().map(|block| block.reference()));
                assert_eq!(hot.start_read(size, Reader::Delivery), None);
            }
            assert_eq!(hot.start_read(size, Reader::Caller), Some(Reading::Extra));
            assert_eq!(hot.start_read(size, Reader::Caller), None);
            hot.finish_read(Reading::Extra);
        }
        assert_eq!(hot.bytes, 2 * size);
    }

    #[test]
    fn removed_bodies_never_accumulate_in_the_eviction_queue() {
        let size = block(1).encode_size();
        let mut hot = Hot::<Sha256, TestBody>::new(4 * size, size);
        for height in 1..=1_000 {
            let block = block(height);
            hot.insert(Arc::clone(&block));
            hot.remove(block.reference());
        }
        assert_eq!(hot.bytes, 0);
        assert!(hot.order.len() <= 2 * hot.blocks.len() + 16 + 1);
    }

    #[test]
    fn retain_drops_bodies_and_their_bytes() {
        let blocks = (1..=3).map(block).collect::<Vec<_>>();
        let size = blocks[0].encode_size();
        let mut hot = Hot::<Sha256, TestBody>::new(8 * size, size);
        for block in &blocks {
            hot.insert(Arc::clone(block));
        }
        hot.retain(|block| block.header().height() > Height::new(1));
        assert!(hot.get(blocks[0].reference()).is_none());
        assert_eq!(hot.bytes, 2 * size);
    }
}
