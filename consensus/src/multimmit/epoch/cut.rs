//! Bounded ancestry walk for payment coverage at epoch close.

use super::Error;
use crate::multimmit::types::BlockRef;
use commonware_codec::Encode;
use commonware_cryptography::Digest;
use std::collections::BTreeMap;

/// Compact result of a completed payment cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CutResult<D: Digest> {
    /// Highest qualifying block on each chain, or its frozen block when none qualifies.
    pub(crate) tips: Vec<BlockRef<D>>,
    /// Number of blocks between the frozen blocks and `tips`, summed over all chains.
    pub(crate) tail_len: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FrontierEntry<D: Digest> {
    count: usize,
    highest: Option<BlockRef<D>>,
}

/// Walks reported payment tops down to the frozen blocks with bounded memory.
///
/// Each report counts for its top and every ancestor. On each chain, the cut is the highest
/// block that descends from the frozen block and that at least `threshold` reports cover. Each
/// frontier entry steps down exactly one height to its parent, and entries that reach the same
/// `BlockRef<D>` merge. The frontier therefore never holds more entries than the distinct
/// reported tops (`O(committee * payment_chains)`), whatever the payment tail length.
pub(crate) struct PaymentCut<D: Digest> {
    frozen: Vec<BlockRef<D>>,
    tips: Vec<BlockRef<D>>,
    threshold: usize,
    frontier: BTreeMap<BlockRef<D>, FrontierEntry<D>>,
    pending: Option<(BlockRef<D>, FrontierEntry<D>)>,
    failed: Option<Error>,
}

impl<D: Digest> PaymentCut<D> {
    pub(crate) fn new(
        frozen: Vec<BlockRef<D>>,
        threshold: usize,
        coverage: BTreeMap<BlockRef<D>, usize>,
    ) -> Result<Self, Error> {
        if threshold == 0 {
            return Err(Error::Configuration);
        }
        let mut chain_totals = vec![0usize; frozen.len()];
        for (&block, &count) in &coverage {
            let floor = frozen.get(block.chain().index()).ok_or(Error::Proof)?;
            if count > 0 && block.height() > floor.height() {
                let total = &mut chain_totals[block.chain().index()];
                *total = total.checked_add(count).ok_or(Error::Overflow)?;
            }
        }

        // A chain whose reports above its frozen block total less than `threshold` cannot
        // qualify, so its tops never enter the frontier and never request ancestors.
        let mut frontier = BTreeMap::new();
        for (block, count) in coverage {
            let i = block.chain().index();
            if count > 0 && block.height() > frozen[i].height() && chain_totals[i] >= threshold {
                frontier.insert(
                    block,
                    FrontierEntry {
                        count,
                        highest: None,
                    },
                );
            }
        }
        let tips = frozen.clone();
        Ok(Self {
            frozen,
            tips,
            threshold,
            frontier,
            pending: None,
            failed: None,
        })
    }

    pub(crate) const fn wants(&self) -> Option<BlockRef<D>> {
        if self.failed.is_some() {
            return None;
        }
        match self.pending {
            Some((block, _)) => Some(block),
            None => None,
        }
    }

    pub(crate) fn failed(&self) -> Option<Error> {
        self.failed.clone()
    }

    #[cfg(any(test, all(not(target_arch = "wasm32"), feature = "mocks")))]
    pub(crate) fn frontier_len(&self) -> usize {
        self.frontier.len() + usize::from(self.pending.is_some())
    }

    /// Advances the frontier through parent links embedded in reports until it needs an
    /// external parent or empties.
    pub(crate) fn advance(
        &mut self,
        embedded: &BTreeMap<BlockRef<D>, BlockRef<D>>,
    ) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        while self.pending.is_none() {
            let Some((block, entry)) = self.frontier.pop_last() else {
                break;
            };
            let i = block.chain().index();
            let floor = self.frozen[i];
            if block.height() <= floor.height() {
                // Only descendants reaching the exact frozen block extend the log.
                if block == floor
                    && let Some(tip) = entry.highest
                {
                    self.tips[i] = tip;
                }
                continue;
            }
            if let Some(&parent) = embedded.get(&block) {
                self.step(block, entry, parent)?;
            } else {
                self.pending = Some((block, entry));
            }
        }
        Ok(())
    }

    /// Supplies the verified parent of the pending block, then advances through later
    /// embedded links.
    pub(crate) fn supply_parent(
        &mut self,
        parent: BlockRef<D>,
        embedded: &BTreeMap<BlockRef<D>, BlockRef<D>>,
    ) -> Result<(), Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let (block, entry) = self.pending.take().ok_or(Error::Configuration)?;
        self.step(block, entry, parent)?;
        self.advance(embedded)
    }

    fn step(
        &mut self,
        block: BlockRef<D>,
        entry: FrontierEntry<D>,
        parent: BlockRef<D>,
    ) -> Result<(), Error> {
        if parent.chain() != block.chain()
            || parent.height().get().checked_add(1) != Some(block.height().get())
        {
            self.failed = Some(Error::Proof);
            return Err(Error::Proof);
        }

        // Carry the highest qualifying descendant down to the parent. A block with no
        // qualifying descendant qualifies itself once its count reaches `threshold`.
        let marker = entry
            .highest
            .or_else(|| (entry.count >= self.threshold).then_some(block));
        let target = self.frontier.entry(parent).or_insert(FrontierEntry {
            count: 0,
            highest: None,
        });
        target.count = target.count.checked_add(entry.count).ok_or_else(|| {
            self.failed = Some(Error::Overflow);
            Error::Overflow
        })?;

        // Two qualifying children of one parent would require more than n - f reports.
        if let Some(tip) = marker {
            if target.highest.is_some() {
                self.failed = Some(Error::Conflict);
                return Err(Error::Conflict);
            }
            target.highest = Some(tip);
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<CutResult<D>, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if let Some((missing, _)) = self.pending {
            return Err(Error::MissingAncestor(missing.encode()));
        }
        if !self.frontier.is_empty() {
            return Err(Error::Missing);
        }
        let mut tail_len = 0u64;
        for (&floor, &tip) in self.frozen.iter().zip(&self.tips) {
            let delta = tip
                .height()
                .get()
                .checked_sub(floor.height().get())
                .ok_or(Error::Proof)?;
            if delta == 0 && tip != floor {
                return Err(Error::Proof);
            }
            tail_len = tail_len.checked_add(delta).ok_or(Error::Overflow)?;
        }
        Ok(CutResult {
            tips: self.tips,
            tail_len,
        })
    }
}

/// Runs a [`PaymentCut`] to completion and fetches each parent that `paths` does not embed.
///
/// Each report counts for every ancestor of its top, however far its certified base lies
/// below the emitted prefix.
#[cfg(any(test, all(not(target_arch = "wasm32"), feature = "mocks")))]
pub(crate) fn payment_cut<D: Digest>(
    frozen: &[BlockRef<D>],
    threshold: usize,
    paths: &BTreeMap<BlockRef<D>, BlockRef<D>>,
    coverage: BTreeMap<BlockRef<D>, usize>,
    mut fetch: impl FnMut(BlockRef<D>) -> Result<BlockRef<D>, Error>,
) -> Result<CutResult<D>, Error> {
    let mut cut = PaymentCut::new(frozen.to_vec(), threshold, coverage)?;
    cut.advance(paths)?;
    while let Some(block) = cut.wants() {
        let parent = fetch(block)?;
        cut.supply_parent(parent, paths)?;
    }
    cut.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{multimmit::types::ChainId, types::Height};
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest as D};

    fn block_ref(chain: u32, height: u64, tag: u8) -> BlockRef<D> {
        BlockRef::new(
            ChainId::new(chain),
            Height::new(height),
            Sha256::hash(&[&chain.to_be_bytes(), &height.to_be_bytes(), &[tag]]),
        )
    }

    #[test]
    fn long_payment_cut_keeps_sparse_frontier_bounded() {
        // One branch holds tops with three and two reports. A rival branch with one report
        // forks off it and ends on a different block at the floor height.
        let chain = 0u32;
        let floor = block_ref(chain, 0, 0);
        let depth = 5_000u64;
        let tip_a = block_ref(chain, depth, 0);
        let tip_b = block_ref(chain, depth - 7, 0);
        let rival = block_ref(chain, depth - 3, 1);
        let coverage = BTreeMap::from([(tip_a, 3), (tip_b, 2), (rival, 1)]);
        let empty = BTreeMap::new();

        // Serve every parent from outside the reports and track the largest frontier.
        let mut cut = PaymentCut::new(vec![floor], 3, coverage).unwrap();
        cut.advance(&empty).unwrap();
        let mut max_frontier = cut.frontier_len();
        while let Some(block) = cut.wants() {
            max_frontier = max_frontier.max(cut.frontier_len());
            let tag = if block == block_ref(chain, block.height().get(), 1) {
                1
            } else {
                0
            };
            let parent_height = block.height().get() - 1;
            let parent = if parent_height == 0 {
                if tag == 1 {
                    block_ref(chain, 0, 1)
                } else {
                    floor
                }
            } else {
                block_ref(chain, parent_height, tag)
            };
            cut.supply_parent(parent, &empty).unwrap();
        }

        // The frontier never exceeds the three distinct tops, and only the top with three
        // reports qualifies.
        assert!(
            max_frontier <= 3,
            "frontier must stay within 3 tops, grew to {max_frontier} on a {depth}-block tail"
        );
        let result = cut.finish().unwrap();
        assert_eq!(result.tips, vec![tip_a]);
        assert_eq!(result.tail_len, depth);
    }

    #[test]
    fn payment_cut_rejects_qualifying_siblings_and_overflow() {
        let floor = block_ref(0, 0, 0);
        let left = block_ref(0, 1, 1);
        let right = block_ref(0, 1, 2);
        let paths = BTreeMap::from([(left, floor), (right, floor)]);
        let coverage = BTreeMap::from([(left, 3), (right, 3)]);
        assert_eq!(
            payment_cut(&[floor], 3, &paths, coverage, |_| unreachable!()),
            Err(Error::Conflict)
        );

        // Two chains whose combined tail lengths exceed `u64::MAX` return an overflow error.
        let f0 = block_ref(0, 0, 0);
        let t0 = block_ref(0, u64::MAX, 0);
        let f1 = block_ref(1, 0, 0);
        let t1 = block_ref(1, 1, 0);
        let cut = PaymentCut {
            frozen: vec![f0, f1],
            tips: vec![t0, t1],
            threshold: 1,
            frontier: BTreeMap::new(),
            pending: None,
            failed: None,
        };
        assert_eq!(cut.finish(), Err(Error::Overflow));
    }

    #[test]
    fn payment_cut_ignores_minority_chains_without_fetching() {
        let floor = block_ref(0, 0, 0);
        let lonely = block_ref(0, 100, 1);
        let coverage = BTreeMap::from([(lonely, 2)]);
        let result = payment_cut(&[floor], 3, &BTreeMap::new(), coverage, |_| {
            panic!("minority chain cannot qualify and must not demand ancestors")
        })
        .unwrap();
        assert_eq!(result.tips, vec![floor]);
        assert_eq!(result.tail_len, 0);
    }

    #[test]
    fn payment_cut_merges_split_branches_above_and_below_threshold() {
        let floor = block_ref(0, 5, 0);
        let mid = block_ref(0, 6, 0);
        let left = block_ref(0, 7, 1);
        let right = block_ref(0, 7, 2);
        let rival_floor = block_ref(0, 5, 9);
        let rival_child = block_ref(0, 6, 9);
        let paths = BTreeMap::from([
            (left, mid),
            (right, mid),
            (mid, floor),
            (rival_child, rival_floor),
        ]);

        // Neither left (2) nor right (2) qualifies alone, but mid reaches 4 >= 3.
        // Rival child has 3 votes on a rival floor and must not affect the result.
        let coverage = BTreeMap::from([(left, 2), (right, 2), (rival_child, 3)]);
        let result = payment_cut(&[floor], 3, &paths, coverage, |_| unreachable!()).unwrap();
        assert_eq!(result.tips, vec![mid]);
        assert_eq!(result.tail_len, 1);
    }
}
