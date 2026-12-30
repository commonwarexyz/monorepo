use super::{
    Error, Operation, Receipt, Record, Transaction, Witness,
    auth::{Changes, Summary},
    execute,
    witness::Archive,
};
use crate::mmb::Location;
use commonware_cryptography::sha256::Digest;
use commonware_utils::bitmap::Prunable;
use std::collections::{BTreeMap, VecDeque};

/// Age thresholds and the block-wide witness budget. Append one batch per block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Renew a record when a read reaches this age.
    pub renewal: u64,
    /// Require a witness when a record reaches this age.
    pub lifetime: u64,
    /// Maximum sum of distinct encoded witness sizes, excluding block framing.
    pub max_witness_bytes: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            renewal: 500_000,
            lifetime: 1_000_000,
            max_witness_bytes: 4 * 1024 * 1024,
        }
    }
}

impl Policy {
    pub(super) fn validate(self) -> Result<(), Error> {
        if self.renewal == 0
            || self.renewal >= self.lifetime
            || usize::try_from(self.lifetime).is_err()
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
}

/// Consensus must authenticate this entire header, including the retention policy
/// and activation bounds. The Current root alone authenticates neither.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// The ordinary ordered Current root at this tip.
    pub root: Digest,
    /// Exclusive operation count, including the last commit.
    pub size: u64,
    /// Number of blocks since activation, excluding the initial commit.
    pub height: u64,
    /// First location live for execution of the next block.
    pub live_boundary: u64,
    /// The chain's age thresholds and witness budget.
    pub policy: Policy,
    /// Inactivity floor of the last pre-activation commit.
    pub activation_floor: u64,
    /// Exclusive end of the pre-activation log, or one for a new database.
    pub activation_size: u64,
}

impl Header {
    /// End of the whole cold chunks that have immutable MMB subtree roots.
    pub(super) fn prune_bound<const N: usize>(&self) -> u64 {
        let width = Summary::<N>::WIDTH;
        (self.live_boundary / width * width).min(super::format::root_end::<N>(self.size))
    }
}

/// An untrusted, point-in-time sync response. The header comes from consensus
/// separately. The suffix starts at a chunk boundary and can contain cold records.
#[derive(Clone)]
pub struct Snapshot<const N: usize = 512> {
    /// Activity for every operation, including the latest commit.
    pub bits: Prunable<N>,
    /// One immutable ops-tree digest per omitted chunk, in order.
    pub roots: Vec<Digest>,
    /// MMB peaks pinned at the start of the retained operations, in tree order.
    pub pinned_nodes: Vec<Digest>,
    /// The contiguous remaining operations, ending with the tip commit.
    pub log: VecDeque<Operation>,
}

/// A block whose transactions have been resolved on a borrowed parent.
/// Link maintenance is complete and the authenticated trees are still untouched.
pub struct Executed<'a, const N: usize> {
    db: &'a Db<N>,
    execution: execute::Execution,
}

impl<const N: usize> Executed<'_, N> {
    /// Compute the speculative root and changed bitmap chunks.
    pub fn merkleize(self) -> Result<Batch<N>, Error> {
        self.db.finish(self.execution)
    }
}

/// A validated block on one particular parent. Speculation changes no committed
/// bits, including bits for records whose operation bytes have been pruned.
pub struct Batch<const N: usize = 512> {
    pub(super) parent: Header,
    pub(super) header: Header,
    pub(super) changes: Changes<N>,
    pub(super) items: Vec<Operation>,
    pub(super) clears: Vec<u64>,
    active: u64,
    receipts: Vec<Receipt>,
}

impl<const N: usize> Batch<N> {
    /// The header to commit if this block is accepted.
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Log start after applying this block with immediate in-memory pruning.
    pub fn prunable_end(&self) -> u64 {
        self.header.prune_bound::<N>()
    }

    /// Outcomes in transaction order, including transactions that reverted.
    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// Ordered Current operations, including link repairs and the final commit.
    pub fn operations(&self) -> &[Operation] {
        &self.items
    }

    /// All locations made inactive by this block, in increasing order.
    pub fn clears(&self) -> &[u64] {
        &self.clears
    }
}

/// A validating replica with a rolling log. `N` is the number of *bytes* per
/// bitmap chunk. The default covers 4096 operations.
pub struct Db<const N: usize = 512> {
    pub(super) header: Header,
    pub(super) summary: Summary<N>,
    pub(super) log: VecDeque<Operation>,
    pub(super) index: BTreeMap<Digest, u64>,
    pub(super) active: u64,
    live: usize,
    ends: VecDeque<u64>,
}

impl<const N: usize> Db<N> {
    /// Initialize from Current's single genesis commit.
    pub fn new(policy: Policy) -> Result<Self, Error> {
        let mut bits = Prunable::new();
        bits.push(true);
        Self::bootstrap(
            policy,
            Snapshot {
                bits,
                roots: Vec::new(),
                pinned_nodes: Vec::new(),
                log: VecDeque::from([Operation::Commit(None, Location::new(0))]),
            },
            None,
        )
    }

    /// Turn on expiry without moving records or changing the trusted Current root.
    /// Spread the previous log uniformly across one lifetime in location order.
    pub fn activate(policy: Policy, root: Digest, state: Snapshot<N>) -> Result<Self, Error> {
        Self::bootstrap(policy, state, Some(root))
    }

    fn bootstrap(
        policy: Policy,
        state: Snapshot<N>,
        trusted: Option<Digest>,
    ) -> Result<Self, Error> {
        policy.validate()?;
        let size = state.bits.len();
        let floor = tip_floor(&state.log)?;
        let header = Header {
            root: trusted.unwrap_or(Digest([0; 32])),
            size,
            height: 0,
            live_boundary: floor,
            policy,
            activation_floor: floor,
            activation_size: size,
        };
        let mut db = Self::restore(header, state, trusted)?;
        db.advance_to(Header {
            live_boundary: db.cutoff(policy.lifetime, None, floor),
            ..db.header
        });
        db.prune_to(db.header.prune_bound::<N>());
        Ok(db)
    }

    /// Verify the downloaded summary, suffix, and canonical root against consensus.
    pub fn sync(header: Header, state: Snapshot<N>) -> Result<Self, Error> {
        let mut db = Self::recover(header, state)?;
        db.prune_to(header.prune_bound::<N>());
        Ok(db)
    }

    // A durable store may be retaining more log for a bounded reopen.
    pub(super) fn recover(header: Header, state: Snapshot<N>) -> Result<Self, Error> {
        let db = Self::restore(header, state, Some(header.root))?;
        if db.cutoff(header.policy.lifetime, None, db.floor()) != header.live_boundary {
            return Err(Error::Snapshot);
        }
        Ok(db)
    }

    fn restore(
        mut header: Header,
        state: Snapshot<N>,
        trusted: Option<Digest>,
    ) -> Result<Self, Error> {
        header.policy.validate()?;
        let Snapshot {
            bits,
            roots,
            pinned_nodes,
            log,
        } = state;
        let floor = tip_floor(&log)?;
        let start = header
            .size
            .checked_sub(log.len() as u64)
            .ok_or(Error::Snapshot)?;
        if bits.len() != header.size
            || bits.pruned_chunks() != 0
            || floor >= header.size
            || start > header.live_boundary
            || header.live_boundary < floor
            || header.live_boundary > header.size
            || header.activation_floor > floor
            || header.activation_floor >= header.activation_size
            || header.activation_size > header.size
            || header.height > header.size - header.activation_size
            || !bits.get_bit(header.size - 1)
        {
            return Err(Error::Snapshot);
        }
        let (summary, root) =
            Summary::rebuild(bits, roots, pinned_nodes, &log, Location::new(floor))?;
        if trusted.is_some_and(|expected| expected != root) {
            return Err(Error::Snapshot);
        }
        header.root = root;
        let active = (0..summary.bits.chunks_len())
            .map(|i| {
                summary
                    .bits
                    .get_chunk(i)
                    .iter()
                    .map(|b| u64::from(b.count_ones()))
                    .sum::<u64>()
            })
            .sum::<u64>()
            - 1;
        if (active == 0) != (floor == header.size - 1) {
            return Err(Error::Snapshot);
        }
        let mut ends = VecDeque::new();
        let mut index = BTreeMap::new();
        let mut live = 0;
        for (loc, op) in (start..).zip(&log) {
            if let Operation::Commit(_, _) = op
                && loc >= header.activation_size
            {
                ends.push_back(loc + 1);
                if ends.len() as u64 > header.policy.lifetime {
                    ends.pop_front();
                }
            }
            if loc + 1 < header.size && summary.bits.get_bit(loc) {
                live += usize::from(loc >= header.live_boundary);
                let Operation::Update(record) = op else {
                    return Err(Error::Snapshot);
                };
                if index.insert(record.key, loc).is_some() {
                    return Err(Error::Snapshot);
                }
            }
        }
        if ends.len() as u64 > header.height
            || (start <= header.activation_size
                && ends.len() as u64 != header.height.min(header.policy.lifetime))
        {
            return Err(Error::Snapshot);
        }
        Ok(Self {
            header,
            summary,
            log,
            index,
            active,
            live,
            ends,
        })
    }

    /// Capture a consistent sync response at the current header.
    pub fn snapshot(&self) -> Snapshot<N> {
        let pruned = (self.log_start() / Summary::<N>::WIDTH) as usize;
        Snapshot {
            bits: self.summary.bits.clone(),
            roots: self.summary.roots[..pruned].to_vec(),
            pinned_nodes: self.summary.pinned_nodes().to_vec(),
            log: self.log.clone(),
        }
    }

    /// Current tip and the liveness cutoff for the next block.
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Number of current keys, including cold keys absent from the index.
    pub const fn active_keys(&self) -> u64 {
        self.active
    }

    /// Current keys young enough to use without a witness.
    pub const fn live_keys(&self) -> usize {
        self.live
    }

    /// All current records in the retained log, including cold records.
    pub fn indexed_keys(&self) -> usize {
        self.index.len()
    }

    /// First retained location, which can precede the live boundary.
    pub fn log_start(&self) -> u64 {
        self.header.size - self.log.len() as u64
    }

    /// Inspect the retained log in location order.
    pub fn operations(&self) -> impl Iterator<Item = (u64, &Operation)> {
        (self.log_start()..).zip(&self.log)
    }

    /// The authenticated inactivity floor, independent of physical pruning.
    pub fn floor(&self) -> u64 {
        tip_floor(&self.log).expect("tip commit")
    }

    /// Return a live record and its location. A miss is not an absence proof.
    pub fn live(&self, key: &Digest) -> Option<(u64, &Record)> {
        let &loc = self.index.get(key)?;
        (loc >= self.header.live_boundary).then(|| (loc, self.record(loc).expect("live update")))
    }

    pub(super) fn record(&self, loc: u64) -> Option<&Record> {
        let offset = usize::try_from(loc.checked_sub(self.log_start())?).ok()?;
        match self.log.get(offset)? {
            Operation::Update(record) => Some(record),
            _ => None,
        }
    }

    /// First location young enough to read without renewal in the next block.
    pub fn renewal_boundary(&self) -> u64 {
        self.cutoff(self.header.policy.renewal, None, self.floor())
    }

    // end[H - age] for the upcoming height H, optionally including one speculative commit.
    fn cutoff(&self, age: u64, appended: Option<u64>, floor: u64) -> u64 {
        let h = self.header;
        let count = h.height + u64::from(appended.is_some());
        let lag = age - u64::from(appended.is_some());
        let end = if lag == 0 {
            appended.expect("age one")
        } else if let Some(i) = self.ends.len().checked_sub(lag as usize) {
            self.ends[i]
        } else if count < age && h.activation_size > 1 {
            let i = h.policy.lifetime - age + count + 1;
            let span = h.activation_size - h.activation_floor;
            h.activation_floor
                + ((u128::from(i) * u128::from(span)) / u128::from(h.policy.lifetime)) as u64
        } else if count + 1 == age {
            h.activation_size
        } else {
            // The cutoff commit can be the last operation of a pruned chunk.
            // An earlier missing commit is dominated by the inactivity floor.
            self.log_start()
        };
        end.max(floor)
    }

    /// Check every lookup and compute a speculative Current root. Supply only
    /// needed cold records, once each in strictly increasing record-key order.
    pub fn prepare(&self, txs: &[Transaction], witnesses: &[Witness]) -> Result<Batch<N>, Error> {
        self.execute(txs, witnesses)?.merkleize()
    }

    /// Resolve transactions without hashing the new operations yet.
    pub fn execute(
        &self,
        txs: &[Transaction],
        witnesses: &[Witness],
    ) -> Result<Executed<'_, N>, Error> {
        Ok(Executed {
            db: self,
            execution: execute::run(self, txs, witnesses, None)?,
        })
    }

    /// Simulate a block and return its distinct witnesses in record-key order.
    /// Fails with [Error::WitnessBudget] if they exceed the block limit.
    pub fn build(&self, txs: &[Transaction], archive: &Archive<N>) -> Result<Vec<Witness>, Error> {
        if archive.header != self.header {
            return Err(Error::Stale);
        }
        Ok(execute::run(self, txs, &[], Some(archive))?.witnesses)
    }

    fn finish(&self, execution: execute::Execution) -> Result<Batch<N>, Error> {
        let execute::Execution {
            mut items,
            mut clears,
            active,
            receipts,
            ..
        } = execution;
        let tip = self
            .header
            .size
            .checked_add(items.len() as u64)
            .ok_or(Error::Size)?;
        let floor = if active == 0 { tip } else { self.floor() };
        items.push(Operation::Commit(None, Location::new(floor)));
        clears.push(self.header.size - 1);
        clears.sort_unstable();
        let changes = self
            .summary
            .prepare(&items, &clears, Location::new(floor))?;
        let header = Header {
            root: changes.root,
            size: tip + 1,
            height: self.header.height + 1,
            live_boundary: self.cutoff(self.header.policy.lifetime, Some(tip + 1), floor),
            ..self.header
        };
        Ok(Batch {
            parent: self.header,
            header,
            changes,
            items,
            clears,
            active,
            receipts,
        })
    }

    /// Commit a prepared block and discard any whole, settled cold chunks.
    pub fn apply(&mut self, batch: Batch<N>) -> Result<(), Error> {
        self.apply_retained(batch)?;
        self.prune_to(self.header.prune_bound::<N>());
        Ok(())
    }

    pub(super) fn apply_retained(&mut self, batch: Batch<N>) -> Result<(), Error> {
        if batch.parent != self.header {
            return Err(Error::Stale);
        }
        self.summary.apply(batch.changes);
        for (loc, op) in (self.header.size..).zip(batch.items) {
            match &op {
                Operation::Update(record) => {
                    let old = self.index.insert(record.key, loc);
                    if old.is_none_or(|prev| prev < self.header.live_boundary) {
                        self.live += 1;
                    }
                }
                Operation::Delete(key) => {
                    // A witnessed delete can still have a retained index entry.
                    if self
                        .index
                        .remove(key)
                        .is_some_and(|prev| prev >= self.header.live_boundary)
                    {
                        self.live -= 1;
                    }
                }
                Operation::Commit(..) => {}
            }
            self.log.push_back(op);
        }
        self.active = batch.active;
        self.ends.push_back(batch.header.size);
        if self.ends.len() as u64 > self.header.policy.lifetime {
            self.ends.pop_front();
        }
        self.advance_to(batch.header);
        Ok(())
    }

    fn advance_to(&mut self, next: Header) {
        // Crossing the live boundary changes the count without evicting
        // records. The new tip commit is outside this half-open range.
        self.live -= (self.header.live_boundary..next.live_boundary)
            .filter(|&loc| self.summary.bits.get_bit(loc))
            .count();
        self.header = next;
    }

    pub(super) fn prune_to(&mut self, prune: u64) {
        let start = self.log_start();
        debug_assert!(start <= prune && prune <= self.header.prune_bound::<N>());
        let remove = prune - start;
        for loc in start..prune {
            if self.summary.bits.get_bit(loc) {
                let key = self.record(loc).expect("active retained update").key;
                let removed = self.index.remove(&key);
                debug_assert_eq!(removed, Some(loc));
            }
        }
        self.summary.prune((remove / Summary::<N>::WIDTH) as usize);
        self.log.drain(..remove as usize);
        if self.log.len() < self.log.capacity() / 4 {
            self.log.shrink_to(self.log.len() * 2);
        }
    }
}

fn tip_floor(log: &VecDeque<Operation>) -> Result<u64, Error> {
    match log.back() {
        Some(Operation::Commit(_, floor)) => Ok(**floor),
        _ => Err(Error::Snapshot),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ages_match_locations_at_the_default_thresholds() {
        let policy = Policy::default();
        let mut db = Db::<512>::new(policy).unwrap();
        // A different number of operations in each block. Test the first and
        // last update of a block, bracketing each cutoff by one block.
        let end = |h: u64| 1 + h * 4 + h / 3;
        let height = policy.lifetime + 100;
        db.header.height = height - 1;
        db.ends = (height - policy.lifetime..height).map(end).collect();
        let live = db.cutoff(policy.lifetime, None, 0);
        let renewal = db.cutoff(policy.renewal, None, 0);
        for age in [499_999, 500_000, 999_999, 1_000_000] {
            let h = height - age;
            for loc in [end(h - 1), end(h) - 2] {
                assert_eq!(loc < renewal, age >= policy.renewal);
                assert_eq!(loc < live, age >= policy.lifetime);
            }
        }
    }
}
