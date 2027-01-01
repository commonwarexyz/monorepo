//! Validate evidence against the parent before computing any final link repairs.

use super::{Archive, Db, Error, MAX_VALUE, Operation, Record, Witness};
use crate::qmdb::any::ordered::{Neighbors, find_next_key_ascending};
use bytes::Bytes;
use commonware_cryptography::sha256::Digest;
use commonware_parallel::Sequential;
use commonware_utils::range::contains_cyclic;
use std::collections::{BTreeMap, BTreeSet};

/// One application access. Values larger than [MAX_VALUE] must be stored by hash.
#[derive(Clone, Debug)]
pub enum Action {
    /// Return a value or proven absence. Renew the record that proves the
    /// result when due, including the owner of a missing key's span.
    Read(Digest),
    /// Create or replace a value. Identical writes still change its age.
    Put(Digest, Bytes),
    /// Delete a key if present.
    Delete(Digest),
}

impl Action {
    /// The application key accessed by this action.
    pub const fn key(&self) -> Digest {
        match self {
            Self::Read(k) | Self::Put(k, _) | Self::Delete(k) => *k,
        }
    }
}

/// An execution trace for one transaction. Witnesses belong to the block.
#[derive(Clone, Debug, Default)]
pub struct Transaction {
    /// Accesses in execution order, through the last executed instruction.
    pub actions: Vec<Action>,
    /// Roll back application effects after checking all executed accesses.
    pub revert: bool,
}

/// Per-transaction output. A missing record invalidates the entire block, so
/// there is no receipt and no charge in that case.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Receipt {
    /// Results of reads, in program order.
    pub reads: Vec<Option<Bytes>>,
    /// Distinct cold parent records used, in key order, including predecessors.
    pub cold: Vec<Digest>,
    /// Sum of their encoded sizes, independent of sharing across transactions.
    pub charged_bytes: usize,
}

pub(super) struct Execution {
    pub items: Vec<Operation>,
    pub clears: Vec<u64>,
    pub active: u64,
    pub receipts: Vec<Receipt>,
}

type Writes = BTreeMap<Digest, Option<Bytes>>;
type Located = (u64, Record);

struct Resolver<'a, const N: usize> {
    db: &'a Db<N>,
    archive: Option<&'a Archive<N>>,
    witnesses: BTreeMap<Digest, Witness>,
    // Only the parent records actually used by this block.
    used: BTreeMap<Digest, Located>,
    charged: BTreeSet<Digest>,
    remaining: usize,
}

impl<'a, const N: usize> Resolver<'a, N> {
    const fn new(db: &'a Db<N>, archive: Option<&'a Archive<N>>) -> Self {
        Self {
            db,
            archive,
            witnesses: BTreeMap::new(),
            used: BTreeMap::new(),
            charged: BTreeSet::new(),
            remaining: db.header.policy.max_witness_bytes as usize,
        }
    }

    fn remember(&mut self, found: Located) -> Located {
        self.used
            .entry(found.1.key)
            .or_insert_with(|| found.clone());
        found
    }

    fn exact(&mut self, key: Digest) -> Result<Option<Located>, Error> {
        if let Some((loc, record)) = self.db.live(&key) {
            return Ok(Some(self.remember((loc, record.clone()))));
        }
        if let Some(archive) = self.archive
            && let std::collections::btree_map::Entry::Vacant(slot) = self.witnesses.entry(key)
        {
            let Some(witness) = archive.witness(&key) else {
                return Ok(None);
            };
            self.remaining = self
                .remaining
                .checked_sub(witness.size())
                .ok_or(Error::WitnessBudget)?;
            slot.insert(witness);
        }
        let Some(witness) = self.witnesses.get(&key) else {
            return Ok(None);
        };
        self.charged.insert(key);
        Ok(Some(
            self.remember((witness.location, witness.record.clone())),
        ))
    }

    fn predecessor(&mut self, key: Digest, delete: bool) -> Result<Located, Error> {
        let covers = |record: &Record| {
            if delete {
                record.next_key == key
            } else {
                record.key != key && contains_cyclic(&record.key..&record.next_key, &key)
            }
        };
        let retained = &self.db.index;
        if let Some((&prev, _)) = retained
            .range(..key)
            .next_back()
            .or_else(|| retained.last_key_value())
            && let Some((loc, record)) = self.db.live(&prev)
            && covers(record)
        {
            return Ok(self.remember((loc, record.clone())));
        }
        let prev = if let Some(archive) = self.archive {
            archive.predecessor(&key)
        } else {
            self.witnesses
                .range(..key)
                .next_back()
                .or_else(|| self.witnesses.last_key_value())
                .map(|(&k, _)| k)
        };
        if let Some(prev) = prev
            && let Some(found) = self.exact(prev)?
            && covers(&found.1)
        {
            return Ok(found);
        }
        Err(if delete {
            Error::Predecessor(key)
        } else {
            Error::Missing(key)
        })
    }

    fn transaction(&mut self, tx: &Transaction, writes: &mut Writes) -> Result<Receipt, Error> {
        let mut local = Writes::new();
        let mut receipt = Receipt::default();
        for action in &tx.actions {
            let key = action.key();
            let overlay = local.get(&key).or_else(|| writes.get(&key));
            // A prior use changes the application value, but fees are based on
            // the record's age in the parent. New in-block keys have no such record.
            let parent = self.exact(key)?;
            let value = overlay
                .cloned()
                .unwrap_or_else(|| parent.as_ref().map(|(_, record)| record.value.clone()));
            let span = if value.is_none() && parent.is_none() && self.db.active != 0 {
                Some(self.predecessor(key, false)?)
            } else {
                None
            };
            match action {
                Action::Read(_) => {
                    // Renew the parent record that answered the read. Its owner
                    // may have been updated or deleted earlier in the block.
                    if let Some((loc, record)) = parent.or(span)
                        && loc < self.db.renewal_boundary()
                        && !writes.contains_key(&record.key)
                    {
                        local.entry(record.key).or_insert(Some(record.value));
                    }
                    receipt.reads.push(value);
                }
                Action::Put(_, bytes) => {
                    if bytes.len() > MAX_VALUE {
                        return Err(Error::Value);
                    }
                    local.insert(key, Some(bytes.clone()));
                }
                Action::Delete(_) => {
                    if value.is_some() && parent.is_some() {
                        self.predecessor(key, true)?;
                    }
                    local.insert(key, None);
                }
            }
        }
        if !tx.revert {
            writes.extend(local);
        }
        receipt.cold = std::mem::take(&mut self.charged).into_iter().collect();
        receipt.charged_bytes = receipt
            .cold
            .iter()
            .map(|key| self.witnesses[key].size())
            .sum();
        Ok(receipt)
    }
}

// Collect optional proofs while the submitter still has archive access.
// Extra proofs are outside the block and do not consume its byte budget.
pub(super) fn discover<const N: usize>(
    db: &Db<N>,
    txs: &[Transaction],
    archive: &Archive<N>,
    until: u64,
) -> Result<Vec<Witness>, Error> {
    if archive.header != db.header {
        return Err(Error::Stale);
    }
    let mut resolver = Resolver::new(db, Some(archive));
    let mut writes = Writes::new();
    for tx in txs {
        resolver.transaction(tx, &mut writes)?;
    }
    if until > db.header.live_boundary {
        for (key, (loc, _)) in resolver.used {
            if (db.header.live_boundary..until).contains(&loc)
                && let Some(proof) = archive.witness(&key)
            {
                resolver.witnesses.insert(key, proof);
            }
        }
    }
    Ok(resolver.witnesses.into_values().collect())
}

// Candidates may be stale, duplicated across submissions, or still live.
// Verify them before they can participate in predecessor selection.
pub(super) fn select<const N: usize>(
    db: &Db<N>,
    txs: &[Transaction],
    candidates: &[Witness],
) -> Result<Vec<Witness>, Error> {
    let mut resolver = Resolver::new(db, None);
    for w in candidates {
        if w.location < db.header.live_boundary && db.verify(w) {
            resolver.witnesses.insert(w.record.key, w.clone());
        }
    }
    let mut writes = Writes::new();
    for tx in txs {
        resolver.transaction(tx, &mut writes)?;
    }
    let mut selected = Vec::new();
    for (key, proof) in resolver.witnesses {
        if resolver.used.contains_key(&key) {
            resolver.remaining = resolver
                .remaining
                .checked_sub(proof.size())
                .ok_or(Error::WitnessBudget)?;
            selected.push(proof);
        }
    }
    Ok(selected)
}

pub(super) fn run<const N: usize>(
    db: &Db<N>,
    txs: &[Transaction],
    witnesses: &[Witness],
) -> Result<Execution, Error> {
    let mut resolver = Resolver::new(db, None);
    // Each access can need at most its own record and one predecessor.
    if witnesses.len()
        > txs
            .iter()
            .map(|tx| tx.actions.len())
            .sum::<usize>()
            .saturating_mul(2)
    {
        return Err(Error::Witness);
    }
    // Reject oversized or noncanonical blocks before any Merkle verification.
    if !witnesses.is_sorted_by(|a, b| a.record.key < b.record.key) {
        return Err(Error::Witness);
    }
    for witness in witnesses {
        if witness.record.value.len() > MAX_VALUE {
            return Err(Error::Witness);
        }
        resolver.remaining = resolver
            .remaining
            .checked_sub(witness.size())
            .ok_or(Error::WitnessBudget)?;
    }
    for witness in witnesses {
        if witness.location >= db.header.live_boundary || !db.verify(witness) {
            return Err(Error::Witness);
        }
        resolver
            .witnesses
            .insert(witness.record.key, witness.clone());
    }
    let mut writes = Writes::new();
    let mut receipts = Vec::with_capacity(txs.len());
    for tx in txs {
        receipts.push(resolver.transaction(tx, &mut writes)?);
    }
    if resolver
        .witnesses
        .keys()
        .any(|key| !resolver.used.contains_key(key))
    {
        return Err(Error::Witness);
    }
    let mut out = Execution {
        items: Vec::new(),
        clears: Vec::new(),
        active: db.active,
        receipts,
    };
    finalize(writes, resolver.used, &mut out);
    Ok(out)
}

// Every affected parent edge was checked before removing deleted candidates.
// Each deleted predecessor in turn supplied its own predecessor, so the surviving
// candidates suffice even for a run of deletes or a create in a deleted span.
fn finalize(writes: Writes, records: BTreeMap<Digest, Located>, out: &mut Execution) {
    let mut neighbors = Neighbors::new();
    let mut deleted = Vec::new();
    let mut updated = Vec::new();
    let mut created = Vec::new();
    for (&key, (loc, record)) in &records {
        neighbors.next.extend([key, record.next_key]);
        let source = (!writes.contains_key(&key)).then(|| (*loc, record.value.clone()));
        neighbors.prev.push((key, source));
    }
    for (key, value) in writes {
        match (records.get(&key), value) {
            (Some((loc, _)), None) => {
                deleted.push(key);
                out.clears.push(*loc);
                out.items.push(Operation::Delete(key));
            }
            (Some((loc, _)), Some(value)) => {
                updated.push((key, value));
                out.clears.push(*loc);
            }
            (None, Some(value)) => {
                neighbors.next.push(key);
                created.push((key, value));
            }
            (None, None) => {}
        }
    }
    out.active = out.active - deleted.len() as u64 + created.len() as u64;
    let removed = |k: &Digest| deleted.binary_search(k).is_ok();
    neighbors.finish_next(&Sequential, removed);
    neighbors.finish_prev(&Sequential, removed);
    // Match the operation order of ordered Any, including the order of first
    // claims when several creates and deletes share a predecessor.
    for group in [&updated, &created] {
        let mut cursor = 0;
        for (key, value) in group {
            let next_key = find_next_key_ascending(key, &neighbors.next, &mut cursor);
            out.items.push(Operation::Update(Record {
                key: *key,
                value: value.clone(),
                next_key,
            }));
        }
    }
    if !neighbors.prev.is_empty() {
        for key in created.iter().map(|(key, _)| key).chain(&deleted) {
            if let Some((&key, (loc, value), next_key)) = neighbors.claim(key) {
                out.clears.push(loc);
                out.items.push(Operation::Update(Record {
                    key,
                    value,
                    next_key,
                }));
            }
        }
    }
}
