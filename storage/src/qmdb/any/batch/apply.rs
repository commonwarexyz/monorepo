//! Apply merkleized batches to the journal, key index, and activity bitmap.

use super::{DiffEntry, DiffSlice, MerkleizedBatch};
use crate::{
    Context,
    index::{PROBE_CHUNK, SortedUpdate, Unordered as UnorderedIndex},
    journal::contiguous::Mutable,
    merkle::{Family, Location},
    qmdb::{
        any::{
            db::Db,
            operation::{Operation, update},
        },
        delete_known_loc,
        operation::Key,
        update_known_loc,
    },
};
use commonware_codec::Codec;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_utils::bitmap;
use std::{iter, sync::Arc};

/// Look each of `keys` up in a tight loop ahead of applying their diff entries, so the cache
/// misses of their index entries overlap where the apply loop's longer body would wait on each in
/// turn. Each hit's location is folded into a black-boxed checksum, so the probe loads the value
/// line as well as the key. Does nothing for an index whose lookups do not warm its updates (see
/// [`UnorderedIndex::LOOKUP_WARMS_UPDATE`]).
fn probe_index<'a, F: Family, K: Key + 'a, I: UnorderedIndex<Value = Location<F>>>(
    index: &I,
    keys: impl Iterator<Item = &'a K>,
) {
    if !I::LOOKUP_WARMS_UPDATE {
        return;
    }
    let mut probed = 0u64;
    for key in keys {
        probed ^= index.get(key.as_ref()).next().map_or(0, |loc| **loc);
    }
    std::hint::black_box(probed);
}

/// Apply a single diff entry to the key index and activity bitmap in lockstep:
/// install the entry's `Active` location and clear the key's prior location.
fn apply_diff<F: Family, I: UnorderedIndex<Value = Location<F>>, const N: usize>(
    index: &mut I,
    bitmap: &mut bitmap::Prunable<N>,
    key: &[u8],
    entry: &DiffEntry<F>,
) {
    let old_loc = entry.parent_loc();
    match entry {
        DiffEntry::Active { loc, .. } => match old_loc {
            Some(old) => update_known_loc::<F, _>(index, key, old, *loc),
            None => index.insert(key, *loc),
        },
        DiffEntry::Deleted { .. } => {
            if let Some(old) = old_loc {
                delete_known_loc::<F, _>(index, key, old);
            }
        }
    }
    if let Some(loc) = entry.loc() {
        bitmap.set_bit(*loc, true);
    }
    if let Some(loc) = old_loc {
        bitmap.set_bit(*loc, false);
    }
}

/// The entries of several diffs, each sorted by key, in key order. A key that more than one diff
/// holds is yielded once per diff, in the order the diffs were given.
struct Merged<'a, K, F: Family> {
    /// The entries each diff has left to yield.
    diffs: Vec<&'a DiffSlice<K, F>>,
}

impl<'a, K: Ord, F: Family> Iterator for Merged<'a, K, F> {
    type Item = &'a (K, DiffEntry<F>);

    fn next(&mut self) -> Option<Self::Item> {
        // Among the diffs whose next key is smallest, take the one given first.
        let (_, next) = self
            .diffs
            .iter()
            .enumerate()
            .filter_map(|(i, diff)| Some((&diff.first()?.0, i)))
            .min()?;
        let (entry, rest) = self.diffs[next].split_first()?;
        if rest.is_empty() {
            // Removing in place keeps the order the remaining diffs were given in.
            self.diffs.remove(next);
        } else {
            self.diffs[next] = rest;
        }
        Some(entry)
    }
}

impl<F: Family, H: Hasher, U: update::Update, S: Strategy> MerkleizedBatch<F, H, U, S> {
    /// Applies the diffs the database does not hold yet: those of the `pending` nearest ancestors,
    /// then this batch's own.
    ///
    /// An entry records the location its key held before that diff, so the diffs that change a
    /// key apply oldest first. `ancestor_diffs` lists ancestors newest first, so its first
    /// `pending` diffs are taken in reverse.
    ///
    /// ```text
    /// chain            A -> B -> C -> D (this batch)
    /// database holds   A, B
    /// ancestor_diffs   [C, B, A]
    /// pending          1
    /// applied here     C, then D
    /// ```
    fn apply_to_index<I: UnorderedIndex<Value = Location<F>>, const N: usize>(
        &self,
        index: &mut I,
        bitmap: &mut bitmap::Prunable<N>,
        db_size: u64,
        pending: usize,
        strategy: &S,
    ) {
        let tip = *self.bounds.tip.size;
        bitmap.extend_to(tip);

        // The database already contains the remaining ancestors.
        let diffs = self.ancestor_diffs[..pending]
            .iter()
            .rev()
            .chain(iter::once(&self.diff));
        if I::APPLIES_SORTED_IN_PARALLEL {
            for diff in diffs {
                // The index applies the diff across the strategy while the bitmap is updated. A
                // sorted batch names each key at most once, so the diffs are not merged.
                let updates: Vec<_> = diff
                    .iter()
                    .map(|(key, entry)| SortedUpdate {
                        key: key.as_ref(),
                        old: entry.parent_loc(),
                        new: entry.loc(),
                    })
                    .collect();
                strategy.join(
                    || index.apply_sorted(&updates, strategy),
                    || {
                        for update in &updates {
                            if let Some(loc) = update.new {
                                bitmap.set_bit(*loc, true);
                            }
                            if let Some(loc) = update.old {
                                bitmap.set_bit(*loc, false);
                            }
                        }
                    },
                );
            }
        } else if pending == 0 || I::LOOKUP_WARMS_UPDATE {
            for diff in diffs {
                for chunk in diff.chunks(PROBE_CHUNK) {
                    probe_index(index, chunk.iter().map(|(key, _)| key));
                    for (key, entry) in chunk {
                        apply_diff(index, bitmap, key.as_ref(), entry);
                    }
                }
            }
        } else {
            // An entry inserts, replaces or removes only its own key's location and bits, so
            // entries of different keys apply in any order. An index that gains nothing from the
            // probe descends by key, and its updates are cheaper when successive keys are close,
            // so the diffs' entries apply in one key-ordered sequence.
            let merged = Merged {
                diffs: diffs.map(|diff| diff.as_slice()).collect(),
            };
            for (key, entry) in merged {
                apply_diff(index, bitmap, key.as_ref(), entry);
            }
        }

        // Maintain the invariant that only the most recent Commit operation can be active.
        bitmap.set_bit(db_size - 1, false);
        bitmap.set_bit(tip - 1, true);
    }
}

impl<F, E, C, I, H, U, const N: usize, S> Db<F, E, C, I, H, U, S, N>
where
    F: Family,
    E: Context,
    C: Mutable<Item = Operation<F, U>>,
    I: UnorderedIndex<Value = Location<F>>,
    H: Hasher,
    U: update::Update,
    S: Strategy,
    Operation<F, U>: Codec,
{
    /// Check that `batch` can be applied to the database in its current state, without
    /// applying it.
    ///
    /// [`Self::apply_batch`] runs the same validation but consumes the database when it
    /// fails; callers that want to reject a bad batch and keep the handle can check first.
    pub fn validate_batch(
        &self,
        batch: &MerkleizedBatch<F, H, U, S>,
    ) -> Result<(), crate::qmdb::Error<F>> {
        batch.bounds.validate_apply_to(self.commitment())
    }

    /// Apply a batch to the database.
    ///
    /// This publishes the batch to the in-memory database state and appends it to the journal.
    /// Call [`Db::commit`] or [`Db::sync`], or await the handle returned by [`Db::start_sync`], to
    /// make the applied state durable.
    ///
    /// # Errors
    ///
    /// Returns [`crate::qmdb::Error::StaleBatch`] if the database is at neither the batch's
    /// recorded database boundary nor an ancestor's tip.
    pub async fn apply_batch(
        self,
        batch: Arc<MerkleizedBatch<F, H, U, S>>,
    ) -> Result<Self, crate::qmdb::Error<F>>
    where
        I: 'static,
    {
        self.apply_batch_using(batch, ()).await
    }

    #[tracing::instrument(
        name = "qmdb.any.db.apply_batch",
        level = "info",
        skip_all,
        fields(
            batch_total_size = *batch.bounds.tip.size,
            batch_base_size = *batch.bounds.base.size,
            db_size = *self.log.size(),
            ancestor_batches = batch.ancestor_diffs.len() as u64,
        ),
    )]
    pub(crate) async fn apply_batch_using(
        mut self,
        batch: Arc<MerkleizedBatch<F, H, U, S>>,
        append: impl crate::journal::authenticated::AppendUsing<C>,
    ) -> Result<Self, crate::qmdb::Error<F>>
    where
        I: 'static,
    {
        let _timer = self.metrics.apply_batch_timer();
        self.metrics.apply_batch_calls.inc();
        self.validate_batch(&batch)?;
        let db_size = *self.log.size();

        // The journal append and the in-memory index application touch disjoint state (the log vs
        // the index and bitmap), so run them concurrently. The index application is spawned as a
        // job on the strategy while the journal append proceeds on this task. The job owns the
        // index and bitmap until it returns them, so this method requires `I: 'static`. A journal
        // failure leaves the instance unusable either way (mutable storage failures are fatal and
        // consume the database), so the index job's effects on error do not need to be rolled back.
        let mut index = self.index;
        let index_batch = Arc::clone(&batch);
        let mut bitmap = self.bitmap;

        // Size the job by the entries that still need to be published.
        let pending = batch
            .bounds
            .ancestors
            .partition_point(|state| state.size > db_size);
        let work_hint = batch.diff.len()
            + batch.ancestor_diffs[..pending]
                .iter()
                .map(|diff| diff.len())
                .sum::<usize>();
        let index_job = self.log.strategy().spawn(work_hint, move |strategy| {
            index_batch.apply_to_index(&mut index, &mut bitmap, db_size, pending, &strategy);
            (index, bitmap)
        });

        // Apply the journal (it handles its own partial ancestor skipping) while the index job
        // runs. The job needs no polling to run, so awaiting it after the append keeps the overlap
        // and lets the strategy count the append as overlap rather than as waiting.
        let log = self
            .log
            .apply_batch_using(&batch.journal_batch, append)
            .await;
        let (index, bitmap) = index_job.await;
        self.log = log?;
        self.index = index;
        self.bitmap = bitmap;

        // Update DB metadata.
        self.active_keys = batch.total_active_keys;
        self.inactivity_floor_loc = batch.bounds.inactivity_floor;
        self.root = batch.root();

        self.update_metrics();
        self.metrics
            .operations_applied
            .inc_by(*batch.bounds.tip.size - db_size);
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::mmr;

    fn active(loc: u64) -> DiffEntry<mmr::Family> {
        DiffEntry::Active {
            loc: Location::new(loc),
            parent_loc: None,
        }
    }

    #[test]
    fn test_merged_yields_key_order_and_older_diff_first() {
        // Three diffs, oldest first. Key 2 is in all of them. The oldest ends there, and key 5 is
        // in the two that remain.
        let oldest = vec![(2u64, active(10))];
        let middle = vec![(1u64, active(20)), (2, active(21)), (5, active(22))];
        let newest = vec![(2u64, active(30)), (5, active(31)), (9, active(32))];
        let merged = Merged {
            diffs: vec![oldest.as_slice(), middle.as_slice(), newest.as_slice()],
        };
        let order: Vec<_> = merged
            .map(|(key, entry)| (*key, *entry.loc().unwrap()))
            .collect();
        assert_eq!(
            order,
            [
                (1, 20),
                (2, 10),
                (2, 21),
                (2, 30),
                (5, 22),
                (5, 31),
                (9, 32)
            ]
        );

        // Empty diffs yield nothing and do not end the merge early.
        let merged = Merged {
            diffs: vec![&[][..], oldest.as_slice(), &[][..]],
        };
        assert_eq!(merged.count(), 1);
    }
}
