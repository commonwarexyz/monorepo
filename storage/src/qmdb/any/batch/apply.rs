//! Apply merkleized batches to the journal, key index, and activity bitmap.

use super::{DiffEntry, DiffSlice, MerkleizedBatch};
use crate::{
    Context,
    index::Unordered as UnorderedIndex,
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

/// Probe this many entries together before applying any of them.
///
/// A chunk is long enough for the probe loop to keep several misses in flight and short enough
/// that the lines the probe pulled in are still cached when the apply loop reaches them.
const PROBE_CHUNK: usize = 64;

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

/// Merge sorted diffs into one change per key, in key order.
/// The oldest entry supplies the location in the database and the newest
/// supplies the final location. Intermediate writes keep their zero bits.
///
/// ```text
/// pending    7 -> 10 -> None -> 16
/// merged     7 ---------------> 16
/// ```
struct Merged<'a, K, F: Family> {
    /// Remaining entries of each pending diff, oldest diff first.
    diffs: Vec<&'a DiffSlice<K, F>>,
}

impl<'a, K: Ord, F: Family> Iterator for Merged<'a, K, F> {
    type Item = (&'a K, DiffEntry<F>);

    fn next(&mut self) -> Option<Self::Item> {
        // Break ties by age so the first entry supplies the original location.
        let (_, oldest) = self
            .diffs
            .iter()
            .enumerate()
            .filter_map(|(i, diff)| Some((&diff.first()?.0, i)))
            .min()?;
        let (key, first) = self.diffs[oldest].split_off_first()?;
        let parent_loc = first.parent_loc();

        // Each diff has unique keys, so only the heads of newer diffs can match.
        let mut loc = first.loc();
        for diff in &mut self.diffs[oldest + 1..] {
            if let [(other, entry), rest @ ..] = *diff
                && other == key
            {
                loc = entry.loc();
                *diff = rest;
            }
        }
        let entry = match loc {
            Some(loc) => DiffEntry::Active { loc, parent_loc },
            None => DiffEntry::Deleted { parent_loc },
        };
        Some((key, entry))
    }
}

impl<F: Family, H: Hasher, U: update::Update, S: Strategy> MerkleizedBatch<F, H, U, S> {
    /// Apply the nearest `pending` ancestors and this batch. The ancestor list
    /// runs newest first, so reverse its pending prefix before merging by key
    /// or applying each diff in turn.
    ///
    /// ```text
    /// chain            A -> B -> C -> D (this batch)
    /// database holds   A, B
    /// ancestor_diffs   [C, B, A]
    /// pending          1
    /// pending diffs    C, D
    /// ```
    fn apply_to_index<I: UnorderedIndex<Value = Location<F>>, const N: usize>(
        &self,
        index: &mut I,
        bitmap: &mut bitmap::Prunable<N>,
        db_size: u64,
        pending: usize,
    ) {
        let tip = *self.bounds.tip.size;
        bitmap.extend_to(tip);

        // The database already contains the remaining ancestors.
        let diffs = self.ancestor_diffs[..pending]
            .iter()
            .rev()
            .chain(iter::once(&self.diff));
        if pending == 0 || I::LOOKUP_WARMS_UPDATE {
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
                apply_diff(index, bitmap, key.as_ref(), &entry);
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
    pub async fn apply_batch(
        mut self,
        batch: Arc<MerkleizedBatch<F, H, U, S>>,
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
        let index_job = self.log.strategy().spawn(work_hint, move |_| {
            index_batch.apply_to_index(&mut index, &mut bitmap, db_size, pending);
            (index, bitmap)
        });
        let log = self.log;

        // Apply journal (handles its own partial ancestor skipping) while the index job runs.
        let (log, (index, bitmap)) =
            futures::join!(log.apply_batch(&batch.journal_batch), index_job);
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

    #[test]
    fn merged_keeps_the_first_parent_and_last_location() {
        let active = |parent: Option<u64>, loc| DiffEntry::<mmr::Family>::Active {
            loc: Location::new(loc),
            parent_loc: parent.map(Location::new),
        };
        let deleted = |loc| DiffEntry::Deleted {
            parent_loc: Some(Location::new(loc)),
        };

        // Key 2 is deleted and recreated. Key 3 exists only in the pending chain.
        // Key 5 changes twice with a gap. Key 9 appears only in the newest diff.
        let oldest = [
            (2, active(Some(7), 10)),
            (3, active(None, 11)),
            (5, active(Some(8), 12)),
        ];
        let middle = [(1, active(None, 20)), (2, deleted(10)), (3, deleted(11))];
        let newest = [
            (2, active(None, 30)),
            (5, deleted(12)),
            (9, active(None, 32)),
        ];
        let merged = Merged {
            diffs: vec![&oldest, &[], &middle, &newest],
        };

        // A create followed by a delete has neither an old nor a new location.
        let changes: Vec<_> = merged
            .map(|(key, entry)| {
                (
                    *key,
                    entry.parent_loc().map(|l| *l),
                    entry.loc().map(|l| *l),
                )
            })
            .collect();
        assert_eq!(
            changes,
            [
                (1, None, Some(20)),
                (2, Some(7), Some(30)),
                (3, None, None),
                (5, Some(8), None),
                (9, None, Some(32)),
            ]
        );
    }
}
