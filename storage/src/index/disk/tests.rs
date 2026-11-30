//! Tests for the disk index.

use super::{Config, Index};
use crate::{
    index::{
        AlwaysLive, Change, Ordered as _, Unordered as _,
        partitioned::{PartitionRange as _, Partitioned},
    },
    translator::EightCap,
};
use commonware_parallel::{Sequential, Strategy, mocks::explore};
use commonware_runtime::{
    Blob as _, Error, Runner as _, Storage as _, Supervisor as _, WriteOptions,
    buffer::paged::CacheRef,
    deterministic::{self, Context},
};
use commonware_utils::{NZU16, NZUsize, TestRng};
use rand::RngExt as _;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const PARTITION: &str = "index";

/// A page of 100 bytes holds six entries and four bytes of padding.
fn config(delta: usize, segment: usize) -> Config<EightCap> {
    Config {
        translator: EightCap,
        partition: PARTITION.into(),
        page_cache: CacheRef::new(NZU16!(100), NZUsize!(8)),
        delta_entries: NZUsize!(delta),
        segment_entries: NZUsize!(segment),
        write_buffer: NZUsize!(1024),
        hints: 64,
    }
}

/// A key whose translated key is `word`. Keys that share a word differ in `tag`.
fn key(word: u64, tag: u8) -> Vec<u8> {
    let mut key = word.to_be_bytes().to_vec();
    key.push(tag);
    key
}

/// An index driven the way a database drives it, beside the state it should hold.
struct Model {
    index: Option<Index<Context, EightCap, u64>>,
    budget: usize,
    keys: BTreeMap<Vec<u8>, u64>,
    active: HashSet<u64>,
    next: u64,
}

impl Model {
    fn new(context: Context, delta: usize, segment: usize) -> Self {
        Self {
            index: Some(Index::init(context, config(delta, segment))),
            budget: delta,
            keys: BTreeMap::new(),
            active: HashSet::new(),
            next: 1,
        }
    }

    fn index(&self) -> &Index<Context, EightCap, u64> {
        self.index.as_ref().unwrap()
    }

    async fn reserve(&mut self, additions: usize) {
        self.reserve_with(additions, &Sequential).await;
    }

    async fn reserve_with(&mut self, additions: usize, strategy: &impl Strategy) {
        let index = self.index.take().unwrap();
        let active = &self.active;
        let index = index
            .reserve(additions, &|value: &u64| active.contains(value), strategy)
            .await
            .unwrap();
        self.index = Some(index);
    }

    /// Moves every delta entry into a base.
    async fn flush(&mut self) {
        self.reserve(self.budget).await;
        assert_eq!(self.index().delta_len(), 0);
    }

    /// Creates or updates `key`. The index changes before the value's activity does.
    fn put(&mut self, key: &[u8]) {
        let value = self.next;
        self.next += 1;
        let index = self.index.as_mut().unwrap();
        match self.keys.insert(key.to_vec(), value) {
            Some(old) => {
                index.replace(key, &old, value);
                self.active.remove(&old);
            }
            None => index.insert(key, value),
        }
        self.active.insert(value);
    }

    fn delete(&mut self, key: &[u8]) {
        if let Some(old) = self.keys.remove(key) {
            self.index.as_mut().unwrap().remove_value(key, &old);
            self.active.remove(&old);
        }
    }

    /// Creates or updates every key of `writes` that maps to `true` and deletes the others, as
    /// one batch.
    fn write_many(&mut self, writes: &BTreeMap<Vec<u8>, bool>, strategy: &impl Strategy) {
        let mut changes = Vec::new();
        for (key, put) in writes {
            let old = if *put {
                let value = self.next;
                self.next += 1;
                self.active.insert(value);
                let old = self.keys.insert(key.clone(), value);
                changes.push((
                    key,
                    old.map_or(Change::Insert(value), |old| Change::Replace {
                        old,
                        new: value,
                    }),
                ));
                old
            } else {
                let old = self.keys.remove(key);
                changes.extend(old.map(|old| (key, Change::Remove(old))));
                old
            };
            if let Some(old) = old {
                self.active.remove(&old);
            }
        }
        self.index.as_mut().unwrap().update_many(&changes, strategy);
    }

    fn expected(&self) -> BTreeSet<(u64, u64)> {
        self.keys
            .iter()
            .map(|(key, value)| (u64::from_be_bytes(key[..8].try_into().unwrap()), *value))
            .collect()
    }

    /// Checks the index's whole contents and its lookups for `words`.
    async fn check(&self, words: &[u64]) {
        let active = &self.active;
        let live = |value: &u64| active.contains(value);
        let expected = self.expected();
        let entries = self.index().entries(&live).await;
        assert_eq!(entries, expected.iter().copied().collect::<Vec<_>>());

        let keys: Vec<Vec<u8>> = words.iter().map(|word| key(*word, 0)).collect();
        let mut found = vec![Vec::new(); words.len()];
        self.index()
            .lookup_many(&keys, &live, |i, value| found[i].push(*value))
            .await
            .unwrap();
        let mut prev = vec![(Vec::new(), false); words.len()];
        self.index()
            .lookup_prev_many(&keys, &live, |i, value, wrapped| {
                prev[i].0.push(*value);
                prev[i].1 = wrapped;
            })
            .await
            .unwrap();

        let values_of = |word: u64| -> Vec<u64> {
            expected
                .range((word, 0)..=(word, u64::MAX))
                .map(|entry| entry.1)
                .collect()
        };
        for (i, &word) in words.iter().enumerate() {
            found[i].sort_unstable();
            assert_eq!(found[i], values_of(word), "values of word {word}");

            // The predecessor is the largest smaller word, or the last word after wrapping.
            let below = expected.range(..(word, 0)).next_back().map(|entry| entry.0);
            let (want, wrapped) = match below {
                Some(below) => (values_of(below), false),
                None => match expected.last() {
                    Some(last) => (values_of(last.0), true),
                    None => (Vec::new(), false),
                },
            };
            prev[i].0.sort_unstable();
            assert_eq!(prev[i].0, want, "predecessor of word {word}");
            assert_eq!(prev[i].1, wrapped, "wrap flag of word {word}");
        }
    }
}

#[test]
fn random_operations_match_model() {
    for seed in 0..8 {
        deterministic::Runner::seeded(seed).start(|context| async move {
            let mut rng = TestRng::new(seed);
            let mut model = Model::new(context, 16, 20);
            let words: Vec<u64> = (0..44).collect();
            for _ in 0..150 {
                let writes = rng.random_range(1..12);
                model.reserve(writes).await;
                for _ in 0..writes {
                    let key = key(rng.random_range(2..42), rng.random_range(0..5));
                    if rng.random_range(0..4) == 0 {
                        model.delete(&key);
                    } else {
                        model.put(&key);
                    }
                }
                assert!(model.index().delta_len() <= 16);
                model.check(&words).await;
            }
        });
    }
}

#[test]
fn batched_changes_match_model_however_they_are_split() {
    // Every way of splitting a batch must leave the same entries behind.
    let entries = explore(|strategy| {
        deterministic::Runner::seeded(3).start(|context| async move {
            // Up to five keys share a word and a segment holds twelve entries, so segments start
            // inside words and at words that a batch changes.
            let mut rng = TestRng::new(3);
            let mut model = Model::new(context, 64, 12);
            let words: Vec<u64> = (0..60).collect();
            for _ in 0..40 {
                let mut writes = BTreeMap::new();
                for _ in 0..rng.random_range(1..60) {
                    let key = key(rng.random_range(2..58), rng.random_range(0..5));
                    writes.insert(key, rng.random_range(0..4) != 0);
                }
                model.reserve_with(writes.len(), strategy).await;
                model.write_many(&writes, strategy);
                model.check(&words).await;
            }
            assert!(model.index().bases() > 8);
            model.expected()
        })
    });
    assert!(!entries.is_empty());
}

#[test]
fn empty_index_answers_nothing_then_accepts_inserts() {
    deterministic::Runner::default().start(|context| async move {
        let mut model = Model::new(context, 8, 12);
        model.check(&[0, 5, u64::MAX]).await;
        model.reserve(2).await;
        model.put(&key(5, 0));
        model.put(&key(9, 0));
        model.check(&[0, 5, 6, 9, 10, u64::MAX]).await;

        // Deleting everything leaves one segment that owns the whole order.
        model.flush().await;
        model.delete(&key(5, 0));
        model.delete(&key(9, 0));
        model.reserve(1).await;
        assert_eq!(model.index().segments(), 1);
        assert_eq!(model.index().bases(), 0);
        model.check(&[0, 5, 9]).await;
        model.put(&key(7, 0));
        model.check(&[0, 7, 8]).await;
    });
}

#[test]
fn predecessor_skips_dead_pages() {
    deterministic::Runner::default().start(|context| async move {
        // One segment of 24 entries in four pages of six.
        let mut model = Model::new(context, 32, 64);
        for word in 1..=24 {
            model.put(&key(word, 0));
        }
        model.flush().await;
        assert_eq!(model.index().bases(), 1);

        // Kill the second and third pages and most of the fourth.
        for word in 7..=23 {
            model.delete(&key(word, 0));
        }
        model.check(&[24, 25, 7, 13, 1]).await;

        // An addition inside the dead range becomes the predecessor.
        model.put(&key(15, 0));
        model.check(&[24, 16, 15]).await;
    });
}

#[test]
fn collision_run_spans_pages_and_segments() {
    deterministic::Runner::default().start(|context| async move {
        // Forty keys share word 9, in segments of at most ten entries.
        let mut model = Model::new(context, 64, 10);
        model.put(&key(3, 0));
        for tag in 0..40 {
            model.put(&key(9, tag));
        }
        model.put(&key(12, 0));
        model.flush().await;
        assert!(model.index().bases() >= 4);
        model.check(&[3, 9, 10, 12, 13]).await;

        // Removals land on the page that holds each value, wherever it is in the run.
        for tag in [0, 7, 13, 21, 22, 23, 39] {
            model.delete(&key(9, tag));
        }
        model.check(&[3, 9, 10, 12, 13]).await;

        // Updates of colliding keys move their values to the end of the run.
        for tag in [1, 20, 38] {
            model.put(&key(9, tag));
        }
        model.check(&[9, 10]).await;
        model.flush().await;
        model.check(&[3, 9, 10, 12, 13]).await;
    });
}

#[test]
fn churn_reclaims_dead_bases() {
    deterministic::Runner::default().start(|context| async move {
        let mut model = Model::new(context, 16, 12);
        let mut most_bases = 0;
        for round in 0..40u64 {
            // Fill a fresh range, move it to disk, then delete it. Later rounds insert above.
            let base = round * 100;
            for word in base..base + 30 {
                model.reserve(1).await;
                model.put(&key(word, 0));
            }
            model.flush().await;
            for word in base..base + 30 {
                model.delete(&key(word, 0));
            }
            model.reserve(1).await;
            most_bases = most_bases.max(model.index().bases());
            model.check(&[base, base + 15, base + 200]).await;
        }

        // Live entries return to zero every round, so dead bases must not pile up.
        assert_eq!(model.index().bases(), 0);
        assert_eq!(model.index().segments(), 1);
        assert!(most_bases <= 3, "bases accumulated: {most_bases}");
        let left = model.index().context().scan(PARTITION).await;
        assert!(
            left.is_ok_and(|names| names.is_empty()),
            "dead blobs were left behind"
        );
    });
}

#[test]
fn growing_segments_split_evenly() {
    deterministic::Runner::default().start(|context| async move {
        // Keep inserting across the whole order, so every rewrite grows its segment.
        let mut model = Model::new(context, 8, 20);
        let mut rng = TestRng::new(7);
        for round in 0..400u64 {
            model.reserve(2).await;
            model.put(&key(rng.random_range(0..1_000_000), 0));
            model.put(&key(round * 2_500, 1));
        }
        model.flush().await;

        // 800 entries in segments of at most 20 need at least 40. Even splits keep every
        // segment at least half full, so there are at most twice that.
        let bases = model.index().bases();
        assert!((40..=80).contains(&bases), "segments: {bases}");
        model.check(&[0, 500_000, 999_999]).await;
    });
}

#[test]
fn oversized_batch_is_admitted_then_drained() {
    deterministic::Runner::default().start(|context| async move {
        let mut model = Model::new(context, 4, 16);
        model.reserve(50).await;
        for word in 0..50 {
            model.put(&key(word, 0));
        }
        assert_eq!(model.index().delta_len(), 50);
        model.check(&[0, 25, 49, 50]).await;

        // The next reserve rewrites until the ordinary budget holds again.
        model.reserve(1).await;
        assert!(model.index().delta_len() <= 3);
        model.check(&[0, 25, 49, 50]).await;
    });
}

#[test]
fn clear_removes_stale_files_and_creation_requires_an_empty_blob() {
    deterministic::Runner::default().start(|context| async move {
        // A file left under the name the index will use for its first segment.
        let first = super::FIRST_REWRITE_BLOB.to_be_bytes();
        let (blob, _) = context.open(PARTITION, &first).await.unwrap();
        blob.write_at(0, vec![7u8; 300], WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        drop(blob);

        // Without a wipe, writing the first segment fails instead of reusing the file.
        let mut index = Index::<_, _, u64>::init(context.child("stale"), config(2, 8));
        index.insert(&key(1, 0), 1);
        index.insert(&key(2, 0), 2);
        let result = index.reserve(2, &AlwaysLive, &Sequential).await;
        assert!(matches!(result, Err(Error::BlobCorrupt(..))));

        // A wipe removes it, and the index then works.
        let mut index = Index::<_, _, u64>::init(context.child("fresh"), config(2, 8));
        index.clear().await.unwrap();
        index.insert(&key(1, 0), 1);
        index.insert(&key(2, 0), 2);
        let index = index.reserve(2, &AlwaysLive, &Sequential).await.unwrap();
        assert_eq!(index.bases(), 1);
        let mut found = Vec::new();
        index
            .lookup_many(&[key(2, 0)], &AlwaysLive, |_, value| found.push(*value))
            .await
            .unwrap();
        assert_eq!(found, vec![2]);
    });
}

#[test]
fn fence_search_matches_binary_search() {
    let mut rng = TestRng::new(11);
    for round in 0..300 {
        // Words spread evenly, crowded into a few values, and mostly crowded with a few far away.
        let n = rng.random_range(1..200usize);
        let mut fences: Vec<(u64, u64)> = (0..n)
            .map(|_| {
                let word = match round % 3 {
                    0 => rng.random::<u64>(),
                    1 => rng.random_range(0..8u64),
                    _ if rng.random_bool(0.9) => rng.random_range(0..1000u64),
                    _ => rng.random::<u64>(),
                };
                (word, rng.random_range(0..4u64))
            })
            .collect();
        fences.sort_unstable();
        let span = (fences[0].0, fences[n - 1].0);
        for _ in 0..200 {
            let near = fences[rng.random_range(0..n)];
            let bound = match rng.random_range(0..6u8) {
                0 => near,
                1 => (near.0, near.1.wrapping_sub(1)),
                2 => (near.0, near.1 + 1),
                3 => (near.0.wrapping_sub(1), u64::MAX),
                4 => (near.0.wrapping_add(1), 0),
                _ => (rng.random::<u64>(), rng.random::<u64>()),
            };
            assert_eq!(
                super::fences_at_most(&fences, span, bound),
                fences.partition_point(|fence| *fence <= bound),
                "fences {fences:?} bound {bound:?}"
            );
        }
    }
    assert_eq!(super::fences_at_most(&[], (0, 0), (5, 5)), 0);
}

#[test]
fn build_ranges_install_in_any_order() {
    deterministic::Runner::default().start(|context| async move {
        // Three ranges of partitions, each with keys of its own, sealed and then installed with
        // the lowest last.
        let mut index = Index::<_, EightCap, u64>::init(context, config(8, 9));
        index.prepare().await.unwrap();
        let prefix = |partition: u64, low: u64| (partition << 48) | low;
        let mut expected = Vec::new();
        let mut ranges = Vec::new();
        for (offset, partition) in [(0usize, 3u64), (100, 150), (40_000, 41_234)] {
            let mut range = index.new_range(offset, 1);
            let keys: Vec<(Vec<u8>, u64)> = (0..40u64)
                .map(|i| (key(prefix(partition, i * 7), 0), partition * 1000 + i))
                .collect();
            for (key, value) in &keys {
                assert_eq!(
                    <Index<Context, EightCap, u64> as Partitioned>::partition_of(key),
                    partition as usize
                );
                expected.push((prefix(partition, (value % 1000) * 7), *value));
            }
            range.load(keys.iter().map(|(key, value)| (key.as_slice(), *value)));
            range.seal().await.unwrap();
            ranges.push(range);
        }
        for range in ranges.into_iter().rev() {
            index.install_range(range);
        }
        expected.sort_unstable();
        assert_eq!(index.entries(&AlwaysLive).await, expected);

        // A known value in the lowest range is found and removed through the right segment.
        let first = key(prefix(3, 0), 0);
        let mut found = Vec::new();
        index
            .lookup_many(&[first.clone()], &AlwaysLive, |_, value| found.push(*value))
            .await
            .unwrap();
        assert_eq!(found, vec![3000]);
        index.remove_value(&first, &3000);
        let live = |value: &u64| *value != 3000;
        assert_eq!(index.entries(&live).await, expected[1..].to_vec());
    });
}

#[test]
fn delta_matches_ordered_set() {
    let mut rng = TestRng::new(23);
    for round in 0..40 {
        // A few words with many values each, and many words with few.
        let words = if round % 2 == 0 { 6u64 } else { 400 };
        let mut delta = super::Delta::default();
        let mut model = BTreeSet::new();
        for step in 0..3000 {
            let entry = (rng.random_range(0..words), rng.random_range(0..40u64));
            match rng.random_range(0..10u8) {
                0..5 => assert_eq!(delta.insert(entry), model.insert(entry)),
                5..8 => assert_eq!(delta.remove(&entry), model.remove(&entry)),
                _ => {
                    // Replace a value with one the word does not have.
                    let new = (entry.0, rng.random_range(40..80u64));
                    if !model.contains(&new) {
                        assert_eq!(delta.replace(entry.0, entry.1, new.1), model.remove(&entry));
                        model.insert(new);
                    }
                }
            }
            assert_eq!(delta.len(), model.len());
            assert_eq!(delta.is_empty(), model.is_empty());

            let word = rng.random_range(0..words + 1);
            let mut values = Vec::new();
            delta.values(word, &mut values);
            let expected: Vec<u64> = model
                .range((word, 0)..=(word, u64::MAX))
                .map(|entry| entry.1)
                .collect();
            assert_eq!(values, expected);

            let bound = (rng.random_range(0..words + 1), rng.random_range(0..41u64));
            assert_eq!(
                delta.below(bound),
                model.range(..bound).next_back().copied()
            );

            // Now and then, a range between two bounds and the open-ended ones.
            if step % 16 != 0 {
                continue;
            }
            let other = (rng.random_range(0..words + 1), rng.random_range(0..81u64));
            let (from, to) = (bound.min(other), bound.max(other));
            assert!(
                delta
                    .range(Some(from), Some(to))
                    .eq(model.range(from..to).copied())
            );
            assert!(
                delta
                    .range(Some(from), None)
                    .eq(model.range(from..).copied())
            );
            assert!(delta.range(None, Some(to)).eq(model.range(..to).copied()));
        }
        assert!(delta.range(None, None).eq(model.iter().copied()));
    }
}

#[test]
fn remembered_answers_need_no_page_until_a_rewrite() {
    deterministic::Runner::default().start(|context| async move {
        // One segment of twenty pages behind a page cache of eight, with enough room for answers
        // that no two words of the test share a slot.
        let mut cfg = config(4, 1000);
        cfg.hints = 256;
        let mut index = Index::<_, EightCap, u64>::init(context, cfg);
        let mut active: HashSet<u64> = (0..120u64).map(|word| word + 1000).collect();
        for word in 0..120u64 {
            index.insert(&key(word, 0), word + 1000);
        }
        let mut index = index
            .reserve(0, &|value: &u64| active.contains(value), &Sequential)
            .await
            .unwrap();
        assert_eq!(index.delta_len(), 0);

        // Looking a word up reads its page and remembers the answer.
        let lookup = |index: &Index<Context, EightCap, u64>, active: &HashSet<u64>, word: u64| {
            let (mut found, mut missed) = (Vec::new(), Vec::new());
            index.lookup_ready(
                &[key(word, 0)],
                &|value: &u64| active.contains(value),
                |_, value| found.push(*value),
                &mut missed,
            );
            (found, missed)
        };
        let mut found = Vec::new();
        index
            .lookup_many(
                &[key(62, 0)],
                &|value: &u64| active.contains(value),
                |_, value| found.push(*value),
            )
            .await
            .unwrap();
        assert_eq!(found, vec![1062]);

        // Reading other pages pushes that page out of the page cache.
        for word in (0..36).chain(84..120) {
            index
                .lookup_many(
                    &[key(word, 0)],
                    &|value: &u64| active.contains(value),
                    |_, _| {},
                )
                .await
                .unwrap();
        }
        assert_eq!(
            lookup(&index, &active, 63),
            (vec![], vec![0]),
            "page still cached"
        );
        assert_eq!(lookup(&index, &active, 62), (vec![1062], vec![]));

        // A remembered answer follows the value's replacement and removal.
        index.replace(&key(62, 0), &1062, 2062);
        active.remove(&1062);
        active.insert(2062);
        assert_eq!(lookup(&index, &active, 62), (vec![2062], vec![]));
        index.remove_value(&key(62, 0), &2062);
        active.remove(&2062);
        assert_eq!(lookup(&index, &active, 62), (vec![], vec![]));
        index.insert(&key(62, 0), 3062);
        active.insert(3062);

        // A rewrite moves the value into a new base, which the old answer says nothing about.
        for word in 200..206u64 {
            index.insert(&key(word, 0), word + 1000);
            active.insert(word + 1000);
        }
        let index = index
            .reserve(0, &|value: &u64| active.contains(value), &Sequential)
            .await
            .unwrap();
        assert_eq!(index.delta_len(), 0);
        let mut found = Vec::new();
        index
            .lookup_many(
                &[key(62, 0)],
                &|value: &u64| active.contains(value),
                |_, value| found.push(*value),
            )
            .await
            .unwrap();
        assert_eq!(found, vec![3062]);
    });
}
