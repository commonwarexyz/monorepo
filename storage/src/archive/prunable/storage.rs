use super::{Config, Translator};
use crate::{
    Context, SyncCompletion,
    archive::{Error, Identifier},
    journal::segmented::{
        PrunedPrefix,
        oversized::{
            Config as OversizedConfig, Oversized, Record as OversizedRecord, wait_for_batch,
        },
    },
    rmap::RMap,
};
use commonware_codec::{Buf, CodecShared, FixedSize, Read, ReadExt, Write};
use commonware_runtime::{
    BufMut, Error as RError, Handle, poll_once,
    telemetry::metrics::{Counter, Gauge, GaugeExt, MetricsExt as _},
};
use commonware_utils::{Array, futures::try_join_all, handles::Table};
use std::collections::{BTreeMap, BTreeSet};
use tracing::debug;

/// Poll all outstanding writes together so a pending batch cannot hide a later failure.
async fn wait_for_batches(batches: impl IntoIterator<Item = SyncCompletion>) -> Result<(), RError> {
    try_join_all(batches).await.map(drop)
}

/// Index entry for the archive.
#[derive(Debug, Clone, PartialEq)]
struct Record<K: Array> {
    /// The index for this entry.
    index: u64,
    /// The key for this entry.
    key: K,
    /// Byte offset in value journal (same section).
    value_offset: u64,
    /// Size of value data in the value journal.
    value_size: u32,
}

impl<K: Array> Record<K> {
    /// Create a new [Record].
    const fn new(index: u64, key: K, value_offset: u64, value_size: u32) -> Self {
        Self {
            index,
            key,
            value_offset,
            value_size,
        }
    }
}

impl<K: Array> Write for Record<K> {
    fn write(&self, buf: &mut impl BufMut) {
        self.index.write(buf);
        self.key.write(buf);
        self.value_offset.write(buf);
        self.value_size.write(buf);
    }
}

impl<K: Array> Read for Record<K> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let index = u64::read(buf)?;
        let key = K::read(buf)?;
        let value_offset = u64::read(buf)?;
        let value_size = u32::read(buf)?;
        Ok(Self {
            index,
            key,
            value_offset,
            value_size,
        })
    }
}

impl<K: Array> FixedSize for Record<K> {
    // index + key + value_offset + value_size
    const SIZE: usize = u64::SIZE + K::SIZE + u64::SIZE + u32::SIZE;
}

impl<K: Array> OversizedRecord for Record<K> {
    fn value_location(&self) -> (u64, u32) {
        (self.value_offset, self.value_size)
    }

    fn with_location(mut self, offset: u64, size: u32) -> Self {
        self.value_offset = offset;
        self.value_size = size;
        self
    }
}

#[cfg(feature = "arbitrary")]
impl<K: Array> arbitrary::Arbitrary<'_> for Record<K>
where
    K: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            index: u64::arbitrary(u)?,
            key: K::arbitrary(u)?,
            value_offset: u64::arbitrary(u)?,
            value_size: u32::arbitrary(u)?,
        })
    }
}

/// First journal position of each live index, by offset from the section's start.
///
/// The vector spans every offset up to the highest one stored, so a section costs `8` bytes
/// per index from its start to its highest stored index whether or not the indices between are
/// stored. Records arrive in order in the common case, which keeps that proportional to the
/// records themselves.
pub(super) struct Positions {
    positions: Vec<u64>,
    present: u64,
}

/// Marks an absent offset in [Positions].
const NONE: u64 = u64::MAX;

impl Positions {
    pub(super) const fn new() -> Self {
        Self {
            positions: Vec::new(),
            present: 0,
        }
    }

    /// Returns the first position of `offset`, if present.
    pub(super) fn get(&self, offset: u64) -> Option<u64> {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| self.positions.get(offset))
            .copied()
            .filter(|position| *position != NONE)
    }

    /// Returns the number of offsets present.
    pub(super) const fn len(&self) -> u64 {
        self.present
    }

    fn remove(&mut self, offset: u64) -> u64 {
        let position = std::mem::replace(&mut self.positions[offset as usize], NONE);
        assert_ne!(position, NONE, "every live index has a position");
        self.present -= 1;
        position
    }

    /// Records `position` as the first for `offset`, returning false if `offset` already has one.
    pub(super) fn insert(&mut self, offset: u64, position: u64) -> bool {
        let offset =
            usize::try_from(offset).expect("section offset must not exceed the address space");
        if offset >= self.positions.len() {
            self.positions.resize(offset + 1, NONE);
        }
        let slot = &mut self.positions[offset];
        if *slot != NONE {
            return false;
        }
        *slot = position;
        self.present += 1;
        true
    }
}

/// In-memory state of one retained section.
struct Section<K> {
    /// First index of the section.
    start: u64,
    /// Translated key of each record, by journal position.
    keys: Vec<K>,
    /// First journal position of each live index, by offset from `start`.
    positions: Positions,
}

/// Retained sections, addressed by start index or by the slot held in a key handle.
struct Sections<K> {
    /// Slot of each retained section by its start index.
    by_start: BTreeMap<u64, usize>,
    /// Section state by slot. A pruned section's slot is `None` until a new section reuses it.
    slots: Vec<Option<Section<K>>>,
    /// Slots freed by pruning, reused before `slots` grows.
    free: Vec<usize>,
}

impl<K> Sections<K> {
    const fn new() -> Self {
        Self {
            by_start: BTreeMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
        }
    }

    /// Returns the section starting at `start`, if retained.
    fn get(&self, start: u64) -> Option<&Section<K>> {
        self.slots[*self.by_start.get(&start)?].as_ref()
    }

    /// Returns the section held in `slot`, which a key handle guarantees is retained.
    fn slot(&self, slot: usize) -> &Section<K> {
        self.slots[slot]
            .as_ref()
            .expect("key handle must reference a retained section")
    }

    /// Visits every retained section with its slot.
    fn iter(&self) -> impl Iterator<Item = (usize, &Section<K>)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, section)| Some((slot, section.as_ref()?)))
    }

    /// Adds the record at `position` of the section starting at `start`, creating the section
    /// if needed. Returns the section's slot and whether this is the first record at `offset`.
    fn add(&mut self, start: u64, offset: u64, position: u64, translated: K) -> (usize, bool) {
        let slot = match self.by_start.get(&start) {
            Some(&slot) => slot,
            None => {
                let slot = self.free.pop().unwrap_or_else(|| {
                    self.slots.push(None);
                    self.slots.len() - 1
                });
                assert!(
                    slot < 1 << (64 - POSITION_BITS),
                    "too many retained sections"
                );
                self.slots[slot] = Some(Section {
                    start,
                    keys: Vec::new(),
                    positions: Positions::new(),
                });
                self.by_start.insert(start, slot);
                slot
            }
        };
        let section = self.slots[slot].as_mut().expect("slot must be filled");
        assert_eq!(
            section.keys.len() as u64,
            position,
            "records must arrive in journal order"
        );
        section.keys.push(translated);
        (slot, section.positions.insert(offset, position))
    }

    /// Removes every section starting below `min`, freeing its slot.
    fn split_off(&mut self, min: u64) -> Vec<(usize, Section<K>)> {
        let retained = self.by_start.split_off(&min);
        std::mem::replace(&mut self.by_start, retained)
            .into_values()
            .map(|slot| {
                let section = self.slots[slot]
                    .take()
                    .expect("retained section must have state");
                self.free.push(slot);
                (slot, section)
            })
            .collect()
    }
}

/// Bits of a key handle holding the journal position. The rest hold the section slot.
const POSITION_BITS: u32 = 40;

/// Packs a record's section slot and journal position into a key handle.
///
/// A handle holds up to 2^40 positions per section and up to 2^24 retained sections, and
/// [Sections] enforces the latter when it allocates a slot.
fn handle(slot: usize, position: u64) -> u64 {
    assert!(
        position >> POSITION_BITS == 0,
        "section must hold fewer than 2^40 records"
    );
    ((slot as u64) << POSITION_BITS) | position
}

/// Splits a key handle into its section slot and journal position.
const fn unpack(handle: u64) -> (usize, u64) {
    (
        (handle >> POSITION_BITS) as usize,
        handle & ((1 << POSITION_BITS) - 1),
    )
}

/// Returns the function the key table uses to rehash a handle when it grows.
fn rehash<'a, T: Translator>(
    translator: &'a T,
    sections: &'a Sections<T::Key>,
) -> impl FnMut(u64) -> u64 + 'a {
    move |handle| {
        let (slot, position) = unpack(handle);
        let translated = sections.slot(slot).keys[position as usize];
        translator.hash_one(translated)
    }
}

/// The archive's state, boxed so the public [Archive] handle stays pointer-sized.
struct Inner<T: Translator, E: Context, K: Array, V: CodecShared> {
    items_per_section: u64,

    /// Combined index + value storage with crash recovery.
    oversized: Oversized<E, Record<K>, V>,

    /// Sections written since the last sync request.
    pending: BTreeSet<u64>,

    /// Data batches that a later sync must still cover.
    outstanding: Vec<SyncCompletion>,

    /// First allowed index, including when its section still contains older records.
    oldest_allowed: u64,
    /// Retired journal positions in the section containing `oldest_allowed`.
    pruned: PrunedPrefix,

    /// Translates keys and hashes their translated form for `keys`.
    translator: T,

    /// Handles of every live record (see [handle]) by the hash of its translated key.
    keys: Table<u64>,

    /// Each section keeps translated keys in journal order so surviving handles stay valid.
    sections: Sections<T::Key>,

    /// Additional positions for indices that have more than one entry.
    /// Only populated when used via [crate::archive::MultiArchive::put_multi].
    extra_indices: BTreeMap<u64, Vec<u64>>,

    /// Interval tracking for gap detection.
    intervals: RMap,

    /// Number of indices with at least one live record.
    items: u64,

    // Metrics
    items_tracked: Gauge,
    keys_tracked: Gauge,
    indices_pruned: Counter,
    unnecessary_reads: Counter,
    gets: Counter,
    has: Counter,
    syncs: Counter,
}

impl<T: Translator, E: Context, K: Array, V: CodecShared> Inner<T, E, K, V> {
    /// Calculate the section for a given index.
    const fn section(&self, index: u64) -> u64 {
        (index / self.items_per_section) * self.items_per_section
    }

    /// Returns the section holding `index`, if any of its records are retained.
    fn section_of(&self, index: u64) -> Option<&Section<T::Key>> {
        self.sections.get(self.section(index))
    }

    /// Returns the first journal position of `index`, if present.
    fn first_position(&self, index: u64) -> Option<u64> {
        let section = self.section_of(index)?;
        section.positions.get(index - section.start)
    }

    /// Iterate over all positions for a given index (first + extras).
    fn iter_positions(&self, index: u64) -> impl Iterator<Item = u64> + '_ {
        self.first_position(index).into_iter().chain(
            self.extra_indices
                .get(&index)
                .into_iter()
                .flat_map(|v| v.iter().copied()),
        )
    }

    /// See [Archive::init].
    async fn init(context: E, cfg: Config<T, V::Cfg>) -> Result<Self, Error> {
        let items_per_section = cfg.items_per_section.get();
        let oversized_cfg = OversizedConfig {
            index_partition: cfg.key_partition,
            value_partition: cfg.value_partition,
            index_page_cache: cfg.key_page_cache,
            index_write_buffer: cfg.key_write_buffer,
            value_write_buffer: cfg.value_write_buffer,
            replay_buffer: cfg.replay_buffer,
            compression: cfg.compression,
            codec_config: cfg.codec_config,
        };
        let mut replay = Oversized::<E, Record<K>, V>::init_with_markers(
            context.child("oversized"),
            oversized_cfg,
            cfg.metadata_partition,
            commonware_runtime::ReadOptions::default(),
        )
        .await?;

        // Rebuild the sections from the replay. It yields exactly the entries recovery retained,
        // in journal order, so one scan serves both recovery and indexing. A record outside the
        // section its index selects would be unreachable by index, so it is corruption.
        let translator = cfg.translator;
        let mut sections = Sections::new();
        let mut extra_indices: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut intervals = RMap::new();
        let mut items = 0u64;
        let mut records = 0usize;
        debug!("initializing archive from index journal");
        while let Some(result) = replay.next().await {
            let (start, position, entry) = result?;
            if entry.index / items_per_section * items_per_section != start {
                return Err(Error::RecordCorrupted);
            }
            let offset = entry.index - start;
            let translated = translator.transform(entry.key.as_ref());
            let (_, first) = sections.add(start, offset, position, translated);
            if first {
                items += 1;
            } else {
                extra_indices.entry(entry.index).or_default().push(position);
            }
            intervals.insert(entry.index);
            records += 1;
        }
        let oversized = replay.finish().await?;

        // Index every record by key in a table sized once for all of them.
        let mut keys = Table::with_capacity(records);
        for (slot, section) in sections.iter() {
            for (position, translated) in section.keys.iter().enumerate() {
                keys.insert(
                    translator.hash_one(translated),
                    handle(slot, position as u64),
                    rehash(&translator, &sections),
                );
            }
        }
        debug!("archive initialized");

        // Initialize metrics
        let items_tracked = context.gauge("items_tracked", "Number of items tracked");
        let keys_tracked = context.gauge("keys_tracked", "Number of records indexed by key");
        let indices_pruned = context.counter("indices_pruned", "Number of indices pruned");
        let unnecessary_reads = context.counter(
            "unnecessary_reads",
            "Number of unnecessary reads performed during key lookups",
        );
        let gets = context.counter("gets", "Number of gets performed");
        let has = context.counter("has", "Number of has performed");
        let syncs = context.counter("syncs", "Number of syncs called");
        let _ = items_tracked.try_set(items);
        let _ = keys_tracked.try_set(keys.len());

        // Return populated archive
        Ok(Self {
            items_per_section,
            oversized,
            pending: BTreeSet::new(),
            outstanding: Vec::new(),
            oldest_allowed: 0,
            pruned: PrunedPrefix::default(),
            translator,
            keys,
            sections,
            extra_indices,
            intervals,
            items,
            items_tracked,
            keys_tracked,
            indices_pruned,
            unnecessary_reads,
            gets,
            has,
            syncs,
        })
    }

    async fn get_index(&self, index: u64) -> Result<Option<V>, Error> {
        // Update metrics
        self.gets.inc();

        // Get first position at this index
        let Some(position) = self.first_position(index) else {
            return Ok(None);
        };

        // Fetch index entry to get value location
        let section = self.section(index);
        let entry = self.oversized.get(section, position).await?;
        let (value_offset, value_size) = entry.value_location();

        // Fetch value directly from blob storage (bypasses page cache)
        let value = self
            .oversized
            .get_value(section, value_offset, value_size)
            .await?;
        Ok(Some(value))
    }

    /// Returns the section and index journal entry of a record storing `key`, if any.
    ///
    /// Candidates share the hash of their translated key. Each is confirmed against the
    /// translated key in memory, then against the key in the index journal, never reading
    /// values.
    async fn find(&self, key: &K) -> Result<Option<(u64, Record<K>)>, Error> {
        let translated = self.translator.transform(key.as_ref());
        for candidate in self.keys.get(self.translator.hash_one(translated)) {
            let (slot, position) = unpack(candidate);
            let section = self.sections.slot(slot);
            if section.keys[position as usize] != translated {
                continue;
            }
            let entry = self.oversized.get(section.start, position).await?;
            if entry.key.as_ref() == key.as_ref() {
                return Ok(Some((section.start, entry)));
            }
            self.unnecessary_reads.inc();
        }
        Ok(None)
    }

    async fn get_key(&self, key: &K) -> Result<Option<V>, Error> {
        // Update metrics
        self.gets.inc();

        let Some((section, entry)) = self.find(key).await? else {
            return Ok(None);
        };

        // Fetch value directly from blob storage (bypasses page cache)
        let (value_offset, value_size) = entry.value_location();
        let value = self
            .oversized
            .get_value(section, value_offset, value_size)
            .await?;
        Ok(Some(value))
    }

    /// Check whether any retained index stores `key`.
    async fn has_key(&self, key: &K) -> Result<bool, Error> {
        Ok(self.find(key).await?.is_some())
    }

    fn has_index(&self, index: u64) -> bool {
        self.first_position(index).is_some()
    }

    async fn put_internal(
        mut self: Box<Self>,
        index: u64,
        key: K,
        data: &V,
        skip_if_index_exists: bool,
    ) -> Result<Box<Self>, Error> {
        // A put below the prune floor is satisfied without storing
        let oldest_allowed = self.oldest_allowed;
        if index < oldest_allowed {
            debug!(index, oldest_allowed, "ignoring put below prune floor");
            return Ok(self);
        }

        // Check for existing index when enforcing single-item semantics.
        if skip_if_index_exists && self.has_index(index) {
            return Ok(self);
        }

        // Write value and index entry atomically (glob first, then index)
        let start = self.section(index);
        let translated = self.translator.transform(key.as_ref());
        let entry = Record::new(index, key, 0, 0);
        let position;
        (self.oversized, position, _, _) = self.oversized.append(start, entry, data).await?;

        // Record the position by index and the translated key by position, then index the key.
        let (slot, first) = self
            .sections
            .add(start, index - start, position, translated);
        if first {
            self.items += 1;
        } else {
            self.extra_indices.entry(index).or_default().push(position);
        }
        let hash = self.translator.hash_one(translated);
        self.keys.insert(
            hash,
            handle(slot, position),
            rehash(&self.translator, &self.sections),
        );

        // Store interval
        self.intervals.insert(index);

        // Include this section in the next sync request.
        self.pending.insert(start);

        // Update metrics
        let _ = self.items_tracked.try_set(self.items);
        let _ = self.keys_tracked.try_set(self.keys.len());
        Ok(self)
    }

    /// See [Archive::prune].
    async fn prune(mut self: Box<Self>, min: u64) -> Result<Box<Self>, Error> {
        // Compare indices before rounding so the boundary can advance within a section.
        if min <= self.oldest_allowed {
            return Ok(self);
        }

        // Only crossing a section boundary releases index records, values and recovery markers.
        let start = self.section(min);
        let previous = self.section(self.oldest_allowed);
        debug!(min, "pruning archive");
        let mut removed = 0;
        if start > previous {
            (self.oversized, _) = self.oversized.prune(start).await?;

            // Keep pending writes and duplicates for the remaining sections.
            self.pending = self.pending.split_off(&start);
            self.extra_indices = self.extra_indices.split_off(&start);

            // Remove handles by translated key without reading the index journal. A partial
            // prune may already have removed a prefix and scattered records after it.
            for (slot, section) in self.sections.split_off(start) {
                let partial = section.start == previous;
                let skip = if partial {
                    self.pruned.end() as usize
                } else {
                    0
                };
                for (position, &translated) in section.keys.iter().enumerate().skip(skip) {
                    let position = position as u64;
                    if partial && self.pruned.retired(position) {
                        continue;
                    }
                    let hash = self.translator.hash_one(translated);
                    assert!(
                        self.keys.remove(hash, handle(slot, position)),
                        "missing live key handle"
                    );
                }
                removed += section.positions.len();
            }
            self.pruned = PrunedPrefix::default();
        }

        // Visit only newly hidden indices. Each index can own several journal positions.
        if min > start
            && let Some(&slot) = self.sections.by_start.get(&start)
        {
            let section = self.sections.slots[slot]
                .as_mut()
                .expect("section must be present");
            for (&first, &last) in self
                .intervals
                .iter_from(start)
                .take_while(|&(&first, _)| first < min)
            {
                for index in first.max(start)..=last.min(min - 1) {
                    let position = section.positions.remove(index - start);
                    let extra = self.extra_indices.remove(&index).unwrap_or_default();
                    for position in std::iter::once(position).chain(extra) {
                        let hash = self.translator.hash_one(section.keys[position as usize]);
                        assert!(
                            self.keys.remove(hash, handle(slot, position)),
                            "missing live key handle"
                        );
                        self.pruned.retire(position..position + 1);
                    }
                    removed += 1;
                }
            }

            // A live record between two retired positions still needs its page.
            self.oversized.prune_prefix(start, self.pruned.end())?;
        }

        // Publish the same boundary to range queries and subsequent puts.
        self.intervals.remove(0, min - 1);
        self.oldest_allowed = min;

        // Count each hidden index once, even when it had several key handles.
        self.items -= removed;
        self.indices_pruned.inc_by(removed);
        let _ = self.items_tracked.try_set(self.items);
        let _ = self.keys_tracked.try_set(self.keys.len());
        Ok(self)
    }

    /// See [crate::archive::Archive::get].
    async fn get(&self, identifier: Identifier<'_, K>) -> Result<Option<V>, Error> {
        match identifier {
            Identifier::Index(index) => self.get_index(index).await,
            Identifier::Key(key) => self.get_key(key).await,
        }
    }

    /// See [crate::archive::Archive::has].
    async fn has(&self, identifier: Identifier<'_, K>) -> Result<bool, Error> {
        self.has.inc();
        match identifier {
            Identifier::Index(index) => Ok(self.has_index(index)),
            Identifier::Key(key) => self.has_key(key).await,
        }
    }

    /// Submit dirty sections and retain the batch for later callers. Return a
    /// previous interruption separately from a failure to submit new work.
    async fn submit(mut self: Box<Self>) -> Result<(Box<Self>, Result<(), RError>), Error> {
        // Return the error of a batch that failed, and forget the batches that finished.
        let mut stopped = None;
        for i in (0..self.outstanding.len()).rev() {
            match poll_once(self.outstanding[i].clone()) {
                None => {}
                Some(Ok(())) => drop(self.outstanding.swap_remove(i)),
                Some(Err(err @ (RError::Closed | RError::Aborted))) => stopped = Some(err),
                Some(Err(err)) => {
                    self.oversized.check_marker_on_data_error()?;
                    return Err(crate::journal::Error::Runtime(err).into());
                }
            }
        }

        // Shutdown precludes another flush. Keep later writes pending and report the stopped
        // batch unless the independent recovery marker already failed.
        if let Some(err) = stopped {
            self.oversized.check_marker_on_data_error()?;
            return Ok((self, Err(err)));
        }

        // An ended marker leaves later writes buffered until shutdown.
        let submitted;
        (self.oversized, submitted) = self.oversized.start_sync_tracked(&self.pending).await?;
        if let Some(batch) = submitted {
            self.syncs.inc_by(self.pending.len() as u64);
            self.pending.clear();
            self.outstanding.push(batch);
        }

        Ok((self, Ok(())))
    }

    /// See [crate::archive::Archive::next_gap].
    fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>) {
        self.intervals.next_gap(index)
    }

    /// See [crate::archive::Archive::missing_items].
    fn missing_items(&self, index: u64, max: usize) -> Vec<u64> {
        self.intervals.missing_items(index, max)
    }

    /// See [crate::archive::Archive::ranges].
    fn ranges(&self) -> impl Iterator<Item = (u64, u64)> {
        self.intervals.iter().map(|(&s, &e)| (s, e))
    }

    /// See [crate::archive::Archive::ranges_from].
    fn ranges_from(&self, from: u64) -> impl Iterator<Item = (u64, u64)> {
        self.intervals.iter_from(from).map(|(&s, &e)| (s, e))
    }

    /// See [crate::archive::Archive::first_index].
    fn first_index(&self) -> Option<u64> {
        self.intervals.first_index()
    }

    /// See [crate::archive::Archive::last_index].
    fn last_index(&self) -> Option<u64> {
        self.intervals.last_index()
    }

    /// See [crate::archive::Archive::destroy].
    async fn destroy(self) -> Result<(), Error> {
        Ok(self.oversized.destroy().await?)
    }

    /// See [crate::archive::MultiArchive::get_all].
    async fn get_all(&self, index: u64) -> Result<Option<Vec<V>>, Error> {
        // Update metrics
        self.gets.inc();

        // Check if the index exists.
        if !self.has_index(index) {
            return Ok(None);
        }

        // Get all positions at this index
        let section = self.section(index);
        let extra_count = self.extra_indices.get(&index).map_or(0, Vec::len);

        let mut values = Vec::with_capacity(1 + extra_count);
        for position in self.iter_positions(index) {
            // Fetch index entry from index journal to verify key
            let entry = self.oversized.get(section, position).await?;

            // Fetch value directly from blob storage (bypasses page cache)
            let (value_offset, value_size) = entry.value_location();
            let value = self
                .oversized
                .get_value(section, value_offset, value_size)
                .await?;
            values.push(value);
        }
        Ok(Some(values))
    }

    /// See [crate::archive::MultiArchive::has_at].
    async fn has_at(&self, index: u64, key: &K) -> Result<bool, Error> {
        self.has.inc();

        // The records at `index` are filtered by translated key in memory and the rest confirmed
        // against the stored key (reads index journal entries, never values).
        let Some(section) = self.section_of(index) else {
            return Ok(false);
        };
        let translated = self.translator.transform(key.as_ref());
        for position in self.iter_positions(index) {
            if section.keys[position as usize] != translated {
                continue;
            }
            let entry = self.oversized.get(section.start, position).await?;
            if entry.key.as_ref() == key.as_ref() {
                return Ok(true);
            }
            self.unnecessary_reads.inc();
        }
        Ok(false)
    }
}

/// Implementation of `Archive` storage.
///
/// Mutating functions consume the archive and return it only on success: an error (or a
/// dropped future) destroys the handle. Puts below the prune floor are satisfied without
/// storing (see [Pruning](super#pruning)).
///
/// [sync](crate::archive::Archive::sync) and [start_sync](crate::archive::Archive::start_sync)
/// surface an earlier sync failure before submitting more work. If the runtime closed or
/// aborted a sync, later `start_sync` calls leave pending writes buffered and return handles
/// that report shutdown.
pub struct Archive<T: Translator, E: Context, K: Array, V: CodecShared>(Box<Inner<T, E, K, V>>);

impl<T: Translator, E: Context, K: Array, V: CodecShared> std::fmt::Debug for Archive<T, E, K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("first_index", &self.0.first_index())
            .field("last_index", &self.0.last_index())
            .finish_non_exhaustive()
    }
}

impl<T: Translator, E: Context, K: Array, V: CodecShared> Archive<T, E, K, V> {
    /// Initialize a new `Archive` instance.
    ///
    /// Replays the index journal to rebuild the in-memory index, CRC-validating every value
    /// above its section's durable marker.
    pub async fn init(context: E, cfg: Config<T, V::Cfg>) -> Result<Self, Error> {
        Ok(Self(Box::new(Inner::init(context, cfg).await?)))
    }

    /// Hide all indices below `min` from lookups and ignore future puts below that boundary.
    /// The boundary never decreases. Only whole sections are deleted, so reopening can expose
    /// earlier indices in the first retained section.
    pub async fn prune(mut self, min: u64) -> Result<Self, Error> {
        self.0 = self.0.prune(min).await?;
        Ok(self)
    }
}

impl<T: Translator, E: Context, K: Array, V: CodecShared> crate::archive::Archive
    for Archive<T, E, K, V>
{
    type Key = K;
    type Value = V;

    async fn put(mut self, index: u64, key: K, data: &V) -> Result<Self, Error> {
        self.0 = self.0.put_internal(index, key, data, true).await?;
        Ok(self)
    }

    async fn get(&self, identifier: Identifier<'_, K>) -> Result<Option<V>, Error> {
        self.0.get(identifier).await
    }

    async fn has(&self, identifier: Identifier<'_, K>) -> Result<bool, Error> {
        self.0.has(identifier).await
    }

    async fn sync(self) -> Result<Self, Error> {
        let (mut archive, submitted) = self.0.submit().await?;
        submitted.map_err(crate::journal::Error::Runtime)?;

        // Take the outstanding observers directly. No other operation can
        // access this archive until the blocking sync returns.
        archive.oversized = if archive.outstanding.len() <= 1 {
            archive
                .oversized
                .finish_sync(wait_for_batch(archive.outstanding.pop()))
                .await?
        } else {
            archive
                .oversized
                .finish_sync(wait_for_batches(archive.outstanding.drain(..)))
                .await?
        };
        Ok(Self(archive))
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error> {
        let (archive, submitted) = self.0.submit().await?;
        if let Err(err) = submitted {
            return Ok((Self(archive), Handle::ready(Err(err))));
        }

        // A detached caller needs its own observers. The archive retains its
        // copies even if the caller drops the handle before polling it.
        let handle = match archive.outstanding.as_slice() {
            [] | [_] => archive
                .oversized
                .sync_handle(wait_for_batch(archive.outstanding.first().cloned())),
            batches => archive
                .oversized
                .sync_handle(wait_for_batches(batches.to_vec())),
        };
        Ok((Self(archive), handle))
    }

    fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>) {
        self.0.next_gap(index)
    }

    fn missing_items(&self, index: u64, max: usize) -> Vec<u64> {
        self.0.missing_items(index, max)
    }

    fn ranges(&self) -> impl Iterator<Item = (u64, u64)> {
        self.0.ranges()
    }

    fn ranges_from(&self, from: u64) -> impl Iterator<Item = (u64, u64)> {
        self.0.ranges_from(from)
    }

    fn first_index(&self) -> Option<u64> {
        self.0.first_index()
    }

    fn last_index(&self) -> Option<u64> {
        self.0.last_index()
    }

    async fn destroy(self) -> Result<(), Error> {
        self.0.destroy().await
    }
}

impl<T: Translator, E: Context, K: Array, V: CodecShared> crate::archive::MultiArchive
    for Archive<T, E, K, V>
{
    async fn get_all(&self, index: u64) -> Result<Option<Vec<V>>, Error> {
        self.0.get_all(index).await
    }

    async fn put_multi(mut self, index: u64, key: K, data: &V) -> Result<Self, Error> {
        self.0 = self.0.put_internal(index, key, data, false).await?;
        Ok(self)
    }

    async fn has_at(&self, index: u64, key: &K) -> Result<bool, Error> {
        self.0.has_at(index, key).await
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;
    use commonware_utils::sequence::U64;

    commonware_conformance::conformance_tests! {
        CodecConformance<Record<U64>>
    }
}

#[cfg(test)]
mod tests {
    use super::{Archive, Identifier, Record};
    use crate::{
        archive::{
            Archive as _, MultiArchive as _,
            prunable::tests::{test_config, test_key},
        },
        translator::FourCap,
    };
    use commonware_codec::FixedSize;
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Runner, Supervisor as _, buffer::paged::CacheRef, deterministic, mocks::RecordingContext,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, sequence::FixedBytes};

    #[test_traced]
    fn test_prune_out_of_order_index_pages() {
        deterministic::Runner::default().start(|context| async move {
            // One index record per page. The first and third records share a logical index.
            let (context, recordings) = RecordingContext::new(context);
            let mut cfg = test_config("prefix", NZU64!(8), FourCap);
            cfg.key_page_cache =
                CacheRef::new(NZU16!(Record::<FixedBytes<64>>::SIZE as u16), NZUsize!(16));
            let mut archive = Archive::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();

            // Reuse a key across the boundary and give index 1 a second, colliding key.
            let key = test_key("same");
            let other = test_key("same-prefix");
            archive = archive.put(1, key.clone(), &10).await.unwrap();
            archive = archive.put(3, key.clone(), &30).await.unwrap();
            archive = archive.put_multi(1, other.clone(), &11).await.unwrap();
            archive = archive.put(5, test_key("kept"), &50).await.unwrap();
            archive = archive.sync().await.unwrap();

            // Warm the index pages before measuring reads through the underlying journal.
            for pos in 0..4 {
                archive.0.oversized.get(0, pos).await.unwrap();
            }

            // A lower prune cannot restore either handle for index 1.
            recordings.clear();
            archive = archive.prune(3).await.unwrap();
            archive = archive.prune(2).await.unwrap();
            assert_eq!(archive.get_all(1).await.unwrap(), None);
            assert!(!archive.has_at(1, &key).await.unwrap());
            assert!(!archive.has(Identifier::Key(&other)).await.unwrap());
            assert_eq!(archive.ranges().collect::<Vec<_>>(), [(3, 3), (5, 5)]);

            // Only page zero precedes the first live record. Its reads stay uncached.
            archive.0.oversized.get(0, 1).await.unwrap();
            assert_eq!(recordings.snapshot(), Default::default());
            for reads in 1..=2 {
                archive.0.oversized.get(0, 0).await.unwrap();
                assert_eq!(recordings.snapshot().reads.len(), reads);
            }
            assert_eq!(archive.get(Identifier::Key(&key)).await.unwrap(), Some(30));

            // A late put at 2 is ignored. The write at 6 still needs to sync.
            archive = archive.put(2, other.clone(), &20).await.unwrap();
            archive = archive.put(6, other.clone(), &60).await.unwrap();

            // Closing the gap retires pages 1 and 2 while page 3 stays cached.
            archive = archive.prune(4).await.unwrap();
            recordings.clear();
            archive.0.oversized.get(0, 3).await.unwrap();
            assert!(recordings.snapshot().reads.is_empty());
            archive.0.oversized.get(0, 2).await.unwrap();
            assert_eq!(recordings.snapshot().reads.len(), 1);
            assert_eq!(
                archive.get(Identifier::Key(&other)).await.unwrap(),
                Some(60)
            );
            archive.sync().await.unwrap();

            // Replay restores the duplicate records at 1 and the accepted write at 6.
            let mut archive =
                Archive::<_, _, FixedBytes<64>, i32>::init(context.child("reopen"), cfg)
                    .await
                    .unwrap();
            assert_eq!(archive.get_all(1).await.unwrap(), Some(vec![10, 11]));
            assert_eq!(archive.get_all(2).await.unwrap(), None);
            assert_eq!(archive.get_all(6).await.unwrap(), Some(vec![60]));

            // Whole-section removal must skip handles already removed by the partial prune.
            archive = archive.prune(3).await.unwrap();
            archive = archive.prune(8).await.unwrap();
            assert_eq!(archive.first_index(), None);
            assert_eq!(archive.0.keys.len(), 0);
        });
    }
}
