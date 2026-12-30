use super::{Config, Translator};
use crate::{
    Context,
    archive::{Error, Identifier, Lookup},
    journal::{
        durability::join_syncs,
        segmented::{
            PrunedPrefix,
            oversized::{
                Config as OversizedConfig, Oversized, Record as OversizedRecord, SectionReader,
            },
        },
    },
    rmap::RMap,
    view::{Latest, Publisher},
};
use commonware_codec::{Buf, CodecShared, FixedSize, Read, ReadExt, Write};
use commonware_runtime::{
    BufMut, Handle, Removal, SyncCompletion,
    telemetry::metrics::{Counter, Gauge, GaugeExt, MetricsExt as _, raw},
};
use commonware_utils::{Array, handles::Table, radix::Map};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};
use tracing::debug;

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
/// Each chunk covers [CHUNK] consecutive offsets. The last chunk written is the mutable tail. The
/// map holds the other allocated chunks.
///
/// ```text
/// offset:   0 ........ 63   64 ....... 127   128 ...... 191   192 ...... 255
/// chunk:   [ 0 parked    ] [ 1 parked     ]   (none stored)  [ 3 tail       ]
/// ```
///
/// Each allocated chunk costs `8` bytes per offset, including gaps. Sequential writes fill the tail
/// in place. Cloning copies just the tail and shares the parked chunks until either copy changes
/// them.
#[derive(Clone)]
pub(super) struct Positions {
    /// Parked chunks by offset divided by [CHUNK]. The entry for `tail_chunk`, if any, is stale.
    parked: Map<Arc<Chunk>>,
    /// The chunk that received the latest position. Boxed so that moving a section does not
    /// move its positions.
    tail: Box<Chunk>,
    /// Offset of the tail's first position divided by [CHUNK].
    tail_chunk: u64,
    present: u64,
}

/// Offsets covered by one chunk of [Positions].
const CHUNK: u64 = 64;

/// Positions of [CHUNK] consecutive offsets.
type Chunk = [u64; CHUNK as usize];

/// Marks an absent offset in [Positions].
const NONE: u64 = u64::MAX;

impl Positions {
    pub(super) fn new() -> Self {
        Self {
            parked: Map::new(),
            tail: Box::new([NONE; CHUNK as usize]),
            tail_chunk: 0,
            present: 0,
        }
    }

    /// The tail is authoritative even if the map still holds an older copy.
    fn chunk(&self, chunk: u64) -> Option<&Chunk> {
        if chunk == self.tail_chunk {
            Some(&self.tail)
        } else {
            self.parked.get(chunk).map(Arc::as_ref)
        }
    }

    /// Returns the first position of `offset`, if present.
    pub(super) fn get(&self, offset: u64) -> Option<u64> {
        let position = self.chunk(offset / CHUNK)?[(offset % CHUNK) as usize];
        (position != NONE).then_some(position)
    }

    /// Returns the number of offsets present.
    pub(super) const fn len(&self) -> u64 {
        self.present
    }

    /// Clears the position of `offset`, which must be present, and returns it.
    pub(super) fn remove(&mut self, offset: u64) -> u64 {
        let (chunk, slot) = (offset / CHUNK, (offset % CHUNK) as usize);
        let position = if chunk == self.tail_chunk {
            std::mem::replace(&mut self.tail[slot], NONE)
        } else {
            let parked = self
                .parked
                .get_or_insert_with(chunk, || panic!("each live index must have a chunk"));
            std::mem::replace(&mut Arc::make_mut(parked)[slot], NONE)
        };
        assert_ne!(position, NONE, "each live index must have a position");
        self.present -= 1;

        // A parked copy of the tail can predate a removal. Discard all such copies
        // before an empty section starts accepting positions again.
        if self.present == 0 {
            self.parked = Map::new();
        }
        position
    }

    /// Records `position` as the first for `offset`, returning false if `offset` already has one.
    pub(super) fn insert(&mut self, offset: u64, position: u64) -> bool {
        // A duplicate must leave the current tail in place.
        let (chunk, slot) = (offset / CHUNK, (offset % CHUNK) as usize);
        let incoming = self.chunk(chunk);
        if incoming.is_some_and(|positions| positions[slot] != NONE) {
            return false;
        }

        // Load the incoming chunk before changing the map. Even an empty outgoing
        // tail can replace a stale copy left behind by a partial prune.
        if chunk != self.tail_chunk {
            let outgoing = (self.present != 0).then(|| Arc::new(*self.tail));
            *self.tail = incoming.map_or([NONE; CHUNK as usize], |positions| *positions);
            if let Some(outgoing) = outgoing {
                self.parked.insert(self.tail_chunk, outgoing);
            }
            self.tail_chunk = chunk;
        }

        self.tail[slot] = position;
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

/// Flushed state of one retained section, as readers see it.
struct SectionView<E: Context, K: Array, V: CodecShared> {
    /// First journal position of each index flushed when the view was built.
    positions: Positions,
    /// Index entries and values flushed when the view was built.
    records: SectionReader<E::Blob, Record<K>, V>,
}

/// A read can retain this section after the enclosing view drops.
type SharedSection<E, K, V> = Arc<SectionView<E, K, V>>;

/// What readers see of the archive.
struct View<E: Context, K: Array, V: CodecShared> {
    /// First index a prune left readable. The first retained section can hold flushed
    /// records below it.
    oldest_allowed: u64,
    /// Flushed state of every retained section, by its start index divided by the section
    /// size.
    sections: Map<SharedSection<E, K, V>>,
}

impl<E: Context, K: Array, V: CodecShared> Clone for View<E, K, V> {
    fn clone(&self) -> Self {
        Self {
            oldest_allowed: self.oldest_allowed,
            sections: self.sections.clone(),
        }
    }
}

/// Each batch waits for its predecessor and inherits any failure. Awaiting the latest
/// result therefore covers every deletion the archive has submitted.
async fn finish_removals(latest: Option<Removal>) -> Result<(), Error> {
    if let Some(removal) = latest {
        removal.await.map_err(crate::journal::Error::Runtime)?;
    }
    Ok(())
}

/// The archive's state, boxed so the public [Archive] handle stays pointer-sized.
struct Inner<T: Translator, E: Context, K: Array, V: CodecShared> {
    items_per_section: u64,

    /// Combined index + value storage with crash recovery.
    oversized: Oversized<E, Record<K>, V>,

    /// Sections written since the last flush. Each contributes once to the sync
    /// count when the journal submits its writes.
    pending: BTreeSet<u64>,

    /// Individual data writes that a later sync must still cover.
    outstanding: Vec<SyncCompletion>,

    /// The archive keeps the latest batch even if the caller drops its handle.
    removal: Option<Removal>,

    /// Retired journal positions in the section containing the view's prune floor.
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

    /// The view readers load, rebuilt at each flush and prune.
    publisher: Publisher<View<E, K, V>>,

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

    /// See [Archive::retained_start].
    const fn retained_start(&self) -> u64 {
        self.section(self.publisher.view().oldest_allowed)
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

        // Index each record by key and capture each recovered section for readers.
        // The final record count lets us size the key table once.
        let mut keys = Table::with_capacity(records);
        let mut view = Map::new();
        for (slot, section) in sections.iter() {
            for (position, translated) in section.keys.iter().enumerate() {
                keys.insert(
                    translator.hash_one(translated),
                    handle(slot, position as u64),
                    rehash(&translator, &sections),
                );
            }
            view.insert(
                section.start / items_per_section,
                Self::view_of(&oversized, section),
            );
        }
        let publisher = Publisher::new(View {
            oldest_allowed: 0,
            sections: view,
        });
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
            removal: None,
            pruned: PrunedPrefix::default(),
            translator,
            keys,
            sections,
            extra_indices,
            intervals,
            items,
            publisher,
            items_tracked,
            keys_tracked,
            indices_pruned,
            unnecessary_reads,
            gets,
            has,
            syncs,
        })
    }

    /// Capture the positions and records of a flushed section together.
    fn view_of(
        oversized: &Oversized<E, Record<K>, V>,
        section: &Section<T::Key>,
    ) -> SharedSection<E, K, V> {
        Arc::new(SectionView {
            positions: section.positions.clone(),
            records: oversized
                .capture(section.start)
                .expect("a retained section with nothing unflushed must be capturable"),
        })
    }

    /// Refresh the flushed sections and publish the updated view.
    fn publish(&mut self, sections: &BTreeSet<u64>) {
        for &start in sections {
            let section = self
                .sections
                .get(start)
                .expect("a written section must be retained");
            let view = Self::view_of(&self.oversized, section);
            self.publisher
                .view_mut()
                .sections
                .insert(start / self.items_per_section, view);
        }
        self.publisher.publish();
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

    /// Section and position of each live record with the same translated key.
    fn candidates<'a>(&'a self, key: &K) -> impl Iterator<Item = (u64, u64)> + use<'a, T, E, K, V> {
        let translated = self.translator.transform(key.as_ref());
        self.keys
            .get(self.translator.hash_one(translated))
            .filter_map(move |candidate| {
                let (slot, position) = unpack(candidate);
                let section = self.sections.slot(slot);
                (section.keys[position as usize] == translated).then_some((section.start, position))
            })
    }

    /// Limit a translated key lookup to the records at one index.
    fn candidates_at<'a>(
        &'a self,
        index: u64,
        key: &K,
    ) -> impl Iterator<Item = (u64, u64)> + use<'a, T, E, K, V> {
        let translated = self.translator.transform(key.as_ref());
        let section = self.section_of(index);
        self.iter_positions(index).filter_map(move |position| {
            let section = section?;
            (section.keys[position as usize] == translated).then_some((section.start, position))
        })
    }

    /// Confirm the full key in the index journal without reading values.
    async fn find(
        &self,
        key: &K,
        candidates: &mut impl Iterator<Item = (u64, u64)>,
    ) -> Result<Option<(u64, Record<K>)>, Error> {
        for (section, position) in candidates {
            let entry = self.oversized.get(section, position).await?;
            if entry.key.as_ref() == key.as_ref() {
                return Ok(Some((section, entry)));
            }
            self.unnecessary_reads.inc();
        }
        Ok(None)
    }

    async fn get_key<U>(
        &self,
        key: &K,
        mut candidates: impl Iterator<Item = (u64, u64)>,
        mut select: impl FnMut(V) -> Option<U>,
    ) -> Result<Option<U>, Error> {
        self.gets.inc();

        // A key may name several live records. Read each full match at most once.
        while let Some((section, entry)) = self.find(key, &mut candidates).await? {
            let (offset, size) = entry.value_location();
            let value = self.oversized.get_value(section, offset, size).await?;
            if let Some(selected) = select(value) {
                return Ok(Some(selected));
            }
        }
        Ok(None)
    }

    /// Check whether any retained index stores `key`.
    async fn has_key(&self, key: &K) -> Result<bool, Error> {
        Ok(self.find(key, &mut self.candidates(key)).await?.is_some())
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
        self.check_removal()?;

        // A put below the prune floor is satisfied without storing
        let oldest_allowed = self.publisher.view().oldest_allowed;
        if index < oldest_allowed {
            debug!(index, oldest_allowed, "ignoring put below prune floor");
            return Ok(self);
        }

        // Check for existing index when enforcing single-item semantics.
        if skip_if_index_exists && self.has_index(index) {
            return Ok(self);
        }

        // Append the value and its index record before making either lookup visible.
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

    /// Check the latest batch without waiting for storage to propagate an earlier failure.
    fn check_removal(&mut self) -> Result<(), Error> {
        if let Some(result) = self.removal.as_ref().and_then(Removal::peek) {
            result.map_err(crate::journal::Error::Runtime)?;
            self.removal = None;
        }
        Ok(())
    }

    /// Apply the live boundary for both [Archive::prune] and [Archive::start_prune].
    async fn prune(mut self: Box<Self>, min: u64) -> Result<Box<Self>, Error> {
        self.check_removal()?;

        // Compare indices before rounding so the boundary can advance within a section.
        let oldest_allowed = self.publisher.view().oldest_allowed;
        if min <= oldest_allowed {
            return Ok(self);
        }

        // Only crossing a section boundary releases index records, values and recovery markers.
        let start = self.section(min);
        let previous = self.retained_start();
        debug!(min, "pruning archive");
        let mut removed = 0;
        if start > previous {
            // Storage can finish the batch inline. Report a failure before returning the archive.
            (self.oversized, self.removal) =
                self.oversized.start_prune(start, self.removal).await?;
            self.check_removal()?;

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
            self.publisher
                .view_mut()
                .sections
                .remove_below(start / self.items_per_section);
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

        // Advance the logical floor even when the section is still live.
        self.intervals.remove(0, min - 1);
        self.publisher.view_mut().oldest_allowed = min;
        self.publisher.publish();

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
            Identifier::Key(key) => self.get_key(key, self.candidates(key), Some).await,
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

    /// Submit dirty sections and retain every write until it succeeds.
    async fn submit(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        self.check_removal()?;

        // A stopped writer rules out a new submission. Keep checking the other writers
        // for a failure and leave each receipt available to the caller.
        let mut stopped = false;
        for i in (0..self.outstanding.len()).rev() {
            match self.outstanding[i].peek() {
                None => {}
                Some(Ok(())) => drop(self.outstanding.swap_remove(i)),
                Some(Err(err)) if err.is_closed_or_aborted() => stopped = true,
                Some(Err(err)) => {
                    self.oversized.check_marker_on_data_error()?;
                    return Err(crate::journal::Error::Runtime(err).into());
                }
            }
        }
        if stopped {
            self.oversized.check_marker_on_data_error()?;
            return Ok(self);
        }

        // Publishing a marker for the partly pruned section would force a metadata
        // sync before deletion. An empty sync can still publish it.
        let defer_marker =
            (!self.pending.is_empty() && !self.pruned.is_empty()).then(|| self.retained_start());

        // An ended marker leaves the pending writes buffered. Publish only sections
        // for which the journal submitted a data batch.
        let submitted;
        (self.oversized, submitted) = self
            .oversized
            .start_sync_tracked(&self.pending, defer_marker)
            .await?;
        if submitted.flushed {
            let dirty = std::mem::take(&mut self.pending);
            self.syncs.inc_by(dirty.len() as u64);
            self.publish(&dirty);
            self.outstanding.extend(submitted.writes);
        }

        Ok(self)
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
        // Surface any deletion failure before destroying the recovery markers.
        finish_removals(self.removal).await?;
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

        let mut candidates = self.candidates_at(index, key);
        Ok(self.find(key, &mut candidates).await?.is_some())
    }
}

/// Implementation of `Archive` storage.
///
/// Mutating functions consume the archive and return it only on success: an error (or a
/// dropped future) destroys the handle. Puts below the prune floor are satisfied without
/// storing (see [Pruning](super#pruning)).
///
/// [sync](crate::archive::Archive::sync) and [start_sync](crate::archive::Archive::start_sync)
/// check earlier syncs before submitting more work. If a worker closed or aborted a sync,
/// `start_sync` leaves pending writes buffered and reports the interruption through its handle.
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
    /// On success, all whole-section deletions have finished, including those from earlier
    /// calls to [Self::start_prune]. The boundary never decreases. Reopening can expose
    /// earlier indices in the first retained section.
    pub async fn prune(mut self, min: u64) -> Result<Self, Error> {
        self.0 = self.0.prune(min).await?;
        finish_removals(self.0.removal.take()).await?;
        Ok(self)
    }

    /// Hide records as in [Self::prune]. The returned [Removal] covers this and all earlier
    /// deletions, even when `min` does not advance. Dropping the handle does not cancel
    /// deletion. A restart can expose sections still awaiting deletion.
    ///
    /// Writes to open sections can sync while deletion is pending. Opening a new section
    /// or reopening the archive through the same storage waits behind the batch.
    ///
    /// A removal error is fatal to the archive. Puts, syncs and subsequent calls to
    /// `start_prune` check the latest batch and can succeed while an earlier error is
    /// still propagating. [Self::wait_for_removals] and destroy wait for the result.
    pub async fn start_prune(self, min: u64) -> Result<(Self, Removal), Error> {
        let inner = self.0.prune(min).await?;
        let removal = inner
            .removal
            .clone()
            .unwrap_or_else(|| Removal::ready(Ok(())));
        Ok((Self(inner), removal))
    }

    /// Return the first index of the oldest section that pruning keeps, whether or not it holds a
    /// record. Returns 0 until a prune passes a section. The index is at most the boundary of
    /// [Self::prune] and resets on restart. Pruning a reopened archive to the earlier value hides
    /// nothing from the kept sections.
    pub fn retained_start(&self) -> u64 {
        self.0.retained_start()
    }

    /// Wait for all submitted deletions. A failure is fatal to the archive.
    pub async fn wait_for_removals(&self) -> Result<(), Error> {
        finish_removals(self.0.removal.clone()).await
    }

    /// Apply `select` to retained values under `key` until it returns `Some`.
    /// With an index, read only matches at that index. The order is unspecified.
    /// An error reading a candidate ends the lookup.
    pub async fn find_map_by_key<U>(
        &self,
        key: &K,
        index: Option<u64>,
        select: impl FnMut(V) -> Option<U>,
    ) -> Result<Option<U>, Error> {
        let inner = &self.0;
        if let Some(index) = index {
            inner
                .get_key(key, inner.candidates_at(index, key), select)
                .await
        } else {
            inner.get_key(key, inner.candidates(key), select).await
        }
    }

    /// Count up to `limit` retained records that may match `key` without starting I/O.
    /// A cold index entry counts as a candidate until its full key is available.
    pub fn count_key_candidates(&self, key: &K, limit: usize) -> usize {
        let inner = &self.0;
        inner
            .candidates(key)
            .filter(|&(section, position)| {
                inner
                    .oversized
                    .try_get_sync(section, position)
                    .is_none_or(|entry| entry.key.as_ref() == key.as_ref())
            })
            .take(limit)
            .count()
    }

    /// Select a single flushed candidate for `key` without I/O. The read checks the full key
    /// and can return a miss. Multiple candidates or unflushed writes in the candidate's
    /// section require [get](crate::archive::Archive::get) on the archive.
    ///
    /// The read keeps its section open across prune and archive drop.
    pub fn prepare_read_by_key(
        &self,
        key: K,
    ) -> Lookup<impl Future<Output = Result<Option<V>, Error>> + Send + use<T, E, K, V>> {
        // The live index excludes pruned records but can include buffered writes.
        let inner = &self.0;
        let mut candidates = inner.candidates(&key);
        let Some((start, position)) = candidates.next() else {
            return Lookup::Missing;
        };
        if inner.pending.contains(&start) || candidates.next().is_some() {
            return Lookup::Fallback;
        }

        // Keep the section alive. A prune can reuse its slot before the read starts.
        let section = inner
            .publisher
            .view()
            .sections
            .get(start / inner.items_per_section)
            .expect("a flushed candidate must have a published section")
            .clone();

        // The caller can discard a candidate before starting the read.
        let gets = inner.gets.metric().clone();
        let unnecessary_reads = inner.unnecessary_reads.metric().clone();
        Lookup::Read(async move {
            gets.inc();
            let value = section
                .records
                .get(position, |entry| entry.key.as_ref() == key.as_ref())
                .await?;
            if value.is_none() {
                unnecessary_reads.inc();
            }
            Ok(value)
        })
    }

    /// Return the key and an owned value read for an unambiguous `index` without starting I/O.
    ///
    /// Returns `None` if the index is absent, has several records, or its flushed entry is
    /// unavailable in memory. The read keeps its value blob open across prune and archive drop.
    pub fn prepare_read_by_index(
        &self,
        index: u64,
    ) -> Option<(
        K,
        impl Future<Output = Result<V, Error>> + Send + use<T, E, K, V>,
    )> {
        let inner = &self.0;
        let section = inner.section(index);
        let position = inner.first_position(index)?;
        if inner.pending.contains(&section) || inner.extra_indices.contains_key(&index) {
            return None;
        }
        let entry = inner.oversized.try_get_sync(section, position)?;
        let values = inner.oversized.capture_values(section).ok()?;
        let (offset, size) = entry.value_location();
        let gets = inner.gets.metric().clone();
        Some((entry.key, async move {
            gets.inc();
            Ok(values.get(offset, size).await?)
        }))
    }

    /// Returns a shareable handle for reads by index.
    pub fn reader(&self) -> Reader<E, K, V> {
        Reader {
            latest: self.0.publisher.latest(),
            items_per_section: self.0.items_per_section,
            gets: self.0.gets.metric().clone(),
            has: self.0.has.metric().clone(),
        }
    }
}

/// Reads an [Archive] by index while its owner keeps writing.
///
/// A reader sees the most recent flush, subject to subsequent prunes.
///
/// ```text
/// archive:  put(7) ........ start_sync ........ prune(past 7) ........ drop
/// reader:      get(7): miss      get(7): value          get(7): miss     get(7): miss
/// ```
///
/// - A flush publishes its values by the time [start_sync](crate::archive::Archive::start_sync) or
///   [sync](crate::archive::Archive::sync) returns. A `start_sync` can make a value visible before
///   it is durable.
/// - Reads started after a prune returns miss the removed indices. Earlier reads can still return
///   them.
/// - Dropping the archive makes new reads miss. Each read keeps only its own section open during
///   I/O. Finish or cancel outstanding reads before reopening the archive.
///
/// Clones share the latest view. Reads release the view lock before I/O. Concurrent lookups of the
/// same cold index page can share a fetch.
pub struct Reader<E: Context, K: Array, V: CodecShared> {
    latest: Latest<View<E, K, V>>,
    items_per_section: u64,

    // Only the archive keeps the counters registered.
    gets: raw::Counter,
    has: raw::Counter,
}

impl<E: Context, K: Array, V: CodecShared> Clone for Reader<E, K, V> {
    fn clone(&self) -> Self {
        Self {
            latest: self.latest.clone(),
            items_per_section: self.items_per_section,
            gets: self.gets.clone(),
            has: self.has.clone(),
        }
    }
}

impl<E: Context, K: Array, V: CodecShared> Reader<E, K, V> {
    /// Locate the section and first journal position in the same publication.
    fn locate<'a>(
        &self,
        view: &'a View<E, K, V>,
        index: u64,
    ) -> Option<(&'a SharedSection<E, K, V>, u64)> {
        if index < view.oldest_allowed {
            return None;
        }
        let section = view.sections.get(index / self.items_per_section)?;
        let position = section.positions.get(index % self.items_per_section)?;
        Some((section, position))
    }

    /// Retrieve the value stored at `index`, or `None` if the reader does not see one.
    ///
    /// If several values are stored at `index`, the first stored is returned.
    pub async fn get(&self, index: u64) -> Result<Option<V>, Error> {
        // Check the prune floor and locate the record in one published view.
        self.gets.inc();
        let Some(view) = self.latest.load() else {
            return Ok(None);
        };
        let Some((section, position)) = self.locate(&view, index) else {
            return Ok(None);
        };

        // A slow read must not keep unrelated pruned sections open.
        let section = Arc::clone(section);
        drop(view);
        Ok(section.records.get(position, |_| true).await?)
    }

    /// Check whether the reader sees a value stored at `index`.
    pub fn has(&self, index: u64) -> bool {
        self.has.inc();
        self.latest
            .load()
            .is_some_and(|view| self.locate(&view, index).is_some())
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
        let mut archive = self.0.submit().await?;

        // The blocking sync has exclusive use of the archive's observers.
        archive.oversized = archive
            .oversized
            .finish_sync(join_syncs(&mut archive.outstanding))
            .await?;
        archive.outstanding.clear();
        Ok(Self(archive))
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error> {
        let archive = self.0.submit().await?;

        // Give each caller its own observers. A single section needs at most two receipts.
        let handle = match archive.outstanding.as_slice() {
            [] => archive.oversized.sync_handle(std::future::ready(Ok(()))),
            [one] => archive.oversized.sync_handle(one.clone()),
            [a, b] => archive
                .oversized
                .sync_handle(join_syncs([a.clone(), b.clone()])),
            writes => archive.oversized.sync_handle(join_syncs(writes.to_vec())),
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
    use super::{Archive, CHUNK, Identifier, Positions, Record};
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
    use std::sync::Arc;

    /// A partial prune copies a shared chunk only on its first change.
    #[test]
    fn partial_prune_detaches_a_parked_chunk_once() {
        // Move the tail to a second chunk and publish the first.
        let mut positions = Positions::new();
        for offset in 0..=CHUNK {
            assert!(positions.insert(offset, offset));
        }
        let published = positions.clone();
        let chunk = |p: &Positions| Arc::as_ptr(p.parked.get(0).unwrap());
        assert_eq!(chunk(&published), chunk(&positions));

        // The first removal detaches the chunk. Later removals can reuse it.
        assert_eq!(positions.remove(0), 0);
        let private = chunk(&positions);
        assert_ne!(private, chunk(&published));
        for offset in 1..CHUNK {
            assert_eq!(positions.remove(offset), offset);
            assert_eq!(chunk(&positions), private);
            assert_eq!(published.get(offset), Some(offset));
        }
        assert_eq!(published.get(0), Some(0));
        assert_eq!(positions.get(CHUNK), Some(CHUNK));
    }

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
