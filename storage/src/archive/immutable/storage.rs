use crate::{
    Context,
    archive::{Error, Identifier, Lookup, immutable::Config},
    freezer::{self, Checkpoint, Cursor, Freezer},
    journal::segmented::glob,
    metadata::{self, Metadata},
    ordinal::{self, Ordinal},
    view::{Latest, Publisher},
};
use commonware_codec::{Buf, CodecShared, EncodeSize, FixedSize, Read, ReadExt, Write};
use commonware_runtime::{
    BufMut,
    telemetry::metrics::{Counter, MetricsExt as _, raw},
};
use commonware_utils::{Array, bitmap::BitMap, radix::Map, sequence::prefixed_u64::U64};
use futures::{TryFutureExt as _, try_join};
use std::{collections::BTreeMap, sync::Arc};
use tracing::{debug, warn};

/// Prefix for [Freezer] records.
const FREEZER_PREFIX: u8 = 0;

/// Prefix for [Ordinal] records.
const ORDINAL_PREFIX: u8 = 1;

/// Item stored in [Metadata] to ensure [Freezer] and [Ordinal] remain consistent.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
enum Record {
    Freezer(Checkpoint),
    Ordinal(Option<BitMap>),
}

impl Record {
    /// Get the [Freezer] [Checkpoint] from the [Record].
    fn freezer(&self) -> &Checkpoint {
        match self {
            Self::Freezer(checkpoint) => checkpoint,
            _ => panic!("incorrect record"),
        }
    }

    /// Get the [Ordinal] [BitMap] from the [Record].
    fn ordinal(&self) -> &Option<BitMap> {
        match self {
            Self::Ordinal(indices) => indices,
            _ => panic!("incorrect record"),
        }
    }
}

impl Write for Record {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Freezer(checkpoint) => {
                buf.put_u8(0);
                checkpoint.write(buf);
            }
            Self::Ordinal(indices) => {
                buf.put_u8(1);
                indices.write(buf);
            }
        }
    }
}

impl Read for Record {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let tag = u8::read(buf)?;
        match tag {
            0 => Ok(Self::Freezer(Checkpoint::read(buf)?)),
            1 => Ok(Self::Ordinal(Option::<BitMap>::read_cfg(
                buf,
                &(..=usize::MAX as u64).into(),
            )?)),
            _ => Err(commonware_codec::Error::InvalidEnum(tag)),
        }
    }
}

impl EncodeSize for Record {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Freezer(_) => Checkpoint::SIZE,
            Self::Ordinal(indices) => indices.encode_size(),
        }
    }
}

/// The slots of one ordinal section that hold a record.
#[derive(Clone)]
enum Slots {
    /// Every slot. A full section never changes again.
    Full,
    /// The slots whose bit is set. Bit `slot % 64` of the word at `slot / 64` stands for
    /// `slot`, and a word without a set bit is absent.
    Partial(Map<u64>),
}

impl Slots {
    /// Whether `slot` holds a record.
    fn contains(&self, slot: u64) -> bool {
        match self {
            Self::Full => true,
            Self::Partial(bits) => bits
                .get(slot / 64)
                .is_some_and(|word| word & (1 << (slot % 64)) != 0),
        }
    }
}

/// Flushed state of the archive, as readers see it.
///
/// The view lists the indices it holds. A read of a listed index follows its record to its
/// value. A read of any other index touches no blob.
///
/// ```text
/// index --> present[section]: listed?
///             | yes
///             v
///           cursors[section] --> cursor --> values[cursor section] --> value
/// ```
///
/// A put can fill a hole below the flushed end of a section. Only the next sync lists that slot. A
/// listed slot is immutable, so a reader never reads bytes the writer can overwrite.
struct View<E: Context, V: CodecShared> {
    /// The indices the view holds, by ordinal section.
    present: Map<Slots>,
    /// Flushed cursors of each ordinal section.
    cursors: Map<ordinal::Reader<E::Blob, Cursor>>,
    /// Flushed values of each freezer value section.
    values: Map<Arc<glob::Reader<E::Blob, V>>>,
}

impl<E: Context, V: CodecShared> Clone for View<E, V> {
    fn clone(&self) -> Self {
        Self {
            present: self.present.clone(),
            cursors: self.cursors.clone(),
            values: self.values.clone(),
        }
    }
}

/// The archive's state, boxed so the public [Archive] handle stays pointer-sized.
struct Inner<E: Context, K: Array, V: CodecShared> {
    /// Number of items per section.
    items_per_section: u64,

    /// Metadata for the archive.
    metadata: Metadata<E, U64, Record>,

    /// Freezer for the archive.
    freezer: Freezer<E, K, V>,

    /// Flushed key records for reads that start from a freezer chain head.
    keys: Map<Arc<freezer::KeyReader<E::Blob, K>>>,

    /// Ordinal for the archive.
    ordinal: Ordinal<E, Cursor>,

    /// Puts update the working view. Readers see it after sync publishes it.
    publisher: Publisher<View<E, V>>,

    // Metrics
    gets: Counter,
    has: Counter,
    syncs: Counter,
}

impl<E: Context, K: Array, V: CodecShared> Inner<E, K, V> {
    /// See [Archive::init].
    async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        // Initialize metadata
        let metadata = Metadata::<E, U64, Record>::init(
            context.child("metadata"),
            metadata::Config {
                partition: cfg.metadata_partition,
                codec_config: (),
            },
        )
        .await?;

        // Metadata is the commit record for lower-layer storage. If no checkpoint was committed,
        // Freezer::init treats existing freezer blobs as uncommitted and starts empty.
        let freezer_key = U64::new(FREEZER_PREFIX, 0);
        let checkpoint = metadata.get(&freezer_key).map(|freezer| *freezer.freezer());

        // Initialize table
        //
        // TODO (#1227): Use sharded metadata to provide consistency
        let freezer = Freezer::init(
            context.child("freezer"),
            freezer::Config {
                key_partition: cfg.freezer_key_partition,
                key_write_buffer: cfg.freezer_key_write_buffer,
                key_page_cache: cfg.freezer_key_page_cache,
                value_partition: cfg.freezer_value_partition,
                value_compression: cfg.freezer_value_compression,
                value_write_buffer: cfg.freezer_value_write_buffer,
                value_target_size: cfg.freezer_value_target_size,
                table_partition: cfg.freezer_table_partition,
                table_initial_size: cfg.freezer_table_initial_size,
                table_resize_frequency: cfg.freezer_table_resize_frequency,
                table_resize_chunk_size: cfg.freezer_table_resize_chunk_size,
                table_replay_buffer: cfg.replay_buffer,
                codec_config: cfg.codec_config,
            },
            checkpoint,
        )
        .await?;

        // Collect committed ordinal sections. Ordinal::init removes stored sections that are not
        // present in this map, so an empty map represents a committed empty ordinal.
        let sections = metadata
            .keys()
            .filter(|k| k.prefix() == ORDINAL_PREFIX)
            .collect::<Vec<_>>();
        let mut section_bits = BTreeMap::new();
        for section in sections {
            // Get record
            let bits = metadata.get(section).unwrap().ordinal();

            // A partial section's bitmap spans the whole section, so its length must match the
            // configured section size. Sections are addressed by that size, so a mismatch would
            // serve records at the wrong indices.
            if let Some(bits) = bits
                && bits.len() != cfg.items_per_section.get()
            {
                warn!(
                    section = section.value(),
                    bitmap_len = bits.len(),
                    items_per_section = cfg.items_per_section.get(),
                    "committed section does not match items_per_section"
                );
                return Err(Error::RecordCorrupted);
            }

            // Get section
            let section = section.value();
            section_bits.insert(section, bits);
        }

        // Initialize ordinal
        //
        // TODO (#1227): Use sharded metadata to provide consistency
        let ordinal = Ordinal::init(
            context.child("ordinal"),
            ordinal::Config {
                partition: cfg.ordinal_partition,
                items_per_blob: cfg.items_per_section,
                write_buffer: cfg.ordinal_write_buffer,
                replay_buffer: cfg.replay_buffer,
            },
            Some(section_bits),
        )
        .await?;

        // Hand readers every committed section.
        let mut keys = Map::new();
        let publisher = {
            let mut view = View {
                present: Map::new(),
                cursors: Map::new(),
                values: Map::new(),
            };
            for key in metadata.keys().filter(|k| k.prefix() == ORDINAL_PREFIX) {
                let committed = metadata.get(key).unwrap().ordinal();
                let slots = committed.as_ref().map_or(Slots::Full, |committed| {
                    let mut bits = Map::new();
                    for slot in committed.ones_iter() {
                        *bits.get_or_insert_with(slot / 64, || 0) |= 1 << (slot % 64);
                    }
                    Slots::Partial(bits)
                });
                view.present.insert(key.value(), slots);
            }
            Self::capture(
                &mut view,
                &mut keys,
                &ordinal,
                &freezer,
                ordinal.sections(),
                freezer.sections(),
            );
            Publisher::new(view)
        };

        // Initialize metrics
        let gets = context.counter("gets", "Number of gets performed");
        let has = context.counter("has", "Number of has performed");
        let syncs = context.counter("syncs", "Number of syncs called");

        Ok(Self {
            items_per_section: cfg.items_per_section.get(),
            metadata,
            freezer,
            keys,
            ordinal,
            publisher,
            gets,
            has,
            syncs,
        })
    }

    /// Capture the flushed ordinal and freezer sections in `view`.
    fn capture(
        view: &mut View<E, V>,
        keys: &mut Map<Arc<freezer::KeyReader<E::Blob, K>>>,
        ordinal: &Ordinal<E, Cursor>,
        freezer: &Freezer<E, K, V>,
        cursors: impl IntoIterator<Item = u64>,
        values: impl IntoIterator<Item = u64>,
    ) {
        for section in cursors {
            let reader = ordinal
                .capture(section)
                .expect("a synced ordinal section must be flushed");
            view.cursors.insert(section, reader);
        }
        for section in values {
            let reader = freezer
                .capture(section, keys)
                .expect("a synced freezer section must be flushed");
            view.values.insert(section, Arc::new(reader));
        }
    }

    /// Get the value for the given index.
    async fn get_index(&self, index: u64) -> Result<Option<V>, Error> {
        // Get ordinal
        let Some(cursor) = self.ordinal.get(index).await? else {
            return Ok(None);
        };

        // Get journal entry
        let result = self
            .freezer
            .get(freezer::Identifier::Cursor(cursor))
            .await?;

        // Get value
        Ok(result)
    }

    /// Get the value for the given key.
    async fn get_key(&self, key: &K) -> Result<Option<V>, Error> {
        // Get table entry
        let result = self.freezer.get(freezer::Identifier::Key(key)).await?;

        // Get value
        Ok(result)
    }

    /// See [crate::archive::Archive::put].
    async fn put(mut self: Box<Self>, index: u64, key: K, data: &V) -> Result<Box<Self>, Error> {
        // Ignore duplicates
        if self.ordinal.has(index) {
            return Ok(self);
        }

        // Store the value and its cursor before recording membership.
        let cursor;
        (self.freezer, cursor) = self.freezer.put(key, data).await?;
        self.ordinal = self.ordinal.put(index, cursor).await?;

        // The ordinal already tracks contiguous runs. Compare offsets because the
        // last possible section can extend past u64::MAX.
        let section = index / self.items_per_section;
        let slot = index % self.items_per_section;
        let start = index - slot;
        let full = self
            .ordinal
            .next_gap(start)
            .0
            .is_some_and(|end| end - start >= self.items_per_section - 1);

        // A full section needs no bitmap in the checkpoint.
        let key = U64::new(ORDINAL_PREFIX, section);
        if full {
            self.metadata.put(key, Record::Ordinal(None));
        } else if let Some(Record::Ordinal(Some(bits))) = self.metadata.get_mut(&key) {
            bits.set(slot, true);
        } else {
            let mut bits = BitMap::zeroes(self.items_per_section);
            bits.set(slot, true);
            self.metadata.put(key, Record::Ordinal(Some(bits)));
            debug!(section, "initialized section");
        }

        // List the index in the view the next sync publishes.
        let slots = self
            .publisher
            .view_mut()
            .present
            .get_or_insert_with(section, || Slots::Partial(Map::new()));
        if full {
            *slots = Slots::Full;
        } else if let Slots::Partial(bits) = slots {
            *bits.get_or_insert_with(slot / 64, || 0) |= 1 << (slot % 64);
        }

        Ok(self)
    }

    /// See [crate::archive::Archive::get].
    async fn get(&self, identifier: Identifier<'_, K>) -> Result<Option<V>, Error> {
        self.gets.inc();

        match identifier {
            Identifier::Index(index) => self.get_index(index).await,
            Identifier::Key(key) => self.get_key(key).await,
        }
    }

    /// See [crate::archive::Archive::has].
    async fn has(&self, identifier: Identifier<'_, K>) -> Result<bool, Error> {
        self.has.inc();

        match identifier {
            Identifier::Index(index) => Ok(self.ordinal.has(index)),
            Identifier::Key(key) => Ok(self.freezer.has(key).await?),
        }
    }

    /// See [crate::archive::Archive::sync].
    async fn sync(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        self.syncs.inc();

        // Note the sections this sync flushes.
        let flushed: (Vec<u64>, Vec<u64>) = (
            self.ordinal.pending().collect(),
            self.freezer.modified().collect(),
        );

        // Sync journal and ordinal
        let ((freezer, checkpoint), ordinal) = try_join!(
            self.freezer.sync().map_err(Error::from),
            self.ordinal.sync().map_err(Error::from)
        )?;
        self.freezer = freezer;
        self.ordinal = ordinal;

        // Publish the freezer checkpoint with a single metadata sync after the
        // freezer and ordinal state are durable.
        let freezer_key = U64::new(FREEZER_PREFIX, 0);
        self.metadata = self
            .metadata
            .put_sync(freezer_key, Record::Freezer(checkpoint))
            .await?;

        // Show readers what this sync flushed.
        let (cursors, values) = flushed;
        Self::capture(
            self.publisher.view_mut(),
            &mut self.keys,
            &self.ordinal,
            &self.freezer,
            cursors,
            values,
        );
        self.publisher.publish();

        Ok(self)
    }

    /// See [crate::archive::Archive::next_gap].
    fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>) {
        self.ordinal.next_gap(index)
    }

    /// See [crate::archive::Archive::missing_items].
    fn missing_items(&self, index: u64, max: usize) -> Vec<u64> {
        self.ordinal.missing_items(index, max)
    }

    /// See [crate::archive::Archive::ranges].
    fn ranges(&self) -> impl Iterator<Item = (u64, u64)> {
        self.ordinal.ranges()
    }

    /// See [crate::archive::Archive::ranges_from].
    fn ranges_from(&self, from: u64) -> impl Iterator<Item = (u64, u64)> {
        self.ordinal.ranges_from(from)
    }

    /// See [crate::archive::Archive::first_index].
    fn first_index(&self) -> Option<u64> {
        self.ordinal.first_index()
    }

    /// See [crate::archive::Archive::last_index].
    fn last_index(&self) -> Option<u64> {
        self.ordinal.last_index()
    }

    /// See [crate::archive::Archive::destroy].
    async fn destroy(self) -> Result<(), Error> {
        // Remove the commit record first: whatever an interrupted destroy leaves behind is then
        // uncommitted relative to any surviving commit record, and the next init discards it.
        self.metadata.destroy().await?;

        // The stores it named now hold only uncommitted data, so they can be removed in any order.
        self.ordinal.destroy().await?;
        self.freezer.destroy().await?;
        Ok(())
    }
}

/// An immutable key-value store for ordered data with a minimal memory footprint.
///
/// Mutating functions consume the archive and return it only on success: an error (or a
/// dropped future) destroys the handle.
pub struct Archive<E: Context, K: Array, V: CodecShared>(Box<Inner<E, K, V>>);

impl<E: Context, K: Array, V: CodecShared> std::fmt::Debug for Archive<E, K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("first_index", &self.0.first_index())
            .field("last_index", &self.0.last_index())
            .finish_non_exhaustive()
    }
}

impl<E: Context, K: Array, V: CodecShared> Archive<E, K, V> {
    /// Initialize a new [Archive] with the given [Config].
    pub async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        Ok(Self(Box::new(Inner::init(context, cfg).await?)))
    }

    /// Read the bucket head and pin its key and value sections. The returned lookup
    /// survives later writes and archive drop. Finish it before reopening the archive.
    /// Buffered writes require a live lookup.
    pub async fn prepare_read_by_key(
        &self,
        key: K,
    ) -> Result<Lookup<impl Future<Output = Result<Option<V>, Error>> + Send + use<E, K, V>>, Error>
    {
        // The live table can reach records beyond the last published flush.
        let inner = &self.0;
        if inner.freezer.modified().next().is_some() {
            return Ok(Lookup::Fallback);
        }
        inner.gets.inc();
        let Some(read) = inner.freezer.prepare_key(key, &inner.keys).await? else {
            return Ok(Lookup::Missing);
        };

        // Both maps describe the same flush, even if a new value replaces this key.
        let values = inner.publisher.view().values.clone();
        Ok(Lookup::Read(async move {
            let Some(cursor) = read.await? else {
                return Ok(None);
            };
            let section = values
                .get(cursor.section())
                .ok_or(crate::journal::Error::SectionOutOfRange(cursor.section()))?;
            Ok(Some(section.get(cursor.offset(), cursor.size()).await?))
        }))
    }

    /// Returns a shareable handle for reads by index.
    pub fn reader(&self) -> Reader<E, V> {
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
/// A reader sees the state published by the latest completed sync.
///
/// ```text
/// archive:  put(7) ........ sync ........ put(8), sync in progress ........ drop
/// reader:      get(7): miss    get(7): value    get(7): value, get(8): miss    get(7): miss
/// ```
///
/// - A [sync](crate::archive::Archive::sync) or [start_sync](crate::archive::Archive::start_sync)
///   publishes its writes by the time it returns. Earlier values stay readable throughout the sync.
/// - A lookup of an unpublished index returns `None` without reading the blob. Decoding errors
///   propagate as they do for [get](crate::archive::Archive::get).
/// - Dropping the archive makes new reads miss. Reads in flight keep their view. Finish or cancel
///   them before reopening the archive.
///
/// Clones share the latest view. Reads and writes can perform I/O concurrently.
pub struct Reader<E: Context, V: CodecShared> {
    latest: Latest<View<E, V>>,
    items_per_section: u64,

    // Only the archive keeps the counters registered.
    gets: raw::Counter,
    has: raw::Counter,
}

impl<E: Context, V: CodecShared> Clone for Reader<E, V> {
    fn clone(&self) -> Self {
        Self {
            latest: self.latest.clone(),
            items_per_section: self.items_per_section,
            gets: self.gets.clone(),
            has: self.has.clone(),
        }
    }
}

impl<E: Context, V: CodecShared> Reader<E, V> {
    /// Whether `view` lists `index`.
    fn lists(&self, view: &View<E, V>, index: u64) -> bool {
        view.present
            .get(index / self.items_per_section)
            .is_some_and(|slots| slots.contains(index % self.items_per_section))
    }

    /// Retrieve the value stored at `index`, or `None` if the reader does not see one.
    pub async fn get(&self, index: u64) -> Result<Option<V>, Error> {
        // Hold the loaded view until the read ends, so the record and its value are read
        // through the same flush.
        self.gets.inc();
        let Some(view) = self.latest.load() else {
            return Ok(None);
        };
        if !self.lists(&view, index) {
            return Ok(None);
        }

        // A listed index has a flushed record and a flushed value, so neither can be absent.
        let cursor = view
            .cursors
            .get(index / self.items_per_section)
            .expect("the section of a listed index must be captured")
            .get(index % self.items_per_section)
            .await?
            .ok_or(ordinal::Error::InvalidRecord(index))?;
        let values = view
            .values
            .get(cursor.section())
            .ok_or(crate::journal::Error::SectionOutOfRange(cursor.section()))?;
        Ok(Some(values.get(cursor.offset(), cursor.size()).await?))
    }

    /// Check whether the reader sees a value stored at `index`.
    pub fn has(&self, index: u64) -> bool {
        self.has.inc();
        self.latest
            .load()
            .is_some_and(|view| self.lists(&view, index))
    }
}

impl<E: Context, K: Array, V: CodecShared> crate::archive::Archive for Archive<E, K, V> {
    type Key = K;
    type Value = V;

    async fn put(mut self, index: u64, key: K, data: &V) -> Result<Self, Error> {
        self.0 = self.0.put(index, key, data).await?;
        Ok(self)
    }

    async fn get(&self, identifier: Identifier<'_, K>) -> Result<Option<V>, Error> {
        self.0.get(identifier).await
    }

    async fn has(&self, identifier: Identifier<'_, K>) -> Result<bool, Error> {
        self.0.has(identifier).await
    }

    async fn sync(mut self) -> Result<Self, Error> {
        self.0 = self.0.sync().await?;
        Ok(self)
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

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;

    commonware_conformance::conformance_tests! {
        CodecConformance<Record>
    }
}
