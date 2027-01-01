//! An append-only log for storing arbitrary variable length items.
//!
//! `segmented::Journal` is an append-only log for storing arbitrary variable length data on disk. In
//! addition to replay, stored items can be directly retrieved given their section number and offset
//! within the section.
//!
//! # Format
//!
//! Data stored in `Journal` is persisted in one of many Blobs within a caller-provided `partition`.
//! The particular [Blob] in which data is stored is identified by a `section` number (`u64`).
//! Within a `section`, data is appended as an `item` with the following format:
//!
//! ```text
//! +---+---+---+---+---+---+---+---+
//! |       0 ~ 4       |    ...    |
//! +---+---+---+---+---+---+---+---+
//! | Size (varint u32) |   Data    |
//! +---+---+---+---+---+---+---+---+
//! ```
//!
//! # Open Blobs
//!
//! `Journal` uses 1 `commonware-storage::Blob` per `section` to store data. All `Blobs` in a given
//! `partition` are kept open during the lifetime of `Journal`. If the caller wishes to bound the
//! number of open `Blobs`, they can group data into fewer `sections` and/or prune unused
//! `sections`.
//!
//! # Sync
//!
//! Data written to `Journal` may not be immediately persisted to `Storage`. It is up to the caller
//! to determine when to force pending data to be written to `Storage` using the `sync` (or
//! `sync_all`) method.
//!
//! # Pruning
//!
//! All data appended to `Journal` must be assigned to some `section` (`u64`). This assignment
//! allows the caller to prune data from `Journal` by specifying a minimum `section` number. This
//! could be used, for example, by some blockchain application to prune old blocks.
//!
//! # Replay
//!
//! Opening a `Journal` requires replaying all of its data. Applications commonly use the replay
//! to recover some in-memory state, and `Journal` is heavily optimized for this pattern.
//! [Journal::init] returns a [Recovery] yielding all items in order of their `section` and
//! `offset`, and [Recovery::finish] returns the journal once the recovery is exhausted.
//!
//! # Compression
//!
//! [Journal] supports optional zstd compression through [Config::compression]. Keep the choice
//! between `None` and `Some(_)` fixed while stored items are retained. Only the compression level
//! may change between initializations when compression is enabled.
//!
//! # Example
//!
//! ```rust
//! use commonware_runtime::{
//!     Spawner, Runner, ReadOptions, deterministic, buffer::paged::CacheRef,
//! };
//! use commonware_storage::journal::segmented::variable::{Journal, Config};
//! use commonware_utils::{NZUsize, NZU16};
//!
//! let executor = deterministic::Runner::default();
//! executor.start(|context| async move {
//!     // Create a page cache
//!     let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(10));
//!
//!     // Open the journal and replay its items
//!     let mut recovery = Journal::<_, u64>::init(context, Config {
//!         partition: "partition".into(),
//!         compression: None,
//!         codec_config: (),
//!         page_cache,
//!         write_buffer: NZUsize!(1024 * 1024),
//!         replay_buffer: NZUsize!(4096),
//!     }, ReadOptions::default()).await.unwrap();
//!     while let Some(item) = recovery.next().await {
//!         let (section, offset, _, item) = item.unwrap();
//!         println!("section {section} offset {offset}: {item}");
//!     }
//!     let journal = recovery.finish().unwrap();
//!
//!     // Append data to the journal
//!     let (journal, _, _) = journal.append(1, &128).await.unwrap();
//!
//!     // Sync the journal
//!     journal.sync_all().await.unwrap();
//! });
//! ```

use super::manager::{
    BufferFactory, Config as ManagerConfig, LiveFactory, Manager, RecoveryFactory,
};
use crate::{
    journal::{
        Error,
        frame::{
            FrameInfo, Limited, UncompressedFrame, decode_item, decode_length_prefix,
            encode_compressed_frame_into, find_frame, read_frame_at,
        },
    },
    view::{Latest, Publisher},
};
use bytes::Bytes;
use commonware_codec::{
    Codec, CodecShared, Copying, Encode as _, Read, varint::MAX_U32_VARINT_SIZE,
};
use commonware_runtime::{
    Blob, Buf, Error as RError, Handle, IoBuf, Metrics, ReadOptions, Storage,
    buffer::paged::{CacheRef, Replay as BlobReplay, Sealed, Writer},
};
use commonware_utils::radix::Map;
use std::{collections::VecDeque, num::NonZeroUsize, ops::Range};
use tracing::{trace, warn};

// Cap eager reservations from iterator hints. Larger batches grow as needed.
const MAX_INITIAL_CAPACITY: usize = 16 * 1024;

/// Configuration for `Journal` storage.
#[derive(Clone)]
pub struct Config<C> {
    /// The `commonware-runtime::Storage` partition to use
    /// for storing journal blobs.
    pub partition: String,

    /// Optional compression level (using `zstd`) to apply to data before storing.
    pub compression: Option<u8>,

    /// The codec configuration to use for encoding and decoding items.
    pub codec_config: C,

    /// The page cache to use for caching data.
    pub page_cache: CacheRef,

    /// The size of the write buffer to use for each blob.
    pub write_buffer: NonZeroUsize,

    /// The size of the buffer used to replay each blob when the journal opens, through the
    /// [Recovery] that [Journal::init] returns or inside [Journal::init_at_most].
    pub replay_buffer: NonZeroUsize,
}

/// State for replaying a single section's blob.
struct SectionReplay<B: Blob> {
    section: u64,
    reader: BlobReplay<B>,

    /// End of the last decoded item, where the next item starts.
    offset: u64,
}

/// Recovery owns the state directly. Publication boxes it to keep [Journal] pointer-sized.
struct Inner<E: Storage + Metrics, V: Codec, F: BufferFactory<E::Blob> = LiveFactory> {
    manager: Manager<E, F>,

    /// Only journals with concurrent readers capture section tails.
    publisher: Option<Publisher<Map<Sealed<E::Blob>>>>,

    /// Compression level (if enabled).
    compression: Option<u8>,

    /// Codec configuration.
    codec_config: V::Cfg,
}

impl<E: Storage + Metrics, V: CodecShared> Inner<E, V, RecoveryFactory> {
    /// See [Journal::init].
    async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        let manager_cfg = ManagerConfig {
            partition: cfg.partition,
            factory: RecoveryFactory {
                write_buffer: cfg.write_buffer,
                page_cache_ref: cfg.page_cache,
            },
        };
        let manager = Manager::init(context, manager_cfg).await?;
        Ok(Self {
            manager,
            publisher: None,
            compression: cfg.compression,
            codec_config: cfg.codec_config,
        })
    }

    /// Consumes the opened journal into a [Recovery] over every section from offset zero.
    async fn recover(
        mut self,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<Recovery<E, V>, Error> {
        // Capture independent replay views while returning each writer to the manager.
        let mut sections = VecDeque::new();
        let replayed: Vec<_> = self.manager.sections().collect();
        for section in replayed {
            let blob = self.manager.take(section).await?;
            let (blob, reader) = blob.replay(buffer, read_options).await?;
            self.manager.put(section, blob);
            sections.push_back(SectionReplay {
                section,
                reader,
                offset: 0,
            });
        }
        let finished = sections.is_empty();
        Ok(Recovery {
            journal: self,
            sections,
            buffer,
            read_options,
            finished,
            errored: false,
            repairing: false,
            in_progress: false,
        })
    }
}

impl<E: Storage + Metrics, V: CodecShared> Inner<E, V> {
    /// Reads an item from the blob at the given offset.
    async fn read(
        compressed: bool,
        cfg: &V::Cfg,
        blob: &Writer<E::Blob>,
        offset: u64,
    ) -> Result<(u64, u32, V), Error> {
        read_frame_at(blob, offset, cfg, compressed).await
    }

    /// See [Journal::append].
    async fn append(&mut self, section: u64, item: &V) -> Result<(u64, u32), Error> {
        // Size and validate the frame before creating the section so a rejected item leaves no
        // empty section.
        let (offset, item_len) = if let Some(level) = self.compression {
            // Buffer compressed output to determine its length before appending the frame.
            let mut buf = Vec::new();
            let item_len = encode_compressed_frame_into(level, item, &mut buf)?;
            let blob = self.manager.get_or_create(section).await?;
            let offset = match blob.try_append(&buf) {
                Some(offset) => offset,
                None => {
                    // Return the writer to the manager only after the owned append succeeds.
                    let blob = self.manager.take(section).await?;
                    let (blob, offset) = blob.append_owned(IoBuf::from(buf)).await?;
                    self.manager.put(section, blob);
                    offset
                }
            };
            (offset, item_len)
        } else {
            // Encode directly into the write buffer when the frame fits.
            let frame = UncompressedFrame::new(item)?;
            let blob = self.manager.get_or_create(section).await?;
            let offset = match blob.try_append_value(&frame) {
                Some(offset) => offset,
                None => {
                    // Return the writer to the manager only after the owned append succeeds.
                    let blob = self.manager.take(section).await?;
                    let (blob, offset) = blob.append_owned(frame.encode_mut().into()).await?;
                    self.manager.put(section, blob);
                    offset
                }
            };
            (offset, frame.item_len)
        };
        trace!(blob = section, offset, "appended item");
        Ok((offset, item_len))
    }

    /// See [Journal::get].
    async fn get(&self, section: u64, offset: u64) -> Result<V, Error> {
        let blob = self
            .manager
            .get(section)?
            .ok_or(Error::SectionOutOfRange(section))?;

        // Perform a multi-op read.
        let (_, _, item) =
            Self::read(self.compression.is_some(), &self.codec_config, blob, offset).await?;
        Ok(item)
    }

    /// See [Journal::get_many].
    async fn get_many(
        &self,
        section: u64,
        offsets: impl IntoIterator<Item = u64, IntoIter: Send> + Send,
    ) -> Result<Vec<V>, Error> {
        let mut offsets = offsets.into_iter().peekable();
        if offsets.peek().is_none() {
            return Ok(Vec::new());
        }
        let blob = self
            .manager
            .get(section)?
            .ok_or(Error::SectionOutOfRange(section))?;

        let compressed = self.compression.is_some();
        let cfg = &self.codec_config;
        let mut items = Vec::with_capacity(offsets.size_hint().0.min(MAX_INITIAL_CAPACITY));
        for offset in offsets {
            let (_, _, item) = Self::read(compressed, cfg, blob, offset).await?;
            items.push(item);
        }
        Ok(items)
    }

    /// See [Journal::try_get_sync].
    fn try_get_sync(&self, section: u64, offset: u64) -> Option<V> {
        let blob = self.manager.get(section).ok()??;
        let remaining = blob.size().checked_sub(offset)?;
        let header_len = usize::try_from(remaining.min(MAX_U32_VARINT_SIZE as u64)).ok()?;
        if header_len == 0 {
            return None;
        }

        // Read the varint header to determine item size.
        let mut header = [0u8; MAX_U32_VARINT_SIZE];
        if !blob.try_read_sync_into(&mut header[..header_len], offset) {
            return None;
        }
        let (_, frame_info) = find_frame(&header[..header_len], offset).ok()?;
        let (varint_len, data_len) = match frame_info {
            FrameInfo::Complete {
                varint_len,
                data_len,
            } => (varint_len, data_len),
            FrameInfo::Incomplete {
                varint_len,
                total_len,
                ..
            } => (varint_len, total_len),
        };
        let item_len = varint_len.checked_add(data_len)?;
        if item_len > usize::try_from(remaining).ok()? {
            return None;
        }

        // If the full item fits in the header read, decode directly.
        let compressed = self.compression.is_some();
        if item_len <= header_len {
            return decode_item::<V>(
                Copying(&header[varint_len..varint_len + data_len]),
                &self.codec_config,
                compressed,
            )
            .ok();
        }

        // Otherwise try reading the full item from cache. The buffer holds exactly the frame, so
        // skipping the varint leaves the item.
        let mut buf = vec![0u8; item_len];
        if !blob.try_read_sync_into(&mut buf, offset) {
            return None;
        }
        let mut buf = Bytes::from(buf);
        buf.advance(varint_len);
        decode_item::<V>(buf, &self.codec_config, compressed).ok()
    }

    /// See [Journal::size].
    fn size(&self, section: u64) -> Result<u64, Error> {
        self.manager.size(section)
    }

    /// See [Journal::sync].
    async fn sync(mut self: Box<Self>, sections: impl crate::Sections) -> Result<Box<Self>, Error> {
        self.manager = self.manager.sync(sections).await?;
        Ok(self)
    }

    /// See [Journal::start_sync].
    async fn start_sync(
        mut self: Box<Self>,
        sections: impl crate::Sections,
    ) -> Result<(Box<Self>, Handle<()>), Error> {
        let (manager, handle) = self.manager.start_sync(sections).await?;
        self.manager = manager;
        Ok((self, handle))
    }

    /// See [Journal::sync_all].
    async fn sync_all(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        self.manager = self.manager.sync_all().await?;
        Ok(self)
    }

    /// See [Journal::prune].
    async fn prune(mut self: Box<Self>, min: u64) -> Result<(Box<Self>, bool), Error> {
        let (manager, pruned) = self.manager.prune(min).await?;
        self.manager = manager;
        if pruned && let Some(publisher) = &mut self.publisher {
            publisher.view_mut().remove_below(min);
            publisher.publish();
        }
        Ok((self, pruned))
    }

    /// See [Journal::pruned].
    const fn pruned(&self, section: u64) -> bool {
        self.manager.pruned(section)
    }

    /// See [Journal::oldest_section].
    fn oldest_section(&self) -> Option<u64> {
        self.manager.oldest_section()
    }

    /// See [Journal::newest_section].
    fn newest_section(&self) -> Option<u64> {
        self.manager.newest_section()
    }

    /// See [Journal::is_empty].
    fn is_empty(&self) -> bool {
        self.manager.is_empty()
    }

    /// See [Journal::num_sections].
    fn num_sections(&self) -> usize {
        self.manager.num_sections()
    }

    /// See [Journal::destroy].
    async fn destroy(self) -> Result<(), Error> {
        self.manager.destroy().await
    }

    /// See [Journal::clear].
    async fn clear(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        self.manager = self.manager.clear().await?;
        if let Some(publisher) = &mut self.publisher {
            *publisher.view_mut() = Map::new();
            publisher.publish();
        }
        Ok(self)
    }
}

/// A segmented journal with variable-size entries.
///
/// Each section is stored in a separate blob. Items are length-prefixed with a varint.
///
/// # Repair
///
/// Like
/// [sqlite](https://github.com/sqlite/sqlite/blob/8658a8df59f00ec8fcfea336a2a6a4b5ef79d2ee/src/wal.c#L1504-L1505)
/// and
/// [rocksdb](https://github.com/facebook/rocksdb/blob/0c533e61bc6d89fdf1295e8e0bcee4edb3aef401/include/rocksdb/options.h#L441-L445),
/// a section ends at its last complete item: replay truncates a torn page or an incomplete
/// trailing item to the end of the item before it. A complete item that fails to decode is not
/// repaired. Replay returns its error and the recovery cannot finish.
///
/// This relies on the [crash guarantees of `Blob`](commonware_runtime::Blob#durability).
/// A torn append preserves the synced bytes and their checksum. Each section syncs independently,
/// so a tear can occur even in a section followed by a durable one. If storage silently changes
/// synced bytes, recovery can mistake the damage for a torn append and discard synced items.
///
/// Because any blob could have trailing bytes, [Journal::init] returns a [Recovery] that replays
/// and repairs every section from its start, and the journal is available only once that replay
/// completes.
///
/// Mutating functions consume the journal and return it only on success: an error (or a dropped
/// future) destroys the handle. Mutations on pruned sections fail with
/// [Error::AlreadyPrunedToSection] without mutating. Check [Journal::pruned] first to keep the
/// handle.
pub struct Journal<E: Storage + Metrics, V: Codec>(Box<Inner<E, V>>);

/// Reads published records while the journal owner keeps appending.
///
/// ```text
/// writer    append A   publish   append B   publish   prune
/// reader       -          A         A         A B       -
/// ```
///
/// A read holds only its section across I/O. It can finish after pruning, clearing or dropping
/// the journal. New reads then miss the removed records. Finish or drop outstanding reads before
/// reopening the partition.
pub struct Reader<B: Blob, V: Codec> {
    sections: Latest<Map<Sealed<B>>>,
    compressed: bool,
    codec_config: V::Cfg,
}

impl<B: Blob, V: Codec> Clone for Reader<B, V> {
    fn clone(&self) -> Self {
        Self {
            sections: self.sections.clone(),
            compressed: self.compressed,
            codec_config: self.codec_config.clone(),
        }
    }
}

impl<B: Blob, V: CodecShared> Reader<B, V> {
    /// Read at an offset returned by append or replay. Returns `None` outside the published extent.
    pub async fn get(&self, section: u64, offset: u64) -> Result<Option<V>, Error> {
        let Some(blob) = self.sections.load().and_then(|s| s.get(section).cloned()) else {
            return Ok(None);
        };
        if offset >= blob.size() {
            return Ok(None);
        }
        let (_, _, item) =
            read_frame_at(&blob, offset, &self.codec_config, self.compressed).await?;
        Ok(Some(item))
    }
}

impl<E: Storage + Metrics, V: CodecShared> std::fmt::Debug for Journal<E, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("oldest_section", &self.oldest_section())
            .field("newest_section", &self.newest_section())
            .finish_non_exhaustive()
    }
}

impl<E: Storage + Metrics, V: CodecShared> Journal<E, V> {
    /// Open a concurrent reader. The first call captures all sections, including replayed data.
    /// Further calls share the same view. Call [Self::publish] to expose subsequent appends.
    ///
    /// Capture performs no I/O. It fails with [Error::SectionNotFlushed] if a full page is
    /// still buffered. Calling this immediately after [Recovery::finish] always succeeds.
    pub fn reader(&mut self) -> Result<Reader<E::Blob, V>, Error> {
        let publisher = match &self.0.publisher {
            Some(publisher) => publisher,
            None => {
                let mut sections = Map::new();
                for section in self.0.manager.sections() {
                    sections.insert(section, Self::capture(&self.0.manager, section)?);
                }
                self.0.publisher.insert(Publisher::new(sections))
            }
        };
        Ok(Reader {
            sections: publisher.latest(),
            compressed: self.0.compression.is_some(),
            codec_config: self.0.codec_config.clone(),
        })
    }

    /// Pin a section without I/O. A snapshot can copy the partial tail only
    /// after the writer has flushed every full page.
    fn capture(manager: &Manager<E, LiveFactory>, section: u64) -> Result<Sealed<E::Blob>, Error> {
        manager
            .get(section)?
            .ok_or(Error::SectionOutOfRange(section))?
            .try_snapshot()
            .ok_or(Error::SectionNotFlushed(section))
    }

    /// Expose this section's appended records to readers without I/O. Full pages share storage
    /// and the page cache. Only the partial last page is copied. Before [Self::reader] this is a
    /// no-op. Publication alone does not make records durable.
    ///
    /// Returns [Error::SectionNotFlushed] if a full page is still buffered. [Self::sync] and
    /// [Self::start_sync] flush these pages.
    pub fn publish(&mut self, section: u64) -> Result<(), Error> {
        if let Some(publisher) = &mut self.0.publisher {
            let snapshot = Self::capture(&self.0.manager, section)?;
            publisher.view_mut().insert(section, snapshot);
            publisher.publish();
        }
        Ok(())
    }

    /// Open through `(section, logical byte end)` and remove later sections.
    ///
    /// An end inside an item rounds down. All retained data is validated before returning.
    /// Nothing above the page containing the bound is read, and later sections are removed
    /// without being opened. Every blob name in the partition must still decode as a section
    /// number, including those above the bound.
    pub async fn init_at_most(
        context: E,
        cfg: Config<V::Cfg>,
        section: u64,
        end: u64,
    ) -> Result<Self, Error> {
        // Remove later sections before opening writers so replay stays within the requested pages.
        let replay_buffer = cfg.replay_buffer;
        let mut end = end;
        super::manager::truncate_paged_tail(
            &context,
            &cfg.partition,
            cfg.page_cache.page_size(),
            section,
            end,
        )
        .await?;
        let mut journal = Inner::<E, V, RecoveryFactory>::init(context, cfg).await?;

        // Resolve a torn page before truncation tries to rewrite its partial checksum.
        if let Some(blob) = journal.manager.get(section)?
            && end > 0
            && end < blob.size()
        {
            end = end.min(
                blob.recoverable_prefix_len_at_most(0, end, replay_buffer, ReadOptions::default())
                    .await?,
            );
        }

        // Replay the retained bytes to find the last complete frame.
        journal.manager = journal.manager.truncate_pending(section, end).await?;
        let mut recovery = journal
            .recover(replay_buffer, ReadOptions::default())
            .await?;
        while let Some(item) = recovery.next().await {
            item?;
        }
        recovery.finish()
    }

    /// Opens every section and returns the [Recovery] that replays them in order.
    ///
    /// The caller must drain it and call [Recovery::finish] to obtain the journal. Each section
    /// is replayed from offset zero with a buffer of [Config::replay_buffer] bytes, allocated
    /// lazily as the recovery advances. Every backing blob read performed by the recovery uses
    /// `read_options`, including reads after advancing to another section.
    pub async fn init(
        context: E,
        cfg: Config<V::Cfg>,
        read_options: ReadOptions,
    ) -> Result<Recovery<E, V>, Error> {
        let buffer = cfg.replay_buffer;
        let journal = Inner::<E, V, RecoveryFactory>::init(context, cfg).await?;
        journal.recover(buffer, read_options).await
    }

    /// Appends an item to `Journal` in a given `section`, returning the offset
    /// where the item was written and the size of the item (which may differ
    /// from the raw encoded size if compression is enabled).
    ///
    /// The item's frame ends at the section's new [Self::size].
    pub async fn append(mut self, section: u64, item: &V) -> Result<(Self, u64, u32), Error> {
        let (offset, item_len) = self.0.append(section, item).await?;
        Ok((self, offset, item_len))
    }

    /// Retrieves an item from `Journal` at a given `section` and `offset`.
    ///
    /// # Errors
    ///  - [Error::AlreadyPrunedToSection] if the requested `section` has been pruned during the
    ///    current execution.
    ///  - [Error::SectionOutOfRange] if the requested `section` is empty (i.e. has never had any
    ///    data appended to it, or has been pruned in a previous execution).
    ///  - An invalid `offset` for a given section (that is, an offset that doesn't correspond to a
    ///    previously appended item) will result in an error, with the specific type being
    ///    undefined.
    pub async fn get(&self, section: u64, offset: u64) -> Result<V, Error> {
        self.0.get(section, offset).await
    }

    /// Read multiple items from the same section.
    ///
    /// Offsets should be sorted in ascending order.
    pub async fn get_many(
        &self,
        section: u64,
        offsets: impl IntoIterator<Item = u64, IntoIter: Send> + Send,
    ) -> Result<Vec<V>, Error> {
        self.0.get_many(section, offsets).await
    }

    /// Get an item if it can be done synchronously (e.g. without I/O), returning `None` otherwise.
    pub fn try_get_sync(&self, section: u64, offset: u64) -> Option<V> {
        self.0.try_get_sync(section, offset)
    }

    /// Gets the size of the journal for a specific section.
    ///
    /// Returns 0 if the section does not exist.
    pub fn size(&self, section: u64) -> Result<u64, Error> {
        self.0.size(section)
    }

    /// Ensures the given `sections` are synced to the underlying store.
    ///
    /// If a selected section does not exist (and has not been pruned), no error will be
    /// returned.
    pub async fn sync(mut self, sections: impl crate::Sections) -> Result<Self, Error> {
        self.0 = self.0.sync(sections).await?;
        Ok(self)
    }

    /// Start syncing the given `sections` to storage.
    ///
    /// An error reported by the returned [Handle] is fatal to the journal: the caller
    /// must stop using the returned journal.
    pub async fn start_sync(
        mut self,
        sections: impl crate::Sections,
    ) -> Result<(Self, Handle<()>), Error> {
        let (inner, handle) = self.0.start_sync(sections).await?;
        self.0 = inner;
        Ok((self, handle))
    }

    /// Syncs all open sections.
    pub async fn sync_all(mut self) -> Result<Self, Error> {
        self.0 = self.0.sync_all().await?;
        Ok(self)
    }

    /// Evict complete pages before the first frame the section owner still needs.
    #[commonware_macros::stability(ALPHA)]
    pub(crate) fn prune_prefix(&self, section: u64, offset: u64) -> Result<(), Error> {
        if let Some(blob) = self.0.manager.get(section)? {
            blob.prune(offset);
        }
        Ok(())
    }

    /// Remove sections below `min` and reject access to them, even if none exist yet.
    /// The floor only advances until [Self::clear] or reopen. Returns true if any section
    /// was removed.
    pub async fn prune(mut self, min: u64) -> Result<(Self, bool), Error> {
        let (inner, pruned) = self.0.prune(min).await?;
        self.0 = inner;
        Ok((self, pruned))
    }

    /// Returns true when `section` is below the prune floor.
    ///
    /// [Self::clear] and reopening the journal reset the floor.
    pub fn pruned(&self, section: u64) -> bool {
        self.0.pruned(section)
    }

    /// Returns the number of the oldest section in the journal.
    pub fn oldest_section(&self) -> Option<u64> {
        self.0.oldest_section()
    }

    /// Returns the number of the newest section in the journal.
    pub fn newest_section(&self) -> Option<u64> {
        self.0.newest_section()
    }

    /// Returns true if no sections exist.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the number of sections.
    pub fn num_sections(&self) -> usize {
        self.0.num_sections()
    }

    /// Removes any underlying blobs created by the journal.
    pub async fn destroy(self) -> Result<(), Error> {
        self.0.destroy().await
    }

    /// Clear all data, resetting the journal to an empty state.
    ///
    /// Unlike `destroy`, this keeps the journal alive so it can be reused.
    pub async fn clear(mut self) -> Result<Self, Error> {
        self.0 = self.0.clear().await?;
        Ok(self)
    }
}

/// Startup recovery returned by [Journal::init].
///
/// Yields `(section, offset, size, item)` in order and repairs invalid trailing data as it is
/// encountered. Dropping it before [Recovery::finish] destroys the handle, and the owner must
/// initialize again.
pub struct Recovery<E: Storage + Metrics, V: Codec> {
    journal: Inner<E, V, RecoveryFactory>,
    sections: VecDeque<SectionReplay<E::Blob>>,
    buffer: NonZeroUsize,
    read_options: ReadOptions,
    finished: bool,
    errored: bool,
    repairing: bool,
    in_progress: bool,
}

impl<E: Storage + Metrics, V: CodecShared> Recovery<E, V> {
    /// Validate that the front section's checksum failure is a repairable torn page, returning
    /// the truncation target.
    async fn plan_repair(&mut self, source: RError) -> Result<u64, Error> {
        // Only a checksum failure is repairable: it marks a torn write, while any other error
        // is an I/O failure this repair must not mask.
        if !matches!(source, RError::InvalidChecksum) {
            return Err(source.into());
        }

        // The bytes already replayed are validated: they bound the truncation from below.
        let current = self.sections.front().expect("replayed section is present");
        let section = current.section;
        let size = current.reader.blob_size();
        let offset = current.offset;

        // Validate forward from the replayed prefix. Only a failed or cancelled repair can
        // leave the section without a writer, and either ends replay.
        let recoverable = self
            .journal
            .manager
            .get(section)?
            .expect("replayed section is present")
            .recoverable_prefix_len(offset, self.buffer, self.read_options)
            .await?;

        // A whole-blob recoverable prefix means the checksum failure did not come from a torn
        // page: surface the original error instead of truncating valid data.
        if recoverable >= size {
            return Err(source.into());
        }

        // The cut must not drop below the validated replay prefix: that would lose data the
        // replay already handed out.
        if recoverable < offset {
            return Err(Error::ItemOutOfRange(offset));
        }

        Ok(recoverable)
    }

    /// Repair a torn page discovered by ordered replay and resume at the last complete item.
    async fn repair(&mut self, source: RError) -> Result<(), Error> {
        // A rejected plan mutates nothing: drop the damaged section and surface its error.
        let recoverable = match self.plan_repair(source).await {
            Ok(target) => target,
            Err(err) => {
                self.sections.pop_front();
                return Err(err);
            }
        };

        let current = self.sections.front().expect("replayed section is present");
        let (section, offset) = (current.section, current.offset);
        warn!(
            section,
            invalid_size = current.reader.blob_size(),
            new_size = recoverable,
            "torn page detected: truncating"
        );

        // Mark the repair incomplete until a new reader has replaced the stale view.
        self.repairing = true;
        let current = self
            .sections
            .pop_front()
            .expect("repaired section is present");
        drop(current.reader);
        let writer = self.journal.manager.take(section).await?;
        let writer = writer.truncate(recoverable).await?;
        let (writer, mut reader) = writer.replay(self.buffer, self.read_options).await?;
        self.journal.manager.put(section, writer);
        reader.seek_to(offset)?;
        self.sections.push_front(SectionReplay {
            section,
            reader,
            offset,
        });
        self.repairing = false;
        Ok(())
    }

    /// Truncate the front section to its validated prefix and make the repair durable.
    async fn repair_tail(&mut self, message: &'static str) -> Result<(), Error> {
        let current = self.sections.front().expect("replayed section is present");
        let (section, offset) = (current.section, current.offset);
        warn!(blob = section, new_size = offset, "{message}");

        // Tail repair is exceptional. Make it durable immediately so callers do not need to
        // track replay-time repaired sections separately. Mark the repair incomplete until
        // it is durable.
        self.repairing = true;
        let writer = self.journal.manager.take(section).await?;
        let writer = writer.truncate(offset).await?;
        self.journal.manager.put(section, writer);
        self.repairing = false;
        Ok(())
    }

    /// Returns the next `(section, offset, size, item)`, or `None` once every section is
    /// exhausted.
    ///
    /// An error ends the section that produced it, and iteration continues with the next section.
    /// Errors while mutating storage to repair a section end the replay. Dropping a pending call
    /// also ends it. The next call returns [Error::ReplayInterrupted] and [Self::finish] fails.
    pub async fn next(&mut self) -> Option<Result<(u64, u64, u32, V), Error>> {
        let result = self.next_as::<V>(|cfg| cfg).await?;
        Some(result.map(|(section, frame, size, item)| (section, frame.start, size, item)))
    }

    /// Read a projection of one complete frame under the same recovery rules as [Self::next].
    /// Returns the frame's byte range in its section in place of its offset.
    pub(crate) async fn next_as<T: Read>(
        &mut self,
        config: impl FnOnce(&V::Cfg) -> &T::Cfg,
    ) -> Option<Result<(u64, Range<u64>, u32, T), Error>> {
        if self.in_progress {
            self.in_progress = false;
            self.repairing = false;
            self.sections.clear();
            return self.fail(Error::ReplayInterrupted);
        }

        // Leave this set if the future is dropped at any await in the replay.
        self.in_progress = true;
        let result = self.next_inner::<T>(config).await;
        self.in_progress = false;
        result
    }

    async fn next_inner<T: Read>(
        &mut self,
        config: impl FnOnce(&V::Cfg) -> &T::Cfg,
    ) -> Option<Result<(u64, Range<u64>, u32, T), Error>> {
        // A failed storage repair may have dropped its writer. Stop after its error.
        if self.repairing {
            self.repairing = false;
            self.sections.clear();
        }
        while let Some(current) = self.sections.front_mut() {
            let blob_size = current.reader.blob_size();

            // Ensure we have enough data for varint header.
            // ensure() returns Ok(false) if exhausted with fewer bytes,
            // but we still try to decode from remaining bytes.
            match current.reader.ensure(MAX_U32_VARINT_SIZE).await {
                Ok(true) => {}
                Ok(false) => {
                    // Reader exhausted - check if buffer is empty
                    if current.reader.remaining() == 0 {
                        self.sections.pop_front();
                        continue;
                    }
                    // Buffer still has data - continue to try decoding
                }
                Err(err) => {
                    if let Err(err) = self.repair(err).await {
                        return self.fail(err);
                    }
                    continue;
                }
            }

            // Try to decode length prefix
            let before_remaining = current.reader.remaining();
            let (item_size, varint_len) = match decode_length_prefix(&mut current.reader) {
                Ok(header) => header,
                Err(err) => {
                    // Could be incomplete varint - check if reader exhausted
                    if current.reader.is_exhausted() || before_remaining < MAX_U32_VARINT_SIZE {
                        // Treat as trailing bytes
                        if current.offset < blob_size
                            && let Err(err) = self
                                .repair_tail("trailing bytes detected: truncating")
                                .await
                        {
                            self.sections.pop_front();
                            return self.fail(err);
                        }
                        self.sections.pop_front();
                        continue;
                    }
                    self.sections.pop_front();
                    return self.fail(err);
                }
            };

            // Ensure we have enough data for item body
            match current.reader.ensure(item_size).await {
                Ok(true) => {}
                Ok(false) => {
                    // Incomplete item at end - truncate
                    if let Err(err) = self.repair_tail("incomplete item at end: truncating").await {
                        self.sections.pop_front();
                        return self.fail(err);
                    }
                    self.sections.pop_front();
                    continue;
                }
                Err(err) => {
                    if let Err(err) = self.repair(err).await {
                        return self.fail(err);
                    }
                    continue;
                }
            }

            // Decode the item without reading past its frame
            let item_offset = current.offset;
            let next_offset = match current
                .offset
                .checked_add(varint_len as u64)
                .and_then(|o| o.checked_add(item_size as u64))
            {
                Some(o) => o,
                None => {
                    self.sections.pop_front();
                    return self.fail(Error::OffsetOverflow);
                }
            };
            match decode_item::<T>(
                Limited::new(&mut current.reader, item_size),
                config(&self.journal.codec_config),
                self.journal.compression.is_some(),
            ) {
                Ok(decoded) => {
                    current.offset = next_offset;
                    return Some(Ok((
                        current.section,
                        item_offset..next_offset,
                        item_size as u32,
                        decoded,
                    )));
                }
                Err(err) => {
                    self.sections.pop_front();
                    return self.fail(err);
                }
            }
        }
        self.finished = true;
        None
    }

    /// Records a yielded error, which is fatal to the journal.
    const fn fail<T>(&mut self, err: Error) -> Option<Result<T, Error>> {
        self.errored = true;
        Some(Err(err))
    }

    /// Returns the journal.
    ///
    /// Fails with [Error::ReplayFailed] when the recovery was not fully drained, yielded an
    /// error, or was interrupted.
    pub fn finish(self) -> Result<Journal<E, V>, Error> {
        // A cancelled or failed replay may have left a section without its writer.
        if self.in_progress || self.errored || !self.finished {
            return Err(Error::ReplayFailed);
        }

        // Once replay has repaired every tail, the writers can evict complete pages.
        Ok(Journal(Box::new(Inner {
            manager: self.journal.manager.publish(),
            publisher: None,
            compression: self.journal.compression,
            codec_config: self.journal.codec_config,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{
        frame::encode_frame_into,
        segmented::manager::tests::{BoundedOpen, FaultedContext, check_interrupted_bounded_open},
    };
    use commonware_codec::{EncodeSize, Write as _, varint::UInt};
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Blob, BufMut, Runner, Storage, Supervisor as _, WriteOptions,
        buffer::paged::corrupt_page,
        deterministic,
        mocks::{
            DelayedReadContext, DelayedSyncContext, Gates, PendingSyncs, ReadGateContext,
            RecordingContext, release_pending_syncs,
        },
    };
    use commonware_utils::{NZU16, NZUsize, probability};
    use std::num::NonZeroU16;

    impl<E: Storage + Metrics, V: CodecShared> Inner<E, V> {
        /// Append raw bytes, which need not form a valid frame, to `section`.
        async fn append_raw(&mut self, section: u64, buf: IoBuf) -> Result<u64, Error> {
            let blob = self.manager.take(section).await?;
            let (blob, offset) = blob.append_owned(buf).await?;
            self.manager.put(section, blob);
            Ok(offset)
        }
    }

    impl<E: Storage + Metrics, V: CodecShared> Journal<E, V> {
        async fn test_reopen_at_most(self, section: u64, end: u64) -> Result<Self, Error> {
            let (context, partition, LiveFactory(factory)) = self.0.manager.test_configuration();
            let cfg = Config {
                partition,
                write_buffer: factory.write_buffer,
                replay_buffer: factory.write_buffer,
                page_cache: factory.page_cache_ref,
                compression: self.0.compression,
                codec_config: self.0.codec_config.clone(),
            };
            _ = self.sync_all().await?;
            Self::init_at_most(context, cfg, section, end).await
        }

        async fn test_reopen_section(self, section: u64, end: u64) -> Result<Self, Error> {
            // Save the configuration and sync all writes before reopening the same partition.
            let (context, partition, LiveFactory(factory)) = self.0.manager.test_configuration();
            let replay_buffer = factory.write_buffer;
            let cfg = Config {
                partition,
                write_buffer: replay_buffer,
                replay_buffer,
                page_cache: factory.page_cache_ref,
                compression: self.0.compression,
                codec_config: self.0.codec_config.clone(),
            };
            _ = self.sync_all().await?;

            // Shorten only the selected section, keeping later sections intact.
            let mut journal = Inner::<E, V, RecoveryFactory>::init(context, cfg).await?;
            journal.manager = journal
                .manager
                .truncate_pending_section(section, end)
                .await?;

            // Drain replay before publishing the append-only writers.
            let mut replay = journal
                .recover(replay_buffer, ReadOptions::default())
                .await?;
            while let Some(item) = replay.next().await {
                item?;
            }
            replay.finish()
        }
    }

    /// Opens a journal and drains its recovery.
    async fn init_journal<E: Storage + Metrics, V: CodecShared>(
        context: E,
        cfg: Config<V::Cfg>,
    ) -> Result<Journal<E, V>, Error> {
        let mut recovery = Journal::init(context, cfg, ReadOptions::default()).await?;
        while let Some(item) = recovery.next().await {
            item?;
        }
        recovery.finish()
    }

    impl BoundedOpen for Journal<FaultedContext, u64> {
        // A one-byte length prefix precedes the eight-byte item.
        const ITEM_SIZE: u64 = 9;

        async fn open(
            context: FaultedContext,
            page_cache: CacheRef,
            bound: Option<(u64, u64)>,
        ) -> Result<Self, Error> {
            let cfg = Config {
                partition: "bounded-open".into(),
                compression: None,
                codec_config: (),
                page_cache,
                write_buffer: NZUsize!(64),
                replay_buffer: NZUsize!(64),
            };
            match bound {
                Some((section, end)) => Self::init_at_most(context, cfg, section, end).await,
                None => init_journal(context, cfg).await,
            }
        }

        async fn extend(mut self, section: u64, items: Range<u64>) -> Self {
            for item in items {
                let offset;
                (self, offset, _) = self.append(section, &item).await.unwrap();
                assert_eq!(offset % Self::ITEM_SIZE, 0);
            }
            self.sync_all().await.unwrap()
        }

        async fn items(&self, section: u64) -> Vec<u64> {
            let mut items = Vec::new();
            for offset in (0..self.size(section).unwrap()).step_by(Self::ITEM_SIZE as usize) {
                items.push(self.get(section, offset).await.unwrap());
            }
            items
        }

        fn last_section(&self) -> Option<u64> {
            self.newest_section()
        }
    }

    const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);

    #[rstest::rstest]
    #[case::plain(None)]
    #[case::compressed(Some(1))]
    fn concurrent_reader(#[case] compression: Option<u8>) {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "reader".into(),
                compression,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(16), NZUsize!(1)),
                write_buffer: NZUsize!(512),
                replay_buffer: NZUsize!(32),
            };

            // First attach after recovery, then extend a section with a partial last page.
            let journal = init_journal(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let (mut journal, first, _) = journal.append(3, &[1u8; 64]).await.unwrap();
            assert!(matches!(journal.reader(), Err(Error::SectionNotFlushed(3))));
            drop(journal.sync(3).await.unwrap());
            let gates = Gates::default();
            let open = DelayedReadContext {
                inner: context.child("open"),
                pending: gates.clone(),
            };
            let mut journal = init_journal::<_, [u8; 64]>(open, cfg.clone())
                .await
                .unwrap();
            let reader = journal.reader().unwrap();
            assert_eq!(reader.get(3, first).await.unwrap(), Some([1; 64]));

            // Attaching another reader shares the published view even during a write.
            let (mut journal, second, _) = journal.append(3, &[2; 64]).await.unwrap();
            let other = journal.reader().unwrap();
            assert!(matches!(
                journal.publish(3),
                Err(Error::SectionNotFlushed(3))
            ));
            assert_eq!(reader.get(3, first).await.unwrap(), Some([1; 64]));
            let mut journal = journal.sync(3).await.unwrap();
            assert_eq!(other.get(3, second).await.unwrap(), None);
            journal.publish(3).unwrap();
            assert_eq!(other.get(3, second).await.unwrap(), Some([2; 64]));

            // Hold a cold read after it selects the section, then prune it.
            cfg.page_cache.clear();
            let gated = gates.arm();
            let read = reader.get(3, first);
            futures::pin_mut!(read);
            assert!(futures::poll!(read.as_mut()).is_pending());
            gated.blocked.await.unwrap();
            let (journal, _) = journal.prune(4).await.unwrap();

            // A new read misses, but the held read finishes on the old blob.
            assert_eq!(reader.get(3, first).await.unwrap(), None);
            gated.release.send(()).unwrap();
            assert_eq!(read.await.unwrap(), Some([1; 64]));

            // Neither clearing nor closing leaves the reader holding a named blob open.
            let (journal, offset, _) = journal.append(4, &[3; 64]).await.unwrap();
            let mut journal = journal.sync(4).await.unwrap();
            journal.publish(4).unwrap();
            assert_eq!(reader.get(4, offset).await.unwrap(), Some([3; 64]));
            let journal = journal.clear().await.unwrap();
            assert_eq!(reader.get(4, offset).await.unwrap(), None);
            let (journal, offset, _) = journal.append(4, &[4; 64]).await.unwrap();
            let mut journal = journal.sync(4).await.unwrap();
            journal.publish(4).unwrap();
            assert_eq!(reader.get(4, offset).await.unwrap(), Some([4; 64]));
            drop(journal);
            assert_eq!(reader.get(4, offset).await.unwrap(), None);
            drop(
                init_journal::<_, [u8; 64]>(context.child("reopen"), cfg)
                    .await
                    .unwrap(),
            );
        });
    }

    fn small_page_config(partition: &str) -> Config<()> {
        Config {
            partition: partition.into(),
            compression: None,
            codec_config: (),
            page_cache: CacheRef::new(NZU16!(64), NZUsize!(4)),
            write_buffer: NZUsize!(256),
            replay_buffer: NZUsize!(1024),
        }
    }

    /// A torn rewrite can reach an earlier section even when a later section is durable.
    #[test]
    fn replay_keeps_synced_items_across_a_torn_rewrite() {
        let cfg = || small_page_config("torn-rewrite");
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|context| async move {
                // Sync a partial page and a record in a later section.
                let mut journal = init_journal::<_, u64>(context.child("write"), cfg())
                    .await
                    .unwrap();
                for value in 0..15 {
                    (journal, _, _) = journal.append(1, &value).await.unwrap();
                }
                (journal, _, _) = journal.append(2, &99).await.unwrap();
                journal = journal.sync_all().await.unwrap();

                // Tear the write that extends the third page and starts two more.
                for value in 15..30 {
                    (journal, _, _) = journal.append(1, &value).await.unwrap();
                }
                context
                    .storage()
                    .set_write_faults(Some(deterministic::WriteConfig {
                        failure_rate: probability!(1.0),
                        retention_rate: probability!(0.5),
                        mode: deterministic::PartialWriteMode::Subset,
                    }));
                assert!(matches!(
                    journal.sync(1).await,
                    Err(Error::Runtime(RError::Io(_)))
                ));
            });

        // Replay must return the acknowledged records themselves, in section order.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            context.storage().set_write_faults(None);
            let mut replay = Journal::<_, u64>::init(context, cfg(), ReadOptions::default())
                .await
                .unwrap();
            let mut items = Vec::new();
            while let Some(item) = replay.next().await {
                let (section, _, _, value) = item.unwrap();
                items.push((section, value));
            }
            replay.finish().unwrap();
            assert_eq!(
                items,
                (0..15).map(|i| (1, i)).chain([(2, 99)]).collect::<Vec<_>>()
            );
        });
    }

    /// Writes sections whose section 1 has a torn interior page and returns their configuration.
    async fn torn_interior_page_config(
        context: &deterministic::Context,
        partition: &str,
        later_section: bool,
    ) -> Config<()> {
        const FIRST_SECTION: u64 = 0;
        const TORN_SECTION: u64 = 1;

        let cfg = small_page_config(partition);
        let mut journal = init_journal::<_, u64>(context.child("first"), cfg.clone())
            .await
            .unwrap();
        (journal, _, _) = journal.append(FIRST_SECTION, &u64::MAX).await.unwrap();
        for value in 0..15u64 {
            let offset;
            (journal, offset, _) = journal.append(TORN_SECTION, &value).await.unwrap();
            assert_eq!(offset, value * 9);
        }
        if later_section {
            (journal, _, _) = journal.append(2, &u64::MIN).await.unwrap();
        }
        journal = journal.sync_all().await.unwrap();
        drop(journal);

        corrupt_page(
            context,
            &cfg.partition,
            &TORN_SECTION.to_be_bytes(),
            1,
            u64::from(cfg.page_cache.page_size().get()),
        )
        .await;
        cfg
    }

    /// Opens the sections written by [torn_interior_page_config] with a later section.
    async fn journal_with_torn_interior_page(
        context: &deterministic::Context,
        partition: &str,
    ) -> Recovery<deterministic::Context, u64> {
        let cfg = torn_interior_page_config(context, partition, true).await;
        Journal::<_, u64>::init(context.child("recover"), cfg, ReadOptions::default())
            .await
            .unwrap()
    }

    #[test]
    fn test_segmented_capped_init_bounds_torn_suffix_reads() {
        deterministic::Runner::default().start(|context| async move {
            for source_section in [0, 1] {
                for cap in [0, 9] {
                    // Compare a short and long discarded suffix behind the same retained cap.
                    let mut counts = Vec::new();
                    for pages in [16, 4096] {
                        let partition = format!("torn-cap-{source_section}-{cap}-{pages}");
                        let mut page = Vec::new();
                        for value in 0..8u64 {
                            encode_frame_into(None, &value, &mut page).unwrap();
                        }
                        assert_eq!(page.len(), 72);
                        super::super::manager::tests::seed_torn_suffix(
                            &context,
                            &partition,
                            source_section,
                            &page,
                            pages,
                        )
                        .await;

                        // Bounded initialization must read independently of the discarded suffix.
                        let cfg = Config {
                            partition,
                            page_cache: CacheRef::new(NZU16!(72), NZUsize!(4)),
                            write_buffer: NZUsize!(144),
                            replay_buffer: NZUsize!(144),
                            compression: None,
                            codec_config: (),
                        };
                        let (recorded, recordings) = RecordingContext::new(context.child("cap"));
                        let mut journal =
                            Journal::<_, u64>::init_at_most(recorded, cfg.clone(), 0, cap)
                                .await
                                .unwrap();
                        let retained = if source_section == 0 { cap } else { 0 };
                        assert_eq!(journal.size(0).unwrap(), retained);
                        counts.push(recordings.snapshot().reads.len());

                        // Appending after the cap must not reconnect any discarded frames.
                        (journal, _, _) = journal.append(0, &999).await.unwrap();
                        drop(journal.sync_all().await.unwrap());
                        let mut replay = Journal::<_, u64>::init(
                            context.child("reopen"),
                            cfg,
                            ReadOptions::default(),
                        )
                        .await
                        .unwrap();
                        let mut actual = Vec::new();
                        while let Some(item) = replay.next().await {
                            actual.push(item.unwrap().3);
                        }
                        replay.finish().unwrap();
                        let expected = if retained == 0 {
                            vec![999]
                        } else {
                            vec![0, 999]
                        };
                        assert_eq!(actual, expected);
                    }

                    // Suffix length must not change the number of reads needed for the same cap.
                    assert_eq!(
                        counts[0], counts[1],
                        "discarded suffix reads grew: {counts:?}"
                    );
                }
            }
        });
    }

    #[test_traced]
    fn test_bounded_initialization_bounds_scan() {
        deterministic::Runner::default().start(|context| async move {
            // Seed different journal lengths under the same page and buffer configuration.
            let mut counts = Vec::new();
            for count in [128, 65536] {
                let cfg = Config {
                    partition: format!("variable-cap-scan-{count}"),
                    page_cache: CacheRef::new(NZU16!(64), NZUsize!(4)),
                    write_buffer: NZUsize!(65536),
                    replay_buffer: NZUsize!(65536),
                    compression: None,
                    codec_config: (),
                };
                let mut journal = init_journal::<_, u64>(
                    context.child(if count == 128 {
                        "seed_small"
                    } else {
                        "seed_large"
                    }),
                    cfg.clone(),
                )
                .await
                .unwrap();
                for value in 0..count {
                    (journal, _, _) = journal.append(0, &value).await.unwrap();
                }
                _ = journal.sync_all().await.unwrap();

                // Record the reads required to reopen at the same one-item boundary.
                let (recorded, recordings) =
                    RecordingContext::new(context.child(if count == 128 {
                        "cap_small"
                    } else {
                        "cap_large"
                    }));
                let journal = Journal::<_, u64>::init_at_most(recorded, cfg, 0, 9)
                    .await
                    .unwrap();
                assert_eq!(journal.size(0).unwrap(), 9);
                counts.push(recordings.snapshot().reads.len());
            }

            // Work below the cap must be independent of the discarded journal length.
            assert_eq!(
                counts[0], counts[1],
                "same one-item cap: small/large suffix read counts {counts:?}"
            );
        });
    }

    #[test_traced]
    fn test_bounded_initialization_recovers_torn_page() {
        deterministic::Runner::default().start(|context| async move {
            for cap in [0, 9, 60, 63, 64, 65, 90, 128, 135, u64::MAX] {
                // Seed two sections so the bound must repair one and remove the later section.
                let cfg = Config {
                    partition: format!("capped-torn-{cap}"),
                    page_cache: CacheRef::new(NZU16!(64), NZUsize!(4)),
                    write_buffer: NZUsize!(256),
                    replay_buffer: NZUsize!(256),
                    compression: None,
                    codec_config: (),
                };
                let mut journal = init_journal::<_, u64>(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..15 {
                    (journal, _, _) = journal.append(0, &value).await.unwrap();
                }
                (journal, _, _) = journal.append(1, &100).await.unwrap();
                _ = journal.sync_all().await.unwrap();

                // A valid later page survives after the torn page in section zero.
                corrupt_page(&context, &cfg.partition, &0u64.to_be_bytes(), 1, 64).await;
                let journal =
                    Journal::<_, u64>::init_at_most(context.child("cap"), cfg.clone(), 0, cap)
                        .await
                        .unwrap();
                let expected_bytes = cap.min(63) / 9 * 9;
                assert_eq!(journal.size(0).unwrap(), expected_bytes, "cap {cap}");
                assert_eq!(journal.newest_section(), Some(0));
                drop(journal);

                // A normal restart must retain the repaired prefix and append at its exact end.
                let mut replay =
                    Journal::<_, u64>::init(context.child("reopen"), cfg, ReadOptions::default())
                        .await
                        .unwrap();
                let mut count = 0;
                while let Some(item) = replay.next().await {
                    let item = item.unwrap();
                    assert_eq!(item.0, 0);
                    assert_eq!(item.3, count);
                    count += 1;
                }
                assert_eq!(count, expected_bytes / 9);
                let mut journal = replay.finish().unwrap();
                let position;
                (journal, position, _) = journal.append(0, &99).await.unwrap();
                assert_eq!(position, expected_bytes);
                journal.destroy().await.unwrap();
            }
        });
    }

    #[test]
    fn test_bounded_initialization_retries_after_storage_faults() {
        check_interrupted_bounded_open::<Journal<FaultedContext, u64>>();
    }

    #[test_traced]
    fn test_segmented_variable_replay_propagates_read_options() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(8), PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1036),
            };
            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .expect("failed to init");

            for section in 1..=2 {
                (journal, _, _) = journal
                    .append(section, &section)
                    .await
                    .expect("failed to append");
            }
            journal = journal.sync_all().await.expect("failed to sync");
            drop(journal);

            let mut replay =
                Journal::<_, u64>::init(context.child("reopen"), cfg, ReadOptions::DONT_CACHE)
                    .await
                    .expect("failed to replay");
            recordings.clear();

            // The first lazy refill must carry the caller's policy.
            let (section, offset, _, item) = replay
                .next()
                .await
                .expect("missing first replay item")
                .expect("failed to read first replay item");
            assert_eq!((section, offset, item), (1, 0, 1));
            let reads = recordings.snapshot().reads;
            assert!(!reads.is_empty());
            assert!(
                reads
                    .iter()
                    .all(|options| *options == ReadOptions::DONT_CACHE)
            );

            // Crossing into the next section must preserve the same policy.
            recordings.clear();
            let (section, offset, _, item) = replay
                .next()
                .await
                .expect("missing second replay item")
                .expect("failed to read second replay item");
            assert_eq!((section, offset, item), (2, 0, 2));
            let reads = recordings.snapshot().reads;
            assert!(!reads.is_empty());
            assert!(
                reads
                    .iter()
                    .all(|options| *options == ReadOptions::DONT_CACHE)
            );
            assert!(replay.next().await.is_none());

            let journal = replay.finish().expect("failed to finish replay");
            journal.destroy().await.expect("failed to destroy");
        });
    }

    #[test_traced]
    fn test_journal_append_and_read() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Initialize the journal
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let index = 1u64;
            let data = 10;
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append an item to the journal
            (journal, _, _) = journal
                .append(index, &data)
                .await
                .expect("Failed to append data");

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_tracked 1"));

            // Drop and re-open the journal to simulate a restart
            journal = journal.sync(index).await.expect("Failed to sync journal");
            drop(journal);
            let mut replay =
                Journal::<_, i32>::init(context.child("second"), cfg, ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");

            // Replay the journal and collect items
            let mut items = Vec::new();
            while let Some(result) = replay.next().await {
                match result {
                    Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                    Err(err) => panic!("Failed to read item: {err}"),
                }
            }

            // Verify that the item was replayed correctly
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].0, index);
            assert_eq!(items[0].1, data);

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("second_tracked 1"));
        });
    }

    #[test_traced]
    fn test_journal_multiple_appends_and_reads() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize the journal
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append multiple items to different blobs
            let data_items = vec![(1u64, 1), (1u64, 2), (2u64, 3), (3u64, 4)];
            for (index, data) in &data_items {
                (journal, _, _) = journal
                    .append(*index, data)
                    .await
                    .expect("Failed to append data");
                journal = journal.sync(*index).await.expect("Failed to sync blob");
            }

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_tracked 3"));
            assert!(buffer.contains("first_synced_total 4"));

            // Drop and re-open the journal to simulate a restart
            drop(journal);
            let mut replay = Journal::init(context.child("second"), cfg, ReadOptions::default())
                .await
                .expect("Failed to re-initialize journal");

            // Replay the journal and collect items
            let mut items = Vec::<(u64, u32)>::new();
            {
                while let Some(result) = replay.next().await {
                    match result {
                        Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                        Err(err) => panic!("Failed to read item: {err}"),
                    }
                }
                journal = replay.finish().expect("failed to finish replay");
            }

            // Verify that all items were replayed correctly
            assert_eq!(items.len(), data_items.len());
            for ((expected_index, expected_data), (actual_index, actual_data)) in
                data_items.iter().zip(items.iter())
            {
                assert_eq!(actual_index, expected_index);
                assert_eq!(actual_data, expected_data);
            }

            // Cleanup
            journal.destroy().await.expect("Failed to destroy journal");
        });
    }

    #[test_traced]
    fn test_get_many() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "batch-reads".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal::<_, u64>(context, cfg).await.unwrap();
            let mut offsets = Vec::new();
            for value in 0..5u64 {
                let offset;
                (journal, offset, _) = journal.append(0, &value).await.unwrap();
                offsets.push(offset);
            }
            assert_eq!(
                journal
                    .get_many(0, offsets.iter().copied().step_by(2))
                    .await
                    .unwrap(),
                vec![0, 2, 4],
            );
            assert!(
                journal
                    .get_many(99, core::iter::empty::<u64>())
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(matches!(
                journal.get_many(99, core::iter::once(0)).await,
                Err(Error::SectionOutOfRange(99)),
            ));
            for count in [1, usize::MAX] {
                assert!(
                    journal
                        .get_many(0, core::iter::repeat_n(u64::MAX, count))
                        .await
                        .is_err()
                );
            }
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_prune_blobs() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize the journal
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append items to multiple blobs
            for index in 1u64..=5u64 {
                (journal, _, _) = journal
                    .append(index, &index)
                    .await
                    .expect("Failed to append data");
                journal = journal.sync(index).await.expect("Failed to sync blob");
            }

            // Add one item out-of-order
            let data = 99;
            (journal, _, _) = journal
                .append(2u64, &data)
                .await
                .expect("Failed to append data");
            journal = journal.sync(2u64).await.expect("Failed to sync blob");

            // Prune blobs with indices less than 3
            (journal, _) = journal.prune(3).await.expect("Failed to prune blobs");

            // Check metrics
            let buffer = context.encode();
            assert!(buffer.contains("first_pruned_total 2"));

            // Prune again with a section less than the previous one, should be a no-op
            (journal, _) = journal.prune(2).await.expect("Failed to no-op prune");
            let buffer = context.encode();
            assert!(buffer.contains("first_pruned_total 2"));

            // Drop and re-open the journal to simulate a restart
            drop(journal);
            let mut replay =
                Journal::init(context.child("second"), cfg.clone(), ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");

            // Replay the journal and collect items
            let mut items = Vec::<(u64, u64)>::new();
            {
                while let Some(result) = replay.next().await {
                    match result {
                        Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                        Err(err) => panic!("Failed to read item: {err}"),
                    }
                }
                journal = replay.finish().expect("failed to finish replay");
            }

            // Verify that items from blobs 1 and 2 are not present
            assert_eq!(items.len(), 3);
            let expected_indices = [3u64, 4u64, 5u64];
            for (item, expected_index) in items.iter().zip(expected_indices.iter()) {
                assert_eq!(item.0, *expected_index);
            }

            // Prune all blobs
            (journal, _) = journal.prune(6).await.expect("Failed to prune blobs");

            // Drop the journal
            drop(journal);

            // Ensure no remaining blobs exist
            //
            // Note: We don't remove the partition, so this does not error
            // and instead returns an empty list of blobs.
            assert!(
                context
                    .scan(&cfg.partition)
                    .await
                    .expect("Failed to list blobs")
                    .is_empty()
            );
        });
    }

    #[test_traced]
    fn test_journal_prune_guard() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // An empty prune still fences off late arrivals, even after a lower request.
            let removed;
            (journal, removed) = journal.prune(1).await.unwrap();
            assert!(!removed);
            (journal, _) = journal.prune(0).await.unwrap();
            assert!(journal.pruned(0));
            assert!(matches!(
                journal.get(0, 0).await,
                Err(Error::AlreadyPrunedToSection(1))
            ));

            // Append items to sections 1-5
            for section in 1u64..=5u64 {
                (journal, _, _) = journal
                    .append(section, &(section as i32))
                    .await
                    .expect("Failed to append data");
                journal = journal.sync(section).await.expect("Failed to sync");
            }

            // Prune sections < 3
            (journal, _) = journal.prune(3).await.expect("Failed to prune");

            // The public accessor mirrors the guard
            assert!(journal.pruned(1));
            assert!(journal.pruned(2));
            assert!(!journal.pruned(3));

            // Test that accessing pruned sections returns the correct error

            // Test append on pruned section
            match journal.0.append(1, &100).await {
                Err(Error::AlreadyPrunedToSection(3)) => {}
                other => panic!("Expected AlreadyPrunedToSection(3), got {other:?}"),
            }

            match journal.0.append(2, &100).await {
                Err(Error::AlreadyPrunedToSection(3)) => {}
                other => panic!("Expected AlreadyPrunedToSection(3), got {other:?}"),
            }

            // Test get on pruned section
            match journal.get(1, 0).await {
                Err(Error::AlreadyPrunedToSection(3)) => {}
                other => panic!("Expected AlreadyPrunedToSection(3), got {other:?}"),
            }

            // Test size on pruned section
            match journal.size(1) {
                Err(Error::AlreadyPrunedToSection(3)) => {}
                other => panic!("Expected AlreadyPrunedToSection(3), got {other:?}"),
            }

            // Test that accessing sections at or after the threshold works
            assert!(journal.get(3, 0).await.is_ok());
            assert!(journal.get(4, 0).await.is_ok());
            assert!(journal.get(5, 0).await.is_ok());
            assert!(journal.size(3).is_ok());
            journal = journal
                .sync(4)
                .await
                .expect("Should be able to sync section 4");

            // Append to section at threshold should work
            (journal, _, _) = journal
                .append(3, &999)
                .await
                .expect("Should be able to append to section 3");

            // Prune more sections
            (journal, _) = journal.prune(5).await.expect("Failed to prune");

            // Verify sections 3 and 4 are now pruned
            assert!(journal.pruned(4));
            assert!(!journal.pruned(5));
            match journal.get(3, 0).await {
                Err(Error::AlreadyPrunedToSection(5)) => {}
                other => panic!("Expected AlreadyPrunedToSection(5), got {other:?}"),
            }

            match journal.get(4, 0).await {
                Err(Error::AlreadyPrunedToSection(5)) => {}
                other => panic!("Expected AlreadyPrunedToSection(5), got {other:?}"),
            }

            // Section 5 should still be accessible
            assert!(journal.get(5, 0).await.is_ok());

            // Test sync on pruned section. The failure destroys the journal.
            match journal.sync(4).await {
                Err(Error::AlreadyPrunedToSection(5)) => {}
                other => panic!("Expected AlreadyPrunedToSection(5), got {other:?}"),
            }
        });
    }

    #[test_traced]
    fn test_journal_prune_guard_across_restart() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // First session: create and prune
            {
                let mut journal = init_journal(context.child("first"), cfg.clone())
                    .await
                    .expect("Failed to initialize journal");

                for section in 1u64..=5u64 {
                    (journal, _, _) = journal
                        .append(section, &(section as i32))
                        .await
                        .expect("Failed to append data");
                    journal = journal.sync(section).await.expect("Failed to sync");
                }

                journal.prune(3).await.expect("Failed to prune");
            }

            // Second session: verify oldest_retained_section is reset
            {
                let journal = init_journal::<_, i32>(context.child("second"), cfg.clone())
                    .await
                    .expect("Failed to re-initialize journal");

                // The floor is execution-scoped, so pruned reports false after restart
                assert!(!journal.pruned(1));
                assert!(!journal.pruned(2));

                // But the actual sections 1 and 2 should be gone from storage
                // so get should return SectionOutOfRange, not AlreadyPrunedToSection
                match journal.get(1, 0).await {
                    Err(Error::SectionOutOfRange(1)) => {}
                    other => panic!("Expected SectionOutOfRange(1), got {other:?}"),
                }

                match journal.get(2, 0).await {
                    Err(Error::SectionOutOfRange(2)) => {}
                    other => panic!("Expected SectionOutOfRange(2), got {other:?}"),
                }

                // Sections 3-5 should still be accessible
                assert!(journal.get(3, 0).await.is_ok());
                assert!(journal.get(4, 0).await.is_ok());
                assert!(journal.get(5, 0).await.is_ok());
            }
        });
    }

    #[test_traced]
    fn test_journal_with_invalid_blob_name() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Manually create a blob with an invalid name (not 8 bytes)
            let invalid_blob_name = b"invalid"; // Less than 8 bytes
            let (blob, _) = context
                .open(&cfg.partition, invalid_blob_name)
                .await
                .expect("Failed to create blob with invalid name");
            blob.sync().await.expect("Failed to sync blob");

            // Attempt to initialize the journal
            drop(blob);
            let result = init_journal::<_, u64>(context, cfg).await;

            // Expect an error
            assert!(matches!(result, Err(Error::InvalidBlobName(_))));
        });
    }

    #[test_traced]
    fn test_journal_read_size_missing() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Manually create a blob with incomplete size data
            let section = 1u64;
            let blob_name = section.to_be_bytes();
            let (blob, _) = context
                .open(&cfg.partition, &blob_name)
                .await
                .expect("Failed to create blob");

            // Write incomplete varint by encoding u32::MAX (5 bytes) and truncating to 1 byte
            let mut incomplete_data = Vec::new();
            UInt(u32::MAX).write(&mut incomplete_data);
            incomplete_data.truncate(1);
            blob.write_at(0, incomplete_data, WriteOptions::SYNC)
                .await
                .expect("Failed to write incomplete data");

            // Initialize the journal
            drop(blob);
            let mut replay = Journal::init(context, cfg, ReadOptions::default())
                .await
                .expect("Failed to initialize journal");

            // Attempt to replay the journal
            let mut items = Vec::<(u64, u64)>::new();
            while let Some(result) = replay.next().await {
                match result {
                    Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                    Err(err) => panic!("Failed to read item: {err}"),
                }
            }
            assert!(items.is_empty());
        });
    }

    #[test_traced]
    fn test_journal_replay_empty_finishes_immediately() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            // An empty journal's reader is exhausted from the start
            let replay =
                Journal::<_, i32>::init(context.child("storage"), cfg, ReadOptions::default())
                    .await
                    .expect("Failed to initialize journal");
            let journal = replay.finish().expect("failed to finish replay");
            journal.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_journal_replay_finish_before_drain_fails() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to initialize journal");
            (journal, _, _) = journal.append(1, &7i32).await.expect("Failed to append");
            journal = journal.sync(1).await.expect("Failed to sync");
            drop(journal);

            let replay =
                Journal::<_, i32>::init(context.child("reopen"), cfg, ReadOptions::default())
                    .await
                    .expect("Failed to replay");
            assert!(matches!(replay.finish(), Err(Error::ReplayFailed)));
        });
    }

    #[test_traced]
    fn test_journal_replay_reports_resize_error_on_trailing_bytes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Leave one byte in the first page so the trailing bytes below cross the page
            // boundary and repair must issue a physical resize.
            let section = 1u64;
            let item = [10u8; 1021];
            let item_record_size =
                UInt(item.encode_size() as u32).encode_size() + item.encode_size();
            assert_eq!(item_record_size, PAGE_SIZE.get() as usize - 1);

            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");
            (journal, _, _) = journal
                .append(section, &item)
                .await
                .expect("Failed to append item");
            journal
                .0
                .append_raw(section, IoBuf::copy_from_slice(&[0xFF, 0xFF]))
                .await
                .expect("Failed to append trailing bytes");
            journal = journal.sync(section).await.expect("Failed to sync journal");
            drop(journal);

            let mut replay = Journal::init(context.child("second"), cfg, ReadOptions::default())
                .await
                .expect("Failed to re-initialize journal");
            context.storage().set_config(deterministic::FaultConfig {
                resize_rate: Some(deterministic::ResizeConfig {
                    failure_rate: probability!(1.0),
                    partial_rate: probability!(0.0),
                }),
                ..Default::default()
            });

            let first = replay
                .next()
                .await
                .expect("expected item before trailing bytes")
                .expect("failed to replay valid item");
            assert_eq!(first, (section, 0, item.encode_size() as u32, item));

            // The trailing bytes cross the page boundary, so repair must issue a physical resize.
            match replay.next().await {
                Some(Err(_)) => {}
                other => {
                    panic!("expected resize error while repairing trailing bytes, got {other:?}")
                }
            }
            assert!(replay.next().await.is_none());
        });
    }

    #[test_traced]
    fn test_journal_replay_finish_after_error_fails() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Same layout as the resize-error test: trailing bytes cross the page
            // boundary so repair must issue a physical resize, which the fault fails.
            let section = 1u64;
            let item = [10u8; 1021];
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");
            (journal, _, _) = journal
                .append(section, &item)
                .await
                .expect("Failed to append item");
            journal
                .0
                .append_raw(section, IoBuf::copy_from_slice(&[0xFF, 0xFF]))
                .await
                .expect("Failed to append trailing bytes");
            journal = journal.sync(section).await.expect("Failed to sync journal");
            drop(journal);

            let mut replay = Journal::<_, [u8; 1021]>::init(
                context.child("second"),
                cfg,
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");
            context.storage().set_config(deterministic::FaultConfig {
                resize_rate: Some(deterministic::ResizeConfig {
                    failure_rate: probability!(1.0),
                    partial_rate: probability!(0.0),
                }),
                ..Default::default()
            });

            let _ = replay
                .next()
                .await
                .expect("expected item before trailing bytes")
                .expect("failed to replay valid item");
            assert!(matches!(replay.next().await, Some(Err(_))));
            assert!(replay.next().await.is_none());

            // The yielded error is fatal, so finish must refuse to return the journal
            assert!(matches!(replay.finish(), Err(Error::ReplayFailed)));
        });
    }

    #[test_traced]
    fn test_journal_replay_dropped_during_repair_fails_replay() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Same layout as the resize-error test: trailing bytes cross the page
            // boundary so repair must issue a physical resize (and its sync).
            let section = 1u64;
            let item = [10u8; 1021];
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");
            (journal, _, _) = journal
                .append(section, &item)
                .await
                .expect("Failed to append item");
            journal
                .0
                .append_raw(section, IoBuf::copy_from_slice(&[0xFF, 0xFF]))
                .await
                .expect("Failed to append trailing bytes");
            journal = journal.sync(section).await.expect("Failed to sync journal");
            drop(journal);

            // Gate syncs so the repair suspends, then drop the in-flight next()
            let pending = PendingSyncs::default();
            let gated = DelayedSyncContext {
                inner: context.child("second"),
                pending: pending.clone(),
            };
            let mut replay =
                Journal::<_, [u8; 1021]>::init(gated, cfg.clone(), ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");
            let _ = replay
                .next()
                .await
                .expect("expected item before trailing bytes")
                .expect("failed to replay valid item");
            pending.arm();
            {
                let fut = replay.next();
                futures::pin_mut!(fut);
                while pending.calls() == 0 {
                    assert!(
                        futures::poll!(fut.as_mut()).is_pending(),
                        "repair must suspend on the gated sync"
                    );
                    commonware_runtime::reschedule().await;
                }
            }
            release_pending_syncs(&pending);

            // The interrupted repair fails the replay rather than resuming over it
            assert!(matches!(
                replay.next().await,
                Some(Err(Error::ReplayInterrupted))
            ));
            assert!(replay.next().await.is_none());
            drop(replay);

            // Re-initialization repairs from durable state
            let mut replay =
                Journal::<_, [u8; 1021]>::init(context.child("third"), cfg, ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");
            let first = replay
                .next()
                .await
                .expect("expected item after recovery")
                .expect("failed to replay valid item");
            assert_eq!(first, (section, 0, item.encode_size() as u32, item));
            assert!(replay.next().await.is_none());
            let journal = replay.finish().expect("failed to finish replay");
            journal.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_journal_read_item_missing() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Manually create a blob with missing item data
            let section = 1u64;
            let blob_name = section.to_be_bytes();
            let (blob, _) = context
                .open(&cfg.partition, &blob_name)
                .await
                .expect("Failed to create blob");

            // Write size but incomplete item data
            let item_size: u32 = 10; // Size indicates 10 bytes of data
            let mut buf = Vec::new();
            UInt(item_size).write(&mut buf); // Varint encoding
            let data = [2u8; 5];
            BufMut::put_slice(&mut buf, &data);
            blob.write_at(0, buf, WriteOptions::SYNC)
                .await
                .expect("Failed to write incomplete item");

            // Initialize the journal
            drop(blob);
            let mut replay = Journal::init(context, cfg, ReadOptions::default())
                .await
                .expect("Failed to initialize journal");

            // Attempt to replay the journal
            let mut items = Vec::<(u64, u64)>::new();
            while let Some(result) = replay.next().await {
                match result {
                    Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                    Err(err) => panic!("Failed to read item: {err}"),
                }
            }
            assert!(items.is_empty());
        });
    }

    #[test_traced]
    fn test_journal_read_checksum_missing() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Manually create a blob with missing checksum
            let section = 1u64;
            let blob_name = section.to_be_bytes();
            let (blob, _) = context
                .open(&cfg.partition, &blob_name)
                .await
                .expect("Failed to create blob");

            // Prepare item data
            let item_data = b"Test data";
            let item_size = item_data.len() as u32;

            // Write size (varint) and data, but no checksum
            let mut buf = Vec::new();
            UInt(item_size).write(&mut buf);
            BufMut::put_slice(&mut buf, item_data);
            blob.write_at(0, buf, WriteOptions::SYNC)
                .await
                .expect("Failed to write item without checksum");

            // Initialize the journal
            drop(blob);
            let mut replay = Journal::init(context, cfg, ReadOptions::default())
                .await
                .expect("Failed to initialize journal");

            // Attempt to replay the journal
            //
            // This will truncate the leftover bytes from our manual write.
            let mut items = Vec::<(u64, u64)>::new();
            while let Some(result) = replay.next().await {
                match result {
                    Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                    Err(err) => panic!("Failed to read item: {err}"),
                }
            }
            assert!(items.is_empty());
        });
    }

    #[test_traced]
    fn test_journal_read_checksum_mismatch() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Manually create a blob with incorrect checksum
            let section = 1u64;
            let blob_name = section.to_be_bytes();
            let (blob, _) = context
                .open(&cfg.partition, &blob_name)
                .await
                .expect("Failed to create blob");

            // Prepare item data
            let item_data = b"Test data";
            let item_size = item_data.len() as u32;
            let incorrect_checksum: u32 = 0xDEADBEEF;

            // Write size (varint), data, and incorrect checksum
            let mut buf = Vec::new();
            UInt(item_size).write(&mut buf);
            BufMut::put_slice(&mut buf, item_data);
            buf.put_u32(incorrect_checksum);
            blob.write_at(0, buf, WriteOptions::SYNC)
                .await
                .expect("Failed to write item with bad checksum");

            // Initialize the journal
            drop(blob);
            let mut replay = Journal::init(
                context.child("storage"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to initialize journal");

            // Attempt to replay the journal
            {
                let mut items = Vec::<(u64, u64)>::new();
                while let Some(result) = replay.next().await {
                    match result {
                        Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                        Err(err) => panic!("Failed to read item: {err}"),
                    }
                }
                let journal = replay.finish().expect("failed to finish replay");
                assert!(items.is_empty());
                drop(journal);
            }

            // Confirm blob is expected length
            let (_, blob_size) = context
                .open(&cfg.partition, &section.to_be_bytes())
                .await
                .expect("Failed to open blob");
            assert_eq!(blob_size, 0);
        });
    }

    #[test_traced]
    fn test_segmented_variable_replay_repairs_torn_interior_page_when_reached() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const FIRST_SECTION: u64 = 0;
            const PARTITION: &str = "segmented-variable-torn-interior";
            const TORN_SECTION: u64 = 1;

            // Fifteen nine-byte frames occupy 135 bytes. Pages 0 and 2 remain valid while page 1
            // is torn, so backward sizing reports the full tail. Forward page validation must
            // first truncate to 64 bytes. Frame replay can then retain the seven complete frames
            // ending at byte 63 and safely discard the one-byte frame prefix at the page boundary.
            // The replay buffer spans all three pages, proving recovery does not lose page 0 when
            // a prefetched later page fails validation. FIRST_SECTION establishes the ordered
            // lifecycle boundary: replay setup and consumption of an earlier section must not
            // read or repair this later section.
            let cfg = torn_interior_page_config(&context, PARTITION, false).await;
            let original_size = context
                .logical_blob(PARTITION, &TORN_SECTION.to_be_bytes())
                .unwrap()
                .len();
            let mut replay =
                Journal::<_, u64>::init(context.child("recover"), cfg, ReadOptions::default())
                    .await
                    .unwrap();

            let size = context
                .logical_blob(PARTITION, &TORN_SECTION.to_be_bytes())
                .unwrap()
                .len();
            assert_eq!(
                size, original_size,
                "replay setup must not repair a later section"
            );

            let (section, offset, _, value) = replay.next().await.unwrap().unwrap();
            assert_eq!((section, offset, value), (FIRST_SECTION, 0, u64::MAX));
            let size = context
                .logical_blob(PARTITION, &TORN_SECTION.to_be_bytes())
                .unwrap()
                .len();
            assert_eq!(
                size, original_size,
                "consuming an earlier section must not repair a later section"
            );

            let mut values = Vec::new();
            while let Some(result) = replay.next().await {
                let (section, offset, _, value) = result.unwrap();
                assert_eq!(section, TORN_SECTION);
                assert_eq!(offset, value * 9);
                values.push(value);
            }
            assert_eq!(values, (0..7).collect::<Vec<_>>());

            let journal = replay.finish().unwrap();
            assert_eq!(journal.size(TORN_SECTION).unwrap(), 63);
            let (journal, offset, _) = journal.append(TORN_SECTION, &7).await.unwrap();
            assert_eq!(offset, 63);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_segmented_variable_replay_stops_after_failed_interior_repair() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut replay = journal_with_torn_interior_page(
                &context,
                "segmented-variable-failed-interior-repair",
            )
            .await;
            context.storage().set_config(deterministic::FaultConfig {
                resize_rate: Some(deterministic::ResizeConfig {
                    failure_rate: probability!(1.0),
                    partial_rate: probability!(0.0),
                }),
                ..Default::default()
            });

            // Section 0 delays validation of the torn section until iteration. Section 2 proves a
            // fatal repair error cannot be treated like an ordinary per-section decode error.
            assert!(matches!(replay.next().await, Some(Ok((0, 0, _, u64::MAX)))));
            assert!(matches!(replay.next().await, Some(Err(Error::Runtime(_)))));
            assert!(replay.next().await.is_none());
            assert!(matches!(replay.finish(), Err(Error::ReplayFailed)));
        });
    }

    #[test_traced]
    fn test_segmented_variable_replay_stops_after_failed_tail_repair() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut replay =
                journal_with_torn_interior_page(&context, "segmented-variable-failed-tail-repair")
                    .await;

            assert!(matches!(replay.next().await, Some(Ok((0, 0, _, u64::MAX)))));
            for expected in 0..7 {
                let (section, offset, _, value) = replay.next().await.unwrap().unwrap();
                assert_eq!((section, offset, value), (1, expected * 9, expected));
            }

            context.storage().set_config(deterministic::FaultConfig {
                write_rate: Some(deterministic::WriteConfig {
                    failure_rate: probability!(1.0),
                    retention_rate: probability!(1.0),
                    mode: deterministic::PartialWriteMode::Prefix,
                }),
                ..Default::default()
            });
            assert!(matches!(replay.next().await, Some(Err(Error::Runtime(_)))));
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());

            assert!(replay.next().await.is_none());
            assert!(matches!(replay.finish(), Err(Error::ReplayFailed)));
        });
    }

    #[test_traced]
    fn test_journal_truncation_recovery() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize the journal
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append 1 item to the first index
            (journal, _, _) = journal.append(1, &1).await.expect("Failed to append data");

            // Append multiple items to the second section
            let data_items = vec![(2u64, 2), (2u64, 3), (2u64, 4)];
            for (index, data) in &data_items {
                (journal, _, _) = journal
                    .append(*index, data)
                    .await
                    .expect("Failed to append data");
                journal = journal.sync(*index).await.expect("Failed to sync blob");
            }

            // Sync all sections and drop the journal
            journal = journal.sync_all().await.expect("Failed to sync");
            drop(journal);

            // Manually corrupt the end of the second blob
            let (blob, blob_size) = context
                .open(&cfg.partition, &2u64.to_be_bytes())
                .await
                .expect("Failed to open blob");
            blob.resize(blob_size - 4)
                .await
                .expect("Failed to corrupt blob");
            blob.sync().await.expect("Failed to sync blob");

            // Re-initialize the journal to simulate a restart
            drop(blob);
            let mut replay =
                Journal::init(context.child("second"), cfg.clone(), ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");

            // Attempt to replay the journal
            let mut items = Vec::<(u64, u32)>::new();
            {
                while let Some(result) = replay.next().await {
                    match result {
                        Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                        Err(err) => panic!("Failed to read item: {err}"),
                    }
                }
                journal = replay.finish().expect("failed to finish replay");
            }
            drop(journal);

            // Verify that replay stopped after corruption detected (the second blob).
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].0, 1);
            assert_eq!(items[0].1, 1);

            // Confirm second blob was truncated.
            let (_, blob_size) = context
                .open(&cfg.partition, &2u64.to_be_bytes())
                .await
                .expect("Failed to open blob");
            assert_eq!(blob_size, 0);

            // Attempt to replay journal after truncation
            let mut replay =
                Journal::init(context.child("third"), cfg.clone(), ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");

            // Attempt to replay the journal
            let mut items = Vec::<(u64, u32)>::new();
            {
                while let Some(result) = replay.next().await {
                    match result {
                        Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                        Err(err) => panic!("Failed to read item: {err}"),
                    }
                }
                journal = replay.finish().expect("failed to finish replay");
            }

            // Verify that only non-corrupted items were replayed
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].0, 1);
            assert_eq!(items[0].1, 1);

            // Append a new item to truncated partition
            (journal, _, _) = journal.append(2, &5).await.expect("Failed to append data");
            journal = journal.sync(2).await.expect("Failed to sync blob");

            // Get the new item (offset is 0 since blob was truncated)
            let item = journal.get(2, 0).await.expect("Failed to get item");
            assert_eq!(item, 5);

            // Drop the journal (data already synced)
            drop(journal);

            // Re-initialize the journal to simulate a restart
            let mut replay = Journal::init(
                context.child("storage"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");

            // Attempt to replay the journal
            let mut items = Vec::<(u64, u32)>::new();
            {
                while let Some(result) = replay.next().await {
                    match result {
                        Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                        Err(err) => panic!("Failed to read item: {err}"),
                    }
                }
            }

            // Verify that only non-corrupted items were replayed
            assert_eq!(items.len(), 2);
            assert_eq!(items[0].0, 1);
            assert_eq!(items[0].1, 1);
            assert_eq!(items[1].0, 2);
            assert_eq!(items[1].1, 5);
        });
    }

    #[test_traced]
    fn test_journal_handling_extra_data() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();

        // Start the test within the executor
        executor.start(|context| async move {
            // Create a journal configuration
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize the journal
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append 1 item to the first index
            (journal, _, _) = journal.append(1, &1).await.expect("Failed to append data");

            // Append multiple items to the second index
            let data_items = vec![(2u64, 2), (2u64, 3), (2u64, 4)];
            for (index, data) in &data_items {
                (journal, _, _) = journal
                    .append(*index, data)
                    .await
                    .expect("Failed to append data");
                journal = journal.sync(*index).await.expect("Failed to sync blob");
            }

            // Sync all sections and drop the journal
            journal = journal.sync_all().await.expect("Failed to sync");
            drop(journal);

            // Manually add extra data to the end of the second blob
            let (blob, blob_size) = context
                .open(&cfg.partition, &2u64.to_be_bytes())
                .await
                .expect("Failed to open blob");
            blob.write_at(blob_size, vec![0u8; 16], WriteOptions::SYNC)
                .await
                .expect("Failed to add extra data");

            // Re-initialize the journal to simulate a restart
            drop(blob);
            let mut replay = Journal::init(context.child("second"), cfg, ReadOptions::default())
                .await
                .expect("Failed to re-initialize journal");

            // Attempt to replay the journal
            let mut items = Vec::<(u64, i32)>::new();
            while let Some(result) = replay.next().await {
                match result {
                    Ok((blob_index, _, _, item)) => items.push((blob_index, item)),
                    Err(err) => panic!("Failed to read item: {err}"),
                }
            }
        });
    }

    #[test_traced]
    fn test_journal_truncate() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create journal
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context, cfg).await.unwrap();

            // Check size of non-existent section
            let size = journal.size(1).unwrap();
            assert_eq!(size, 0);

            // Append data to section 1
            (journal, _, _) = journal.append(1, &42i32).await.unwrap();

            // Check size of section 1 - should be greater than 0
            let size = journal.size(1).unwrap();
            assert!(size > 0);

            // Append more data and verify size increases
            (journal, _, _) = journal.append(1, &43i32).await.unwrap();
            let new_size = journal.size(1).unwrap();
            assert!(new_size > size);

            // Check size of different section - should still be 0
            let size = journal.size(2).unwrap();
            assert_eq!(size, 0);

            // Append data to section 2
            (journal, _, _) = journal.append(2, &44i32).await.unwrap();

            // Check size of section 2 - should be greater than 0
            let size = journal.size(2).unwrap();
            assert!(size > 0);

            // Rollback everything in section 1 and 2
            journal = journal.test_reopen_at_most(1, 0).await.unwrap();

            // Check size of section 1 - should be 0
            let size = journal.size(1).unwrap();
            assert_eq!(size, 0);

            // Check size of section 2 - should be 0
            let size = journal.size(2).unwrap();
            assert_eq!(size, 0);
        });
    }

    #[test_traced]
    fn test_journal_truncate_max_section() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context, cfg).await.unwrap();

            // Append to the maximal section. `section + 1` has no representable successor.
            let offset;
            (journal, offset, _) = journal.append(u64::MAX, &42i32).await.unwrap();
            let size = journal.size(u64::MAX).unwrap();
            assert!(size > 0);

            // Truncating the maximal section removes no sections above it and must not panic.
            journal = journal.test_reopen_at_most(u64::MAX, size).await.unwrap();

            // The section is intact and readable.
            assert_eq!(journal.size(u64::MAX).unwrap(), size);
            assert_eq!(journal.get(u64::MAX, offset).await.unwrap(), 42i32);
        });
    }

    #[test_traced]
    fn test_journal_truncate_section() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create journal
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context, cfg).await.unwrap();

            // Check size of non-existent section
            let size = journal.size(1).unwrap();
            assert_eq!(size, 0);

            // Append data to section 1
            (journal, _, _) = journal.append(1, &42i32).await.unwrap();

            // Check size of section 1 - should be greater than 0
            let size = journal.size(1).unwrap();
            assert!(size > 0);

            // Append more data and verify size increases
            (journal, _, _) = journal.append(1, &43i32).await.unwrap();
            let new_size = journal.size(1).unwrap();
            assert!(new_size > size);

            // Check size of different section - should still be 0
            let size = journal.size(2).unwrap();
            assert_eq!(size, 0);

            // Append data to section 2
            (journal, _, _) = journal.append(2, &44i32).await.unwrap();

            // Check size of section 2 - should be greater than 0
            let size = journal.size(2).unwrap();
            assert!(size > 0);

            // Rollback everything in section 1
            journal = journal.test_reopen_section(1, 0).await.unwrap();

            // Check size of section 1 - should be 0
            let size = journal.size(1).unwrap();
            assert_eq!(size, 0);

            // Check size of section 2 - should be greater than 0
            let size = journal.size(2).unwrap();
            assert!(size > 0);
        });
    }

    #[test_traced]
    fn test_journal_small_items() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append many small (1-byte) items to the same section
            let num_items = 100;
            let mut offsets = Vec::new();
            for i in 0..num_items {
                let offset;
                let size;
                (journal, offset, size) = journal
                    .append(1, &(i as u8))
                    .await
                    .expect("Failed to append data");
                assert_eq!(size, 1, "u8 should encode to 1 byte");
                offsets.push(offset);
            }
            journal = journal.sync(1).await.expect("Failed to sync");

            // Read each item back via random access
            for (i, &offset) in offsets.iter().enumerate() {
                let item: u8 = journal.get(1, offset).await.expect("Failed to get item");
                assert_eq!(item, i as u8, "Item mismatch at offset {offset}");
            }

            // Drop and reopen to test replay
            drop(journal);
            let mut replay =
                Journal::<_, u8>::init(context.child("second"), cfg, ReadOptions::default())
                    .await
                    .expect("Failed to re-initialize journal");

            // Replay and verify all items

            let mut count = 0;
            while let Some(result) = replay.next().await {
                let (section, offset, size, item) = result.expect("Failed to replay item");
                assert_eq!(section, 1);
                assert_eq!(offset, offsets[count]);
                assert_eq!(size, 1);
                assert_eq!(item, count as u8);
                count += 1;
            }
            assert_eq!(count, num_items, "Should replay all items");
        });
    }

    #[test_traced]
    fn test_journal_truncate_many_sections() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .unwrap();

            // Create sections 1-10 with data
            for section in 1u64..=10 {
                (journal, _, _) = journal.append(section, &(section as i32)).await.unwrap();
            }
            journal = journal.sync_all().await.unwrap();

            // Verify all sections exist
            for section in 1u64..=10 {
                let size = journal.size(section).unwrap();
                assert!(size > 0, "section {section} should have data");
            }

            // Truncate to section 5 (should remove sections 6-10)
            let size = journal.size(5).unwrap();
            journal = journal.test_reopen_at_most(5, size).await.unwrap();

            // Verify sections 1-5 still exist with correct data
            for section in 1u64..=5 {
                let size = journal.size(section).unwrap();
                assert!(size > 0, "section {section} should still have data");
            }

            // Verify sections 6-10 are removed (size should be 0)
            for section in 6u64..=10 {
                let size = journal.size(section).unwrap();
                assert_eq!(size, 0, "section {section} should be removed");
            }

            // Reopen and verify data integrity via replay
            {
                drop(journal);
                let mut replay = Journal::<_, i32>::init(
                    context.child("reopen"),
                    cfg.clone(),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, _, _, item) = result.unwrap();
                    items.push((section, item));
                }
                journal = replay.finish().expect("failed to finish replay");
                assert_eq!(items.len(), 5);
                for (i, (section, item)) in items.iter().enumerate() {
                    assert_eq!(*section, (i + 1) as u64);
                    assert_eq!(*item, (i + 1) as i32);
                }
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_truncate_partial_truncation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .unwrap();

            // Append 5 items and record sizes after each
            let mut sizes = Vec::new();
            for i in 0..5 {
                (journal, _, _) = journal.append(1, &i).await.unwrap();
                journal = journal.sync(1).await.unwrap();
                sizes.push(journal.size(1).unwrap());
            }

            // Truncate to keep only first 3 items
            let target_size = sizes[2];
            journal = journal.test_reopen_at_most(1, target_size).await.unwrap();

            // Verify size is correct
            let new_size = journal.size(1).unwrap();
            assert_eq!(new_size, target_size);

            // Reopen and verify first 3 items via replay
            {
                drop(journal);
                let mut replay = Journal::<_, i32>::init(
                    context.child("reopen"),
                    cfg.clone(),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (_, _, _, item) = result.unwrap();
                    items.push(item);
                }
                journal = replay.finish().expect("failed to finish replay");
                assert_eq!(items.len(), 3);
                for (i, item) in items.iter().enumerate() {
                    assert_eq!(*item, i as i32);
                }
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_truncate_nonexistent_target() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .unwrap();

            // Create sections 5, 6, 7 (skip 1-4)
            for section in 5u64..=7 {
                (journal, _, _) = journal.append(section, &(section as i32)).await.unwrap();
            }
            journal = journal.sync_all().await.unwrap();

            // Truncate to section 3 (doesn't exist)
            journal = journal.test_reopen_at_most(3, 0).await.unwrap();

            // Verify sections 5, 6, 7 are removed
            for section in 5u64..=7 {
                let size = journal.size(section).unwrap();
                assert_eq!(size, 0, "section {section} should be removed");
            }

            // Reopen and verify replay returns nothing
            {
                drop(journal);
                let mut replay = Journal::<_, i32>::init(
                    context.child("reopen"),
                    cfg.clone(),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                assert!(replay.next().await.is_none());
                journal = replay.finish().expect("failed to finish replay");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_truncate_persistence() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Create sections 1-5 with data
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for section in 1u64..=5 {
                (journal, _, _) = journal.append(section, &(section as i32)).await.unwrap();
            }
            journal = journal.sync_all().await.unwrap();

            // Truncate to section 2
            let size = journal.size(2).unwrap();
            journal = journal.test_reopen_at_most(2, size).await.unwrap();
            journal = journal.sync_all().await.unwrap();
            drop(journal);

            // Re-init and verify only sections 1-2 exist
            let mut replay = Journal::<_, i32>::init(
                context.child("second"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .unwrap();
            let mut items = Vec::new();
            while let Some(result) = replay.next().await {
                let (section, _, _, item) = result.unwrap();
                items.push((section, item));
            }
            let journal = replay.finish().expect("failed to finish replay");

            // Verify sections 1-2 have data
            for section in 1u64..=2 {
                let size = journal.size(section).unwrap();
                assert!(size > 0, "section {section} should have data after restart");
            }

            // Verify sections 3-5 are gone
            for section in 3u64..=5 {
                let size = journal.size(section).unwrap();
                assert_eq!(size, 0, "section {section} should be gone after restart");
            }

            // Verify data integrity via replay
            assert_eq!(items.len(), 2);
            assert_eq!(items[0], (1, 1));
            assert_eq!(items[1], (2, 2));

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_truncate_to_zero_removes_all_newer() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("storage"), cfg.clone())
                .await
                .unwrap();

            // Create sections 1, 2, 3
            for section in 1u64..=3 {
                (journal, _, _) = journal.append(section, &(section as i32)).await.unwrap();
            }
            journal = journal.sync_all().await.unwrap();

            // Truncate section 1 to size 0
            journal = journal.test_reopen_at_most(1, 0).await.unwrap();

            // Verify section 1 exists but is empty
            let size = journal.size(1).unwrap();
            assert_eq!(size, 0, "section 1 should be empty");

            // Verify sections 2, 3 are completely removed
            for section in 2u64..=3 {
                let size = journal.size(section).unwrap();
                assert_eq!(size, 0, "section {section} should be removed");
            }

            // Reopen and verify replay returns nothing
            {
                drop(journal);
                let mut replay = Journal::<_, i32>::init(
                    context.child("reopen"),
                    cfg.clone(),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                assert!(replay.next().await.is_none());
                journal = replay.finish().expect("failed to finish replay");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_replay_trailing_bytes_keeps_valid_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append several items to build up valid data
            for i in 0..5i32 {
                (journal, _, _) = journal.append(1, &i).await.unwrap();
            }
            journal = journal.sync(1).await.unwrap();
            let valid_logical_size = journal.size(1).unwrap();
            drop(journal);

            // Get the physical blob size before corruption
            let (blob, physical_size_before) = context
                .open(&cfg.partition, &1u64.to_be_bytes())
                .await
                .unwrap();

            // Leave two raw bytes past the last physical page. Opening the blob trims a partial
            // physical page, so they are gone before replay decodes any item.
            blob.write_at(physical_size_before, vec![0xFF, 0xFF], WriteOptions::SYNC)
                .await
                .unwrap();

            // Reopen journal and replay every item before the trailing bytes
            {
                drop(blob);
                let mut replay = Journal::<_, i32>::init(
                    context.child("second"),
                    cfg.clone(),
                    ReadOptions::default(),
                )
                .await
                .unwrap();

                // Replay yields every item appended before the trailing bytes
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    items.push(result.unwrap().3);
                }
                assert_eq!(items, (0..5).collect::<Vec<_>>());
                let journal = replay.finish().unwrap();
                assert_eq!(journal.size(1).unwrap(), valid_logical_size);
            }

            // Verify that valid data before the trailing bytes was NOT lost
            let physical_size_after = context
                .logical_blob(&cfg.partition, &1u64.to_be_bytes())
                .unwrap()
                .len() as u64;

            // The blob should have been truncated back to the valid physical size
            // (removing the trailing corrupt bytes) but NOT to 0
            assert!(
                physical_size_after >= physical_size_before,
                "Valid data was lost! Physical blob truncated from {physical_size_before} to \
                 {physical_size_after}. Logical valid size was {valid_logical_size}."
            );
        });
    }

    #[test_traced]
    fn test_journal_large_item_spanning_pages() {
        // 2048 bytes spans 2 full pages (PAGE_SIZE = 1024).
        const LARGE_SIZE: usize = 2048;
        type LargeItem = [u8; LARGE_SIZE];

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(4096),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Create a large item that spans multiple pages.
            let mut large_data: LargeItem = [0u8; LARGE_SIZE];
            for (i, byte) in large_data.iter_mut().enumerate() {
                *byte = (i % 256) as u8;
            }
            assert!(
                LARGE_SIZE > PAGE_SIZE.get() as usize,
                "Item must be larger than page size"
            );

            // Append the large item
            let offset;
            let size;
            (journal, offset, size) = journal
                .append(1, &large_data)
                .await
                .expect("Failed to append large item");
            assert_eq!(size as usize, LARGE_SIZE);
            journal = journal.sync(1).await.expect("Failed to sync");

            // Read the item back via random access
            let retrieved: LargeItem = journal
                .get(1, offset)
                .await
                .expect("Failed to get large item");
            assert_eq!(retrieved, large_data, "Random access read mismatch");

            // Drop and reopen to test replay
            drop(journal);
            let mut replay = Journal::<_, LargeItem>::init(
                context.child("second"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");

            // Replay and verify the large item
            {
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, off, sz, item) = result.expect("Failed to replay item");
                    items.push((section, off, sz, item));
                }
                journal = replay.finish().expect("failed to finish replay");

                assert_eq!(items.len(), 1, "Should have exactly one item");
                let (section, off, sz, item) = &items[0];
                assert_eq!(*section, 1);
                assert_eq!(*off, offset);
                assert_eq!(*sz as usize, LARGE_SIZE);
                assert_eq!(*item, large_data, "Replay read mismatch");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_large_item_direct_path() {
        // Items larger than the write buffer are written directly to the blob. The first append
        // takes the direct path from an empty tip; the second takes it with a non-empty tip
        // (holding the first item's sub-page remainder), covering both top-up branches. The
        // returned offsets must remain correct since callers persist them for random access.
        const LARGE_SIZE: usize = 2048;
        type LargeItem = [u8; LARGE_SIZE];

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            let mut first: LargeItem = [0u8; LARGE_SIZE];
            for (i, byte) in first.iter_mut().enumerate() {
                *byte = (i % 256) as u8;
            }
            let mut second: LargeItem = [0u8; LARGE_SIZE];
            for (i, byte) in second.iter_mut().enumerate() {
                *byte = ((i + 7) % 251) as u8;
            }

            let first_offset;
            (journal, first_offset, _) = journal
                .append(1, &first)
                .await
                .expect("Failed to append first item");
            let second_offset;
            (journal, second_offset, _) = journal
                .append(1, &second)
                .await
                .expect("Failed to append second item");

            // Both items are readable at their returned offsets before any sync.
            let retrieved: LargeItem = journal.get(1, first_offset).await.unwrap();
            assert_eq!(retrieved, first);
            let retrieved: LargeItem = journal.get(1, second_offset).await.unwrap();
            assert_eq!(retrieved, second);

            // Everything survives a sync and reopen.
            journal = journal.sync(1).await.expect("Failed to sync");
            drop(journal);
            let mut journal = init_journal::<_, LargeItem>(context.child("second"), cfg.clone())
                .await
                .expect("Failed to re-initialize journal");

            let retrieved: LargeItem = journal.get(1, first_offset).await.unwrap();
            assert_eq!(retrieved, first);
            let retrieved: LargeItem = journal.get(1, second_offset).await.unwrap();
            assert_eq!(retrieved, second);

            // Replay everything after another reopen.
            drop(journal);
            let mut replay = Journal::<_, LargeItem>::init(
                context.child("third"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to setup replay");
            {
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, off, _, item) = result.expect("Failed to replay item");
                    items.push((section, off, item));
                }
                journal = replay.finish().expect("failed to finish replay");
                assert_eq!(items.len(), 2);
                assert_eq!(items[0], (1, first_offset, first));
                assert_eq!(items[1], (1, second_offset, second));
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_non_contiguous_sections() {
        // Test that sections with gaps in numbering work correctly.
        // Sections 1, 5, 10 should all be independent and accessible.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Create sections with gaps: 1, 5, 10
            let sections_and_data = [(1u64, 100i32), (5u64, 500i32), (10u64, 1000i32)];
            let mut offsets = Vec::new();

            for (section, data) in &sections_and_data {
                let offset;
                (journal, offset, _) = journal
                    .append(*section, data)
                    .await
                    .expect("Failed to append");
                offsets.push(offset);
            }
            journal = journal.sync_all().await.expect("Failed to sync");

            // Verify random access to each section
            for (i, (section, expected_data)) in sections_and_data.iter().enumerate() {
                let retrieved: i32 = journal
                    .get(*section, offsets[i])
                    .await
                    .expect("Failed to get item");
                assert_eq!(retrieved, *expected_data);
            }

            // Verify non-existent sections return appropriate errors
            for missing_section in [0u64, 2, 3, 4, 6, 7, 8, 9, 11] {
                let result = journal.get(missing_section, 0).await;
                assert!(
                    matches!(result, Err(Error::SectionOutOfRange(_))),
                    "Expected SectionOutOfRange for section {}, got {:?}",
                    missing_section,
                    result
                );
            }

            // Drop and reopen to test replay
            drop(journal);
            let mut replay = Journal::<_, i32>::init(
                context.child("second"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");

            // Replay and verify all items in order
            {
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, _, _, item) = result.expect("Failed to replay item");
                    items.push((section, item));
                }
                journal = replay.finish().expect("failed to finish replay");

                assert_eq!(items.len(), 3, "Should have 3 items");
                assert_eq!(items[0], (1, 100));
                assert_eq!(items[1], (5, 500));
                assert_eq!(items[2], (10, 1000));
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_empty_section_in_middle() {
        // Test that replay correctly handles an empty section between sections with data.
        // Section 1 has data, section 2 is empty, section 3 has data.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append to section 1
            (journal, _, _) = journal.append(1, &100i32).await.expect("Failed to append");

            // Create section 2, then truncate it to empty.
            (journal, _, _) = journal.append(2, &200i32).await.expect("Failed to append");
            journal = journal.sync(2).await.expect("Failed to sync");
            journal = journal
                .test_reopen_section(2, 0)
                .await
                .expect("Failed to truncate");

            // Append to section 3
            (journal, _, _) = journal.append(3, &300i32).await.expect("Failed to append");

            journal = journal.sync_all().await.expect("Failed to sync");

            // Verify section sizes
            assert!(journal.size(1).unwrap() > 0);
            assert_eq!(journal.size(2).unwrap(), 0);
            assert!(journal.size(3).unwrap() > 0);

            // Drop and reopen to test replay
            drop(journal);
            let mut replay = Journal::<_, i32>::init(
                context.child("second"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");

            // Replay all - should get items from sections 1 and 3, skipping empty section 2
            {
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, _, _, item) = result.expect("Failed to replay item");
                    items.push((section, item));
                }
                journal = replay.finish().expect("failed to finish replay");

                assert_eq!(
                    items.len(),
                    2,
                    "Should have 2 items (skipping empty section)"
                );
                assert_eq!(items[0], (1, 100));
                assert_eq!(items[1], (3, 300));
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_item_exactly_page_size() {
        // Test that items exactly equal to PAGE_SIZE work correctly.
        // This is a boundary condition where item fills exactly one page.
        const ITEM_SIZE: usize = PAGE_SIZE.get() as usize;
        type ExactItem = [u8; ITEM_SIZE];

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(4096),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Create an item exactly PAGE_SIZE bytes
            let mut exact_data: ExactItem = [0u8; ITEM_SIZE];
            for (i, byte) in exact_data.iter_mut().enumerate() {
                *byte = (i % 256) as u8;
            }

            // Append the exact-size item
            let offset;
            let size;
            (journal, offset, size) = journal
                .append(1, &exact_data)
                .await
                .expect("Failed to append exact item");
            assert_eq!(size as usize, ITEM_SIZE);
            journal = journal.sync(1).await.expect("Failed to sync");

            // Read the item back via random access
            let retrieved: ExactItem = journal
                .get(1, offset)
                .await
                .expect("Failed to get exact item");
            assert_eq!(retrieved, exact_data, "Random access read mismatch");

            // Drop and reopen to test replay
            drop(journal);
            let mut replay = Journal::<_, ExactItem>::init(
                context.child("second"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");

            // Replay and verify
            {
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, off, sz, item) = result.expect("Failed to replay item");
                    items.push((section, off, sz, item));
                }
                journal = replay.finish().expect("failed to finish replay");

                assert_eq!(items.len(), 1, "Should have exactly one item");
                let (section, off, sz, item) = &items[0];
                assert_eq!(*section, 1);
                assert_eq!(*off, offset);
                assert_eq!(*sz as usize, ITEM_SIZE);
                assert_eq!(*item, exact_data, "Replay read mismatch");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_uncompressed_frames_fill_write_buffer() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: ((..).into(), ()),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(1024),
            };
            let direct = vec![7u8; 126];
            let fallback = vec![9u8; 127];
            assert_eq!(direct.encode_size(), 127);
            assert_eq!(fallback.encode_size(), 128);

            let mut journal = init_journal(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Sixteen 128-byte frames exactly fill the write buffer, so the next 130-byte frame
            // must take the owned fallback.
            for i in 0..16 {
                let offset;
                let item_len;
                (journal, offset, item_len) = journal.append(1, &direct).await.unwrap();
                assert_eq!(offset, i * 128);
                assert_eq!(item_len, 127);
            }
            let fallback_offset;
            let fallback_len;
            (journal, fallback_offset, fallback_len) = journal.append(1, &fallback).await.unwrap();
            assert_eq!(fallback_offset, 2048);
            assert_eq!(fallback_len, 128);

            // Reopen the section to verify both append paths on disk.
            journal = journal.sync(1).await.unwrap();
            drop(journal);

            // Replay returns the direct frames followed by the fallback frame.
            let mut replay =
                Journal::<_, Vec<u8>>::init(context.child("second"), cfg, ReadOptions::default())
                    .await
                    .unwrap();
            for i in 0..16 {
                let (section, offset, item_len, item) = replay.next().await.unwrap().unwrap();
                assert_eq!((section, offset, item_len), (1, i * 128, 127));
                assert_eq!(item, direct);
            }
            let (section, offset, item_len, item) = replay.next().await.unwrap().unwrap();
            assert_eq!((section, offset, item_len), (1, 2048, 128));
            assert_eq!(item, fallback);
            assert!(replay.next().await.is_none());
            journal = replay.finish().unwrap();
            assert_eq!(journal.get(1, fallback_offset).await.unwrap(), fallback);
            journal.destroy().await.unwrap();
        });
    }

    /// Replay reports the frames that the section's size delimits after each append.
    #[rstest::rstest]
    #[test_traced]
    fn test_replay_reports_appended_frames(#[values(None, Some(1))] compression: Option<u8>) {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "frames".into(),
                compression,
                codec_config: ((0..).into(), ()),
                page_cache: CacheRef::new(NZU16!(64), PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(64),
            };
            let mut journal: Journal<_, Vec<u8>> = init_journal(context.child("seed"), cfg.clone())
                .await
                .unwrap();

            // Use items with one-byte and two-byte length prefixes.
            let mut frames = Vec::new();
            for len in [0, 100, 200, 1] {
                let item: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
                let offset;
                (journal, offset, _) = journal.append(1, &item).await.unwrap();
                frames.push(offset..journal.size(1).unwrap());
            }
            assert!(frames.is_sorted_by(|a, b| a.end == b.start));
            drop(journal.sync(1).await.unwrap());

            // Replay finds the same frames from the stored bytes.
            let mut replay =
                Journal::<_, Vec<u8>>::init(context.child("reopen"), cfg, ReadOptions::default())
                    .await
                    .unwrap();
            for expected in frames {
                let result = replay.next_as::<Vec<u8>>(|cfg| cfg).await.unwrap();
                let (section, frame, _, _) = result.unwrap();
                assert_eq!((section, frame), (1, expected));
            }
            assert!(replay.next().await.is_none());
        });
    }

    #[test_traced]
    fn test_journal_varint_spanning_page_boundary() {
        // Test that items with data spanning page boundaries work correctly
        // when using a small page size.
        //
        // With PAGE_SIZE=16:
        // - Physical page = 16 + 12 = 28 bytes
        // - Each [u8; 128] item = 2-byte varint + 128 bytes data = 130 bytes
        // - This spans multiple 16-byte pages, testing cross-page reading
        const SMALL_PAGE: NonZeroU16 = NZU16!(16);

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-partition".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(64),
            };
            let mut journal: Journal<_, [u8; 128]> =
                init_journal(context.child("first"), cfg.clone())
                    .await
                    .expect("Failed to initialize journal");

            // Create items that will span many 16-byte pages
            let item1: [u8; 128] = [1u8; 128];
            let item2: [u8; 128] = [2u8; 128];
            let item3: [u8; 128] = [3u8; 128];

            // Append items - each is 130 bytes (2-byte varint + 128 data)
            // spanning ceil(130/16) = 9 pages worth of logical data
            let offset1;
            (journal, offset1, _) = journal.append(1, &item1).await.expect("Failed to append");
            let offset2;
            (journal, offset2, _) = journal.append(1, &item2).await.expect("Failed to append");
            let offset3;
            (journal, offset3, _) = journal.append(1, &item3).await.expect("Failed to append");

            journal = journal.sync(1).await.expect("Failed to sync");

            // Read items back via random access
            let retrieved1: [u8; 128] = journal.get(1, offset1).await.expect("Failed to get");
            let retrieved2: [u8; 128] = journal.get(1, offset2).await.expect("Failed to get");
            let retrieved3: [u8; 128] = journal.get(1, offset3).await.expect("Failed to get");
            assert_eq!(retrieved1, item1);
            assert_eq!(retrieved2, item2);
            assert_eq!(retrieved3, item3);

            // Drop and reopen to test replay
            drop(journal);
            let mut replay = Journal::<_, [u8; 128]>::init(
                context.child("second"),
                cfg.clone(),
                ReadOptions::default(),
            )
            .await
            .expect("Failed to re-initialize journal");

            // Replay and verify all items
            {
                let mut items = Vec::new();
                while let Some(result) = replay.next().await {
                    let (section, off, _, item) = result.expect("Failed to replay item");
                    items.push((section, off, item));
                }
                journal = replay.finish().expect("failed to finish replay");

                assert_eq!(items.len(), 3, "Should have 3 items");
                assert_eq!(items[0], (1, offset1, item1));
                assert_eq!(items[1], (1, offset2, item2));
                assert_eq!(items[2], (1, offset3, item3));
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_clear() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "clear-test".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal: Journal<_, u64> = init_journal(context.child("journal"), cfg.clone())
                .await
                .expect("Failed to initialize journal");

            // Append items across multiple sections
            for section in 0..5u64 {
                for i in 0..10u64 {
                    (journal, _, _) = journal
                        .append(section, &(section * 1000 + i))
                        .await
                        .expect("Failed to append");
                }
                journal = journal.sync(section).await.expect("Failed to sync");
            }

            // Verify we have data
            assert_eq!(journal.get(0, 0).await.unwrap(), 0);
            assert_eq!(journal.get(4, 0).await.unwrap(), 4000);

            // Clear the journal
            journal = journal.clear().await.expect("Failed to clear");

            // After clear, all reads should fail
            for section in 0..5u64 {
                assert!(matches!(
                    journal.get(section, 0).await,
                    Err(Error::SectionOutOfRange(s)) if s == section
                ));
            }

            // Append new data after clear
            for i in 0..5u64 {
                (journal, _, _) = journal
                    .append(10, &(i * 100))
                    .await
                    .expect("Failed to append after clear");
            }
            journal = journal.sync(10).await.expect("Failed to sync after clear");

            // New data should be readable
            assert_eq!(journal.get(10, 0).await.unwrap(), 0);

            // Old sections should still be missing
            assert!(matches!(
                journal.get(0, 0).await,
                Err(Error::SectionOutOfRange(0))
            ));

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_journal_try_get_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            for (compression, partition) in [(None, "plain"), (Some(3), "compressed")] {
                let cfg = Config {
                    partition: partition.into(),
                    compression,
                    codec_config: (..).into(),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };
                let journal = init_journal::<_, Bytes>(context.child(partition), cfg)
                    .await
                    .expect("Failed to initialize journal");

                // Uncompressed, the short frame fits the header read and is decoded from it.
                // The long frame is read in full from the write buffer.
                let short = Bytes::from(vec![1u8; 3]);
                let (journal, short_offset, _) =
                    journal.append(1, &short).await.expect("Failed to append");
                let long = Bytes::from(vec![7u8; 32]);
                let (journal, long_offset, _) =
                    journal.append(1, &long).await.expect("Failed to append");
                assert_eq!(journal.try_get_sync(1, short_offset), Some(short.clone()));
                assert_eq!(journal.try_get_sync(1, long_offset), Some(long.clone()));

                // Once synced and read back, the item is served from the page cache.
                let journal = journal.sync(1).await.expect("Failed to sync");
                journal.get(1, long_offset).await.expect("Failed to get");
                assert_eq!(journal.try_get_sync(1, long_offset), Some(long.clone()));

                // An offset at the end of the section is a miss.
                let size = journal.size(1).expect("Failed to size");
                assert!(journal.try_get_sync(1, size).is_none());

                journal.destroy().await.expect("Failed to destroy");
            }
        });
    }

    /// A cancellation after consuming a frame header cannot resume or finish its replay.
    #[rstest::rstest]
    #[case::finish(false)]
    #[case::next(true)]
    fn test_segmented_variable_replay_dropped_during_read_fails_replay(#[case] resume: bool) {
        deterministic::Runner::default().start(|context| async move {
            const SECTION: u64 = 0;
            let cfg = Config {
                partition: "variable-cancel-read".into(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(16), NZUsize!(8)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(16),
            };
            let mut journal = init_journal::<_, [u8; 64]>(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            for value in 0..2 {
                (journal, _, _) = journal.append(SECTION, &[value; 64]).await.unwrap();
            }
            drop(journal.sync_all().await.unwrap());

            let (gated, gate) =
                ReadGateContext::new(context.child("cancel"), cfg.partition.clone());
            let mut replay =
                Journal::<_, [u8; 64]>::init(gated, cfg.clone(), ReadOptions::default())
                    .await
                    .unwrap();

            // Buffer the header so next consumes it before the body read reaches the gate.
            assert!(
                replay
                    .sections
                    .front_mut()
                    .unwrap()
                    .reader
                    .ensure(MAX_U32_VARINT_SIZE)
                    .await
                    .unwrap()
            );

            // Dropping a call before it is polled starts no read and leaves the replay usable.
            drop(replay.next());
            gate.arm();
            {
                let next = replay.next();
                futures::pin_mut!(next);
                assert!(futures::poll!(next.as_mut()).is_pending());
                assert!(gate.blocked() > 0);
            }
            gate.disarm();

            if resume {
                assert!(matches!(
                    replay.next().await,
                    Some(Err(Error::ReplayInterrupted))
                ));
                assert!(replay.next().await.is_none());
                assert!(replay.next().await.is_none());
            }
            assert!(matches!(replay.finish(), Err(Error::ReplayFailed)));

            let mut replay =
                Journal::<_, [u8; 64]>::init(context.child("reopen"), cfg, ReadOptions::default())
                    .await
                    .unwrap();
            for value in 0..2 {
                let (section, offset, size, item) = replay.next().await.unwrap().unwrap();
                assert_eq!(
                    (section, offset, size, item),
                    (SECTION, u64::from(value) * 65, 64, [value; 64])
                );
            }
            assert!(replay.next().await.is_none());
            replay.finish().unwrap().destroy().await.unwrap();
        });
    }
}
