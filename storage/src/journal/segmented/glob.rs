//! Simple section-based blob storage for values.
//!
//! This module provides a minimal blob storage optimized for storing values where
//! the size is tracked externally (in an index entry). Unlike the segmented variable
//! journal, this format does not include a size prefix since the caller already
//! knows the size.
//!
//! # Format
//!
//! Each entry is stored as:
//!
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+
//! |     Compressed Data (variable)    |   CRC32   |
//! +---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! - **Compressed Data**: zstd compressed (if enabled) or raw codec output
//! - **CRC32**: 4-byte checksum of the compressed data
//!
//! # Read Flow
//!
//! 1. Get `(offset, size)` from index entry
//! 2. Read `size` bytes directly from blob at byte offset
//! 3. Last 4 bytes are CRC32, verify it
//! 4. Decompress remaining bytes if compression enabled
//! 5. Decode value
//!
//! Values are read and written with a request to bypass the OS page cache. Serving such reads can
//! take a second file descriptor for each open section.

#[commonware_macros::stability(ALPHA)]
use super::manager::stored_names;
use super::{
    manager::{Config as ManagerConfig, Manager, SectionSyncs, WriteFactory},
    value_cache::{Lease, ValueCache},
};
use crate::{
    Context,
    journal::{Error, frame},
};
use bytes::Buf as _;
#[commonware_macros::stability(ALPHA)]
use bytes::Bytes;
use commonware_codec::{Codec, CodecShared, Copying, FixedSize, Viewing};
use commonware_cryptography_crc::{self as crc32, Crc32};
#[cfg_attr(
    // Tests also need storage access to corrupt frames without the standalone reader API.
    not(any(test, feature = "test-utils")),
    commonware_macros::stability(ALPHA)
)]
use commonware_runtime::Storage;
#[cfg(any(test, feature = "test-utils"))]
use commonware_runtime::WriteOptions;
use commonware_runtime::{Blob, BufMut, Error as RError, Handle, ReadOptions, buffer::Snapshot};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    sync::Arc,
};
#[commonware_macros::stability(ALPHA)]
use std::{iter, ops::Range};
use zstd::zstd_safe::compress_bound;

/// Physical overhead appended to every frame: the CRC32 of the frame's data.
pub(crate) const CHECKSUM_SIZE: usize = crc32::Digest::SIZE;

/// Configuration for blob storage.
pub struct Config<C, V> {
    /// The partition to use for storing blobs.
    pub partition: String,

    /// Optional zstd compression level for stored values.
    ///
    /// Keep the choice between `None` and `Some(_)` fixed while stored values are retained.
    /// Only the compression level may change between initializations when compression is enabled.
    pub compression: Option<u8>,

    /// The codec configuration to use for encoding and decoding items.
    pub codec_config: C,

    /// The size of the write buffer to use for each blob.
    pub write_buffer: NonZeroUsize,

    /// The cache the journal keeps the values it appends and reads in, or `None` to read every
    /// value from storage. Either way, the journal asks the OS not to keep values in its page
    /// cache. See [ValueCache] for the values it can hold.
    pub value_cache: Option<ValueCache<V>>,
}

// Written by hand because deriving it would require `V: Clone`.
impl<C: Clone, V> Clone for Config<C, V> {
    fn clone(&self) -> Self {
        Self {
            partition: self.partition.clone(),
            compression: self.compression,
            codec_config: self.codec_config.clone(),
            write_buffer: self.write_buffer,
            value_cache: self.value_cache.clone(),
        }
    }
}

/// Verify the checksum of one frame and return its data (see the module's format section).
fn verified(mut frame: Viewing<'_>) -> Result<Viewing<'_>, Error> {
    let data_len = frame
        .remaining()
        .checked_sub(CHECKSUM_SIZE)
        .ok_or(Error::Runtime(RError::BlobInsufficientLength))?;
    let data = frame.split_to(data_len);
    let stored_checksum =
        u32::from_be_bytes(frame.chunk().try_into().expect("checksum is 4 bytes"));
    let checksum = Crc32::checksum(data.chunk());
    if checksum != stored_checksum {
        return Err(Error::ChecksumMismatch(stored_checksum, checksum));
    }
    Ok(data)
}

/// Returns the encoded size of `value`, before compression, given its frame of `size` bytes.
fn encoded_size<V: Codec>(value: &V, size: u32, compressed: bool) -> usize {
    if compressed {
        value.encode_size()
    } else {
        size as usize - CHECKSUM_SIZE
    }
}

/// Verify and decode one frame. The byte fields the value retains are copies, so it keeps no
/// more of the frame's storage alive than it holds.
fn decode<V: Codec>(frame: Viewing<'_>, compressed: bool, cfg: &V::Cfg) -> Result<V, Error> {
    let data = verified(frame)?;
    if compressed {
        let decompressed = frame::decompress(data.chunk())?;
        return V::decode_cfg(decompressed, cfg).map_err(Error::Codec);
    }
    V::decode_cfg(Copying(data.chunk()), cfg).map_err(Error::Codec)
}

/// Verify and decode one frame. The byte fields the value retains share the frame's storage.
fn decode_shared<V: Codec>(frame: Viewing<'_>, compressed: bool, cfg: &V::Cfg) -> Result<V, Error> {
    let data = verified(frame)?;
    if compressed {
        let decompressed = frame::decompress(data.chunk())?;
        return V::decode_cfg(decompressed, cfg).map_err(Error::Codec);
    }
    V::decode_cfg(data, cfg).map_err(Error::Codec)
}

/// Split `locations` into consecutive runs of byte-adjacent frames spanning at most `max_bytes`.
///
/// A frame larger than `max_bytes` forms its own run. Every location must already be range
/// checked so that its end does not overflow.
#[commonware_macros::stability(ALPHA)]
fn coalesced_runs(
    locations: &[(u64, u32)],
    max_bytes: NonZeroUsize,
) -> impl Iterator<Item = Range<usize>> + '_ {
    let max_bytes = max_bytes.get() as u64;
    let mut start = 0;
    iter::from_fn(move || {
        let (offset, size) = *locations.get(start)?;
        let mut byte_end = offset + u64::from(size);
        let mut end = start + 1;
        while let Some(&(next_offset, next_size)) = locations.get(end) {
            let next_end = next_offset + u64::from(next_size);
            if next_offset != byte_end || next_end - offset > max_bytes {
                break;
            }
            byte_end = next_end;
            end += 1;
        }
        let run = start..end;
        start = end;
        Some(run)
    })
}

/// An owned read-only view of one Glob section with a fixed byte extent.
///
/// The reader keeps its original bounds across appends, removal and glob drop. Finish reads before
/// truncating or reusing their byte ranges.
///
/// Drop all readers before reopening a retained section through [Recovery::init] to avoid
/// [RError::BlobAlreadyOpen]. A removed section keeps its file descriptor and disk space until the
/// last handle drops.
///
/// A reader captured from a glob serves values from the glob's [ValueCache] and fills it after a
/// miss, as [Glob::get] does. The glob's cached values stay until the glob and every reader it
/// captured drop. A reader from [Reader::open] fills the cache in its [Config] the same way. Reads
/// ask the OS not to cache what they read.
pub struct Reader<B: Blob, V: Codec> {
    snapshot: Snapshot<B>,
    section: u64,
    compressed: bool,
    codec_config: V::Cfg,
    cache: Option<Arc<Lease<V>>>,
}

impl<B: Blob, V: Codec> Clone for Reader<B, V> {
    fn clone(&self) -> Self {
        Self {
            snapshot: self.snapshot.clone(),
            section: self.section,
            compressed: self.compressed,
            codec_config: self.codec_config.clone(),
            cache: self.cache.clone(),
        }
    }
}

impl<B: Blob, V: CodecShared> Reader<B, V> {
    /// Open an existing section for reading without Glob recovery.
    ///
    /// `cfg` must have the partition, compression and codec configuration the section was written
    /// with. Captures the stored byte length. The caller must exclude mutation and removal
    /// while opening, and keep the captured bytes unchanged while reading. For an appendable glob,
    /// use [Glob::snapshot] instead. Missing sections return [Error::SectionOutOfRange] without
    /// creating a blob.
    #[commonware_macros::stability(ALPHA)]
    pub async fn open(
        context: &impl Storage<Blob = B>,
        cfg: Config<V::Cfg, V>,
        section: u64,
    ) -> Result<Self, Error> {
        let name = section.to_be_bytes();
        if !stored_names(context, &cfg.partition)
            .await?
            .iter()
            .any(|stored| stored.as_slice() == name)
        {
            return Err(Error::SectionOutOfRange(section));
        }
        let (blob, size) = context.open(&cfg.partition, &name).await?;
        Ok(Self {
            snapshot: Snapshot::new(Arc::new(blob), size),
            section,
            compressed: cfg.compression.is_some(),
            codec_config: cfg.codec_config,
            cache: cfg.value_cache.map(|cache| Arc::new(cache.lease())),
        })
    }

    /// Returns the captured size of the section in bytes.
    pub const fn size(&self) -> u64 {
        self.snapshot.size()
    }

    fn check_range(&self, offset: u64, size: u32) -> Result<(), Error> {
        let end = offset
            .checked_add(u64::from(size))
            .ok_or(Error::OffsetOverflow)?;
        if end > self.snapshot.size() || (size as usize) < CHECKSUM_SIZE {
            return Err(Error::Runtime(RError::BlobInsufficientLength));
        }
        Ok(())
    }

    /// Read a value at the byte offset and frame size returned by [Glob::append].
    ///
    /// Rejects ranges outside the captured extent before reading storage or the glob's value
    /// cache. A value the cache does not hold is read from storage, verified against its checksum,
    /// and decoded using the glob's compression and codec configuration.
    pub async fn get(&self, offset: u64, size: u32) -> Result<V, Error> {
        self.check_range(offset, size)?;
        if let Some(value) = self
            .cache
            .as_ref()
            .and_then(|cache| cache.get(self.section, offset, size))
        {
            return Ok(value);
        }
        let buf = self
            .snapshot
            .read_at(offset, size as usize, ReadOptions::DONT_CACHE)
            .await?
            .freeze()
            .coalesce();
        let Some(cache) = &self.cache else {
            return decode_shared(
                Viewing::new(&buf.into()),
                self.compressed,
                &self.codec_config,
            );
        };

        // The cached value outlives the read, so it must not keep alive more of the read's buffer
        // than it holds, such as the rest of an aligned direct read.
        let value = decode(
            Viewing::new(&buf.into()),
            self.compressed,
            &self.codec_config,
        )?;
        let bytes = encoded_size(&value, size, self.compressed);
        cache.fill(self.section, offset, size, bytes, &value);
        Ok(value)
    }

    /// Read values in the order supplied, combining byte-adjacent locations into one I/O.
    ///
    /// Each location is the `(offset, size)` returned by [Glob::append]. Locations need not
    /// be sorted or unique; only consecutive, byte-adjacent entries share a read. Gaps are
    /// never read. Every range is checked against the captured extent before any I/O, and
    /// each value's checksum and codec are checked independently.
    ///
    /// Coalesced reads are limited to `max_batch_bytes`. A single frame larger than this
    /// budget is read alone.
    ///
    /// Every value is read from storage. The glob's value cache neither serves nor keeps them.
    #[commonware_macros::stability(ALPHA)]
    pub async fn get_many(
        &self,
        locations: &[(u64, u32)],
        max_batch_bytes: NonZeroUsize,
    ) -> Result<Vec<V>, Error> {
        for &(offset, size) in locations {
            self.check_range(offset, size)?;
        }

        let mut values = Vec::with_capacity(locations.len());
        for run in coalesced_runs(locations, max_batch_bytes) {
            let frames = &locations[run];
            let (offset, _) = frames[0];
            let (last_offset, last_size) = frames[frames.len() - 1];
            let len = usize::try_from(last_offset + u64::from(last_size) - offset)
                .map_err(|_| Error::SizeOverflow)?;
            let buf = self
                .snapshot
                .read_at(offset, len, ReadOptions::DONT_CACHE)
                .await?
                .freeze()
                .coalesce();
            let buf = Bytes::from(buf);
            let mut spans = Viewing::new(&buf);
            for &(_, size) in frames {
                values.push(decode_shared(
                    spans.split_to(size as usize),
                    self.compressed,
                    &self.codec_config,
                )?);
            }
        }
        Ok(values)
    }
}

/// The glob's state, boxed so the public [Glob] handle stays pointer-sized.
struct Inner<E: Context, V: Codec> {
    manager: Manager<E, WriteFactory>,

    /// Compression level (if enabled).
    compression: Option<u8>,

    /// Codec configuration.
    codec_config: V::Cfg,

    /// This journal's identity in the cache of its values, if it has one, shared with the readers
    /// it captures.
    cache: Option<Arc<Lease<V>>>,
}

impl<E: Context, V: CodecShared> Inner<E, V> {
    /// See [Recovery::init_bounded].
    async fn init(context: E, cfg: Config<V::Cfg, V>, ceiling: u64) -> Result<Self, Error> {
        let manager_cfg = ManagerConfig {
            partition: cfg.partition,
            factory: WriteFactory {
                capacity: cfg.write_buffer,
            },
        };
        let manager = Manager::init_bounded(context, manager_cfg, ceiling).await?;

        Ok(Self {
            manager,
            compression: cfg.compression,
            codec_config: cfg.codec_config,
            cache: cfg.value_cache.map(|cache| Arc::new(cache.lease())),
        })
    }

    /// Reserve the exact batch size for uncompressed values. Compressed frames reserve
    /// the zstd bound and checksum one frame at a time.
    fn frame_buffer(&self, values: &[&V]) -> Result<Vec<u8>, Error> {
        if self.compression.is_some() {
            return Ok(Vec::new());
        }

        // Each indexed length includes its checksum. The entire buffer must fit in one Vec.
        let mut capacity = 0usize;
        for value in values {
            let size = value
                .encode_size()
                .checked_add(CHECKSUM_SIZE)
                .and_then(|len| u32::try_from(len).ok())
                .ok_or(Error::ValueTooLarge)?;
            capacity = capacity
                .checked_add(size as usize)
                .filter(|&len| len <= isize::MAX as usize)
                .ok_or(Error::SizeOverflow)?;
        }
        Ok(Vec::with_capacity(capacity))
    }

    /// Append the frame of `value` to `out`, returning the frame size.
    ///
    /// A frame is the value's codec output (optionally zstd-compressed) followed by the CRC32
    /// of those bytes.
    fn frame(&self, value: &V, out: &mut Vec<u8>) -> Result<u32, Error> {
        // The buffer must fit the compression bound. Only the stored length must fit the index.
        let start = out.len();
        if let Some(level) = self.compression {
            let encoded = value.encode();
            let max_frame_len = compress_bound(encoded.len())
                .checked_add(CHECKSUM_SIZE)
                .filter(|&len| len <= isize::MAX as usize - start)
                .ok_or(Error::SizeOverflow)?;
            out.reserve(max_frame_len);
            frame::compress_into(level, &encoded, out)?;
        } else {
            value.write(out);
        }

        // Checksum only this frame's stored payload.
        let checksum = Crc32::checksum(&out[start..]);
        out.put_u32(checksum);
        u32::try_from(out.len() - start).map_err(|_| Error::ValueTooLarge)
    }

    /// Write `frames` at the end of `section` with one buffered-writer operation, returning the
    /// offset of their first byte.
    async fn write_frames(&mut self, section: u64, frames: Vec<u8>) -> Result<u64, Error> {
        let writer = self.manager.get_or_create(section).await?;
        let offset = writer.size();
        if offset.checked_add(frames.len() as u64).is_none() {
            return Err(Error::OffsetOverflow);
        }
        // Take the writer only when the frames do not fit in its buffer.
        if !writer.try_write_at(offset, &frames) {
            // Return the writer to the manager only after the owned write succeeds.
            let writer = self.manager.take(section).await?;
            let writer = writer
                .write_at(offset, frames)
                .await
                .map_err(Error::Runtime)?;
            self.manager.put(section, writer);
        }
        Ok(offset)
    }

    /// See [Glob::append].
    async fn append(&mut self, section: u64, value: &V) -> Result<(u64, u32), Error> {
        let mut frame = self.frame_buffer(&[value])?;
        let size = self.frame(value, &mut frame)?;
        let offset = self.write_frames(section, frame).await?;
        if let Some(cache) = &self.cache {
            let bytes = encoded_size(value, size, self.compression.is_some());
            cache.append(section, offset, size, bytes, value);
        }
        Ok((offset, size))
    }

    /// See [Glob::append_many].
    #[commonware_macros::stability(ALPHA)]
    async fn append_many(
        &mut self,
        section: u64,
        values: Vec<&V>,
    ) -> Result<Vec<(u64, u32)>, Error> {
        if values.is_empty() {
            return Err(Error::EmptyAppend);
        }

        // Record offsets relative to the batch until the writer assigns its starting offset.
        let mut frames = self.frame_buffer(&values)?;
        let mut locations = Vec::with_capacity(values.len());
        for value in &values {
            let start = frames.len() as u64;
            locations.push((start, self.frame(value, &mut frames)?));
        }

        // The write rejects a batch whose end overflows, so no frame offset can.
        let offset = self.write_frames(section, frames).await?;
        for (start, _) in &mut locations {
            *start += offset;
        }
        if let Some(cache) = &self.cache {
            for (value, &(start, size)) in values.iter().zip(&locations) {
                let bytes = encoded_size::<V>(value, size, self.compression.is_some());
                cache.append(section, start, size, bytes, value);
            }
        }
        Ok(locations)
    }

    /// See [Glob::get].
    async fn get(&self, section: u64, offset: u64, size: u32) -> Result<V, Error> {
        let writer = self
            .manager
            .get(section)?
            .ok_or(Error::SectionOutOfRange(section))?;
        if let Some(value) = self
            .cache
            .as_ref()
            .and_then(|cache| cache.get(section, offset, size))
        {
            return Ok(value);
        }

        // Read via buffered writer (handles read-through for buffered data)
        let buf = writer.read_at(offset, size as usize).await?.coalesce();
        let Some(cache) = &self.cache else {
            return decode_shared(
                Viewing::new(&buf.into()),
                self.compression.is_some(),
                &self.codec_config,
            );
        };

        // The cached value outlives the read, so it must not keep alive more of the read's buffer
        // than it holds, such as the rest of the writer's buffer or of an aligned direct read.
        let value = decode(
            Viewing::new(&buf.into()),
            self.compression.is_some(),
            &self.codec_config,
        )?;
        let bytes = encoded_size(&value, size, self.compression.is_some());
        cache.fill(section, offset, size, bytes, &value);
        Ok(value)
    }

    /// See [Recovery::verify].
    async fn verify(&self, section: u64, offset: u64, size: u32) -> Result<bool, Error> {
        // A frame is at least its checksum trailer.
        if (size as usize) < CHECKSUM_SIZE {
            return Ok(false);
        }
        let Some(writer) = self.manager.get(section)? else {
            return Ok(false);
        };

        let buf = match writer.read_at(offset, size as usize).await {
            Ok(buf) => buf.coalesce(),
            Err(RError::BlobInsufficientLength | RError::OffsetOverflow) => return Ok(false),
            Err(err) => return Err(Error::Runtime(err)),
        };
        let data_len = buf.len() - CHECKSUM_SIZE;
        let stored_checksum = u32::from_be_bytes(
            buf.as_ref()[data_len..]
                .try_into()
                .expect("checksum is 4 bytes"),
        );
        Ok(Crc32::checksum(&buf.as_ref()[..data_len]) == stored_checksum)
    }

    /// See [Glob::capture].
    fn capture(&self, section: u64) -> Result<Reader<E::Blob, V>, Error> {
        let writer = self
            .manager
            .get(section)?
            .ok_or(Error::SectionOutOfRange(section))?;
        Ok(Reader {
            snapshot: writer
                .try_snapshot()
                .ok_or(Error::SectionNotFlushed(section))?,
            section,
            compressed: self.compression.is_some(),
            codec_config: self.codec_config.clone(),
            cache: self.cache.clone(),
        })
    }

    /// See [Glob::inject].
    #[cfg(test)]
    async fn inject(&mut self, section: u64, offset: u64, buf: Vec<u8>) -> Result<(), Error> {
        let writer = self.manager.take(section).await?;
        let writer = writer.write_at(offset, buf).await.map_err(Error::Runtime)?;
        self.manager.put(section, writer);
        Ok(())
    }

    /// See [Glob::sync].
    async fn sync(mut self: Box<Self>, sections: impl crate::Sections) -> Result<Box<Self>, Error> {
        self.manager = self.manager.sync(sections).await?;
        Ok(self)
    }

    /// See [Glob::start_sync].
    async fn start_sync(
        mut self: Box<Self>,
        sections: impl crate::Sections,
    ) -> Result<(Box<Self>, Handle<()>), Error> {
        let (manager, handle) = self.manager.start_sync(sections).await?;
        self.manager = manager;
        Ok((self, handle))
    }

    /// See [Glob::sync_all].
    async fn sync_all(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        self.manager = self.manager.sync_all().await?;
        Ok(self)
    }

    /// See [Glob::size].
    fn size(&self, section: u64) -> Result<u64, Error> {
        self.manager.size(section)
    }

    /// Truncate an initialization-owned suffix.
    async fn truncate_pending(
        mut self: Box<Self>,
        section: u64,
        size: u64,
    ) -> Result<Box<Self>, Error> {
        self.manager = self.manager.truncate_pending(section, size).await?;
        Ok(self)
    }

    /// See [Glob::prune].
    async fn prune(mut self: Box<Self>, min: u64) -> Result<(Box<Self>, bool), Error> {
        let (manager, pruned) = self.manager.prune(min).await?;
        self.manager = manager;
        if pruned && let Some(cache) = &self.cache {
            cache.prune(min);
        }
        Ok((self, pruned))
    }

    /// See [Glob::pruned].
    const fn pruned(&self, section: u64) -> bool {
        self.manager.pruned(section)
    }

    /// See [Glob::oldest_section].
    fn oldest_section(&self) -> Option<u64> {
        self.manager.oldest_section()
    }

    /// See [Glob::newest_section].
    fn newest_section(&self) -> Option<u64> {
        self.manager.newest_section()
    }

    /// See [Glob::sections].
    fn sections(&self) -> impl Iterator<Item = u64> + '_ {
        self.manager.sections()
    }

    /// See [Glob::remove_section].
    async fn remove_section(mut self: Box<Self>, section: u64) -> Result<(Box<Self>, bool), Error> {
        let (manager, removed) = self.manager.remove_section(section).await?;
        self.manager = manager;
        if removed && let Some(cache) = &mut self.cache {
            match Arc::get_mut(cache) {
                Some(lease) => lease.remove_section(section),

                // Readers still serve the removed section's values, which those of a recreated
                // section would replace under the same keys. Leave the readers the old lease.
                None => *cache = Arc::new(cache.cache().lease()),
            }
        }
        Ok((self, removed))
    }

    /// See [Glob::destroy].
    async fn destroy(self) -> Result<(), Error> {
        self.manager.destroy().await
    }
}

/// Simple section-based blob storage for values.
///
/// Uses [`buffer::Write`](commonware_runtime::buffer::Write) for batching writes.
/// Reads go to blobs without a page cache and ask the OS not to cache them, so large values do
/// not pollute either. The journal's [ValueCache], if it has one, serves the values it holds.
///
/// Mutating functions consume the glob and return it only on success: an error (or a dropped
/// future) destroys the handle. Mutations on pruned sections fail with
/// [Error::AlreadyPrunedToSection] without mutating. Check [Glob::pruned] first to keep the
/// handle.
pub struct Glob<E: Context, V: Codec>(Box<Inner<E, V>>);

impl<E: Context, V: CodecShared> std::fmt::Debug for Glob<E, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Glob")
            .field("oldest_section", &self.oldest_section())
            .field("newest_section", &self.newest_section())
            .finish_non_exhaustive()
    }
}

impl<E: Context, V: CodecShared> Glob<E, V> {
    /// Append value to section.
    ///
    /// The returned offset is the byte offset where the entry was written.
    /// The returned size is the total bytes written (compressed_data + crc32).
    /// Both should be stored in the index entry for later retrieval.
    pub async fn append(mut self, section: u64, value: &V) -> Result<(Self, u64, u32), Error> {
        let (offset, size) = self.0.append(section, value).await?;
        Ok((self, offset, size))
    }

    /// Append multiple values to one section with one buffered-writer operation.
    ///
    /// Returns each value's `(offset, size)` in input order, or [Error::EmptyAppend] for no
    /// values.
    #[commonware_macros::stability(ALPHA)]
    pub(super) async fn append_many(
        mut self,
        section: u64,
        values: Vec<&V>,
    ) -> Result<(Self, Vec<(u64, u32)>), Error> {
        let locations = self.0.append_many(section, values).await?;
        Ok((self, locations))
    }

    /// Read value at offset with known size (from index entry).
    ///
    /// The offset should be the byte offset returned by `append()`.
    /// Served by the journal's value cache when it holds the value, and read from the blob
    /// otherwise, in which case the cache takes the value in.
    pub async fn get(&self, section: u64, offset: u64, size: u32) -> Result<V, Error> {
        self.0.get(section, offset, size).await
    }

    /// Capture an owned reader of all values currently appended to `section`.
    ///
    /// Syncs the section first, so the reader covers no bytes with a pending write failure. See
    /// [Reader] for its bounds and lifetime.
    ///
    /// Returns [Error::AlreadyPrunedToSection] for a pruned section and
    /// [Error::SectionOutOfRange] for a missing section.
    pub async fn snapshot(self, section: u64) -> Result<(Self, Reader<E::Blob, V>), Error> {
        let (glob, handle) = self.start_sync(section).await?;
        let reader = glob.capture(section)?;
        handle.await.map_err(Error::Runtime)?;
        Ok((glob, reader))
    }

    /// Capture an owned reader of the current extent of `section` without I/O.
    ///
    /// Returns [Error::SectionNotFlushed] if any values are still buffered. The reader reads from
    /// the blob and the glob's value cache.
    pub(super) fn capture(&self, section: u64) -> Result<Reader<E::Blob, V>, Error> {
        self.0.capture(section)
    }

    /// Inject arbitrary bytes at `offset` in `section`, bypassing entry framing.
    #[cfg(test)]
    pub(super) async fn inject(
        &mut self,
        section: u64,
        offset: u64,
        buf: Vec<u8>,
    ) -> Result<(), Error> {
        self.0.inject(section, offset, buf).await
    }

    /// Sync the given `sections` to disk (flushes write buffers).
    pub async fn sync(mut self, sections: impl crate::Sections) -> Result<Self, Error> {
        self.0 = self.0.sync(sections).await?;
        Ok(self)
    }

    /// Start syncing the given `sections` to disk.
    ///
    /// An error reported by the returned [Handle] is fatal to the glob: the caller
    /// must stop using the returned glob.
    pub async fn start_sync(
        mut self,
        sections: impl crate::Sections,
    ) -> Result<(Self, Handle<()>), Error> {
        let (inner, handle) = self.0.start_sync(sections).await?;
        self.0 = inner;
        Ok((self, handle))
    }

    /// Keep the section identities for pairing index and value receipts.
    pub(super) async fn start_syncs(
        mut self,
        sections: &BTreeSet<u64>,
    ) -> Result<(Self, SectionSyncs), Error> {
        let writes;
        (self.0.manager, writes) = self.0.manager.start_syncs(sections).await?;
        Ok((self, writes))
    }

    /// Sync all sections to disk.
    pub async fn sync_all(mut self) -> Result<Self, Error> {
        self.0 = self.0.sync_all().await?;
        Ok(self)
    }

    /// Get the current size of a section (including buffered data).
    pub fn size(&self, section: u64) -> Result<u64, Error> {
        self.0.size(section)
    }

    /// Add released sections to the archive's ordered removal batch.
    pub(super) async fn release(
        mut self,
        min: u64,
        batch: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<Self, Error> {
        let pruned;
        (self.0.manager, pruned) = self.0.manager.prune_into(min, Some(batch)).await?;
        if pruned && let Some(cache) = &self.0.cache {
            cache.prune(min);
        }
        Ok(self)
    }

    /// Remove sections below `min` and reject access to them until restart.
    /// The floor never decreases, even if no sections exist. Returns true only on removal.
    pub async fn prune(mut self, min: u64) -> Result<(Self, bool), Error> {
        let (inner, pruned) = self.0.prune(min).await?;
        self.0 = inner;
        Ok((self, pruned))
    }

    /// Returns true when `section` is below the prune floor.
    ///
    /// The floor only tracks prunes from the current execution and resets at init, so a
    /// section pruned in a previous execution reports false.
    pub fn pruned(&self, section: u64) -> bool {
        self.0.pruned(section)
    }

    /// Returns the number of the oldest section.
    pub fn oldest_section(&self) -> Option<u64> {
        self.0.oldest_section()
    }

    /// Returns the number of the newest section.
    pub fn newest_section(&self) -> Option<u64> {
        self.0.newest_section()
    }

    /// Returns an iterator over all section numbers.
    pub fn sections(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.sections()
    }

    /// Remove a specific section. Returns true if the section existed and was removed.
    pub async fn remove_section(mut self, section: u64) -> Result<(Self, bool), Error> {
        let (inner, removed) = self.0.remove_section(section).await?;
        self.0 = inner;
        Ok((self, removed))
    }

    /// Destroy all blobs.
    pub async fn destroy(self) -> Result<(), Error> {
        self.0.destroy().await
    }
}

/// Owns value sections until paired initialization has finished.
pub struct Recovery<E: Context, V: Codec>(Box<Inner<E, V>>);

impl<E: Context, V: CodecShared> Recovery<E, V> {
    /// Open every value section under initialization ownership.
    pub async fn init(context: E, cfg: Config<V::Cfg, V>) -> Result<Self, Error> {
        Self::init_bounded(context, cfg, u64::MAX).await
    }

    /// Open value sections through `ceiling` under paired initialization ownership. Later sections
    /// stay closed, and paired recovery must remove them with [Self::truncate] before
    /// [Self::finish] publishes the glob.
    pub(crate) async fn init_bounded(
        context: E,
        cfg: Config<V::Cfg, V>,
        ceiling: u64,
    ) -> Result<Self, Error> {
        Ok(Self(Box::new(Inner::init(context, cfg, ceiling).await?)))
    }

    /// Check whether the entry at `(offset, size)` in `section` has a valid trailing checksum.
    ///
    /// Returns `Ok(false)` if the frame is smaller than its checksum trailer, the section
    /// does not exist, the range is not fully covered by the section, or the checksum does
    /// not match. Other read failures are propagated.
    pub(crate) async fn verify(&self, section: u64, offset: u64, size: u32) -> Result<bool, Error> {
        self.0.verify(section, offset, size).await
    }

    /// Truncate to a specific section and size.
    ///
    /// Truncates the section to the given size and removes all sections after it. A shorter
    /// length is durable when this returns.
    pub(crate) async fn truncate(mut self, section: u64, size: u64) -> Result<Self, Error> {
        self.0 = self.0.truncate_pending(section, size).await?;
        Ok(self)
    }

    /// Durably truncate the selected independent value sections.
    pub(crate) async fn truncate_sections(
        mut self,
        sizes: &BTreeMap<u64, u64>,
    ) -> Result<Self, Error> {
        self.0.manager = self.0.manager.truncate_pending_sections(sizes).await?;
        Ok(self)
    }

    /// Return the size of a section during recovery.
    pub(crate) fn size(&self, section: u64) -> Result<u64, Error> {
        self.0.size(section)
    }

    /// Return the retained section numbers.
    pub(crate) fn sections(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.sections()
    }

    /// Make repaired value sections durable.
    pub(crate) async fn sync(mut self, sections: impl crate::Sections) -> Result<Self, Error> {
        self.0 = self.0.sync(sections).await?;
        Ok(self)
    }

    /// Remove an orphaned value section.
    pub(crate) async fn remove_section(mut self, section: u64) -> Result<Self, Error> {
        let (inner, _) = self.0.remove_section(section).await?;
        self.0 = inner;
        Ok(self)
    }

    /// Publish every value section after paired recovery.
    pub fn finish(self) -> Glob<E, V> {
        Glob(self.0)
    }
}

/// Flip one byte inside value frame `frame` of the blob at `name`, breaking that frame's CRC
/// while leaving every other frame valid. Models a value torn by a crash after its index entry
/// became durable. Addresses uncompressed fixed-size frames: `frame_size` is the encoded value
/// size plus its CRC32.
#[cfg(any(test, feature = "test-utils"))]
pub async fn corrupt_frame(
    storage: &impl Storage,
    partition: &str,
    name: &[u8],
    frame: u64,
    frame_size: u64,
) {
    let offset = frame * frame_size;
    let (blob, size) = storage.open(partition, name).await.unwrap();
    assert!(offset < size, "corruption target must be inside the blob");
    let byte = blob
        .read_at(offset, 1, ReadOptions::default())
        .await
        .unwrap()
        .coalesce();
    blob.write_at(offset, vec![byte.as_ref()[0] ^ 0xFF], WriteOptions::SYNC)
        .await
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::segmented::value_cache::Capacity;
    use commonware_codec::{Buf, Encode as _, EncodeSize, Error as CodecError, Read, Write};
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Runner, Supervisor as _, deterministic,
        mocks::{
            DelayedReadContext, DelayedSyncContext, Gates, PendingSyncs, RecordingContext,
            WriteFaultContext, WriteFaults, fail_pending_syncs, release_pending_syncs,
        },
    };
    use commonware_utils::{NZUsize, probability};
    use rand::Rng as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zstd::bulk::compress;

    /// Open every value section.
    async fn init_glob<E: crate::Context, V: CodecShared>(
        context: E,
        cfg: Config<V::Cfg, V>,
    ) -> Result<Glob<E, V>, Error> {
        Ok(Recovery::init(context, cfg).await?.finish())
    }

    impl<E: crate::Context, V: CodecShared> Glob<E, V> {
        async fn test_reopen_section(self, section: u64, end: u64) -> Result<Self, Error> {
            let (context, partition, factory) = self.0.manager.test_configuration();
            let cfg = Config {
                value_cache: self.0.cache.as_ref().map(|cache| cache.cache().clone()),
                partition,
                write_buffer: factory.capacity,
                compression: self.0.compression,
                codec_config: self.0.codec_config.clone(),
            };
            _ = self.sync_all().await?;
            let pending = Recovery::init(context, cfg).await?;
            let pending = pending
                .truncate_sections(&BTreeMap::from([(section, end)]))
                .await?;
            Ok(pending.finish())
        }
    }

    const VALUE_CACHE_SIZE: NonZeroUsize = NZUsize!(1024);

    fn test_cfg<V: Clone>() -> Config<(), V> {
        Config {
            value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
            partition: "test-partition".into(),
            compression: None,
            codec_config: (),
            write_buffer: NZUsize!(1024),
        }
    }

    #[test_traced]
    fn test_append_many_frames_and_writes_once() {
        for compression in [None, Some(3)] {
            deterministic::Runner::default().start(|context| async move {
                let (context, recordings) = RecordingContext::new(context);
                let cfg = Config {
                    compression,
                    write_buffer: NZUsize!(8),
                    ..test_cfg()
                };
                // A batch larger than the write buffer must reach storage in one write.
                let values = [[1u8; 64], [2; 64], [3; 64]];
                let glob = init_glob(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                recordings.clear();
                let (glob, locations) = glob
                    .append_many(7, values.iter().collect())
                    .await
                    .expect("batch append failed");
                assert_eq!(recordings.snapshot().writes.len(), 1);
                assert_eq!(locations.len(), values.len());
                for pair in locations.windows(2) {
                    assert_eq!(pair[0].0 + u64::from(pair[0].1), pair[1].0);
                }
                for (value, &(offset, size)) in values.iter().zip(&locations) {
                    assert_eq!(glob.get(7, offset, size).await.unwrap(), *value);
                }

                // The same values appended one at a time must each take their own write.
                recordings.clear();
                let mut glob = glob;
                let mut single_locations = Vec::new();
                for value in &values {
                    let (offset, size);
                    (glob, offset, size) = glob.append(8, value).await.unwrap();
                    single_locations.push((offset, size));
                }
                assert_eq!(
                    recordings.snapshot().writes.len(),
                    values.len(),
                    "large single appends must require one physical write each"
                );

                // Both sections must hold identical bytes.
                let glob = glob.sync_all().await.unwrap();
                let total_size = locations
                    .last()
                    .map(|(offset, size)| *offset + u64::from(*size))
                    .unwrap();
                assert_eq!(
                    single_locations
                        .last()
                        .map(|(offset, size)| *offset + u64::from(*size)),
                    Some(total_size)
                );
                {
                    // The glob holds each section's only open, so compare the flushed bytes
                    // through snapshots of its writers.
                    let batch = glob.0.manager.get(7).unwrap().unwrap();
                    let single = glob.0.manager.get(8).unwrap().unwrap();
                    assert_eq!((batch.size(), single.size()), (total_size, total_size));
                    let len = usize::try_from(total_size).unwrap();
                    let batch_bytes = batch
                        .try_snapshot()
                        .expect("flushed sections allow a snapshot")
                        .read_at(0, len, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce();
                    let single_bytes = single
                        .try_snapshot()
                        .expect("flushed sections allow a snapshot")
                        .read_at(0, len, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce();
                    assert_eq!(batch_bytes.as_ref(), single_bytes.as_ref());
                }

                // Reopening must read back the batch.
                let (glob, removed) = glob.remove_section(8).await.unwrap();
                assert!(removed);
                drop(glob.sync(7).await.unwrap());

                let glob = init_glob::<_, [u8; 64]>(context.child("second"), cfg)
                    .await
                    .unwrap();
                for (value, &(offset, size)) in values.iter().zip(&locations) {
                    assert_eq!(glob.get(7, offset, size).await.unwrap(), *value);
                }
                glob.destroy().await.unwrap();
            });
        }
    }

    #[test_traced]
    fn test_append_many_empty() {
        deterministic::Runner::default().start(|context| async move {
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            assert!(matches!(
                glob.append_many(0, Vec::new()).await,
                Err(Error::EmptyAppend)
            ));
        });
    }

    #[test_traced]
    fn test_frame_format() {
        for compression in [None, Some(3)] {
            deterministic::Runner::default().start(|context| async move {
                let cfg = Config {
                    compression,
                    ..test_cfg()
                };
                let values = [[5u8; 64], [6; 64]];
                let glob = init_glob::<_, [u8; 64]>(context.child("glob"), cfg.clone())
                    .await
                    .unwrap();
                let (glob, _) = glob.append_many(0, values.iter().collect()).await.unwrap();
                let (glob, _, _) = glob.append(0, &values[0]).await.unwrap();
                drop(glob.sync(0).await.unwrap());

                let mut expected = Vec::new();
                for value in [values[0], values[1], values[0]] {
                    // A byte array encodes as its raw bytes.
                    let start = expected.len();
                    match compression {
                        Some(level) => expected.extend(compress(&value, i32::from(level)).unwrap()),
                        None => expected.extend_from_slice(&value),
                    }
                    let checksum = Crc32::checksum(&expected[start..]);
                    expected.put_u32(checksum);
                }
                let (blob, size) = context
                    .open(&cfg.partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                assert_eq!(size, expected.len() as u64);
                let stored = blob
                    .read_at(0, expected.len(), ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                assert_eq!(stored.as_ref(), expected.as_slice());
            });
        }
    }

    #[test_traced]
    fn test_snapshot_lifetime() {
        for compression in [None, Some(3)] {
            deterministic::Runner::default().start(|context| async move {
                let cfg = Config {
                    compression,
                    ..test_cfg()
                };
                // Snapshot one value.
                let glob = init_glob::<_, [u8; 64]>(context, cfg).await.unwrap();
                let (glob, offset, size) = glob.append(1, &[42; 64]).await.unwrap();
                let (glob, reader) = glob.snapshot(1).await.unwrap();
                assert_eq!(reader.size(), u64::from(size));

                // Reads must proceed alongside appends, which must stay outside the extent.
                let ((glob, next_offset, next_size), value) =
                    futures::try_join!(glob.append(1, &[7; 64]), reader.get(offset, size)).unwrap();
                assert_eq!(value, [42; 64]);
                let glob = glob.sync(1).await.unwrap();
                assert!(matches!(
                    reader.get(next_offset, next_size).await,
                    Err(Error::Runtime(RError::BlobInsufficientLength))
                ));

                // A clone must outlive the original and the removal and recreation of its section.
                let retained = reader.clone();
                drop(reader);
                let (glob, removed) = glob.remove_section(1).await.unwrap();
                assert!(removed);
                let (glob, _, _) = glob.append(1, &[9; 64]).await.unwrap();
                let glob = glob.sync(1).await.unwrap();
                assert_eq!(retained.get(offset, size).await.unwrap(), [42; 64]);

                // Pruning the section must not invalidate its reader.
                let (glob, offset, size) = glob.append(2, &[11; 64]).await.unwrap();
                let (glob, pruned_reader) = glob.snapshot(2).await.unwrap();
                let (glob, _) = glob.prune(3).await.unwrap();
                assert_eq!(pruned_reader.get(offset, size).await.unwrap(), [11; 64]);

                // Destroying the glob must not invalidate its reader.
                let (glob, offset, size) = glob.append(3, &[13; 64]).await.unwrap();
                let (glob, destroyed_reader) = glob.snapshot(3).await.unwrap();
                glob.destroy().await.unwrap();
                assert_eq!(destroyed_reader.get(offset, size).await.unwrap(), [13; 64]);
            });
        }
    }

    #[test_traced]
    fn test_capture_after_start_sync() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, offset, size) = glob.append(0, &42).await.unwrap();
            let (glob, first) = glob.start_sync(0).await.unwrap();
            let reader = glob.capture(0).unwrap();

            assert_eq!(pending.starts(), 1);
            assert_eq!(pending.completions(), 0);
            assert_eq!(reader.get(offset, size).await.unwrap(), 42);

            let (glob, second) = glob.start_sync(0).await.unwrap();
            let repeated = glob.capture(0).unwrap();
            assert_eq!(pending.starts(), 1, "the pending cut must be reused");
            assert_eq!(repeated.size(), reader.size());
            assert!(matches!(glob.capture(1), Err(Error::SectionOutOfRange(1))));

            release_pending_syncs(&pending);
            first.await.unwrap();
            second.await.unwrap();

            let (glob, next_offset, next_size) = glob.append(0, &7).await.unwrap();
            assert_eq!(reader.get(offset, size).await.unwrap(), 42);
            assert!(matches!(
                reader.get(next_offset, next_size).await,
                Err(Error::Runtime(RError::BlobInsufficientLength))
            ));
            drop(glob);
        });
    }

    #[test_traced]
    fn test_capture_keeps_sync_failure() {
        deterministic::Runner::default().start(|context| async move {
            let pending = PendingSyncs::default();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, _, _) = glob.append(0, &42).await.unwrap();
            let (glob, handle) = glob.start_sync(0).await.unwrap();
            let _reader = glob.capture(0).unwrap();

            fail_pending_syncs(&pending);
            assert!(matches!(handle.await, Err(RError::Io(_))));
            drop(glob);
        });
    }

    #[test_traced]
    fn test_capture_requires_a_flush() {
        deterministic::Runner::default().start(|context| async move {
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, offset, size) = glob.append(0, &42).await.unwrap();
            assert!(matches!(glob.capture(0), Err(Error::SectionNotFlushed(0))));
            let (glob, handle) = glob.start_sync(0).await.unwrap();
            let reader = glob.capture(0).unwrap();
            handle.await.unwrap();
            assert_eq!(reader.get(offset, size).await.unwrap(), 42);
            let (glob, _, _) = glob.append(0, &7).await.unwrap();
            assert!(matches!(glob.capture(0), Err(Error::SectionNotFlushed(0))));
        });
    }

    #[test_traced]
    fn test_capture_pruned_section() {
        deterministic::Runner::default().start(|context| async move {
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, _, _) = glob.append(1, &42).await.unwrap();
            let (glob, pruned) = glob.prune(2).await.unwrap();
            assert!(pruned);
            assert!(matches!(
                glob.capture(1),
                Err(Error::AlreadyPrunedToSection(2))
            ));
        });
    }

    #[test_traced]
    fn test_snapshot_bounds_before_io() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, _, size) = glob.append(0, &42).await.unwrap();
            let (glob, reader) = glob.snapshot(0).await.unwrap();
            drop(glob);
            recordings.clear();
            assert!(matches!(
                reader.get(u64::MAX, size).await,
                Err(Error::OffsetOverflow)
            ));
            for (offset, size) in [(1, size), (0, 0), (0, 3)] {
                assert!(matches!(
                    reader.get(offset, size).await,
                    Err(Error::Runtime(RError::BlobInsufficientLength))
                ));
            }
            assert!(recordings.snapshot().reads.is_empty());
            assert_eq!(reader.get(0, size).await.unwrap(), 42);
        });
    }

    #[test_traced]
    fn test_snapshot_missing_section() {
        deterministic::Runner::default().start(|context| async move {
            let glob = init_glob::<_, u32>(context.child("missing"), test_cfg())
                .await
                .unwrap();
            assert!(matches!(
                glob.snapshot(1).await,
                Err(Error::SectionOutOfRange(1))
            ));
            let glob = init_glob::<_, u32>(context.child("pruned"), test_cfg())
                .await
                .unwrap();
            let (glob, _, _) = glob.append(1, &42).await.unwrap();
            let (glob, _) = glob.prune(2).await.unwrap();
            assert!(matches!(
                glob.snapshot(1).await,
                Err(Error::AlreadyPrunedToSection(2))
            ));
        });
    }

    #[test_traced]
    fn test_snapshot_flush_failure() {
        deterministic::Runner::default().start(|context| async move {
            let faults = WriteFaults::default();
            let context = WriteFaultContext {
                inner: context,
                faults: faults.clone(),
            };
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, _, _) = glob.append(0, &42).await.unwrap();
            assert_eq!(faults.writes(), 0);
            faults.arm();
            assert!(matches!(glob.snapshot(0).await, Err(Error::Runtime(_))));
        });
    }

    #[test_traced]
    fn test_snapshot_reuses_completed_sync() {
        deterministic::Runner::default().start(|context| async move {
            // Let every started sync complete immediately.
            let pending = PendingSyncs::default();
            pending.unblock();
            let context = DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            };
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, offset, size) = glob.append(0, &42).await.unwrap();
            let (glob, handle) = glob.start_sync(0).await.unwrap();
            handle.await.unwrap();
            assert_eq!(pending.starts(), 1);

            // Without newer writes, the snapshot must reuse the completed sync.
            let (glob, reader) = glob.snapshot(0).await.unwrap();
            assert_eq!(
                pending.starts(),
                1,
                "snapshot must reuse the completed sync"
            );
            assert_eq!(reader.get(offset, size).await.unwrap(), 42);
            drop(glob);
        });
    }

    #[test_traced]
    fn test_reader_blocks_reopen_until_dropped() {
        deterministic::Runner::default().start(|context| async move {
            // Retain a reader after dropping its glob.
            let glob = init_glob::<_, u32>(context.child("first"), test_cfg())
                .await
                .unwrap();
            let (glob, offset, size) = glob.append(0, &42).await.unwrap();
            let (glob, reader) = glob.snapshot(0).await.unwrap();
            drop(glob);

            // Reopening must fail while the reader holds the section's blob.
            assert!(matches!(
                init_glob::<_, u32>(context.child("second"), test_cfg()).await,
                Err(Error::Runtime(RError::BlobAlreadyOpen(_, _)))
            ));

            // Dropping every clone must release the section.
            let retained = reader.clone();
            drop(reader);
            assert_eq!(retained.get(offset, size).await.unwrap(), 42);
            drop(retained);
            let glob = init_glob::<_, u32>(context.child("third"), test_cfg())
                .await
                .unwrap();
            assert_eq!(glob.get(0, offset, size).await.unwrap(), 42);
            glob.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_reader_open_is_read_only() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_cfg();
            let glob = init_glob::<_, u32>(context.child("writer"), cfg.clone())
                .await
                .unwrap();
            let (glob, offset, size) = glob.append(1, &42).await.unwrap();
            drop(glob.sync(1).await.unwrap());

            // Count durability operations without blocking them, and record every read and write.
            let pending = PendingSyncs::default();
            pending.arm();
            pending.unblock();
            let (context, recordings) = RecordingContext::new(DelayedSyncContext {
                inner: context.child("reader"),
                pending: pending.clone(),
            });
            // Opening a missing section must not create it.
            assert!(matches!(
                Reader::<_, u32>::open(&context, cfg.clone(), 2).await,
                Err(Error::SectionOutOfRange(2))
            ));
            assert_eq!(
                context.scan(&cfg.partition).await.unwrap(),
                vec![1u64.to_be_bytes().to_vec()]
            );
            // Opening must not read the section, and reading it must not write or sync.
            let reader = Reader::<_, u32>::open(&context, cfg.clone(), 1)
                .await
                .unwrap();
            assert_eq!(reader.size(), u64::from(size));
            assert!(recordings.snapshot().reads.is_empty());
            assert_eq!(reader.get(offset, size).await.unwrap(), 42);
            assert_eq!(recordings.snapshot().reads.len(), 1);
            assert!(recordings.snapshot().writes.is_empty());
            assert_eq!(pending.calls(), 0);
        });
    }

    #[test_traced]
    fn test_reader_get_many_coalesces_with_budget() {
        for compression in [None, Some(3)] {
            deterministic::Runner::default().start(|context| async move {
                let (context, recordings) = RecordingContext::new(context);
                let cfg = Config {
                    compression,
                    ..test_cfg()
                };
                let mut glob = init_glob::<_, u32>(context, cfg).await.unwrap();
                let mut locations = Vec::new();
                for value in 0..5 {
                    let (offset, size);
                    (glob, offset, size) = glob.append(0, &value).await.unwrap();
                    locations.push((offset, size));
                }
                let (glob, reader) = glob.snapshot(0).await.unwrap();
                drop(glob);
                let pair_bytes = (locations[0].1 + locations[1].1) as usize;
                // Each case lists the requested values, the expected physical reads, and the budget.
                let cases: &[(&[usize], usize, usize)] = &[
                    // No locations require no reads.
                    (&[], 0, usize::MAX),
                    // Adjacent frames share one read.
                    (&[0, 1, 2, 3], 1, usize::MAX),
                    // A gap splits the reads.
                    (&[0, 1, 3, 4], 2, usize::MAX),
                    // Only consecutive, increasing, adjacent requests share a read.
                    (&[4, 1, 1, 2], 3, usize::MAX),
                    // The budget splits adjacent frames.
                    (&[0, 1, 2, 3], 2, pair_bytes),
                    // A frame larger than the budget is read alone.
                    (&[0, 1], 2, 1),
                ];
                for &(indices, reads, budget) in cases {
                    let requested = indices.iter().map(|&i| locations[i]).collect::<Vec<_>>();
                    recordings.clear();
                    let values = reader
                        .get_many(&requested, NonZeroUsize::new(budget).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(
                        values,
                        indices.iter().map(|&i| i as u32).collect::<Vec<_>>()
                    );
                    assert_eq!(recordings.snapshot().reads.len(), reads);
                }
            });
        }
    }

    #[test]
    fn test_coalesced_runs() {
        let locations = [(0, 8), (8, 8), (16, 8), (32, 8), (40, 64), (104, 8), (0, 8)];
        let runs = |max: usize| {
            coalesced_runs(&locations, NonZeroUsize::new(max).unwrap()).collect::<Vec<_>>()
        };
        assert_eq!(runs(usize::MAX), vec![0..3, 3..6, 6..7]);
        assert_eq!(runs(16), vec![0..2, 2..3, 3..4, 4..5, 5..6, 6..7]);
        assert_eq!(coalesced_runs(&[], NZUsize!(1)).count(), 0);
    }

    #[test_traced]
    fn test_reader_get_many_rejects_ranges_before_io() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let glob = init_glob::<_, u32>(context, test_cfg()).await.unwrap();
            let (glob, offset, size) = glob.append(0, &42).await.unwrap();
            let (_, reader) = glob.snapshot(0).await.unwrap();
            recordings.clear();
            assert!(matches!(
                reader
                    .get_many(&[(offset, size), (u64::MAX, size)], NZUsize!(64))
                    .await,
                Err(Error::OffsetOverflow)
            ));
            for invalid in [(offset + 1, size), (0, 0), (0, 3)] {
                assert!(matches!(
                    reader
                        .get_many(&[(offset, size), invalid], NZUsize!(64))
                        .await,
                    Err(Error::Runtime(RError::BlobInsufficientLength))
                ));
            }
            assert!(recordings.snapshot().reads.is_empty());
        });
    }

    #[test_traced]
    fn test_reader_get_many_checks_each_frame() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cfg = test_cfg();
            let mut glob = init_glob::<_, u32>(context.child("writer"), cfg.clone())
                .await
                .unwrap();
            let mut locations = Vec::new();
            for value in 0..3 {
                let (offset, size);
                (glob, offset, size) = glob.append(0, &value).await.unwrap();
                locations.push((offset, size));
            }
            drop(glob.sync(0).await.unwrap());
            corrupt_frame(&context, &cfg.partition, &0u64.to_be_bytes(), 1, 8).await;
            let reader = Reader::<_, u32>::open(&context, cfg.clone(), 0)
                .await
                .unwrap();
            recordings.clear();
            assert!(matches!(
                reader.get_many(&locations, NZUsize!(64)).await,
                Err(Error::ChecksumMismatch(_, _))
            ));
            assert_eq!(recordings.snapshot().reads.len(), 1);
            recordings.clear();
            assert_eq!(
                reader
                    .get_many(&[locations[0], locations[2]], NZUsize!(64))
                    .await
                    .unwrap(),
                vec![0, 2]
            );
            assert_eq!(recordings.snapshot().reads.len(), 2);

            // One open per blob: release the first reader before reopening with another codec.
            drop(reader);
            let reader = Reader::<_, u64>::open(
                &context,
                Config {
                    value_cache: None,
                    partition: cfg.partition,
                    compression: cfg.compression,
                    codec_config: (),
                    write_buffer: cfg.write_buffer,
                },
                0,
            )
            .await
            .unwrap();
            assert!(matches!(
                reader.get_many(&locations, NZUsize!(64)).await,
                Err(Error::Codec(_))
            ));
        });
    }

    #[test_traced]
    fn test_reader_get_many_retains_decoded_bytes() {
        for compression in [None, Some(3)] {
            deterministic::Runner::default().start(|context| async move {
                let cfg = Config {
                    value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                    partition: "bytes".into(),
                    compression,
                    codec_config: (..).into(),
                    write_buffer: NZUsize!(1024),
                };
                let mut glob = init_glob::<_, Bytes>(context, cfg).await.unwrap();
                let expected = [Bytes::from(vec![7; 31]), Bytes::from(vec![9; 73])];
                let mut locations = Vec::new();
                for value in &expected {
                    let (offset, size);
                    (glob, offset, size) = glob.append(0, value).await.unwrap();
                    locations.push((offset, size));
                }
                let (glob, reader) = glob.snapshot(0).await.unwrap();
                let values = reader.get_many(&locations, NZUsize!(1024)).await.unwrap();
                drop(reader);
                glob.destroy().await.unwrap();
                assert_eq!(values, expected);
            });
        }
    }

    #[test_traced]
    fn test_glob_append_and_get() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let glob: Glob<_, i32> = init_glob(context.child("storage"), test_cfg())
                .await
                .expect("Failed to init glob");

            // Append a value
            let value: i32 = 42;
            let (glob, offset, size) = glob.append(1, &value).await.expect("Failed to append");
            assert_eq!(offset, 0);

            // Get the value back
            let retrieved = glob.get(1, offset, size).await.expect("Failed to get");
            assert_eq!(retrieved, value);

            // Sync and verify
            let glob = glob.sync(1).await.expect("Failed to sync");
            let retrieved = glob.get(1, offset, size).await.expect("Failed to get");
            assert_eq!(retrieved, value);

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    /// The value cache charges a value its encoded size, not the size it compresses to.
    #[test_traced]
    fn test_value_cache_charges_encoded_size() {
        for compression in [None, Some(3)] {
            deterministic::Runner::default().start(|context| async move {
                let cache = ValueCache::bounded(Capacity {
                    values: NZUsize!(16),
                    bytes: NZUsize!(2048),
                });
                let cfg = Config {
                    value_cache: Some(cache.clone()),
                    compression,
                    ..test_cfg()
                };
                let glob: Glob<_, [u8; 1024]> =
                    init_glob(context.child("storage"), cfg).await.unwrap();
                let (glob, first, first_size) = glob.append(1, &[1; 1024]).await.unwrap();
                let (glob, _) = glob
                    .append_many(1, vec![&[2; 1024], &[3; 1024]])
                    .await
                    .unwrap();
                let stats = cache.stats();
                assert_eq!((stats.entries, stats.bytes, stats.evictions), (2, 2048, 1));

                // The evicted value is read back at the same charge.
                let value = glob.get(1, first, first_size).await.unwrap();
                assert_eq!(value, [1; 1024]);
                let stats = cache.stats();
                assert_eq!((stats.entries, stats.bytes, stats.filled), (2, 2048, 1));
                glob.destroy().await.unwrap();
            });
        }
    }

    /// A journal serves the values it appended or read without reading its blobs, asks the OS not
    /// to cache its I/O, and drops a section's values once pruned.
    #[test_traced]
    fn test_value_cache_serves_appended_and_read_values() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cache = ValueCache::new(NZUsize!(16));
            let cfg = Config {
                value_cache: Some(cache.clone()),
                ..test_cfg()
            };
            let glob: Glob<_, [u8; 64]> = init_glob(context.child("first"), cfg.clone())
                .await
                .unwrap();
            let (glob, old_offset, old_size) = glob.append(1, &[0; 64]).await.unwrap();

            // A closed journal leaves nothing in the cache, so a reopened one starts cold.
            drop(glob.sync_all().await.unwrap());
            assert_eq!(cache.stats().entries, 0);
            let glob: Glob<_, [u8; 64]> = init_glob(context.child("second"), cfg).await.unwrap();

            // Writes to the open section and to a new one ask the OS not to cache them.
            recordings.clear();
            let (glob, offset, size) = glob.append(1, &[1; 64]).await.unwrap();
            let (glob, locations) = glob
                .append_many(2, [[2; 64], [3; 64]].iter().collect())
                .await
                .unwrap();
            let glob = glob.sync_all().await.unwrap();
            let writes = recordings.snapshot().writes;
            assert!(!writes.is_empty());
            assert!(
                writes
                    .iter()
                    .all(|options| options.contains(WriteOptions::DONT_CACHE))
            );

            recordings.clear();
            assert_eq!(glob.get(1, offset, size).await.unwrap(), [1; 64]);
            for (value, &(offset, size)) in [[2; 64], [3; 64]].iter().zip(&locations) {
                assert_eq!(glob.get(2, offset, size).await.unwrap(), *value);
            }
            assert!(recordings.snapshot().reads.is_empty());

            // A value appended before the journal was reopened is read once, then served by the
            // cache.
            assert_eq!(glob.get(1, old_offset, old_size).await.unwrap(), [0; 64]);
            assert_eq!(glob.get(1, old_offset, old_size).await.unwrap(), [0; 64]);
            assert_eq!(recordings.snapshot().reads, [ReadOptions::DONT_CACHE]);
            let stats = cache.stats();
            assert_eq!((stats.hits, stats.filled_hits, stats.misses), (4, 1, 1));

            // Pruning drops the pruned section's values and keeps the rest.
            let (glob, _) = glob.prune(2).await.unwrap();
            assert_eq!(cache.stats().entries, 2);
            let (offset, size) = locations[0];
            assert_eq!(glob.get(2, offset, size).await.unwrap(), [2; 64]);
            assert_eq!(recordings.snapshot().reads.len(), 1);

            // A cached value is not served at a wrong size, which fails as it does uncached.
            let (offset, size) = locations[1];
            assert!(glob.get(2, offset, size - 1).await.is_err());
            assert!(glob.get(2, offset, 0).await.is_err());
            assert_eq!(glob.get(2, offset, size).await.unwrap(), [3; 64]);

            // Removing a section drops its values.
            let (glob, _, _) = glob.append(3, &[4; 64]).await.unwrap();
            assert_eq!(cache.stats().entries, 3);
            let (glob, removed) = glob.remove_section(3).await.unwrap();
            assert!(removed);
            assert_eq!(cache.stats().entries, 2);

            // Destroying the journal drops the rest.
            glob.destroy().await.unwrap();
            assert_eq!(cache.stats().entries, 0);
        });
    }

    /// A value decoded for the cache copies the bytes it keeps, so caching it keeps no more of the
    /// frame's storage alive than it holds. An owned reader's value shares the frame instead.
    #[test]
    fn test_decode_copies_and_decode_shared_shares() {
        let value = Bytes::from(vec![7u8; 32]);
        let mut frame = value.encode().to_vec();
        let checksum = Crc32::checksum(&frame);
        frame.extend_from_slice(&checksum.to_be_bytes());
        let frame = Bytes::from(frame);
        let range = frame.as_ptr_range();

        let copied = decode::<Bytes>(Viewing::new(&frame), false, &(..).into()).unwrap();
        assert_eq!(copied, value);
        assert!(!range.contains(&copied.as_ptr()));

        let shared = decode_shared::<Bytes>(Viewing::new(&frame), false, &(..).into()).unwrap();
        assert_eq!(shared, value);
        assert!(range.contains(&shared.as_ptr()));
    }

    /// A journal without a value cache reads every flushed value from storage, through its own
    /// reads and its readers, and never asks the OS to cache one.
    #[test_traced]
    fn test_no_value_cache_reads_storage() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cfg = Config {
                value_cache: None,
                ..test_cfg()
            };
            let glob: Glob<_, i32> = init_glob(context.child("storage"), cfg.clone())
                .await
                .unwrap();
            let (glob, offset, size) = glob.append(1, &42).await.unwrap();
            let glob = glob.sync_all().await.unwrap();
            let (glob, captured) = glob.snapshot(1).await.unwrap();
            let writes = recordings.snapshot().writes;
            assert!(!writes.is_empty());
            assert!(
                writes
                    .iter()
                    .all(|options| options.contains(WriteOptions::DONT_CACHE))
            );

            recordings.clear();
            for _ in 0..2 {
                assert_eq!(glob.get(1, offset, size).await.unwrap(), 42);
                assert_eq!(captured.get(offset, size).await.unwrap(), 42);
            }
            assert_eq!(recordings.snapshot().reads, [ReadOptions::DONT_CACHE; 4]);
            drop(captured);
            drop(glob);

            let opened = Reader::<_, i32>::open(&context, cfg, 1).await.unwrap();
            recordings.clear();
            for _ in 0..2 {
                assert_eq!(opened.get(offset, size).await.unwrap(), 42);
            }
            assert_eq!(recordings.snapshot().reads, [ReadOptions::DONT_CACHE; 2]);
        });
    }

    /// A reader opened without its journal fills the cache in its config.
    #[test_traced]
    fn test_opened_reader_fills_value_cache() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cache = ValueCache::new(VALUE_CACHE_SIZE);
            let cfg = Config {
                value_cache: Some(cache.clone()),
                ..test_cfg()
            };
            let glob: Glob<_, i32> = init_glob(context.child("storage"), cfg.clone())
                .await
                .unwrap();
            let (glob, offset, size) = glob.append(1, &42).await.unwrap();
            drop(glob.sync_all().await.unwrap());

            let reader = Reader::<_, i32>::open(&context, cfg, 1).await.unwrap();
            recordings.clear();
            for _ in 0..2 {
                assert_eq!(reader.get(offset, size).await.unwrap(), 42);
            }
            assert_eq!(recordings.snapshot().reads, [ReadOptions::DONT_CACHE]);
            drop(reader);
            assert_eq!(cache.stats().entries, 0);
        });
    }

    /// A value read after a miss enters the cache, and later reads share it.
    #[test_traced]
    fn test_value_cache_fills_values_read_after_a_miss() {
        deterministic::Runner::default().start(|context| async move {
            let cache = ValueCache::new(VALUE_CACHE_SIZE);
            let cfg = Config {
                value_cache: Some(cache.clone()),
                partition: "test-partition".into(),
                compression: None,
                codec_config: (..).into(),
                write_buffer: NZUsize!(1024),
            };
            let glob: Glob<_, Bytes> = init_glob(context.child("first"), cfg.clone())
                .await
                .unwrap();
            let value = Bytes::from(vec![7u8; 32]);
            let (glob, offset, size) = glob.append(1, &value).await.unwrap();
            drop(glob.sync_all().await.unwrap());

            let glob: Glob<_, Bytes> = init_glob(context.child("second"), cfg).await.unwrap();
            let filled = glob.get(1, offset, size).await.unwrap();
            assert_eq!(filled, value);
            assert_eq!(
                glob.get(1, offset, size).await.unwrap().as_ptr(),
                filled.as_ptr()
            );
            let stats = cache.stats();
            assert_eq!((stats.filled, stats.filled_hits), (1, 1));

            glob.destroy().await.unwrap();
        });
    }

    /// A reader captured from a journal serves the journal's cached values, fills the cache after
    /// a miss without the OS page cache, and keeps the journal's values until it drops. A section
    /// recreated after a removal does not replace the values a reader of the removed one serves.
    #[test_traced]
    fn test_value_cache_shared_with_readers() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cache = ValueCache::new(NZUsize!(16));
            let cfg = Config {
                value_cache: Some(cache.clone()),
                ..test_cfg()
            };
            let glob: Glob<_, [u8; 64]> = init_glob(context.child("first"), cfg.clone())
                .await
                .unwrap();
            let (glob, old_offset, old_size) = glob.append(1, &[0; 64]).await.unwrap();
            glob.sync_all().await.unwrap();

            // Reopen, so the cache holds only what the new journal appends or reads.
            let glob: Glob<_, [u8; 64]> = init_glob(context.child("second"), cfg).await.unwrap();
            let (glob, offset, size) = glob.append(1, &[1; 64]).await.unwrap();
            let glob = glob.sync_all().await.unwrap();
            let reader = glob.capture(1).unwrap();

            // The reader serves the appended value from the cache, and reads the older one once,
            // after which the journal serves it from the cache too.
            recordings.clear();
            assert_eq!(reader.get(offset, size).await.unwrap(), [1; 64]);
            assert!(recordings.snapshot().reads.is_empty());
            assert_eq!(reader.get(old_offset, old_size).await.unwrap(), [0; 64]);
            assert_eq!(glob.get(1, old_offset, old_size).await.unwrap(), [0; 64]);
            assert_eq!(recordings.snapshot().reads, [ReadOptions::DONT_CACHE]);
            let stats = cache.stats();
            assert_eq!(
                (stats.hits, stats.filled_hits, stats.misses, stats.filled),
                (2, 1, 1, 1)
            );

            // The recreated section's first value takes the location of the removed one's, but
            // each side keeps serving its own.
            let (glob, removed) = glob.remove_section(1).await.unwrap();
            assert!(removed);
            let (glob, new_offset, new_size) = glob.append(1, &[2; 64]).await.unwrap();
            assert_eq!((new_offset, new_size), (old_offset, old_size));
            let glob = glob.sync_all().await.unwrap();
            assert_eq!(reader.get(old_offset, old_size).await.unwrap(), [0; 64]);
            assert_eq!(glob.get(1, old_offset, old_size).await.unwrap(), [2; 64]);

            // Dropping the journal keeps its values until the reader drops too.
            drop(glob);
            assert_eq!(cache.stats().entries, 2);
            assert_eq!(reader.get(offset, size).await.unwrap(), [1; 64]);
            drop(reader);
            assert_eq!(cache.stats().entries, 0);
        });
    }

    /// Releasing sections drops their values from the cache. A reader still reads a released
    /// section, but no longer caches its values.
    #[test_traced]
    fn test_value_cache_release_drops_values() {
        deterministic::Runner::default().start(|context| async move {
            let cache = ValueCache::new(NZUsize!(16));
            let cfg = Config {
                value_cache: Some(cache.clone()),
                ..test_cfg()
            };
            let glob: Glob<_, [u8; 64]> = init_glob(context.child("storage"), cfg).await.unwrap();
            let (glob, offset, size) = glob.append(1, &[1; 64]).await.unwrap();
            let (glob, _, _) = glob.append(2, &[2; 64]).await.unwrap();
            let glob = glob.sync_all().await.unwrap();
            let reader = glob.capture(1).unwrap();
            assert_eq!(cache.stats().entries, 2);

            let mut batch = Vec::new();
            let glob = glob.release(2, &mut batch).await.unwrap();
            assert_eq!(cache.stats().entries, 1);

            assert_eq!(reader.get(offset, size).await.unwrap(), [1; 64]);
            let stats = cache.stats();
            assert_eq!((stats.entries, stats.filled), (1, 0));
            assert!(matches!(
                glob.get(1, offset, size).await,
                Err(Error::AlreadyPrunedToSection(2))
            ));
        });
    }

    /// A read that misses the cache before its section is released, and finishes after, does not
    /// cache its value.
    #[test_traced]
    fn test_value_cache_release_during_read() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                value_cache: None,
                ..test_cfg()
            };
            let glob: Glob<_, [u8; 64]> =
                init_glob(context.child("seed"), cfg.clone()).await.unwrap();
            let (glob, offset, size) = glob.append(1, &[1; 64]).await.unwrap();
            drop(glob.sync_all().await.unwrap());

            // Reopen with an empty cache, so the read must reach storage.
            let pending = Gates::default();
            let context = DelayedReadContext {
                inner: context.child("reopen"),
                pending: pending.clone(),
            };
            let cache = ValueCache::new(NZUsize!(16));
            let cfg = Config {
                value_cache: Some(cache.clone()),
                ..cfg
            };
            let glob: Glob<_, [u8; 64]> = init_glob(context, cfg).await.unwrap();
            let reader = glob.capture(1).unwrap();
            let gate = pending.arm();
            let (value, _) = futures::join!(reader.get(offset, size), async {
                gate.blocked.await.unwrap();
                assert_eq!(cache.stats().misses, 1);
                let mut batch = Vec::new();
                let glob = glob.release(2, &mut batch).await.unwrap();
                gate.release.send(()).unwrap();
                glob
            });
            assert_eq!(value.unwrap(), [1; 64]);
            let stats = cache.stats();
            assert_eq!((stats.entries, stats.filled), (0, 0));
        });
    }

    #[test_traced]
    fn test_glob_get_shares_appended_value() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                partition: "test-partition".into(),
                compression: None,
                codec_config: (..).into(),
                write_buffer: NZUsize!(1024),
            };
            let glob: Glob<_, Bytes> = init_glob(context.child("storage"), cfg)
                .await
                .expect("Failed to init glob");

            // Append a value that stays in the buffered tip
            let value = Bytes::from(vec![7u8; 32]);
            let (glob, offset, size) = glob.append(1, &value).await.expect("Failed to append");

            // Two reads share the appended value from the cache, without decoding the tip
            let a = glob.get(1, offset, size).await.expect("Failed to get");
            let b = glob.get(1, offset, size).await.expect("Failed to get");
            assert_eq!(a, value);
            assert_eq!(b, value);
            assert_eq!(a.as_ptr(), value.as_ptr());
            assert_eq!(b.as_ptr(), value.as_ptr());

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_multiple_values() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut glob: Glob<_, i32> = init_glob(context.child("storage"), test_cfg())
                .await
                .expect("Failed to init glob");

            // Append multiple values
            let values: Vec<i32> = vec![1, 2, 3, 4, 5];
            let mut locations = Vec::new();

            for value in &values {
                let offset;
                let size;
                (glob, offset, size) = glob.append(1, value).await.expect("Failed to append");
                locations.push((offset, size));
            }

            // Get all values back
            for (i, (offset, size)) in locations.iter().enumerate() {
                let retrieved = glob.get(1, *offset, *size).await.expect("Failed to get");
                assert_eq!(retrieved, values[i]);
            }

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_with_compression() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                partition: "test-partition".into(),
                compression: Some(3), // zstd level 3
                codec_config: (),
                write_buffer: NZUsize!(1024),
            };
            let glob: Glob<_, [u8; 100]> = init_glob(context.child("storage"), cfg)
                .await
                .expect("Failed to init glob");

            // Append a value
            let value: [u8; 100] = [0u8; 100]; // Compressible data
            let (glob, offset, size) = glob.append(1, &value).await.expect("Failed to append");

            // Size should be smaller due to compression
            assert!(size < 100 + 4);

            // Get the value back
            let retrieved = glob.get(1, offset, size).await.expect("Failed to get");
            assert_eq!(retrieved, value);

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_compressed_frame_reserves_checksum() {
        deterministic::Runner::default().start(|context| async move {
            // Exercise the frame writer shared by single and batched appends.
            let cfg = Config {
                compression: Some(3),
                ..test_cfg()
            };
            let glob = init_glob(context, cfg).await.unwrap();

            // Leave the buffer one byte short of the largest frame, including its checksum.
            let value = [0u8; 64];
            let max_frame_len = compress_bound(value.encode_size()) + CHECKSUM_SIZE;
            let mut frames = Vec::with_capacity(max_frame_len);
            let start = frames.capacity() - (max_frame_len - 1);
            frames.resize(start, 0);

            // The stored frame fits, so only the full reservation forces the buffer to grow.
            glob.0.frame(&value, &mut frames).unwrap();
            assert!(frames.len() - start < max_frame_len);
            assert!(frames.capacity() - start >= max_frame_len);
        });
    }

    #[test_traced]
    fn test_glob_compressed_entries_match_reference_format() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                partition: "test-partition".into(),
                compression: Some(19),
                codec_config: ((..).into(), ()),
                write_buffer: NZUsize!(1024),
            };
            let mut glob: Glob<_, Vec<u8>> = init_glob(context.child("first"), cfg.clone())
                .await
                .expect("Failed to init glob");

            // Random bytes stay larger than the write buffer after compression, so that entry
            // is written through to the blob.
            let mut values: Vec<Vec<u8>> = [0usize, 1, 127, 4096, 70_000]
                .into_iter()
                .map(|len| (0..len).map(|i| (i % 7) as u8).collect())
                .collect();
            let mut random = vec![0; 4096];
            context.fill_bytes(&mut random);
            values.push(random);

            let mut entries = Vec::new();
            for value in values {
                let offset;
                let size;
                (glob, offset, size) = glob.append(1, &value).await.expect("Failed to append");

                let mut expected = zstd::bulk::compress(&value.encode(), 19).unwrap();
                let checksum = Crc32::checksum(&expected);
                expected.put_u32(checksum);
                let writer = glob.0.manager.get(1).unwrap().unwrap();
                let stored = writer.read_at(offset, size as usize).await.unwrap();
                assert_eq!(stored.coalesce().as_ref(), expected.as_slice());
                assert_eq!(glob.get(1, offset, size).await.unwrap(), value);
                entries.push((offset, size, expected, value));
            }
            assert!(entries.last().unwrap().1 > 1024);
            let glob = glob.sync(1).await.expect("Failed to sync");
            drop(glob);

            // Persisted entries keep the same bytes and values.
            let glob: Glob<_, Vec<u8>> = init_glob(context.child("second"), cfg)
                .await
                .expect("Failed to reinit glob");
            let writer = glob.0.manager.get(1).unwrap().unwrap();
            for (offset, size, expected, value) in &entries {
                let stored = writer.read_at(*offset, *size as usize).await.unwrap();
                assert_eq!(stored.coalesce().as_ref(), expected.as_slice());
                assert_eq!(glob.get(1, *offset, *size).await.unwrap(), *value);
            }

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut glob: Glob<_, i32> = init_glob(context.child("storage"), test_cfg())
                .await
                .expect("Failed to init glob");

            // Append to multiple sections
            for section in 1..=5 {
                (glob, _, _) = glob
                    .append(section, &(section as i32))
                    .await
                    .expect("Failed to append");
                glob = glob.sync(section).await.expect("Failed to sync");
            }

            // Prune sections < 3
            let (glob, _) = glob.prune(3).await.expect("Failed to prune");

            // The public accessor mirrors the guard
            assert!(glob.pruned(1));
            assert!(glob.pruned(2));
            assert!(!glob.pruned(3));

            // Sections 1 and 2 should be gone
            assert!(glob.get(1, 0, 8).await.is_err());
            assert!(glob.get(2, 0, 8).await.is_err());

            // Sections 3-5 should still exist
            assert_eq!(glob.sections().collect::<Vec<_>>(), [3, 4, 5]);

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_checksum_mismatch() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_cfg();
            let glob: Glob<_, i32> = init_glob(context.child("storage"), cfg.clone())
                .await
                .expect("Failed to init glob");

            // Append a value
            let value: i32 = 42;
            let (glob, offset, size) = glob.append(1, &value).await.expect("Failed to append");
            let mut glob = glob.sync(1).await.expect("Failed to sync");

            // Corrupt the data by writing directly to the underlying blob
            let writer = glob.0.manager.take(1).await.unwrap();
            let writer = writer
                .write_at(offset, vec![0xFF, 0xFF, 0xFF, 0xFF])
                .await
                .expect("Failed to corrupt");
            let writer = writer.sync().await.expect("Failed to sync");
            glob.0.manager.put(1, writer);

            // The journal serves the value it appended from its cache without reading the
            // corrupted bytes.
            assert_eq!(glob.get(1, offset, size).await.unwrap(), value);

            // Once reopened, get should fail with checksum mismatch
            drop(glob);
            let glob: Glob<_, i32> = init_glob(context.child("reopen"), cfg)
                .await
                .expect("Failed to reopen glob");
            let result = glob.get(1, offset, size).await;
            assert!(matches!(result, Err(Error::ChecksumMismatch(_, _))));

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_truncate() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut glob: Glob<_, i32> = init_glob(context.child("storage"), test_cfg())
                .await
                .expect("Failed to init glob");

            // Append multiple values and track sizes
            let values: Vec<i32> = vec![1, 2, 3, 4, 5];
            let mut locations = Vec::new();

            for value in &values {
                let offset;
                let size;
                (glob, offset, size) = glob.append(1, value).await.expect("Failed to append");
                locations.push((offset, size));
            }
            glob = glob.sync(1).await.expect("Failed to sync");

            // Truncate to after the third value
            let (third_offset, third_size) = locations[2];
            let truncate_size = third_offset + u64::from(third_size);
            let glob = glob
                .test_reopen_section(1, truncate_size)
                .await
                .expect("Failed to truncate");

            // First three values should still be readable
            for (i, (offset, size)) in locations.iter().take(3).enumerate() {
                let retrieved = glob.get(1, *offset, *size).await.expect("Failed to get");
                assert_eq!(retrieved, values[i]);
            }

            // Fourth and fifth values should fail (reading past end of blob)
            let (fourth_offset, fourth_size) = locations[3];
            let result = glob.get(1, fourth_offset, fourth_size).await;
            assert!(result.is_err());

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    /// Reopen a section at a shorter size, append over the freed bytes without a sync, then
    /// crash with the append retained or lost and any unsynced resize lost. Recovery must not
    /// stitch the discarded frames behind the new value.
    #[test_traced]
    fn test_glob_truncate_survives_crash() {
        // A buffer smaller than one 8-byte frame writes every value straight to the blob.
        let cfg = || Config {
            write_buffer: NZUsize!(4),
            ..test_cfg()
        };
        for retained in [true, false] {
            // Seed durable history, reopen after its first frame, and leave a replacement unsynced.
            let executor = deterministic::Runner::default();
            let ((kept, offset, size), checkpoint) =
                executor.start_and_recover(move |context| async move {
                    let mut glob: Glob<_, i32> =
                        init_glob(context.child("first"), cfg()).await.unwrap();
                    let mut kept = 0;
                    for value in 1..=3 {
                        let (offset, size);
                        (glob, offset, size) = glob.append(1, &value).await.unwrap();
                        if value == 1 {
                            kept = offset + u64::from(size);
                        }
                    }
                    let glob = glob.sync(1).await.unwrap();

                    // Keep or lose unsynced writes and lose unsynced resizes at the crash.
                    context.storage().set_config(if retained {
                        deterministic::FaultConfig {
                            write_rate: Some(deterministic::WriteConfig {
                                failure_rate: probability!(0.0),
                                retention_rate: probability!(1.0),
                                mode: deterministic::PartialWriteMode::Prefix,
                            }),
                            resize_rate: Some(deterministic::ResizeConfig {
                                failure_rate: probability!(0.0),
                                partial_rate: probability!(0.0),
                            }),
                            ..Default::default()
                        }
                    } else {
                        deterministic::FaultConfig::default()
                    });
                    let glob = glob.test_reopen_section(1, kept).await.unwrap();
                    assert_eq!(glob.size(1).unwrap(), kept);
                    let (glob, offset, size) = glob.append(1, &4).await.unwrap();
                    assert_eq!(offset, kept);
                    drop(glob);
                    (kept, offset, size)
                });

            // Recovery may retain or lose the replacement, but cannot restore the discarded suffix.
            deterministic::Runner::from(checkpoint).start(move |context| async move {
                context
                    .storage()
                    .set_config(deterministic::FaultConfig::default());
                let glob: Glob<_, i32> = init_glob(context.child("second"), cfg()).await.unwrap();
                let end = if retained {
                    offset + u64::from(size)
                } else {
                    kept
                };
                let recovered = glob.size(1).unwrap();
                assert_eq!(
                    recovered, end,
                    "recovered {recovered} bytes, not the {end} byte prefix of the new history"
                );
                assert_eq!(glob.get(1, 0, kept as u32).await.unwrap(), 1);
                if retained {
                    assert_eq!(glob.get(1, offset, size).await.unwrap(), 4);
                }
                glob.destroy().await.unwrap();
            });
        }
    }

    #[test_traced]
    fn test_glob_persistence() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_cfg();

            // Create and populate glob
            let glob: Glob<_, i32> = init_glob(context.child("first"), cfg.clone())
                .await
                .expect("Failed to init glob");

            let value: i32 = 42;
            let (glob, offset, size) = glob.append(1, &value).await.expect("Failed to append");
            let glob = glob.sync(1).await.expect("Failed to sync");
            drop(glob);

            // Reopen and verify
            let glob: Glob<_, i32> = init_glob(context.child("second"), cfg)
                .await
                .expect("Failed to reinit glob");

            let retrieved = glob.get(1, offset, size).await.expect("Failed to get");
            assert_eq!(retrieved, value);

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_get_invalid_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let glob: Glob<_, i32> = init_glob(context.child("storage"), test_cfg())
                .await
                .expect("Failed to init glob");

            let (glob, offset, _size) = glob.append(1, &42).await.expect("Failed to append");
            let glob = glob.sync(1).await.expect("Failed to sync");

            // Size 0 - should fail
            assert!(glob.get(1, offset, 0).await.is_err());

            // Size < CRC_SIZE (1, 2, 3 bytes) - should fail with BlobInsufficientLength
            for size in 1..4u32 {
                let result = glob.get(1, offset, size).await;
                assert!(matches!(
                    result,
                    Err(Error::Runtime(RError::BlobInsufficientLength))
                ));
            }

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[test_traced]
    fn test_glob_get_wrong_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let glob: Glob<_, i32> = init_glob(context.child("storage"), test_cfg())
                .await
                .expect("Failed to init glob");

            let (glob, offset, correct_size) = glob.append(1, &42).await.expect("Failed to append");
            let glob = glob.sync(1).await.expect("Failed to sync");

            // Size too small (but >= CRC_SIZE) - checksum mismatch
            let result = glob.get(1, offset, correct_size - 1).await;
            assert!(matches!(result, Err(Error::ChecksumMismatch(_, _))));

            glob.destroy().await.expect("Failed to destroy");
        });
    }

    #[derive(Debug, Default)]
    struct CountingValue {
        value: u32,
        reported_size: Option<usize>,
        size_calls: AtomicUsize,
        writes: AtomicUsize,
    }

    // The value cache keeps a clone of every appended value. A clone counts its own calls.
    impl Clone for CountingValue {
        fn clone(&self) -> Self {
            Self {
                value: self.value,
                reported_size: self.reported_size,
                ..Self::default()
            }
        }
    }

    impl EncodeSize for CountingValue {
        fn encode_size(&self) -> usize {
            self.size_calls.fetch_add(1, Ordering::Relaxed);
            self.reported_size
                .unwrap_or_else(|| self.value.encode_size())
        }
    }

    impl Write for CountingValue {
        fn write(&self, buf: &mut impl BufMut) {
            self.writes.fetch_add(1, Ordering::Relaxed);
            self.value.write(buf);
        }
    }

    impl Read for CountingValue {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, cfg: &()) -> Result<Self, CodecError> {
            Ok(Self {
                value: u32::read_cfg(buf, cfg)?,
                ..Self::default()
            })
        }
    }

    #[test_traced]
    fn test_append_many_uncompressed_sizes_once_and_rejects_oversized_frame() {
        deterministic::Runner::default().start(|context| async move {
            // A single append sizes its value once.
            let glob = init_glob(context.child("glob"), test_cfg())
                .await
                .expect("Failed to init glob");
            let single = CountingValue::default();
            let (glob, _, _) = glob.append(1, &single).await.unwrap();
            assert_eq!(single.size_calls.load(Ordering::Relaxed), 1);
            assert_eq!(single.writes.load(Ordering::Relaxed), 1);

            // Every value in the batch is sized and written once.
            let values: Vec<_> = (0..12u32)
                .map(|value| CountingValue {
                    value,
                    ..Default::default()
                })
                .collect();
            let (glob, locations) = glob
                .append_many(1, values.iter().collect())
                .await
                .expect("append_many failed");
            assert_eq!(locations.len(), values.len());
            for (value, &(offset, size)) in values.iter().zip(&locations) {
                assert_eq!(value.size_calls.load(Ordering::Relaxed), 1);
                assert_eq!(value.writes.load(Ordering::Relaxed), 1);
                assert_eq!(glob.get(1, offset, size).await.unwrap().value, value.value);
            }

            // The checksum pushes the second frame past u32::MAX. Stop before writing the first.
            let first = CountingValue::default();
            let oversized = CountingValue {
                reported_size: Some(u32::MAX as usize),
                ..Default::default()
            };
            let batch = vec![&first, &oversized, &oversized];
            assert!(matches!(
                glob.append_many(1, batch).await,
                Err(Error::ValueTooLarge)
            ));
            assert_eq!(first.size_calls.load(Ordering::Relaxed), 1);
            assert_eq!(oversized.size_calls.load(Ordering::Relaxed), 1);
            assert_eq!(first.writes.load(Ordering::Relaxed), 0);
            assert_eq!(oversized.writes.load(Ordering::Relaxed), 0);
        });
    }
}
