//! Position-based journal for variable-length items.
//!
//! The data blobs are the source of truth. The offsets journal provides indexed access and records
//! the preferred recovery point for replaying data to rebuild offset entries.
//!
//! # Prefetching
//!
//! [`Contiguous::prefetch`] budgets half the page cache's Main capacity per call.
//! [`Contiguous::prefetch_dense`] budgets half its Small capacity and admits missing pages like
//! demand misses, even when it falls back to warming individual frames. Both budgets round down
//! to a minimum of one page. Frame and offset pages share the budget. A dense window in one
//! blob can warm a contiguous range of offsets first, then read the requested frames together.
//! Otherwise, when warming individual frames, those whose offsets are already available go
//! first. The journal skips ranges that exceed the budget and logs a warning if it skips pages.
//!
//! # Durability
//!
//! Data blobs follow the same rollover pipeline as the fixed journal: filling the tail seals it
//! and starts its fsync after awaiting the previous rollover's fsync, so only the tail and its
//! predecessor can ever hold non-durable data. Recovery forward-validates those two blobs for
//! interior fsync holes (skipping any wholly covered by the acknowledged floor), and the
//! offsets journal only advances after the data it indexes is durable.

use super::{
    Batch, Contiguous, Decoded, Many, Mutable, Payload, blob_first_position,
    blobs::{Blob, Blobs, Expectation, Partition, Replay as BlobReplay, Writable},
    checkpoint::Checkpoint,
    fixed,
    metrics::Metrics,
    position_to_blob,
};
use crate::{
    Context,
    journal::{
        Error, authenticated,
        durability::{Barrier, sync_handle},
        frame::{
            Limited, decode_item, decode_length_prefix, decompress, encode_frame_into,
            read_frame_at,
        },
    },
};
use bytes::{Bytes, BytesMut};
use commonware_codec::{
    Buf, Codec, CodecShared, Copying, DecodeExt, FixedSize, Read, Viewing,
    varint::MAX_U32_VARINT_SIZE,
};
use commonware_macros::boxed;
use commonware_runtime::{
    Blob as RBlob, Buf as _, Error as RuntimeError, Handle, IoBuf, ReadOptions,
    buffer::paged::{CacheRef, Recovery as PagedRecovery, Replay, Sealed},
};
use commonware_utils::{MAX_ALLOCATION_BYTES, futures::try_join_all};
use futures::{
    Stream,
    future::{Either, try_join},
};
#[cfg(test)]
use std::future::pending;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    borrow::Borrow,
    collections::BTreeMap,
    iter::once,
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
    sync::Arc,
};
use tracing::warn;

/// Suffix appended to the base partition name for the data blobs.
const DATA_SUFFIX: &str = "_data";

/// Suffix appended to the base partition name for the offsets journal.
const OFFSETS_SUFFIX: &str = "_offsets";

/// Unused capacity a compressed [PreparedAppend] may retain before compaction is considered.
///
/// In-place compression reserves `ZSTD_compressBound` of each encoded item for one-pass
/// compression. A compressible record leaves much of that reservation unused, and a caller may
/// retain the batch across unrelated work. Compaction requires unused capacity above this floor
/// and at least three times the stored length, borrowing zstd's `ZSTD_WORKSPACETOOLARGE_FACTOR`.
const PREPARED_SPARE_LIMIT: usize = 64 * 1024;

/// Items encoded for a deferred append, created by [`Journal::prepare_append`] and consumed by
/// [`Journal::append_prepared`].
pub struct PreparedAppend<V> {
    encoded: Vec<u8>,
    item_starts: Vec<usize>,
    compressed: bool,
    _marker: PhantomData<V>,
}

/// Provides an owned buffer for reading and reclaims the scratch unless retained fields share it.
fn with_bytes<T>(scratch: &mut BytesMut, f: impl FnOnce(&Bytes) -> T) -> T {
    // Splitting preserves reusable allocation metadata across freezing and reclamation.
    let bytes = std::mem::take(scratch).split().freeze();
    let result = f(&bytes);
    if let Ok(reclaimed) = bytes.try_into_mut() {
        *scratch = reclaimed;
    }
    result
}

/// Size a byte buffer without exceeding Rust's allocation limit.
fn read_buffer_len(lengths: impl IntoIterator<Item = usize>) -> Option<usize> {
    let total = lengths
        .into_iter()
        .try_fold(0usize, |total, len| total.checked_add(len))?;
    (total <= MAX_ALLOCATION_BYTES).then_some(total)
}

/// Read a cached frame prefix and return the frame's exclusive end and prefix length.
fn cached_frame_header<B: RBlob>(
    blob: &Blob<'_, B>,
    offset: u64,
    header: &mut [u8; MAX_U32_VARINT_SIZE],
) -> Option<(u64, usize)> {
    let remaining = blob.size().checked_sub(offset)?;
    let header_len = remaining.min(MAX_U32_VARINT_SIZE as u64) as usize;
    if header_len == 0 || !blob.try_read_sync_into(&mut header[..header_len], offset) {
        return None;
    }
    let (size, prefix_len) = decode_length_prefix(&mut Copying(&header[..header_len])).ok()?;
    let len = size.checked_add(prefix_len)? as u64;
    (len <= remaining).then(|| (offset + len, prefix_len))
}

/// Decode an item from a `span` that holds exactly its frame, length prefix included. Returns
/// [Error::OffsetDataMismatch] if the prefix disagrees with `span`'s length. `blob` and `offset`
/// locate the frame in that error.
fn decode_frame_span<V: Read>(
    mut span: impl Buf,
    blob: u64,
    offset: u64,
    codec_config: &V::Cfg,
    compressed: bool,
) -> Result<V, Error> {
    let expected_len = span.remaining();
    let (size, varint_len) = decode_length_prefix(&mut span)?;
    let actual_len = size.checked_add(varint_len).ok_or(Error::OffsetOverflow)?;
    if actual_len != expected_len {
        return Err(Error::OffsetDataMismatch {
            section: blob,
            offset,
            expected_len,
            actual_len,
        });
    }
    decode_item::<V>(span, codec_config, compressed)
}

/// One step of walking varint frames over a blob's bytes during recovery.
enum Frame {
    /// A complete, decodable item began at byte `offset`.
    Item { offset: u64 },
    /// No more complete frames. `valid_size` is one past the last complete frame; `torn` reports
    /// whether undecodable trailing bytes follow it.
    End { valid_size: u64, torn: bool },
}

/// Scans varint frames over a blob's bytes during recovery.
struct FrameScanner<'a, B: RBlob, V: Codec> {
    replay: Replay<B>,
    /// Byte offset of the next frame.
    offset: u64,
    codec_config: &'a V::Cfg,
    compressed: bool,
}

impl<'a, B: RBlob, V: CodecShared> FrameScanner<'a, B, V> {
    const fn new(replay: Replay<B>, codec_config: &'a V::Cfg, compressed: bool) -> Self {
        Self {
            replay,
            offset: 0,
            codec_config,
            compressed,
        }
    }

    /// Advance to the next frame.
    ///
    /// Incomplete trailing bytes surface as [Frame::End] with `torn` set; a complete frame whose
    /// payload fails to decode is an error.
    async fn next(&mut self) -> Result<Frame, Error> {
        match self.replay.ensure(MAX_U32_VARINT_SIZE).await {
            Ok(true) => {}
            Ok(false) if self.replay.remaining() == 0 => {
                return Ok(Frame::End {
                    valid_size: self.offset,
                    torn: false,
                });
            }
            // Fewer bytes than a max-size varint remain; they may still hold a whole frame.
            Ok(false) => {}
            Err(err) => return Err(err.into()),
        }

        let before_remaining = self.replay.remaining();
        let (item_size, varint_len) = match decode_length_prefix(&mut self.replay) {
            Ok(result) => result,
            Err(err) => {
                // An incomplete varint at the end of the blob is trailing junk; anything else
                // is a real decode failure.
                if self.replay.is_exhausted() || before_remaining < MAX_U32_VARINT_SIZE {
                    return Ok(Frame::End {
                        valid_size: self.offset,
                        torn: true,
                    });
                }
                return Err(err);
            }
        };

        match self.replay.ensure(item_size).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(Frame::End {
                    valid_size: self.offset,
                    torn: true,
                });
            }
            Err(err) => return Err(err.into()),
        }

        let item_offset = self.offset;
        let next_offset = item_offset
            .checked_add(varint_len as u64)
            .and_then(|offset| offset.checked_add(item_size as u64))
            .ok_or(Error::OffsetOverflow)?;
        decode_item::<V>(
            Limited::new(&mut self.replay, item_size),
            self.codec_config,
            self.compressed,
        )?;
        self.offset = next_offset;
        Ok(Frame::Item {
            offset: item_offset,
        })
    }
}

/// Result of scanning all frames in a blob.
#[derive(Clone, Copy)]
struct BlobScan {
    /// Number of complete items.
    items: u64,
    /// Byte offset one past the last complete item.
    valid_size: u64,
    /// Whether undecodable trailing bytes follow `valid_size`.
    torn: bool,
}

/// Replay state for one data blob in a variable-size journal.
///
/// Unlike fixed replay, each yielded item must first decode a varint frame length. The byte
/// `budget` caps how much frame data this state emits in one batch.
struct ReplayState<'a, B: RBlob, V: Codec> {
    /// Blob index, used in corruption messages.
    blob: u64,
    /// Sequential logical bytes for this blob.
    replay: BlobReplay<'a, B>,
    /// Byte budget per batch. Compressed frames count at least their decoded size.
    budget: u64,
    /// Next position to yield.
    pos: u64,
    /// Exclusive end position within this blob.
    end_pos: u64,
    /// Most items in any batch this state has yielded, used to size the next batch.
    most_items: usize,
    /// Byte offset of the next frame in this blob.
    offset: u64,
    /// Codec configuration for decoded items.
    codec_config: V::Cfg,
    /// Whether frame payloads are compressed.
    compressed: bool,
    _marker: PhantomData<V>,
}

impl<B: RBlob, V: Codec> ReplayState<'_, B, V> {
    /// Consume the length prefix and buffer the complete payload. Replay bounds already
    /// account for this position, so a missing or cut frame is corruption.
    #[inline]
    async fn read_header(&mut self) -> Result<(usize, u64), Error> {
        // Avoid polling a refill for every buffered header. A short refill can still hold
        // a complete frame, but the offsets say there must be an item at this position.
        if self.replay.remaining() < MAX_U32_VARINT_SIZE
            && !self.replay.ensure(MAX_U32_VARINT_SIZE).await?
            && self.replay.remaining() == 0
        {
            return Err(Error::Corruption(format!(
                "data blob {} ended before position {}",
                self.blob, self.pos
            )));
        }

        // Keep the initial byte count to classify a failed header read. The prefix decoder
        // can consume bytes even when it fails.
        let remaining = self.replay.remaining();
        let (len, header) = self.replay.read_length().map_err(|err| {
            if self.replay.is_exhausted() || remaining < MAX_U32_VARINT_SIZE {
                Error::Corruption(format!(
                    "incomplete frame header in data blob {} at offset {}",
                    self.blob, self.offset
                ))
            } else {
                err
            }
        })?;

        // Leave the payload at the cursor for the decoder or the visitor.
        if self.replay.remaining() < len && !self.replay.ensure(len).await? {
            return Err(Error::Corruption(format!(
                "incomplete frame in data blob {} at offset {}",
                self.blob, self.offset
            )));
        }
        let end = self
            .offset
            .checked_add(header as u64)
            .and_then(|offset| offset.checked_add(len as u64))
            .ok_or(Error::OffsetOverflow)?;
        Ok((len, end))
    }

    /// Lend each stored payload without its length prefix.
    async fn visit_frames(
        mut self,
        mut visit: impl FnMut(u64, &[u8], &V::Cfg) -> Result<(), Error> + Send,
    ) -> Result<(), Error> {
        // Advance the replay cursor once for all complete frames in a page. A split
        // header or payload stays at the cursor for the reader below.
        while self.pos < self.end_pos {
            let mut cursor = Copying(self.replay.chunk());
            let mut used = 0;
            while self.pos < self.end_pos && cursor.has_remaining() {
                let Ok((len, header)) = decode_length_prefix(&mut cursor) else {
                    break;
                };
                let Some(item) = cursor.chunk().get(..len) else {
                    break;
                };
                visit(self.pos, item, &self.codec_config)?;
                cursor.advance(len);
                used += header + len;
                self.pos += 1;
            }
            if used > 0 {
                self.replay.advance(used);
                self.offset += used as u64;
                continue;
            }

            // Split frames use the same bounds and error checks as decoded replay.
            let (len, end) = self.read_header().await?;
            let payload = self.replay.copy_to_bytes(len);
            visit(self.pos, &payload, &self.codec_config)?;
            self.offset = end;
            self.pos += 1;
        }
        Ok(())
    }
}

impl<B: RBlob, V: CodecShared> super::BatchDecoder for ReplayState<'_, B, V> {
    type Item = V;

    /// Decode the next batch of varint-framed items from this blob.
    async fn next(mut self) -> Option<(Decoded<V>, Self)> {
        if self.pos == self.end_pos {
            return None;
        }

        let start = self.pos;

        // A buffer boundary can end a batch well before its byte budget. Reserve for the
        // largest batch seen in this blob, plus a sixteenth for variation. Cap the reservation
        // at the remaining item count and the largest allocation a Vec can hold.
        let left = usize::try_from(self.end_pos - self.pos).unwrap_or(usize::MAX);
        let fits = MAX_ALLOCATION_BYTES
            .checked_div(size_of::<V>())
            .unwrap_or(usize::MAX);
        let expected = self.most_items.saturating_add(self.most_items / 16);
        let mut items = Vec::with_capacity(expected.min(left).min(fits));
        let mut batch_bytes = 0u64;
        loop {
            if self.pos == self.end_pos {
                break;
            }

            // A framing error follows any complete items already decoded in this batch.
            let (item_size, next_offset) = match self.read_header().await {
                Ok(frame) => frame,
                Err(err) => return Some((Decoded::failed(start, items, err), self)),
            };

            // Limit reads to this frame's payload so decoding cannot consume the next frame.
            match self
                .replay
                .decode::<V>(item_size, &self.codec_config, self.compressed)
            {
                Ok(item) => {
                    // Compressed frames can expand far beyond the replay buffer.
                    let stored = next_offset - self.offset;
                    let bytes = if self.compressed {
                        stored.max(item.encode_size() as u64)
                    } else {
                        stored
                    };
                    batch_bytes = batch_bytes.saturating_add(bytes);
                    self.pos += 1;
                    self.offset = next_offset;
                    items.push(item);
                }
                Err(err) => {
                    let decoded = Decoded::failed(start, items, err);
                    return Some((decoded, self));
                }
            }

            // Yield once the replay byte budget is reached. If fewer than MAX_U32_VARINT_SIZE
            // bytes remain, yield as well so the next poll can refill before decoding a header.
            if batch_bytes >= self.budget || self.replay.remaining() < MAX_U32_VARINT_SIZE {
                break;
            }
        }

        self.most_items = self.most_items.max(items.len());
        Some((
            Decoded {
                batch: Batch { start, items },
                error: None,
            },
            self,
        ))
    }
}

/// Configuration for a [Journal].
#[derive(Clone)]
pub struct Config<C> {
    /// Base partition name. Sub-partitions will be created by appending DATA_SUFFIX and
    /// OFFSETS_SUFFIX (and `-metadata` for offsets metadata), so this prefix must be at most
    /// 238 bytes to stay within `Storage`'s 255-byte partition name limit.
    pub partition: String,

    /// The number of items to store in each blob.
    ///
    /// Once set, this value cannot be changed across restarts.
    /// All non-final blobs are logically full.
    pub items_per_section: NonZeroU64,

    /// Optional zstd compression level for stored items.
    ///
    /// Keep the choice between `None` and `Some(_)` fixed while stored items are retained.
    /// Only the compression level may change between initializations when compression is enabled.
    pub compression: Option<u8>,

    /// [Codec] configuration for decoding stored items.
    ///
    /// Appends encode items without consulting this configuration. Callers must ensure it can
    /// decode every item they append. On reopen, it must still accept all retained items.
    pub codec_config: C,

    /// Page cache for buffering reads from the underlying storage.
    pub page_cache: CacheRef,

    /// Write buffer size for each blob.
    pub write_buffer: NonZeroUsize,

    /// Buffer size for sequential reads during recovery.
    pub replay_buffer: NonZeroUsize,
}

impl<C> Config<C> {
    /// Returns the partition name for the data blobs.
    fn data_partition(&self) -> String {
        format!("{}{}", self.partition, DATA_SUFFIX)
    }

    /// Returns the partition name for the offsets journal.
    fn offsets_partition(&self) -> String {
        format!("{}{}", self.partition, OFFSETS_SUFFIX)
    }

    /// Configuration of the offsets journal.
    fn offsets_config(&self) -> fixed::Config {
        fixed::Config {
            partition: self.offsets_partition(),
            items_per_blob: self.items_per_section,
            page_cache: self.page_cache.clone(),
            write_buffer: self.write_buffer,
            replay_buffer: self.replay_buffer,
        }
    }
}

/// The journal's state, boxed so the public [Journal] handle stays pointer-sized.
struct Inner<E: Context, V: Codec> {
    /// The data blobs: sealed history plus the writable tail.
    blobs: Writable<E>,

    /// Index mapping positions to byte offsets within their data blob. Its checkpoint is also
    /// this journal's durable recovery record.
    offsets: Box<fixed::Inner<E, u64>>,

    /// The readable positions. `bounds.end` is the next append position. Pruning advances the
    /// start to the requested position, capped at the end, even when blob alignment retains
    /// earlier items. A reopen starts it at the oldest retained position.
    bounds: Range<u64>,

    /// Test-only: park [Self::prune] after the data-blob removal, before the offsets prune,
    /// raising the flag once parked so tests can drop the pending future at that exact point.
    #[cfg(test)]
    halt_before_offsets_prune: Option<Arc<AtomicBool>>,

    /// The number of items per blob.
    ///
    /// # Invariant
    ///
    /// This value is immutable after initialization and must remain consistent
    /// across restarts. Changing this value will result in data loss or corruption.
    items_per_blob: NonZeroU64,

    /// Optional compression level when encoding items.
    compression: Option<u8>,

    /// Codec configuration for decoding items.
    codec_config: V::Cfg,

    /// Journal and Reader metrics.
    metrics: Arc<Metrics<E>>,

    /// The size proven durable for both the data and offsets journals. The offsets watermark
    /// only ever takes this joint value: a one-sided size could exceed the other journal's
    /// surviving data after a crash, which init rejects as corruption.
    barrier: Barrier<4>,
}

/// A reader over a variable journal.
pub struct Reader<'a, E: Context, V: Codec> {
    /// The journal's data blobs.
    data: Blobs<'a, E::Blob>,

    /// The readable position range `[start, end)`.
    bounds: Range<u64>,

    /// Maps positions to byte offsets within the data blobs.
    offsets: fixed::Reader<'a, E, u64>,

    /// The number of items in each blob.
    items_per_blob: NonZeroU64,

    /// [Codec] configuration for decoding items.
    codec_config: V::Cfg,

    /// Whether items are zstd-compressed.
    compressed: bool,

    /// Journal and Reader metrics.
    metrics: Arc<Metrics<E>>,
}

/// The share of a prefetch's remaining page budget its offset pages may use together, as a
/// divisor, so the frames they resolve keep the rest.
const OFFSETS_SHARE: usize = 2;

/// The frames a prefetch warms: every frame position interleaved with its same-blob successor,
/// and the immutable views of the data blobs holding them.
struct PrefetchFrames<B: RBlob> {
    /// Frame positions and their same-blob successors, strictly increasing.
    lookups: Vec<u64>,
    /// Each frame's index in `lookups`.
    frames: Vec<usize>,
    /// The data blobs holding frames, ascending, with their immutable views.
    blobs: Vec<(u64, Sealed<B>)>,
    items_per_blob: u64,
    /// The journal's size. The frame before it ends at the end of its blob.
    size: u64,
    /// What the prefetch expects of the pages it warms.
    expectation: Expectation,
    /// Where the frame reads are recorded.
    metrics: super::metrics::PrefetchMetrics,
}

impl<B: RBlob> PrefetchFrames<B> {
    /// The byte range of the frame at `idx` in `lookups`, in a blob of `blob_size` bytes, once
    /// `offsets` resolves both of its ends.
    fn range(&self, offsets: &[Option<u64>], idx: usize, blob_size: u64) -> Option<(u64, u64)> {
        let start = offsets[idx]?;
        let next = self.lookups[idx] + 1;
        // Unless the frame ends its blob or the journal, its successor follows it in `lookups`.
        let end = if next.is_multiple_of(self.items_per_blob) || next == self.size {
            blob_size
        } else {
            assert_eq!(self.lookups[idx + 1], next);
            offsets[idx + 1]?
        };
        Some((start, end.checked_sub(start)?))
    }

    /// Collect the frames not yet `warmed` whose ranges `offsets` resolves, as far as `budget`
    /// allows, marking them warmed.
    fn warm(
        &self,
        offsets: &[Option<u64>],
        warmed: &mut [bool],
        budget: &mut super::blobs::Budget,
    ) -> super::blobs::Warm<B> {
        let mut warm = super::blobs::Warm::new(self.metrics.clone(), self.expectation);
        let (mut frames, mut warmed) = (self.frames.as_slice(), warmed);
        for (blob, view) in &self.blobs {
            let count = frames.partition_point(|&idx| {
                position_to_blob(self.lookups[idx], self.items_per_blob) == *blob
            });
            let (group, rest) = frames.split_at(count);
            let (flags, rest_flags) = std::mem::take(&mut warmed).split_at_mut(count);
            (frames, warmed) = (rest, rest_flags);
            let blob_size = view.size();
            let ranges = group.iter().zip(flags).filter_map(|(&idx, warmed)| {
                if *warmed {
                    return None;
                }
                let range = self.range(offsets, idx, blob_size)?;
                *warmed = true;
                Some(range)
            });
            warm.push(view.clone(), ranges, budget);
        }
        warm
    }
}

impl<'a, E: Context, V: CodecShared> Reader<'a, E, V> {
    /// Warm individual frames for [Contiguous::prefetch] or as a fallback for
    /// [Contiguous::prefetch_dense].
    ///
    /// Reads each frame's offset and its same-blob successor's offset from the offsets journal
    /// (through the page cache), then the pages covering the frames. Frames whose offsets are
    /// cached are warmed while the other offsets are read. Both frame and offset pages use the
    /// same admission policy (see [Sealed::warm] and [Sealed::warm_once]). A blob's last frame
    /// ends at the end of its blob. Bytes still in the tail's write buffer are skipped.
    ///
    /// The page budget goes first to frames whose offsets are cached, ahead of lower positions
    /// that still need an offset read. The offset pages may then use half of what remains, and
    /// the frames they resolve the rest. An offset whose page the budget skips is not read, so its
    /// frame is skipped too.
    fn prefetch_as(
        &self,
        positions: &[u64],
        expectation: Expectation,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<E, V> {
        let items_per_blob = self.items_per_blob.get();
        let Range { start, end } = super::within(positions, &self.bounds);
        let mut plan = PrefetchFrames {
            lookups: Vec::with_capacity(2 * (end - start)),
            frames: Vec::with_capacity(end - start),
            blobs: Vec::new(),
            items_per_blob,
            size: self.bounds.end,
            expectation,
            metrics: self.metrics.prefetch.clone(),
        };
        for &position in &positions[start..end] {
            let blob = position_to_blob(position, items_per_blob);
            if plan.blobs.last().map(|&(last, _)| last) != Some(blob) {
                let Some(view) = self.data.immutable(blob) else {
                    continue;
                };
                plan.blobs.push((blob, view));
            }
            if plan.lookups.last() != Some(&position) {
                plan.lookups.push(position);
            }
            plan.frames.push(plan.lookups.len() - 1);
            let next = position + 1;
            if !next.is_multiple_of(items_per_blob) && next < self.bounds.end {
                plan.lookups.push(next);
            }
        }

        // Resolve the offsets the cache or write buffer holds now. The offsets journal's
        // immutable views supply the rest below.
        let (mut offsets, hits) = self.offsets.probe_uncounted(&plan.lookups);
        let resolved = hits == plan.lookups.len() as u64;
        let offset_runs = self.offsets.immutable_runs(&plan.lookups);
        let offset_metrics = self.offsets.prefetch_metrics();

        async move {
            let mut budget = super::blobs::Budget::new(expectation);

            // Warm the frames whose offsets are resolved while reading the others.
            let mut warmed = vec![false; plan.frames.len()];
            let early = plan.warm(&offsets, &mut warmed, &mut budget).run();

            // Warm the pages of every offset in an immutable view, resolved or not, within a share
            // of the budget that leaves the rest to the frames they resolve, then resolve the
            // missing offsets from the cache and warm those frames. An offset whose page the
            // budget skipped stays unresolved, so its frame is skipped too.
            let late = async {
                let offset_size = fixed::Inner::<E, u64>::CHUNK_SIZE;
                let item_size = offset_size.get() as u64;
                let lookups = &plan.lookups;
                let mut share = None;
                let mut runs = Vec::with_capacity(offset_runs.len());
                for (run, blob, first) in offset_runs {
                    let share = share.get_or_insert_with(|| budget.reserve(&blob, OFFSETS_SHARE));
                    let ranges = lookups[run.clone()]
                        .iter()
                        .map(|&pos| ((pos - first).saturating_mul(item_size), item_size));
                    let ranges = budget.admit_within(&blob, ranges, share);
                    runs.push((run, blob, first, ranges));
                }
                let warms = runs
                    .iter()
                    .map(|(_, blob, _, ranges)| expectation.warm(blob, ranges));
                super::blobs::warm_all(&offset_metrics, warms).await?;

                // Resolved frames still need their offset pages warmed, but no second frame plan.
                if resolved {
                    budget.finish();
                    return Ok(());
                }
                for (run, blob, first, _) in &runs {
                    // Only offsets the view holds entirely can be read from it.
                    let written = first.saturating_add(blob.size() / item_size);
                    let missing: Vec<usize> = run
                        .clone()
                        .filter(|&idx| offsets[idx].is_none() && lookups[idx] < written)
                        .collect();
                    let items: Vec<u64> = missing
                        .iter()
                        .map(|&idx| (lookups[idx] - first) * item_size)
                        .collect();
                    let mut buf = vec![0u8; items.len() * offset_size.get()];
                    let mut uncached = blob
                        .try_read_many_sync_into(&mut buf, &items, offset_size)
                        .into_iter()
                        .peekable();
                    for (at, (idx, item)) in missing
                        .into_iter()
                        .zip(buf.chunks(offset_size.get()))
                        .enumerate()
                    {
                        if uncached.next_if_eq(&at).is_none() {
                            offsets[idx] = <u64 as DecodeExt<()>>::decode(Copying(item)).ok();
                        }
                    }
                }
                let result = plan.warm(&offsets, &mut warmed, &mut budget).run().await;
                budget.finish();
                result
            };
            try_join(early, late).await?;
            Ok(())
        }
    }

    /// Warm a single blob's offsets together, then plan its frames in one pass. This avoids
    /// probing every offset first and splitting a partly cached window into two frame reads.
    fn prefetch_cold_span(
        &self,
        positions: &[u64],
        data: Sealed<E::Blob>,
        ends_blob: bool,
    ) -> Option<impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<E, V>> {
        let first = positions[0];
        let last = positions[positions.len() - 1];
        let count = last - first + 1 + u64::from(!ends_blob);
        // Bound the contiguous scratch by the two lookups per frame of the point plan.
        if count > positions.len() as u64 * 2 {
            return None;
        }
        let (offsets, start, bytes) = self.offsets.immutable_span(first, count)?;
        // Two clusters can pass the density check but leave whole offset pages unused.
        // Each position needs its own offset and its successor's.
        let per_page = u64::from(offsets.page_cache().page_size().get()).div_ceil(u64::SIZE as u64);
        if positions
            .windows(2)
            .any(|pair| pair[1] - pair[0] > per_page + 1)
        {
            return None;
        }
        // The writer's buffered offsets are available only to the synchronous probe.
        if start.checked_add(bytes)? > offsets.size() {
            return None;
        }
        let len = read_buffer_len([usize::try_from(bytes).ok()?])?;
        let mut budget = super::blobs::Budget::new(Expectation::Once);
        let mut share = budget.reserve(&offsets, OFFSETS_SHARE);
        let ranges = budget.admit_within(&offsets, [(start, bytes)], &mut share);
        if ranges.is_empty() {
            return None;
        }

        let metrics = self.offsets.prefetch_metrics();
        let mut warm = super::blobs::Warm::new(self.metrics.prefetch.clone(), Expectation::Once);
        let positions = positions.to_vec();
        Some(async move {
            metrics.record(offsets.warm_once(&ranges).await)?;
            let mut buf = vec![0; len];
            let complete = offsets.try_read_sync_into(&mut buf, start);
            let data_size = data.size();
            let offset = |pos: u64| {
                if pos > last && ends_blob {
                    return Some(data_size);
                }
                let at = (pos - first) as usize * u64::SIZE;
                let mut word = [0; u64::SIZE];
                let bytes = if complete {
                    &buf[at..at + u64::SIZE]
                } else if offsets.try_read_sync_into(&mut word, start + at as u64) {
                    // An eviction need not lose the rest of the window.
                    &word[..]
                } else {
                    return None;
                };
                u64::decode(Copying(bytes)).ok()
            };
            let ranges = positions.into_iter().filter_map(|pos| {
                let from = offset(pos)?;
                Some((from, offset(pos + 1)?.checked_sub(from)?))
            });
            warm.push(data, ranges, &mut budget);
            drop(buf);
            budget.finish();
            warm.run().await
        })
    }

    /// See [Contiguous::prefetch_dense].
    ///
    /// Warms each blob's bytes from the first of `positions` through the last as one span,
    /// bounded by two offsets read from the page cache, along with the offsets that reading the
    /// span's items uses. With a cold endpoint, try [Self::prefetch_cold_span] for a window
    /// in one blob. Fall back to individual frames ([Self::prefetch_as]) if the bounds
    /// are unavailable and the cold span does not apply, or if the spans exceed the budget.
    pub(super) fn prefetch_dense(
        &self,
        positions: &[u64],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<E, V> {
        let items_per_blob = self.items_per_blob.get();
        let Range { start, end } = super::within(positions, &self.bounds);
        let mut rest = &positions[start..end];
        let expectation = Expectation::Once;
        let mut budget = super::blobs::Budget::new(expectation);
        let mut warm = super::blobs::Warm::new(self.metrics.prefetch.clone(), expectation);
        let mut offsets_warm =
            super::blobs::Warm::new(self.offsets.prefetch_metrics(), expectation);
        while let Some(&first) = rest.first() {
            let blob = position_to_blob(first, items_per_blob);
            let blob_end = super::blob_end_position(blob, items_per_blob, self.bounds.end);
            let (run, tail) = rest.split_at(rest.partition_point(|&pos| pos < blob_end));
            rest = tail;
            let Some(view) = self.data.immutable(blob) else {
                continue;
            };

            // The span ends where the frame after its last item starts, or at the end of the blob.
            let next = run[run.len() - 1] + 1;
            let ends_blob = next == blob_end;
            let from = self.offsets.try_read_uncounted(first);
            let to = if ends_blob {
                Some(view.size())
            } else {
                self.offsets.try_read_uncounted(next)
            };
            let (Some(from), Some(to)) = (from, to) else {
                if run.len() == end - start
                    && let Some(warm) = self.prefetch_cold_span(run, view, ends_blob)
                {
                    return Either::Right(Either::Left(warm));
                }
                return Either::Left(self.prefetch_as(positions, expectation));
            };
            warm.push(view, [(from, to.saturating_sub(from))], &mut budget);

            // Reading the span's items uses the offsets from its first through the one it ends at.
            let last = if ends_blob { next - 1 } else { next };
            if let Some((offsets, start, len)) =
                self.offsets.immutable_span(first, last - first + 1)
            {
                offsets_warm.push(offsets, [(start, len)], &mut budget);
            }

            // The plans read nothing until they run, so one the budget cut short is dropped.
            if budget.exhausted() {
                return Either::Left(self.prefetch_as(positions, expectation));
            }
        }
        Either::Right(Either::Right(async move {
            try_join(warm.run(), offsets_warm.run()).await?;
            Ok(())
        }))
    }

    /// Validate a position to be read: must lie within `bounds`.
    const fn validate_readable(&self, position: u64) -> Result<(), Error> {
        if position >= self.bounds.end {
            return Err(Error::ItemOutOfRange(position));
        }
        if position < self.bounds.start {
            return Err(Error::ItemPruned(position));
        }
        Ok(())
    }

    /// Read the varint-framed item at byte `offset` via `blob`.
    async fn read_at_offset(&self, blob: &Blob<'_, E::Blob>, offset: u64) -> Result<V, Error> {
        read_frame_at(blob, offset, &self.codec_config, self.compressed)
            .await
            .map(|(_, _, item)| item)
    }

    /// Read the varint-framed item for `position` at byte `offset` from cached bytes, returning
    /// `None` on any miss.
    fn try_read_frame_sync(&self, position: u64, offset: u64, buf: &mut BytesMut) -> Option<V> {
        let blob = self
            .data
            .get(position_to_blob(position, self.items_per_blob.get()))?;
        let mut header = [0u8; MAX_U32_VARINT_SIZE];
        let (end, varint_len) = cached_frame_header(&blob, offset, &mut header)?;
        let item_len = usize::try_from(end - offset).ok()?;

        // If the full item fits in the header read, decode directly.
        if item_len <= header.len() {
            return decode_item::<V>(
                Copying(&header[varint_len..item_len]),
                &self.codec_config,
                self.compressed,
            )
            .ok();
        }

        // Otherwise try reading the full item from cache.
        buf.resize(item_len, 0);
        if !blob.try_read_sync_into(buf, offset) {
            return None;
        }
        with_bytes(buf, |bytes| {
            let mut item = Viewing::new(bytes);
            item.advance(varint_len);
            decode_item::<V>(item, &self.codec_config, self.compressed).ok()
        })
    }

    /// Build one replay state for each data blob touched by `range`. Each state reads no page of
    /// its blob past the one that holds the end of `range`'s last frame there.
    async fn replay_states(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<Vec<ReplayState<'a, E::Blob, V>>, Error> {
        // The first blob may start at a nonzero data offset. Subsequent blobs start at byte 0.
        let ranges = super::replay_ranges(self.bounds(), &range, self.items_per_blob.get())?;
        let mut states = Vec::new();
        for (blob, positions) in ranges {
            let offset = if positions.start == range.start {
                self.offsets.read(positions.start).await?
            } else {
                0
            };

            // The last frame ends where its successor starts. Only the final run can
            // have a successor in the same blob. Otherwise replay to the blob's end.
            let end = match self.next_in_blob(positions.end - 1) {
                Some(next) => {
                    // Reject inconsistent offsets here so an empty byte range cannot
                    // make a nonempty run look like a short data blob.
                    let end = self.offsets.read(next).await?;
                    if end <= offset {
                        return Err(Error::Corruption(format!(
                            "inconsistent offsets in blob {blob} at position {next}"
                        )));
                    }
                    end
                }
                None => u64::MAX,
            };

            // Store codec settings in the state because the stream owns states across await
            // points and cannot borrow `self`.
            let blob_handle = self
                .data
                .get(blob)
                .expect("positions in bounds map to a retained blob");
            states.push(ReplayState {
                blob,
                replay: blob_handle.replay_range(offset..end, buffer, read_options)?,
                budget: buffer.get() as u64,
                pos: positions.start,
                end_pos: positions.end,
                most_items: 0,
                offset,
                codec_config: self.codec_config.clone(),
                compressed: self.compressed,
                _marker: PhantomData,
            });
        }
        Ok(states)
    }

    /// Validate a batched-read request: non-empty `positions` must be strictly increasing and
    /// fall within `bounds`.
    fn validate_read_many(&self, positions: &[impl Borrow<u64>]) -> Result<(), Error> {
        let first_position = *positions[0].borrow();
        if first_position < self.bounds.start {
            return Err(Error::ItemPruned(first_position));
        }
        let last_position = *positions.last().expect("positions is not empty").borrow();
        if last_position >= self.bounds.end {
            return Err(Error::ItemOutOfRange(last_position));
        }
        assert!(
            positions.is_sorted_by(|a, b| a.borrow() < b.borrow()),
            "positions must be strictly increasing"
        );
        Ok(())
    }

    /// Return `position + 1` if it is below `bounds.end` and in the same data blob. Frames in a
    /// blob are byte-adjacent, so its offset is where `position`'s frame ends.
    fn next_in_blob(&self, position: u64) -> Option<u64> {
        let next = position.checked_add(1)?;
        (next < self.bounds.end && !next.is_multiple_of(self.items_per_blob.get())).then_some(next)
    }

    /// Resolve ordered, disjoint frame ranges from cached offsets or length prefixes.
    /// Unknown ranges are skipped. Inconsistent ranges leave the batch for completion.
    fn cached_frame_extents(
        &self,
        positions: &[impl Borrow<u64>],
        lookups: &[u64],
        offsets: &[Option<u64>],
    ) -> Vec<(usize, u64, usize)> {
        let mut extents: Vec<(usize, u64, usize)> = Vec::with_capacity(positions.len());
        let mut lookup_idx = 0;
        let mut next_blob_start = 0;
        let mut blob = None;
        let items_per_blob = self.items_per_blob.get();
        let mut previous_end = 0;
        for (idx, position) in positions.iter().enumerate() {
            let position = *position.borrow();
            while lookups[lookup_idx] != position {
                lookup_idx += 1;
            }
            if self.validate_readable(position).is_err() {
                continue;
            }
            let Some(offset) = offsets[lookup_idx] else {
                continue;
            };

            // Each blob has its own byte offsets. Positions in a missing blob stay unserved.
            if position >= next_blob_start {
                let blob_num = position_to_blob(position, items_per_blob);
                next_blob_start = (blob_num + 1).saturating_mul(items_per_blob);
                blob = self.data.get(blob_num);
                previous_end = 0;
            }
            let Some(blob) = &blob else {
                continue;
            };

            // A same-blob successor is adjacent in `lookups`.
            let indexed_end = match self.next_in_blob(position) {
                Some(_) => offsets[lookup_idx + 1],
                None => Some(blob.size()),
            };
            if offset < previous_end {
                return Vec::new();
            }
            let Some(end) = indexed_end.or_else(|| {
                cached_frame_header(blob, offset, &mut [0; MAX_U32_VARINT_SIZE]).map(|(end, _)| end)
            }) else {
                continue;
            };
            if end <= offset || end > blob.size() {
                return Vec::new();
            }
            let Ok(len) = usize::try_from(end - offset) else {
                continue;
            };
            previous_end = end;
            extents.push((idx, offset, len));
        }
        extents
    }

    async fn read_many_as<T: Read + Send>(
        &self,
        positions: &[impl Borrow<u64> + Sync],
        cfg: &T::Cfg,
    ) -> Result<Vec<T>, Error> {
        if positions.is_empty() {
            return Ok(Vec::new());
        }
        let _timer = self.metrics.read_many_timer();
        self.metrics.read_many_calls.inc();
        self.validate_read_many(positions)?;
        let (items, misses) = self.probe_parts(positions, cfg);
        complete(self, items, misses, cfg).await
    }

    /// Fill `out[i]` for each readable position whose offset and frame are already in the page
    /// cache or the in-memory tail and whose frame decodes. Returns the positions looked up in the
    /// offsets journal and the offset found for each. Every position is listed, directly followed
    /// by its same-blob successor if it has one.
    fn read_many_sync_pass<T: Read>(
        &self,
        positions: &[impl Borrow<u64>],
        out: &mut [Option<T>],
        cfg: &T::Cfg,
    ) -> (Vec<u64>, Vec<Option<u64>>) {
        if positions.is_empty() {
            return (Vec::new(), Vec::new());
        }

        // A frame at position p spans [off(p), off(p + 1)), or [off(p), blob size) when p is the
        // last readable position of its blob. Positions and their same-blob successors interleave
        // into one strictly increasing lookup list, so one batched probe of the offsets journal
        // looks up every offset these extents need.
        let items_per_blob = self.items_per_blob.get();
        let mut lookups: Vec<u64> = Vec::with_capacity(positions.len() * 2);
        for position in positions {
            let position = *position.borrow();
            if lookups.last() != Some(&position) {
                lookups.push(position);
            }
            lookups.extend(self.next_in_blob(position));
        }
        let offsets = self.offsets.probe_items(&lookups);

        let extents = self.cached_frame_extents(positions, &lookups, &offsets);
        let mut buf = BytesMut::new();
        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(extents.len());
        let mut hits = 0u64;

        // Serve the resolved extents with one batched cache read per data blob.
        let mut group_start = 0;
        while group_start < extents.len() {
            let blob_num =
                position_to_blob(*positions[extents[group_start].0].borrow(), items_per_blob);
            let mut group_end = group_start + 1;
            while group_end < extents.len()
                && position_to_blob(*positions[extents[group_end].0].borrow(), items_per_blob)
                    == blob_num
            {
                group_end += 1;
            }
            let group = &extents[group_start..group_end];
            group_start = group_end;

            let Some(blob) = self.data.get(blob_num) else {
                continue;
            };

            // Frames of consecutive positions are byte-adjacent, so each run of them is read as
            // one range, which leaves the buffer laid out as reading them one by one would. If any
            // range misses, read the group frame by frame instead, so a partly cached run still
            // serves its cached frames. Either way, misses are reported per frame. Bounding the
            // total first also bounds every merged length.
            let Some(total) = read_buffer_len(group.iter().map(|&(_, _, len)| len)) else {
                continue;
            };
            ranges.clear();
            for &(_, offset, len) in group {
                match ranges.last_mut() {
                    Some((start, merged)) if *start + *merged as u64 == offset => *merged += len,
                    _ => ranges.push((offset, len)),
                }
            }
            buf.resize(total, 0);
            let mut missed = blob.try_read_ranges_sync_into(&mut buf, &ranges);
            if !missed.is_empty() && ranges.len() < group.len() {
                ranges.clear();
                ranges.extend(group.iter().map(|&(_, offset, len)| (offset, len)));
                missed = blob.try_read_ranges_sync_into(&mut buf, &ranges);
            }
            with_bytes(&mut buf, |bytes| {
                let mut missed = missed.into_iter().peekable();
                let mut frames = Viewing::new(bytes);
                for (range_idx, &(idx, offset, len)) in group.iter().enumerate() {
                    let span = frames.split_to(len);
                    if missed.peek() == Some(&range_idx) {
                        missed.next();
                        continue;
                    }

                    // A frame that fails to decode stays unserved, so an async read re-reads it
                    // and returns the error.
                    if let Ok(item) =
                        decode_frame_span(span, blob_num, offset, cfg, self.compressed)
                    {
                        out[idx] = Some(item);
                        hits += 1;
                    }
                }
            });
        }
        self.metrics.cache_hits.inc_by(hits);
        self.metrics.items_read.inc_by(hits);
        (lookups, offsets)
    }

    /// Run the sync pass over strictly increasing `positions`, returning one item slot per
    /// position and the misses.
    fn probe_parts<T: Read>(
        &self,
        positions: &[impl Borrow<u64>],
        cfg: &T::Cfg,
    ) -> (Vec<Option<T>>, Vec<Miss>) {
        let mut items: Vec<Option<T>> = (0..positions.len()).map(|_| None).collect();
        let (lookups, offsets) = self.read_many_sync_pass(positions, &mut items, cfg);

        // Each unserved position becomes a miss carrying the offsets found above, so completion
        // only looks up the rest.
        let mut lookup_idx = 0;
        let mut misses = Vec::new();
        for (idx, position) in positions.iter().enumerate() {
            let position = *position.borrow();
            if items[idx].is_some() {
                continue;
            }
            while lookups[lookup_idx] != position {
                lookup_idx += 1;
            }
            misses.push(Miss {
                position,
                offset: offsets[lookup_idx],
                end: self
                    .next_in_blob(position)
                    .and_then(|_| offsets[lookup_idx + 1]),
            });
        }
        (items, misses)
    }
}

/// A position the sync pass couldn't serve.
#[derive(Clone, Copy)]
struct Miss {
    /// The item's position.
    position: u64,
    /// Where the frame starts, if the sync pass found it.
    offset: Option<u64>,
    /// Where the frame ends, if the sync pass found its same-blob successor's offset. A blob's last
    /// readable frame has no such successor, and completion ends it at the blob's size.
    end: Option<u64>,
}

/// Complete a sync pass's item slots: read `misses` (the positions of the `None` slots, in
/// order) and fill each slot with its item.
async fn complete<E: Context, V: CodecShared, T: Read + Send>(
    reader: &Reader<'_, E, V>,
    items: Vec<Option<T>>,
    misses: Vec<Miss>,
    cfg: &T::Cfg,
) -> Result<Vec<T>, Error> {
    if misses.is_empty() {
        return Ok(items
            .into_iter()
            .map(|item| item.expect("complete probe has no misses"))
            .collect());
    }

    let fetched = reader.fetch_misses::<T>(&misses, cfg).await?;
    let mut fetched = fetched.into_iter().flatten();
    Ok(items
        .into_iter()
        .map(|item| item.unwrap_or_else(|| fetched.next().expect("one fetched item per miss")))
        .collect())
}

impl<E: Context, V: CodecShared> Reader<'_, E, V> {
    /// Read the items for `misses` (strictly increasing by position) and return them in order,
    /// grouped by data blob. Offsets the sync pass didn't find come from one batched read of the
    /// offsets journal. Each data blob's frames then come from one batched read, and the blobs
    /// are read concurrently.
    async fn fetch_misses<T: Read + Send>(
        &self,
        misses: &[Miss],
        cfg: &T::Cfg,
    ) -> Result<Vec<Vec<T>>, Error> {
        if misses.is_empty() {
            return Ok(Vec::new());
        }

        // Validate before consulting the offsets journal so a probe-declined out-of-bounds
        // position surfaces as a range error rather than corruption.
        for miss in misses {
            self.validate_readable(miss.position)?;
        }

        // List the positions whose offsets the sync pass didn't find: the miss itself for where
        // its frame starts, and its same-blob successor for where it ends. Misses are in
        // increasing order, so the list is sorted, and `dedup` makes it strictly increasing by
        // dropping a successor that is also the next miss.
        let mut lookups = Vec::new();
        for miss in misses {
            if miss.offset.is_none() {
                lookups.push(miss.position);
            }
            if miss.end.is_none() {
                lookups.extend(self.next_in_blob(miss.position));
            }
        }
        lookups.dedup();

        // Range errors from the offsets journal are corruption. The misses were validated above
        // and every successor is below `bounds.end`, so the offsets journal must have them all.
        let fetched = self
            .offsets
            .read_many_inner(&lookups)
            .await
            .map_err(|e| match e {
                Error::ItemOutOfRange(e) | Error::ItemPruned(e) => {
                    Error::Corruption(format!("blob/item should be found, but got: {e}"))
                }
                other => other,
            })?;

        // The grouping below requests offsets in the order `lookups` was built, so a cursor that
        // only moves forward finds each one.
        let mut cursor = 0;
        let mut lookup = |position: u64| {
            while lookups[cursor] < position {
                cursor += 1;
            }
            assert_eq!(
                lookups[cursor], position,
                "every requested position must be in `lookups`"
            );
            fetched[cursor]
        };

        // Group misses by data blob. A frame ends at its same-blob successor's offset, or at the
        // blob's size when it is the blob's last readable frame, so every frame joins the blob's
        // batched read.
        let items_per_blob = self.items_per_blob.get();
        let mut groups = Vec::new();
        for misses in misses.chunk_by(|a, b| {
            position_to_blob(a.position, items_per_blob)
                == position_to_blob(b.position, items_per_blob)
        }) {
            let blob_num = position_to_blob(misses[0].position, items_per_blob);
            let blob = self
                .data
                .get(blob_num)
                .expect("positions in bounds map to a retained blob");
            let size = blob.size();
            let mut ranges = Vec::with_capacity(misses.len());
            for miss in misses {
                let offset = miss.offset.unwrap_or_else(|| lookup(miss.position));
                let end = miss
                    .end
                    .or_else(|| self.next_in_blob(miss.position).map(&mut lookup))
                    .unwrap_or(size);

                // Within a blob, a consistent journal's offsets strictly increase with position
                // and stay inside the blob, so reject any other offsets as corruption before they
                // reach the batched read. That read panics on unsorted or overlapping ranges and
                // sizes its buffer from them. An empty extent holds no frame to decode, and a
                // reversed one would underflow its length.
                let previous_end = ranges
                    .last()
                    .map_or(0, |&(offset, len)| offset + len as u64);
                if end <= offset || offset < previous_end || end > size {
                    return Err(Error::Corruption(format!(
                        "inconsistent offsets in blob {blob_num} at position {}",
                        miss.position
                    )));
                }
                let len = usize::try_from(end - offset).map_err(|_| Error::OffsetOverflow)?;
                ranges.push((offset, len));
            }
            groups.push((blob_num, blob, ranges));
        }

        // Borrow only the codec configuration. Capturing the reader would pull the runtime
        // context behind its metrics into the Send check for each blob read.
        let groups = try_join_all(groups.into_iter().map(|(blob_num, blob, ranges)| {
            Self::read_frames::<T>(blob_num, blob, ranges, cfg, self.compressed)
        }))
        .await?;

        self.metrics.cache_misses.inc_by(misses.len() as u64);
        self.metrics.items_read.inc_by(misses.len() as u64);
        Ok(groups)
    }

    /// Read the frames at `ranges` (sorted, non-overlapping, and inside `blob`) with one batched
    /// read and return their decoded items in `ranges` order. `blob_num` only names the blob in
    /// errors.
    async fn read_frames<T: Read>(
        blob_num: u64,
        blob: Blob<'_, E::Blob>,
        ranges: Vec<(u64, usize)>,
        codec_config: &T::Cfg,
        compressed: bool,
    ) -> Result<Vec<T>, Error> {
        // The checked total bounds both the read buffer and every merged span.
        let total =
            read_buffer_len(ranges.iter().map(|&(_, len)| len)).ok_or(Error::OffsetOverflow)?;
        let mut spans: Vec<(u64, usize)> = Vec::with_capacity(ranges.len());
        for &(offset, len) in &ranges {
            match spans.last_mut() {
                Some((start, span)) if *start + *span as u64 == offset => *span += len,
                _ => spans.push((offset, len)),
            }
        }
        let mut buf = vec![0u8; total];
        blob.read_ranges_into(&mut buf, &spans).await?;
        let bytes = Bytes::from(buf);
        let mut frames = Viewing::new(&bytes);
        let mut items = Vec::with_capacity(ranges.len());
        for &(offset, len) in &ranges {
            let span = frames.split_to(len);
            items.push(decode_frame_span(
                span,
                blob_num,
                offset,
                codec_config,
                compressed,
            )?);
        }
        Ok(items)
    }
}

impl<'a, E: Context, V: CodecShared> super::Contiguous for Reader<'a, E, V> {
    type Item = V;

    fn prefetch(
        &self,
        positions: &[u64],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<'a, E, V> {
        self.prefetch_as(positions, Expectation::Soon)
    }

    fn prefetch_dense(
        &self,
        positions: &[u64],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<'a, E, V> {
        Reader::prefetch_dense(self, positions)
    }

    fn bounds(&self) -> Range<u64> {
        self.bounds.clone()
    }

    async fn read(&self, position: u64) -> Result<V, Error> {
        self.metrics.read_calls.inc();
        self.validate_readable(position)?;

        // Probe the offsets journal once, serving from the page cache synchronously when
        // possible. On a data-frame miss the resolved offset is reused by the async path so the
        // offsets journal is not consulted twice.
        let cached_offset = self.offsets.try_read_sync(position);
        if let Some(offset) = cached_offset
            && let Some(item) = self.try_read_frame_sync(position, offset, &mut BytesMut::new())
        {
            self.metrics.cache_hits.inc();
            self.metrics.items_read.inc();
            return Ok(item);
        }

        let _timer = self.metrics.read_timer();
        let offset = match cached_offset {
            Some(offset) => offset,
            None => self.offsets.read_miss(position).await?,
        };
        let blob = self
            .data
            .get(position_to_blob(position, self.items_per_blob.get()))
            .expect("position in bounds maps to a retained blob");
        self.metrics.cache_misses.inc();
        let item = self.read_at_offset(&blob, offset).await?;
        self.metrics.items_read.inc();
        Ok(item)
    }

    async fn read_many(&self, positions: &[impl Borrow<u64> + Sync]) -> Result<Vec<V>, Error> {
        self.read_many_as(positions, &self.codec_config).await
    }

    async fn read_many_encoded(
        &self,
        positions: &[impl Borrow<u64> + Sync],
    ) -> Result<Vec<Bytes>, Error> {
        let items = self.read_many_as::<Payload>(positions, &()).await?;
        Ok(items.into_iter().map(|item| item.0).collect())
    }

    fn try_read_sync(&self, position: u64) -> Option<V> {
        self.validate_readable(position).ok()?;
        let offset = self.offsets.try_read_sync(position)?;
        let item = self.try_read_frame_sync(position, offset, &mut BytesMut::new())?;
        self.metrics.cache_hits.inc();
        self.metrics.items_read.inc();
        Some(item)
    }

    fn try_read_many_sync(&self, positions: &[impl Borrow<u64> + Sync]) -> Vec<Option<V>> {
        assert!(
            positions.is_sorted_by(|a, b| a.borrow() < b.borrow()),
            "positions must be strictly increasing"
        );
        let mut items: Vec<Option<V>> = (0..positions.len()).map(|_| None).collect();
        self.read_many_sync_pass(positions, &mut items, &self.codec_config);
        items
    }

    async fn replay(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<impl Stream<Item = Result<Batch<V>, Error>> + Send, Error> {
        let states = self.replay_states(range, buffer, read_options).await?;

        Ok(super::replay_stream_from_states(states))
    }

    async fn replay_encoded(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
        mut visit: impl FnMut(u64, &[u8], &V::Cfg) -> Result<(), Error> + Send,
    ) -> Result<(), Error> {
        // Choose how to lend each blob's payloads before visiting any of them.
        for state in self.replay_states(range, buffer, read_options).await? {
            if state.compressed {
                // Release each decompressed item before expanding the next one.
                state
                    .visit_frames(|pos, payload, cfg| visit(pos, &decompress(payload)?, cfg))
                    .await?;
            } else {
                state.visit_frames(&mut visit).await?;
            }
        }
        Ok(())
    }
}

/// Variable data and derived offsets owned exclusively by initialization.
pub struct Recovery<E: Context, V: CodecShared> {
    /// Runtime context for partition resets and the published journal's metrics.
    context: E,

    /// Frame encoding, blob layout, and I/O settings used during recovery and live access.
    cfg: Config<V::Cfg>,

    /// Data-blob partition held under recovery ownership until publication.
    partition: Partition<E>,

    /// Opened data blobs keyed by physical index, including suffix candidates awaiting repair.
    pending: BTreeMap<u64, PagedRecovery<E::Blob>>,

    /// Data blob indices excluded by the cap. When no lower blob was opened, their oldest index
    /// still constrains the retained start; publication removes them.
    discarded: Vec<u64>,

    /// Validated frame counts and byte ends keyed by blob index, reused during publication.
    recovered_scans: BTreeMap<u64, BlobScan>,

    /// Inspection rebuilds retained entries at or above the watermark from validated frames.
    /// Together with acknowledged entries, these cover every position in `bounds`.
    offsets: Box<fixed::Recovery<E, u64>>,

    /// Selected logical item range; its end is exclusive.
    bounds: Range<u64>,

    /// Whether recovery was opened with an explicit cap; bounded inspection rejects retained
    /// offsets when no physical data blob exists.
    bounded: bool,

    /// When set, `publish` parks right after deleting discarded data blobs so tests can crash
    /// at that exact point.
    #[cfg(test)]
    halt_after_data_removal: bool,
}

impl<E: Context, V: CodecShared> Recovery<E, V> {
    /// Inspect retained frames before choosing a prefix to publish.
    #[boxed]
    async fn open(context: E, cfg: Config<V::Cfg>, max_size: Option<u64>) -> Result<Self, Error> {
        let items_per_blob = cfg.items_per_section.get();
        let data_partition = cfg.data_partition();
        let data_context = context.child("data");

        // If a prior `init_at_size`/`clear_to_size` crashed mid-reset, the offsets journal
        // carries a staged clear. `init_cleared` discards the data partition before finishing
        // that reset so stale data is never replayed past the reset size.
        let offsets = fixed::Recovery::<E, u64>::init_cleared(
            context.child("offsets"),
            cfg.offsets_config(),
            max_size,
            || Partition::<E>::remove_all(&data_context, &data_partition),
        )
        .await?;

        let partition = Partition::new(
            data_context,
            data_partition,
            cfg.page_cache.clone(),
            cfg.write_buffer,
        );
        let (mut pending, discarded) = match max_size {
            Some(size) => partition.open_bounded(size, items_per_blob).await?,
            None => (partition.open_all().await?, Vec::new()),
        };

        // Acknowledged floor: every position below it was covered by a completed data fsync
        // (the pruning boundary covers a watermark gone stale after a prune).
        let floor = offsets.recovery_watermark().max(offsets.pruning_boundary());
        let floor_blob = position_to_blob(floor, items_per_blob);

        // Check the two newest blobs for interior holes. Only they can hold non-durable data
        // (each rollover fsyncs the just-sealed blob and awaits the previous rollover's fsync),
        // and a crash during an in-flight fsync can lose an interior page while later pages
        // survive. `PagedRecovery::open` sizes a blob by its last valid page, so it cannot see
        // such a hole. A hole is truncated immediately, whatever the opening cap. The offsets
        // watermark advances only after the covering data fsync, so every acknowledged frame
        // lies below the hole, and reads before publication go through the page cache, which
        // refuses a short interior page.
        let suspects: Vec<u64> = pending.keys().rev().take(2).copied().collect();
        for blob in suspects {
            // Completed barriers cover blobs before the floor. Frame inspection and terminal
            // validation retain their separate checks of the data extent.
            if blob < floor_blob {
                continue;
            }

            // Check pages from the front even when frame recovery can seek past them.
            let writer = pending.get(&blob).expect("suspect blob is present");
            let valid = writer
                .recoverable_prefix_len(0, cfg.replay_buffer, ReadOptions::default())
                .await?;
            let size = writer.size();
            if valid == size {
                continue;
            }

            // The floor's blob must retain its acknowledged prefix: a cut at or below the last
            // acknowledged frame's start lost acknowledged data (a cut inside that frame is
            // truncated, then rejected during inspection). A floor at the blob boundary or
            // below the offsets pruning boundary acknowledges nothing here.
            if blob == floor_blob
                && floor > blob_first_position(blob, items_per_blob)?
                && floor > offsets.pruning_boundary()
                && valid <= offsets.item(floor - 1).await?
            {
                return Err(Error::Corruption(format!(
                    "blob {blob} no longer backs acknowledged items: well-formed prefix {valid} \
                     of size {size}"
                )));
            }
            warn!(blob, valid, size, "truncating to last well-formed page");
            let writer = pending.remove(&blob).expect("suspect blob is present");
            pending.insert(blob, writer.truncate(valid).await?);
        }

        Self {
            context,
            cfg,
            partition,
            pending,
            discarded,
            recovered_scans: BTreeMap::new(),
            offsets: Box::new(offsets),
            bounds: 0..0,
            bounded: max_size.is_some(),
            #[cfg(test)]
            halt_after_data_removal: false,
        }
        .inspect(max_size.unwrap_or(u64::MAX))
        .await
    }

    /// Positions stored items may occupy, from the offsets checkpoint and blob names without
    /// opening data or offsets blobs.
    ///
    /// When a data blob exists, the start matches the one inspection derives from the offsets
    /// boundary and the oldest data blob, and the end is one past the newest data blob's last
    /// possible position, so inspection may recover less. Otherwise the range is empty at the
    /// offsets start. A staged clear yields an empty range at its target.
    ///
    /// Returns [Error::Corruption] when the offsets watermark acknowledges items above the
    /// retained start but no data blob exists.
    pub(crate) async fn span(context: E, cfg: &Config<V::Cfg>) -> Result<Range<u64>, Error> {
        let per_blob = cfg.items_per_section.get();
        let offsets_context = context.child("offsets");
        let offsets_cfg = cfg.offsets_config();
        let checkpoint =
            Checkpoint::open(offsets_context.child("meta"), &offsets_cfg.partition).await?;
        if let Some(target) = checkpoint.clear_target() {
            return Ok(target..target);
        }
        let offsets =
            fixed::Recovery::<E, u64>::span(&offsets_context, &offsets_cfg, &checkpoint).await?;
        let names = Partition::<E>::scan_names(&context, &cfg.data_partition()).await?;
        let data = Partition::<E>::indices(names)?;
        let (Some(&oldest), Some(&newest)) = (data.first(), data.last()) else {
            if checkpoint
                .watermark()
                .is_some_and(|watermark| watermark > offsets.start)
            {
                return Err(Error::Corruption(
                    "retained offsets have no data blobs".into(),
                ));
            }
            return Ok(offsets.start..offsets.start);
        };
        let start = offsets.start.max(blob_first_position(oldest, per_blob)?);
        let end = blob_first_position(newest, per_blob)?.saturating_add(per_blob);
        Ok(start..end)
    }

    /// Reopen the journal without an initialization bound.
    ///
    /// A bounded open removes no data blob and defers logical data truncation to publication,
    /// except when it completes a staged clear. Before then it trims only bytes beyond the
    /// page-validated prefix of a data or offsets blob, which covers every acknowledged item
    /// under the interrupted-write model, and derived offsets that a reopen rebuilds from the
    /// data, so the reopen recovers every retained item.
    pub(crate) async fn unbounded(self) -> Result<Self, Error> {
        let Self {
            context,
            cfg,
            partition,
            pending,
            offsets,
            ..
        } = self;

        // Reopening a blob fails while a handle from this view is alive, and the reopen derives
        // this view's children again. Release every handle and partition first.
        drop(pending);
        drop(offsets);
        drop(partition);
        Self::open(context, cfg, None).await
    }

    /// An empty journal at `size` over `offsets`, which a completed reset left empty at `size`.
    ///
    /// The caller removes the data partition under the staged offsets reset, before it
    /// completes, so stale data never outlives the reset.
    fn cleared(
        context: E,
        cfg: Config<V::Cfg>,
        offsets: fixed::Recovery<E, u64>,
        size: u64,
    ) -> Self {
        let partition = Partition::new(
            context.child("data"),
            cfg.data_partition(),
            cfg.page_cache.clone(),
            cfg.write_buffer,
        );
        Self {
            context,
            cfg,
            partition,
            pending: BTreeMap::new(),
            discarded: Vec::new(),
            recovered_scans: BTreeMap::new(),
            offsets: Box::new(offsets),
            bounds: size..size,
            bounded: false,
            #[cfg(test)]
            halt_after_data_removal: false,
        }
    }

    /// Scan only the recovery suffix, stopping before decoding discarded frames.
    async fn inspect(mut self, ceiling: u64) -> Result<Self, Error> {
        // Reconcile the logical retained start from offsets metadata and data blob names before
        // decoding any frame.
        let per_blob = self.cfg.items_per_section.get();
        let offsets_start = self.offsets.pruning_boundary();
        let oldest = self
            .pending
            .keys()
            .next()
            .copied()
            .or_else(|| self.discarded.first().copied());
        let Some(oldest) = oldest else {
            let end = self.offsets.size();
            if self.bounded && end > offsets_start {
                return Err(Error::Corruption(
                    "retained offsets have no data blobs".into(),
                ));
            }
            self.bounds = end..end;
            return Ok(self);
        };
        let data_start = blob_first_position(oldest, per_blob)?;
        let start = offsets_start.max(data_start);
        if ceiling < start {
            return Err(Error::ItemPruned(ceiling));
        }
        if self.offsets.size() < data_start {
            return Err(Error::Corruption(
                "offsets end precedes retained data".into(),
            ));
        }
        if position_to_blob(offsets_start, per_blob) > oldest {
            return Err(Error::Corruption(
                "offsets start precedes no retained data blob".into(),
            ));
        }
        if ceiling == start {
            self.bounds = start..start;
            return Ok(self);
        }
        let anchor = self.offsets.recovery_watermark().max(start);
        let mut blob = position_to_blob(anchor, per_blob);

        // Bounds must not acknowledge missing blobs below the replay anchor.
        let mut expected = position_to_blob(start, per_blob);
        for (&retained, _) in self.pending.range(expected..blob) {
            if retained != expected {
                return Err(Error::Corruption(format!(
                    "missing acknowledged data blob {expected}"
                )));
            }
            expected += 1;
        }
        if expected != blob
            || (anchor > blob_first_position(blob, per_blob)? && !self.pending.contains_key(&blob))
        {
            return Err(Error::Corruption(format!(
                "missing acknowledged data blob {expected}"
            )));
        }

        // Data owns the derived suffix. Rebuild it without advancing the watermark so an
        // interrupted inspection can replay the same source frames on its next attempt. An
        // anchor at the ceiling appends nothing, so publication alone trims the offsets. The
        // offsets open clamps the watermark to the ceiling, so the anchor never exceeds it.
        let offsets_end = self.offsets.size();
        if anchor < ceiling {
            self.offsets = self.offsets.truncate(anchor).await?;
        }
        let mut end = anchor;
        while let Some(writer) = self.pending.remove(&blob) {
            // Rebuild offsets at or above the anchor, up to the blob's capacity or the cap.
            let first = blob_first_position(blob, per_blob)?.max(start);
            let limit = super::blob_end_position(blob, per_blob, ceiling);
            let physical_size = writer.size();
            let (writer, replay) = writer
                .replay(self.cfg.replay_buffer, ReadOptions::default())
                .await?;
            self.pending.insert(blob, writer);
            let mut scanner = FrameScanner::<E::Blob, V>::new(
                replay,
                &self.cfg.codec_config,
                self.cfg.compression.is_some(),
            );

            // Recheck the last acknowledged frame. Its offset is already known if
            // it is the first frame. Bounded opens always scan from the start.
            let mut pos = first;
            if !self.bounded && anchor.saturating_sub(first) > 1 {
                let offset = self.offsets.item(anchor - 1).await?;
                if offset < physical_size {
                    scanner.replay.seek_to(offset)?;
                    scanner.offset = offset;
                    pos = anchor - 1;
                }
            }

            // A short blob must still account for every acknowledged position.
            while pos < limit {
                match scanner.next().await? {
                    Frame::Item { offset } => {
                        if pos >= anchor {
                            self.offsets = self.offsets.append(&offset).await?;
                        }
                        pos = pos.checked_add(1).ok_or(Error::OffsetOverflow)?;
                    }
                    Frame::End { .. } => break,
                }
            }
            if pos < anchor {
                let message = if self
                    .pending
                    .keys()
                    .next_back()
                    .is_some_and(|&last| last > blob)
                {
                    format!("data blobs shorter than offsets recovery watermark {anchor}")
                } else {
                    format!(
                        "offsets recovery watermark {anchor} exceeds retained data end {pos} (offsets bounds {}..{})",
                        self.offsets.pruning_boundary(),
                        offsets_end
                    )
                };
                return Err(Error::Corruption(message));
            }
            end = pos;

            // A complete frame beyond a full blob is corruption. A short blob or the requested
            // ceiling ends the selected contiguous prefix.
            if pos == limit && pos != ceiling && matches!(scanner.next().await?, Frame::Item { .. })
            {
                return Err(Error::Corruption(format!(
                    "blob {blob} exceeds its item capacity"
                )));
            }
            self.recovered_scans.insert(
                blob,
                BlobScan {
                    items: pos - first,
                    valid_size: scanner.offset,
                    torn: scanner.offset < physical_size,
                },
            );
            if pos < limit || pos == ceiling {
                break;
            }
            blob = blob.checked_add(1).ok_or(Error::OffsetOverflow)?;
        }
        self.bounds = start..end;
        Ok(self)
    }

    /// Resolve a terminal byte offset without depending on a discarded offset entry.
    async fn terminal_offset(&self, size: u64) -> Result<u64, Error> {
        let per_blob = self.cfg.items_per_section.get();
        let blob = position_to_blob(size, per_blob);
        let first = blob_first_position(blob, per_blob)?.max(self.bounds.start);
        if size == first {
            return Ok(0);
        }
        if size == self.bounds.end
            && let Some(scan) = self.recovered_scans.get(&blob)
        {
            return Ok(scan.valid_size);
        }
        self.offsets.item(size).await
    }

    /// Repair both partitions and publish a live handle once the selected prefix is durable.
    async fn publish(mut self, max_size: u64) -> Result<Inner<E, V>, Error> {
        let size = max_size.min(self.bounds.end);
        if size < self.bounds.start {
            return Err(Error::ItemPruned(size));
        }
        let per_blob = self.cfg.items_per_section.get();

        // Offsets authorize releasing data. Select their prefix and lower the watermark before
        // discarding any data that inspection made available to the caller.
        let terminal = self.terminal_offset(size).await?;
        self.offsets = self.offsets.truncate(size).await?;

        // Establish the retained start in the offsets before deleting discarded data. When no
        // data blob survives, the offsets are the only durable witness of the floor, and a retry
        // would otherwise find retained offsets with no data blobs.
        (self.offsets, _) = self.offsets.prune(self.bounds.start).await?;

        // Data outside the selected offset prefix must be removed, including partial tails
        // and whole blobs excluded by inspection.
        let tail = position_to_blob(size, per_blob);

        // Blobs below the tail keep their scanned prefix, and the tail keeps the selected
        // terminal offset.
        let retained = || {
            self.recovered_scans
                .range(..tail)
                .map(|(&blob, scan)| (blob, scan.valid_size))
                .chain(once((tail, terminal)))
        };
        let repair_data = !self.discarded.is_empty()
            || self
                .pending
                .keys()
                .next_back()
                .is_some_and(|&blob| blob > tail)
            || retained().any(|(blob, bytes)| {
                self.pending
                    .get(&blob)
                    .is_some_and(|writer| bytes < writer.size())
            });
        if repair_data {
            // Delete excluded blobs newest-first so every crash leaves a contiguous prefix.
            for blob in self.discarded.into_iter().rev() {
                self.partition.remove(blob).await?;
            }
            Inner::<E, V>::remove_blobs_after(&self.partition, &mut self.pending, tail).await?;
            #[cfg(test)]
            if self.halt_after_data_removal {
                pending::<()>().await;
            }

            // Shorten each retained blob to its prefix, oldest first.
            for (blob, bytes) in retained() {
                if self
                    .pending
                    .get(&blob)
                    .is_some_and(|writer| bytes < writer.size())
                {
                    let writer = self.pending.remove(&blob).expect("blob is present");
                    self.pending.insert(blob, writer.truncate(bytes).await?);
                }
            }
        }

        // Retain the selected scan results so alignment does not decode these frames again.
        self.recovered_scans.retain(|&blob, _| blob <= tail);
        for scan in self.recovered_scans.values_mut() {
            scan.torn = false;
        }
        if self.pending.contains_key(&tail) {
            let first = blob_first_position(tail, per_blob)?.max(self.bounds.start);
            self.recovered_scans.insert(
                tail,
                BlobScan {
                    items: size - first,
                    valid_size: terminal,
                    torn: false,
                },
            );
        }

        // Align offsets with the selected data prefix before sealing its blobs for live access.
        let (offsets, bounds) = Inner::<E, V>::align(
            &self.partition,
            &mut self.pending,
            self.offsets,
            per_blob,
            self.cfg.replay_buffer,
            &self.cfg.codec_config,
            self.cfg.compression.is_some(),
            &self.recovered_scans,
        )
        .await?;
        if bounds.end > size {
            return Err(Error::Corruption(
                "recovery exceeded its selected end".into(),
            ));
        }
        let tail = position_to_blob(bounds.end, per_blob);
        let blobs = Writable::recover(self.partition, self.pending, tail).await?;
        let barrier = Barrier::new(offsets.recovery_watermark());

        // Publish the offsets watermark only after the data it authorizes is durable.
        let offsets = Box::new(offsets.publish(bounds.end).await?);
        let metrics = Metrics::new(self.context);
        metrics.update(bounds.end, bounds.start, offsets.retained_start(), per_blob);
        Ok(Inner {
            blobs,
            offsets,
            bounds,
            #[cfg(test)]
            halt_before_offsets_prune: None,
            items_per_blob: self.cfg.items_per_section,
            compression: self.cfg.compression,
            codec_config: self.cfg.codec_config,
            metrics: Arc::new(metrics),
            barrier,
        })
    }
}

impl<E: Context, V: CodecShared> Inner<E, V> {
    /// See [Journal::init].
    #[boxed]
    pub(crate) async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        Recovery::<E, V>::open(context, cfg, None)
            .await?
            .publish(u64::MAX)
            .await
    }

    /// See [Journal::init_at_size].
    pub(crate) async fn init_at_size(
        context: E,
        cfg: Config<V::Cfg>,
        size: u64,
    ) -> Result<Self, Error> {
        let offsets_partition = cfg.offsets_partition();
        let offsets_context = context.child("offsets");

        // Fail before writing intent if the offsets blob partitions are already inconsistent.
        Partition::select(&offsets_context, &offsets_partition).await?;

        // A journal sized at `u64::MAX` can never accept an append (the successor size
        // overflows), so reject it before opening the checkpoint.
        if size == u64::MAX {
            return Err(Error::SizeOverflow);
        }
        let checkpoint =
            Checkpoint::open(offsets_context.child("meta"), &offsets_partition).await?;

        // Remove the data partition under the staged offsets reset, before it completes. A crash
        // after staging leaves an intent that the next open completes.
        let data_partition = cfg.data_partition();
        let offsets = fixed::Recovery::<E, u64>::open_cleared(
            offsets_context,
            cfg.offsets_config(),
            checkpoint,
            size,
            || Partition::<E>::remove_all(&context, &data_partition),
        )
        .await?;
        Recovery::<E, V>::cleared(context, cfg, offsets, size)
            .publish(u64::MAX)
            .await
    }

    /// See [Journal::append].
    pub(crate) async fn append(self: Box<Self>, item: &V) -> Result<(Box<Self>, u64), Error> {
        let _timer = self.metrics.append_timer();
        self.metrics.append_calls.inc();
        self.append_many_inner(Many::Flat(std::slice::from_ref(item)))
            .await
    }

    /// See [Journal::append_many].
    pub(crate) async fn append_many(
        self: Box<Self>,
        items: Many<'_, V>,
    ) -> Result<(Box<Self>, u64), Error> {
        let _timer = self.metrics.append_many_timer();
        self.metrics.append_many_calls.inc();
        self.append_many_inner(items).await
    }

    async fn append_many_inner(
        self: Box<Self>,
        items: Many<'_, V>,
    ) -> Result<(Box<Self>, u64), Error> {
        let prepared = self.prepare_append::<false>(items)?;
        self.write_encoded(prepared).await
    }

    /// Encode a batch, optionally compacting unused capacity for a deferred append according to
    /// [PREPARED_SPARE_LIMIT].
    pub(crate) fn prepare_append<const COMPACT: bool>(
        &self,
        items: Many<'_, V>,
    ) -> Result<PreparedAppend<V>, Error> {
        let mut encoded = Vec::new();
        let mut item_starts = Vec::with_capacity(items.len());
        let mut encode = |item: &V| {
            item_starts.push(encoded.len());
            encode_frame_into(self.compression, item, &mut encoded)
        };
        match items {
            Many::Flat(items) => {
                for item in items {
                    encode(item)?;
                }
            }
            Many::Nested(nested_items) => {
                for items in nested_items {
                    for item in *items {
                        encode(item)?;
                    }
                }
            }
        }

        // Deferred batches (COMPACT) may be held across unrelated work, so shrink a buffer
        // that compression left mostly unused (see PREPARED_SPARE_LIMIT). Do it here, while
        // the buffer is still a local. Doing it on the returned PreparedAppend in
        // Journal::prepare_append adds a struct copy to every call, including uncompressed ones.
        if COMPACT && self.compression.is_some() {
            let (len, capacity) = (encoded.len(), encoded.capacity());
            if capacity - len > PREPARED_SPARE_LIMIT && len <= capacity / 4 {
                encoded.shrink_to_fit();
            }
        }

        Ok(PreparedAppend {
            encoded,
            item_starts,
            compressed: self.compression.is_some(),
            _marker: PhantomData,
        })
    }

    /// See [Journal::append_prepared].
    pub(crate) async fn append_prepared(
        self: Box<Self>,
        prepared: PreparedAppend<V>,
    ) -> Result<(Box<Self>, u64), Error> {
        let _timer = self.metrics.append_prepared_timer();
        self.metrics.append_prepared_calls.inc();
        self.write_encoded(prepared).await
    }

    // Write pre-encoded items; shared by all append paths. Records no call metrics.
    async fn write_encoded(
        mut self: Box<Self>,
        prepared: PreparedAppend<V>,
    ) -> Result<(Box<Self>, u64), Error> {
        let PreparedAppend {
            encoded,
            item_starts,
            compressed,
            ..
        } = prepared;
        let items_count = item_starts.len();
        if items_count == 0 {
            return Err(Error::EmptyAppend);
        }
        if compressed != self.compression.is_some() {
            return Err(Error::InvalidConfiguration(
                "prepared append compression setting does not match journal".into(),
            ));
        }
        let encoded = IoBuf::from(encoded);

        // Reject the append before writing anything (to either the data blobs or offsets
        // journal) if it would push the size past `u64::MAX`.
        self.bounds
            .end
            .checked_add(items_count as u64)
            .ok_or(Error::SizeOverflow)?;

        // Split the batch at blob boundaries so data and its offsets rotate together.
        let items_per_blob = self.items_per_blob.get();
        let mut written = 0;
        while written < items_count {
            let batch_count = super::batch_count_to_blob_boundary(
                self.bounds.end,
                items_count - written,
                items_per_blob,
            );
            let batch_start = item_starts[written];
            let batch_end = item_starts
                .get(written + batch_count)
                .copied()
                .unwrap_or(encoded.len());

            // Buffer fitting batches in place and write large batches directly as whole pages.
            // The returned offset locates this batch's first byte in the tail blob.
            let base_offset = match self
                .blobs
                .try_append(&encoded.as_ref()[batch_start..batch_end])
            {
                Some(offset) => offset,
                None => {
                    let (blobs, offset) = self
                        .blobs
                        .append_owned(encoded.slice(batch_start..batch_end))
                        .await?;
                    self.blobs = blobs;
                    offset
                }
            };

            // Convert batch-relative starts into absolute offsets within the data blob.
            let mut absolute_offsets = Vec::with_capacity(batch_count);
            for &start in &item_starts[written..written + batch_count] {
                let offset = base_offset
                    .checked_add((start - batch_start) as u64)
                    .ok_or(Error::OffsetOverflow)?;
                absolute_offsets.push(offset);
            }

            // Append the offsets for this blob batch to the offsets journal.
            let (offsets, last_offsets_pos) = self
                .offsets
                .append_many(Many::Flat(&absolute_offsets))
                .await?;
            self.offsets = offsets;
            assert_eq!(last_offsets_pos, self.bounds.end + batch_count as u64 - 1);

            self.bounds.end += batch_count as u64;
            written += batch_count;

            // Seal the just-filled tail, start syncing it, and open the next blob as the new tail.
            if self.bounds.end.is_multiple_of(items_per_blob) {
                self.blobs = self.blobs.seal_tail().await?;
            }
        }

        self.metrics.update(
            self.bounds.end,
            self.bounds.start,
            self.offsets.retained_start(),
            self.items_per_blob.get(),
        );
        let position = self.bounds.end - 1;
        Ok((self, position))
    }

    /// See [Journal::snapshot].
    pub(crate) async fn snapshot(
        mut self: Box<Self>,
    ) -> Result<(Box<Self>, Reader<'static, E, V>), Error> {
        let ((blobs, data), (offsets, offsets_reader)) =
            futures::try_join!(self.blobs.snapshot(), self.offsets.snapshot())?;
        self.blobs = blobs;
        self.offsets = offsets;
        let reader = Reader {
            data,
            bounds: self.bounds.clone(),
            offsets: offsets_reader,
            items_per_blob: self.items_per_blob,
            codec_config: self.codec_config.clone(),
            compressed: self.compression.is_some(),
            metrics: self.metrics.clone(),
        };
        Ok((self, reader))
    }

    /// A reader borrowing the journal's live state.
    fn reader(&self) -> Reader<'_, E, V> {
        Reader {
            data: self.blobs.reader(),
            bounds: self.bounds.clone(),
            offsets: self.offsets.reader(),
            items_per_blob: self.items_per_blob,
            codec_config: self.codec_config.clone(),
            compressed: self.compression.is_some(),
            metrics: self.metrics.clone(),
        }
    }

    /// Return the total number of items in the journal, irrespective of pruning. The next value
    /// appended to the journal will be at this position.
    pub const fn size(&self) -> u64 {
        self.bounds.end
    }

    /// See [Journal::prune].
    pub(crate) async fn prune(
        mut self: Box<Self>,
        min_position: u64,
    ) -> Result<(Box<Self>, bool), Error> {
        // The boundary is in the oldest blob. An unchanged boundary cannot release a blob.
        let start = min_position.clamp(self.bounds.start, self.bounds.end);
        if start == self.bounds.start {
            return Ok((self, false));
        }

        // Only a whole-blob removal needs a durability barrier.
        let target = self.blobs.prune_target(start, self.items_per_blob.get());
        if let Some((min_blob, _)) = target {
            // Make all data durable before removing any. The prune target may be justified by an
            // appended-but-unflushed item (e.g. a consumer's commit record), and removals are
            // durable, so pruning without this sync could leave a recovered journal whose
            // surviving items no longer justify its boundary. The sync also covers unsynced
            // survivors above the boundary. Removal may be interrupted, and recovery truncates at
            // the first torn item, so an unsynced survivor could discard every synced blob behind
            // it.
            //
            // Offsets entries for retained items must survive the same crash. Recovery rebuilds
            // offsets that end behind the surviving data's end by replaying data, but offsets that
            // end behind its start are unrecoverable because the data needed to rebuild the
            // missing entries is about to be removed. Data is flushed first, matching the ordering
            // every other durability path maintains.
            let (blobs, data_sync) = self.blobs.start_sync().await?;
            self.blobs = blobs;
            data_sync.await?;
            self.offsets = self.offsets.commit().await?;
            self.barrier.mark_durable(self.bounds.end);

            self.blobs = self.blobs.prune(min_blob).await?;

            #[cfg(test)]
            if let Some(halted) = &self.halt_before_offsets_prune {
                halted.store(true, Ordering::Release);
                std::future::pending::<()>().await;
            }
        }

        // Items below the prune position read as pruned, even those blob alignment retains, so
        // the offsets journal and the oldest retained data blob are pruned to the boundary as
        // well. Data is pruned before offsets so a crash leaves offsets behind, and init repairs
        // that by pruning offsets to match.
        self.bounds.start = start;
        let (offsets, _) = self.offsets.prune(self.bounds.start).await?;
        self.offsets = offsets;
        self.prune_below_boundary().await?;
        self.metrics.update(
            self.bounds.end,
            self.bounds.start,
            self.offsets.retained_start(),
            self.items_per_blob.get(),
        );

        Ok((self, target.is_some()))
    }

    /// Prune the oldest retained data blob below the first readable position. Finding that
    /// position's offset reads storage when the offset is not cached. An empty readable range
    /// prunes the whole blob. Snapshots taken earlier still read the pruned items.
    async fn prune_below_boundary(&self) -> Result<(), Error> {
        let offset = if self.bounds.start == self.bounds.end {
            u64::MAX
        } else if self.bounds.start == self.offsets.retained_start() {
            // The data and offsets journals share their oldest retained blob, and every data blob
            // stores its first item at byte 0, so nothing lies below the first readable item.
            return Ok(());
        } else {
            self.offsets.reader().read(self.bounds.start).await?
        };
        self.blobs.prune_below(offset);
        Ok(())
    }

    /// See [Journal::start_sync].
    pub(crate) async fn start_sync(mut self: Box<Self>) -> Result<(Box<Self>, Handle<()>), Error> {
        self.metrics.start_sync_calls.inc();

        // Start independent durability barriers for the data and its offsets.
        let ((blobs, data), (offsets_journal, offsets)) =
            try_join(self.blobs.start_syncs(), self.offsets.start_data_sync()).await?;
        self.blobs = blobs;

        // Publish only the watermark already proved by a completed combined barrier.
        let size = self.barrier.boundary();
        let (offsets_journal, watermark_handle) =
            offsets_journal.start_watermark_sync(size).await?;
        self.offsets = offsets_journal;

        // Data and offsets prove the prefix. Only the caller also waits for the watermark.
        let [sealed, tail] = data;
        let [sealed_offsets, tail_offsets] = offsets;
        self.barrier.record_writes(
            self.bounds.end,
            [sealed, tail, sealed_offsets, tail_offsets],
        );
        let handle = sync_handle(self.barrier.writes().chain([watermark_handle.share_sync()]));
        Ok((self, handle))
    }

    /// See [Journal::commit].
    pub(crate) async fn commit(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        let _timer = self.metrics.commit_timer();
        self.metrics.commit_calls.inc();
        let (blobs, handle) = self.blobs.start_sync().await?;
        self.blobs = blobs;
        handle.await?;
        Ok(self)
    }

    /// See [Journal::sync].
    pub(crate) async fn sync(mut self: Box<Self>) -> Result<Box<Self>, Error> {
        let _timer = self.metrics.sync_timer();
        self.metrics.sync_calls.inc();

        // Make data durable before the offsets journal can acknowledge its prefix.
        let size = self.bounds.end;
        let (blobs, handle) = self.blobs.start_sync().await?;
        self.blobs = blobs;
        handle.await?;
        self.offsets = self.offsets.sync().await?;
        self.barrier.mark_durable(size);
        Ok(self)
    }

    /// See [Journal::destroy].
    pub(crate) async fn destroy(self) -> Result<(), Error> {
        // Surface a failed data sync before the offsets journal stages its clear.
        let blobs = self.blobs.wait_for_sync().await?;

        // Record the pending clear in the offsets journal before deleting the data blobs. If
        // deletion is interrupted, reopening finishes clearing both data and offsets.
        self.offsets.destroy_cleared(|| blobs.destroy()).await
    }

    /// Clear all data and advance the journal to a new starting position.
    ///
    /// Unlike `destroy`, this keeps the journal alive so it can be reused.
    /// After clearing, the journal will behave as if initialized with `init_at_size(new_size)`.
    /// The offsets reset intent is staged before the data blobs are cleared so recovery can
    /// complete the requested reset if a crash interrupts the operation.
    /// Returns [Error::ItemOutOfRange] if `new_size` is below the current end.
    pub(crate) async fn clear_to_size(
        mut self: Box<Self>,
        new_size: u64,
    ) -> Result<Box<Self>, Error> {
        if new_size < self.bounds.end {
            return Err(Error::ItemOutOfRange(new_size));
        }

        // Stage in offsets first so a crash mid-clear leaves an intent that recovery completes.
        // `clear_to_size` re-stages the same target idempotently before completing.
        self.offsets = self.offsets.stage_clear_intent(new_size).await?;
        self.blobs = self
            .blobs
            .clear(position_to_blob(new_size, self.items_per_blob.get()))
            .await?;
        self.offsets = self.offsets.clear_to_size(new_size).await?;

        self.bounds = new_size..new_size;
        self.barrier = Barrier::new(new_size);
        self.metrics.update(
            self.bounds.end,
            self.bounds.start,
            self.offsets.retained_start(),
            self.items_per_blob.get(),
        );
        Ok(self)
    }

    /// Scan every frame in `writer`, returning the writer with the item count and valid prefix.
    async fn scan_blob(
        writer: PagedRecovery<E::Blob>,
        buffer: NonZeroUsize,
        codec_config: &V::Cfg,
        compressed: bool,
    ) -> Result<(PagedRecovery<E::Blob>, BlobScan), Error> {
        let (writer, replay) = writer.replay(buffer, ReadOptions::default()).await?;
        let mut scanner = FrameScanner::<E::Blob, V>::new(replay, codec_config, compressed);
        let mut items = 0u64;
        loop {
            match scanner.next().await? {
                Frame::Item { .. } => items += 1,
                Frame::End { valid_size, torn } => {
                    let scan = BlobScan {
                        items,
                        valid_size,
                        torn,
                    };
                    return Ok((writer, scan));
                }
            }
        }
    }

    /// Align the offsets journal and data blobs to be consistent in case a crash occurred on a
    /// previous run and left them in an inconsistent state.
    ///
    /// Inspection supplies the rebuilt offsets and scan results for the selected data prefix.
    /// Final blob-index contiguity is enforced by [Writable::recover]. Repairs mutate `pending`
    /// in place, and the data must be durable before publishing the offsets watermark.
    ///
    /// Returns the recovered bounds (`pruning_boundary..size`).
    #[allow(clippy::too_many_arguments)]
    async fn align(
        partition: &Partition<E>,
        pending: &mut BTreeMap<u64, PagedRecovery<E::Blob>>,
        mut offsets: Box<fixed::Recovery<E, u64>>,
        items_per_blob: u64,
        buffer: NonZeroUsize,
        codec_config: &V::Cfg,
        compressed: bool,
        scans: &BTreeMap<u64, BlobScan>,
    ) -> Result<(Box<fixed::Recovery<E, u64>>, Range<u64>), Error> {
        // Find the newest item-bearing blob, truncating torn trailing bytes along the way (the
        // first invalid frame is the end of the journal).
        let scanned: Vec<u64> = pending.keys().rev().copied().collect();
        let mut items_in_newest = 0;
        let mut newest_blob = None;
        for &blob in &scanned {
            let writer = pending.remove(&blob).expect("blob came from pending");
            let (mut writer, scan) = match scans.get(&blob) {
                Some(scan) => (writer, *scan),
                None => Self::scan_blob(writer, buffer, codec_config, compressed).await?,
            };
            if scan.items > items_per_blob {
                return Err(Error::Corruption(format!(
                    "blob {blob} has too many items: expected at most {items_per_blob}, got {}",
                    scan.items
                )));
            }
            if scan.torn {
                warn!(
                    blob,
                    new_size = scan.valid_size,
                    "crash repair: truncating trailing bytes"
                );
                writer = writer.truncate(scan.valid_size).await?;
            }
            pending.insert(blob, writer);
            if scan.items > 0 {
                items_in_newest = scan.items;
                newest_blob = Some(blob);
                break;
            }
        }

        // The tail blob (where the next append lands) is one past the newest full blob, the
        // newest partial blob, or the oldest blob when empty (resolved by `align_empty`). Any
        // blob above it is an empty crash artifact; the loop below removes them.
        let tail_blob = match newest_blob {
            Some(blob) if items_in_newest == items_per_blob => blob.saturating_add(1),
            Some(blob) => blob,
            None => pending.keys().next().copied().unwrap_or(0),
        };
        for &blob in &scanned {
            if blob <= tail_blob {
                break;
            }
            warn!(blob, "crash repair: removing empty trailing data blob");
            pending.remove(&blob);
            partition.remove(blob).await?;
        }

        let Some(newest_blob) = newest_blob else {
            return Self::align_empty(partition, pending, offsets, items_per_blob).await;
        };

        // Align pruning state at the blob level. After alignment, the offsets journal starts in
        // the oldest data blob; a mid-blob offsets start (from `init_at_size`) is valid within
        // the same blob.
        let oldest_blob = *pending.keys().next().expect("pending is non-empty");
        let data_oldest_pos = blob_first_position(oldest_blob, items_per_blob)?;
        {
            let offsets_bounds = offsets.pruning_boundary()..offsets.size();

            // The offsets journal ending before the oldest retained data blob represents an
            // impossible state under normal crash/prune sequences, indicating external corruption.
            if offsets_bounds.end < data_oldest_pos {
                return Err(Error::Corruption(format!(
                    "offsets journal size {} is behind data oldest position {data_oldest_pos}",
                    offsets_bounds.end
                )));
            }
            let offsets_start_blob = position_to_blob(offsets_bounds.start, items_per_blob);
            match offsets_start_blob.cmp(&oldest_blob) {
                std::cmp::Ordering::Less => {
                    warn!("crash repair: pruning offsets journal to {data_oldest_pos}");
                    let (pruned, _) = offsets.prune(data_oldest_pos).await?;
                    offsets = pruned;
                }
                std::cmp::Ordering::Equal => {}
                std::cmp::Ordering::Greater => {
                    // Prune always removes data before offsets, so offsets should never be
                    // ahead by a blob.
                    return Err(Error::Corruption(format!(
                        "offsets start blob {offsets_start_blob} ahead of \
                         oldest data blob {oldest_blob}"
                    )));
                }
            }
        }

        // Re-fetch bounds since prune may have been called above.
        let offsets_bounds = offsets.pruning_boundary()..offsets.size();

        // The newest item-bearing blob bounds how far recovery can possibly go. If it is also
        // the oldest retained blob, its logical start may be a mid-blob pruning boundary.
        let data_size = blob_first_position(newest_blob, items_per_blob)?
            .max(offsets_bounds.start)
            .checked_add(items_in_newest)
            .ok_or(Error::OffsetOverflow)?;
        let data_sync_start = Self::recovery_anchor(&offsets, &offsets_bounds, data_size)?;

        // Final invariant checks. These hold by construction after alignment, but the inputs are
        // recovered from disk, so a violation means corruption rather than a logic bug.
        let pruning_boundary = {
            let offsets_bounds = offsets.pruning_boundary()..offsets.size();
            if offsets_bounds.end != data_size {
                return Err(Error::Corruption(format!(
                    "recovered offsets end {} does not match data size {data_size}",
                    offsets_bounds.end
                )));
            }

            // Recovery can truncate the data back to empty (e.g. an empty oldest blob preceded
            // the only populated blob, so no contiguous data-backed prefix exists). In that case
            // there is no oldest blob to anchor against; otherwise offsets and data must start in
            // the same blob.
            if !offsets_bounds.is_empty()
                && position_to_blob(offsets_bounds.start, items_per_blob) != oldest_blob
            {
                return Err(Error::Corruption(format!(
                    "recovered offsets and data start in different blobs: {} != {oldest_blob}",
                    position_to_blob(offsets_bounds.start, items_per_blob)
                )));
            }

            // Return bounds.start from offsets as the true boundary.
            offsets_bounds.start
        };

        // Make retained data durable before advancing the rebuilt offsets' watermark.
        Self::sync_data_range(pending, data_sync_start, data_size, items_per_blob).await?;
        let offsets = offsets.sync().await?;
        Ok((offsets, pruning_boundary..data_size))
    }

    /// Reconcile a data partition holding no items against the offsets journal.
    ///
    /// At most one empty blob remains in `pending`. It is the tail of an empty journal after
    /// a clean restart or an interrupted truncation, prune-all, or first append.
    async fn align_empty(
        partition: &Partition<E>,
        pending: &mut BTreeMap<u64, PagedRecovery<E::Blob>>,
        mut offsets: Box<fixed::Recovery<E, u64>>,
        items_per_blob: u64,
    ) -> Result<(Box<fixed::Recovery<E, u64>>, Range<u64>), Error> {
        let offsets_bounds = offsets.pruning_boundary()..offsets.size();

        let Some(&blob) = pending.keys().next() else {
            // No data blobs at all: a fresh partition, or a crash after pruning the data blobs
            // but before pruning the offsets journal. Clear (rather than prune) the offsets so
            // bounds collapse even when the size is mid-blob.
            let size = offsets_bounds.end;
            if !offsets_bounds.is_empty() {
                warn!("crash repair: clearing offsets to {size} (prune-all crash)");
                offsets = offsets.clear_to_size(size).await?;
            }
            return Ok((offsets, size..size));
        };

        // The journal restarts at the empty blob's first position, or at the offsets journal's
        // mid-blob boundary within it.
        let blob_start = blob_first_position(blob, items_per_blob)?;
        let target = blob_start.max(offsets_bounds.start);

        // Nothing to repair when the blob is the tail of an already-aligned empty journal.
        let aligned = position_to_blob(target, items_per_blob) == blob;
        if aligned && offsets_bounds == (target..target) {
            return Ok((offsets, target..target));
        }

        // Otherwise reconcile both sides to `target`: drop the blob unless it is the tail at
        // `target` (recovery reopens the tail), and collapse the offsets bounds.
        if !aligned {
            warn!(blob, "crash repair: removing empty data blob");
            pending.remove(&blob);
            partition.remove(blob).await?;
        }
        warn!("crash repair: clearing offsets to {target} (empty data)");
        let offsets = offsets.clear_to_size(target).await?;
        Ok((offsets, target..target))
    }

    /// Choose the position to rebuild offsets from. A watermark below the pruning boundary is
    /// stale after a prune, while a watermark beyond retained data indicates corruption.
    fn recovery_anchor(
        offsets: &fixed::Recovery<E, u64>,
        offsets_bounds: &Range<u64>,
        retained_data_end_bound: u64,
    ) -> Result<u64, Error> {
        let recovery_watermark = offsets.recovery_watermark();
        if recovery_watermark < offsets_bounds.start {
            warn!(
                recovery_watermark,
                start = offsets_bounds.start,
                end = offsets_bounds.end,
                retained_data_end_bound,
                "crash repair: offsets recovery watermark is unusable, rebuilding from offsets start"
            );
            return Ok(offsets_bounds.start);
        }
        if recovery_watermark > retained_data_end_bound {
            return Err(Error::Corruption(format!(
                "offsets recovery watermark {recovery_watermark} exceeds retained data end \
                 {retained_data_end_bound} (offsets bounds {}..{})",
                offsets_bounds.start, offsets_bounds.end
            )));
        }
        Ok(recovery_watermark)
    }

    /// Sync data blobs backing rebuilt offsets before the offsets are made durable.
    async fn sync_data_range(
        pending: &mut BTreeMap<u64, PagedRecovery<E::Blob>>,
        start_position: u64,
        end_position: u64,
        items_per_blob: u64,
    ) -> Result<(), Error> {
        if start_position >= end_position {
            return Ok(());
        }

        // Own writers with sync work and restore them only after every sync succeeds.
        let start_blob = position_to_blob(start_position, items_per_blob);
        let end_blob = position_to_blob(end_position - 1, items_per_blob);
        let futures: Vec<_> = pending
            .extract_if(start_blob..=end_blob, |_, writer| writer.needs_sync())
            .map(|(blob, writer)| async move { writer.sync().await.map(|writer| (blob, writer)) })
            .collect();
        let synced = try_join_all(futures).await?;
        pending.extend(synced);
        Ok(())
    }

    /// Remove every blob newer than `blob`, newest-first so a crash leaves a contiguous prefix.
    async fn remove_blobs_after(
        partition: &Partition<E>,
        pending: &mut BTreeMap<u64, PagedRecovery<E::Blob>>,
        blob: u64,
    ) -> Result<(), Error> {
        while let Some((&newest, _)) = pending.last_key_value() {
            if newest <= blob {
                break;
            }
            drop(pending.remove(&newest));
            partition.remove(newest).await?;
        }
        Ok(())
    }
}

/// A contiguous journal with variable-size entries.
///
/// This journal manages blob assignment automatically, allowing callers to append items
/// sequentially without manually tracking blob indexes.
///
/// # Repair
///
/// Like
/// [sqlite](https://github.com/sqlite/sqlite/blob/8658a8df59f00ec8fcfea336a2a6a4b5ef79d2ee/src/wal.c#L1504-L1505)
/// and
/// [rocksdb](https://github.com/facebook/rocksdb/blob/0c533e61bc6d89fdf1295e8e0bcee4edb3aef401/include/rocksdb/options.h#L441-L445),
/// the first invalid data read above the recovery watermark's acknowledged prefix is considered
/// the new end of the journal (and the underlying blob is truncated to the last valid item).
/// Data at or below that prefix is never repaired: a blob that no longer backs its acknowledged
/// items fails init, and other damage there surfaces as a read error. Repair is performed during
/// init. Incomplete trailing frames are repaired as torn writes. Complete frames whose payloads
/// fail to decode are treated as corruption.
///
/// # Invariants
///
/// ## 1. Offset Recovery
///
/// The watermark advances only after both data and offsets are durable. Recovery trusts
/// offsets below it. When the watermark falls inside a blob, an unbounded open rechecks
/// the last acknowledged frame and rebuilds later offsets from data. It reads the frame's
/// offset only when it can skip earlier frames.
///
/// A crash can leave the two journals at different lengths. Recovery rebuilds missing
/// offsets and discards offsets past the last complete frame. If pruning removed data
/// blobs before the offsets journal caught up, recovery prunes the corresponding offsets.
///
/// Offsets may start after the data's blob-aligned start when both are in the same blob, as in a
/// mid-blob `init_at_size`. Offsets starting in a later blob imply corruption because we
/// always prune the data blobs before the offsets journal.
///
/// ## 2. Offsets Recovery Watermark
///
/// The offsets journal's recovery watermark records a durable lower bound on the journal size and
/// a preferred point for replaying data to rebuild offset entries after a crash. Fixed-journal
/// recovery rejects watermarks beyond the recovered offsets size as corruption. A watermark below
/// the recovered offsets start is stale after a prune, so init falls back to the offsets start. If
/// retained data exists but ends before the watermark, init returns corruption because acknowledged
/// data is missing. If no retained data exists, init reconciles both sides to an empty journal.
/// Replay after a valid anchor stops at the first short data blob and truncates newer blobs so the
/// recovered journal remains a contiguous prefix.
///
/// Mutating functions consume the journal and return it only on success: an error (or a dropped
/// future) destroys the handle.
pub struct Journal<E: Context, V: Codec>(Box<Inner<E, V>>);

impl<E: Context, V: CodecShared> std::fmt::Debug for Journal<E, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("bounds", &super::Contiguous::bounds(self))
            .finish_non_exhaustive()
    }
}

impl<E: Context, V: CodecShared> Journal<E, V> {
    /// Initialize a contiguous variable journal.
    ///
    /// # Crash Recovery
    ///
    /// Trusts acknowledged offsets and rebuilds the remaining offsets from the data blobs.
    /// If the watermark falls inside a blob, recovery rechecks its last acknowledged frame.
    pub async fn init(context: E, cfg: Config<V::Cfg>) -> Result<Self, Error> {
        Ok(Self(Box::new(Inner::init(context, cfg).await?)))
    }

    /// Open at most `max_size` items, including pruned positions.
    ///
    /// The discarded suffix is durably removed before success. Subsequent appends may exceed
    /// the cap. A cap below the retained start returns [Error::ItemPruned].
    ///
    /// Data and offsets blobs that hold only positions at or above the cap are removed without
    /// being opened. Every blob name in their partitions must still decode as a blob index,
    /// including those above the cap.
    pub async fn init_at_most(
        context: E,
        cfg: Config<V::Cfg>,
        max_size: u64,
    ) -> Result<Self, Error> {
        let recovery = Recovery::<E, V>::open(context, cfg, Some(max_size)).await?;
        Ok(Self(Box::new(recovery.publish(max_size).await?)))
    }

    /// Initialize an empty [Journal] at the given logical `size`.
    ///
    /// This discards any existing data and offsets. The offsets reset intent is staged before the
    /// data partition is cleared so recovery can complete the requested reset if a crash
    /// interrupts the operation.
    ///
    /// Returns a journal with journal.bounds() == Range{start: size, end: size}
    /// and next append at position `size`.
    ///
    /// # Errors
    ///
    /// Returns [Error::SizeOverflow] if `size` is `u64::MAX`.
    pub async fn init_at_size(context: E, cfg: Config<V::Cfg>, size: u64) -> Result<Self, Error> {
        Ok(Self(Box::new(
            Inner::init_at_size(context, cfg, size).await?,
        )))
    }

    /// Discard all items and reposition the journal at or beyond its current end.
    pub(crate) async fn clear_to_size(mut self, new_size: u64) -> Result<Self, Error> {
        self.0 = self.0.clear_to_size(new_size).await?;
        Ok(self)
    }

    /// Decode each frame as `T` using the relevant part of the journal's codec settings.
    pub(crate) async fn read_many_as<T: Read + Send>(
        &self,
        positions: &[impl Borrow<u64> + Sync],
        config: impl FnOnce(&V::Cfg) -> &T::Cfg,
    ) -> Result<Vec<T>, Error> {
        let reader = self.0.reader();
        reader
            .read_many_as(positions, config(&reader.codec_config))
            .await
    }

    /// Append a new item to the journal, returning its position.
    ///
    /// The position returned is a stable, consecutively increasing value starting from 0.
    /// This position remains constant after pruning.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying storage operation fails or if the item cannot
    /// be encoded.
    pub async fn append(mut self, item: &V) -> Result<(Self, u64), Error> {
        let (inner, position) = self.0.append(item).await?;
        self.0 = inner;
        Ok((self, position))
    }

    /// Append items to the journal, returning the position of the last item appended.
    ///
    /// Returns [Error::EmptyAppend] if items is empty.
    pub async fn append_many(mut self, items: Many<'_, V>) -> Result<(Self, u64), Error> {
        let (inner, position) = self.0.append_many(items).await?;
        self.0 = inner;
        Ok((self, position))
    }

    /// Encode `items` into a buffer that can be appended later with [`Self::append_prepared`].
    ///
    /// This lets callers serialize borrowed items synchronously, release those borrows, and
    /// perform the append without holding unrelated locks across journal I/O.
    pub fn prepare_append(&self, items: Many<'_, V>) -> Result<PreparedAppend<V>, Error> {
        self.0.prepare_append::<true>(items)
    }

    /// Append items encoded by [`Self::prepare_append`], returning the position of the last item
    /// appended.
    ///
    /// Returns [Error::EmptyAppend] if `prepared` contains no items.
    /// Returns [Error::InvalidConfiguration] if `prepared` was encoded with different compression
    /// settings than this journal uses.
    pub async fn append_prepared(
        mut self,
        prepared: PreparedAppend<V>,
    ) -> Result<(Self, u64), Error> {
        let (inner, position) = self.0.append_prepared(prepared).await?;
        self.0 = inner;
        Ok((self, position))
    }

    /// Capture an owned snapshot ([`Reader`]) over the current journal. Bounds are frozen at
    /// creation, and the snapshot stays readable across concurrent appends and prunes.
    ///
    /// Capture writes to the journal's blobs and keeps them open, as
    /// [`Snapshottable::snapshot`](super::Snapshottable::snapshot) describes.
    ///
    /// # Errors
    ///
    /// Returns an error if the capture fails, which consumes the journal.
    pub async fn snapshot(mut self) -> Result<(Self, Reader<'static, E, V>), Error> {
        let (inner, reader) = self.0.snapshot().await?;
        self.0 = inner;
        Ok((self, reader))
    }

    /// Return the total number of items in the journal, irrespective of pruning. The next value
    /// appended to the journal will be at this position.
    pub fn size(&self) -> u64 {
        self.0.size()
    }

    /// Prune items at positions strictly less than `min_position`.
    ///
    /// Returns `true` if any blobs were removed, `false` otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying storage operation fails.
    pub async fn prune(mut self, min_position: u64) -> Result<(Self, bool), Error> {
        let (inner, pruned) = self.0.prune(min_position).await?;
        self.0 = inner;
        Ok((self, pruned))
    }

    /// Persist data blobs so committed data survives a crash.
    ///
    /// Does not advance the recovery watermark, so reopen may replay entries above it.
    pub async fn commit(mut self) -> Result<Self, Error> {
        self.0 = self.0.commit().await?;
        Ok(self)
    }

    /// Begin durably persisting the current state of the journal.
    ///
    /// Awaiting the returned [Handle] guarantees state appended before this call survives a
    /// crash. Also tries to advance the recovery watermark to the previous proven durable
    /// size, bounding startup recovery. Only `sync()` guarantees a current watermark.
    ///
    /// At most one data sync, one offsets sync, and one watermark sync are in flight at a time.
    /// This call waits for the prior data and offsets syncs before starting its own, and for the
    /// prior watermark sync only if it starts a new one, so it can start and complete its data
    /// and offsets syncs while an earlier call's watermark sync is pending. It does not wait for
    /// a pending rollover fsync: the returned
    /// handle joins it, so an earlier call's handle may still be pending when this call returns.
    /// Reads proceed while the returned handle is pending, and appends proceed while they fit in
    /// the write buffer.
    ///
    /// The handle covers this call's data sync and only a watermark sync this call starts. If an
    /// earlier call already staged the watermark this call selects, this call starts no watermark
    /// sync, and its handle can resolve before that watermark is durable. The data it covers is
    /// still durable. Only the bound on startup recovery lags.
    ///
    /// Flush errors are returned directly. Dropping the handle does not cancel the sync or lose its
    /// failure: a later operation reports it, no later than the next [Self::sync].
    pub async fn start_sync(mut self) -> Result<(Self, Handle<()>), Error> {
        let (inner, handle) = self.0.start_sync().await?;
        self.0 = inner;
        Ok((self, handle))
    }

    /// Persist data blobs and all metadata for both the data and offsets journals.
    pub async fn sync(mut self) -> Result<Self, Error> {
        self.0 = self.0.sync().await?;
        Ok(self)
    }

    /// Remove any underlying blobs created by the journal.
    ///
    /// This destroys both the data blobs and the offsets journal. A started sync that failed is
    /// reported before anything is removed.
    ///
    /// # Crash Safety
    ///
    /// If destruction is interrupted, reopening either recovers the journal normally or creates an
    /// empty journal at position zero.
    pub async fn destroy(self) -> Result<(), Error> {
        self.0.destroy().await
    }
}

impl<E: Context, V: CodecShared> Contiguous for Journal<E, V> {
    type Item = V;

    fn bounds(&self) -> Range<u64> {
        self.0.bounds.clone()
    }

    async fn read(&self, position: u64) -> Result<V, Error> {
        self.0.reader().read(position).await
    }

    async fn read_many(&self, positions: &[impl Borrow<u64> + Sync]) -> Result<Vec<V>, Error> {
        self.0.reader().read_many(positions).await
    }

    async fn read_many_encoded(
        &self,
        positions: &[impl Borrow<u64> + Sync],
    ) -> Result<Vec<Bytes>, Error> {
        self.0.reader().read_many_encoded(positions).await
    }

    fn try_read_sync(&self, position: u64) -> Option<V> {
        self.0.reader().try_read_sync(position)
    }

    fn try_read_many_sync(&self, positions: &[impl Borrow<u64> + Sync]) -> Vec<Option<V>> {
        self.0.reader().try_read_many_sync(positions)
    }

    fn prefetch(
        &self,
        positions: &[u64],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<E, V> {
        self.0.reader().prefetch_as(positions, Expectation::Soon)
    }

    fn prefetch_dense(
        &self,
        positions: &[u64],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send + 'static + use<E, V> {
        self.0.reader().prefetch_dense(positions)
    }

    async fn replay(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<impl Stream<Item = Result<Batch<V>, Error>> + Send, Error> {
        let reader = self.0.reader();
        let states = reader.replay_states(range, buffer, read_options).await?;

        Ok(super::replay_stream_from_states(states))
    }

    async fn replay_encoded(
        &self,
        range: Range<u64>,
        buffer: NonZeroUsize,
        read_options: ReadOptions,
        visit: impl FnMut(u64, &[u8], &V::Cfg) -> Result<(), Error> + Send,
    ) -> Result<(), Error> {
        self.0
            .reader()
            .replay_encoded(range, buffer, read_options, visit)
            .await
    }
}

impl<E: Context, V: CodecShared> Mutable for Journal<E, V> {
    async fn append(self, item: &Self::Item) -> Result<(Self, u64), Error> {
        Self::append(self, item).await
    }

    async fn append_many(self, items: Many<'_, Self::Item>) -> Result<(Self, u64), Error> {
        Self::append_many(self, items).await
    }

    async fn prune(self, min_position: u64) -> Result<(Self, bool), Error> {
        Self::prune(self, min_position).await
    }

    fn prune_target(&self, min_position: u64) -> u64 {
        self.0
            .blobs
            .prune_target(min_position, self.0.items_per_blob.get())
            .map_or(self.0.offsets.retained_start(), |(_, start)| start)
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Error> {
        Self::start_sync(self).await
    }

    async fn commit(self) -> Result<Self, Error> {
        Self::commit(self).await
    }

    async fn sync(self) -> Result<Self, Error> {
        Self::sync(self).await
    }

    async fn destroy(self) -> Result<(), Error> {
        Self::destroy(self).await
    }
}

impl<E: Context, V: CodecShared + 'static> super::Snapshottable for Journal<E, V> {
    type Reader = Reader<'static, E, V>;

    async fn snapshot(self) -> Result<(Self, Self::Reader), Error> {
        Self::snapshot(self).await
    }
}

impl<E: Context, V: CodecShared> authenticated::BackingRecovery for Recovery<E, V> {
    type Journal = Journal<E, V>;

    fn bounds(&self) -> Range<u64> {
        self.bounds.clone()
    }

    /// Read recovery data through the acknowledged and rebuilt offsets.
    async fn read(&self, pos: u64) -> Result<V, Error> {
        if pos < self.bounds.start {
            return Err(Error::ItemPruned(pos));
        }
        if pos >= self.bounds.end {
            return Err(Error::ItemOutOfRange(pos));
        }
        let per_blob = self.cfg.items_per_section.get();
        let blob = position_to_blob(pos, per_blob);
        let writer = self
            .pending
            .get(&blob)
            .ok_or_else(|| Error::Corruption(format!("missing recovery data blob {blob}")))?;
        let offset = self.offsets.item(pos).await?;
        read_frame_at::<V>(
            writer,
            offset,
            &self.cfg.codec_config,
            self.cfg.compression.is_some(),
        )
        .await
        .map(|(_, _, item)| item)
    }

    async fn reset(mut self, size: u64) -> Result<Self, Error> {
        self.pending.clear();
        let partition = self.cfg.data_partition();
        self.offsets = self
            .offsets
            .clear_to_size_cleared(size, || {
                Partition::<E>::remove_all(&self.context, &partition)
            })
            .await?;
        self.discarded.clear();
        self.recovered_scans.clear();
        self.bounds = size..size;
        Ok(self)
    }

    async fn finish(self, size: u64) -> Result<Self::Journal, Error> {
        Ok(Journal(Box::new(Self::publish(self, size).await?)))
    }
}

impl<E: Context, V: CodecShared> authenticated::Backing<E> for Journal<E, V> {
    type Recovery = Recovery<E, V>;

    async fn recover(
        context: E,
        cfg: Self::Config,
        max_size: Option<u64>,
    ) -> Result<Self::Recovery, Error> {
        Recovery::open(context, cfg, max_size).await
    }

    async fn span(context: E, cfg: &Self::Config) -> Result<Range<u64>, Error> {
        Recovery::<E, V>::span(context, cfg).await
    }

    async fn clear(context: E, cfg: Self::Config, size: u64) -> Result<Self::Recovery, Error> {
        let offsets_partition = cfg.offsets_partition();
        let offsets_context = context.child("offsets");
        let checkpoint =
            Checkpoint::open(offsets_context.child("meta"), &offsets_partition).await?;

        // A staged clear already owns the offsets blob partitions. Otherwise fail before writing
        // intent if they are inconsistent.
        if checkpoint.clear_target().is_none() {
            Partition::select(&offsets_context, &offsets_partition).await?;
        }

        // Remove the data partition under the staged offsets reset, before it completes. A crash
        // after staging leaves an intent that the next open completes.
        let data_partition = cfg.data_partition();
        let offsets = fixed::Recovery::<E, u64>::open_cleared(
            offsets_context,
            cfg.offsets_config(),
            checkpoint,
            size,
            || Partition::<E>::remove_all(&context, &data_partition),
        )
        .await?;
        Ok(Recovery::cleared(context, cfg, offsets, size))
    }

    type Config = Config<V::Cfg>;
}

#[cfg(test)]
impl<E: Context, V: CodecShared> Journal<E, V> {
    /// Test helper: Prune the data blobs directly (simulates crash scenario).
    pub(crate) async fn test_prune_data(mut self, min_blob: u64) -> Result<(Self, bool), Error> {
        let min_blob = min_blob.min(self.0.blobs.tail_blob_index());
        if min_blob <= self.0.blobs.oldest_blob_index() {
            return Ok((self, false));
        }
        self.0.blobs = self.0.blobs.prune(min_blob).await?;
        Ok((self, true))
    }

    /// Test helper: Prune the internal offsets journal directly (simulates crash scenario).
    pub(crate) async fn test_prune_offsets(mut self, position: u64) -> Result<(Self, bool), Error> {
        let (offsets, pruned) = self.0.offsets.prune(position).await?;
        self.0.offsets = offsets;
        Ok((self, pruned))
    }

    /// Test helper: Set and persist the offsets recovery watermark directly.
    pub(crate) async fn test_set_offsets_recovery_watermark(
        mut self,
        watermark: u64,
    ) -> Result<Self, Error> {
        self.0.offsets = self
            .0
            .offsets
            .test_set_recovery_watermark(watermark)
            .await?;
        Ok(self)
    }

    /// Test helper: Get the size of the internal offsets journal.
    pub(crate) fn test_offsets_size(&self) -> u64 {
        self.0.offsets.size()
    }

    /// Test helper: Append directly to the data blobs without indexing (simulates crash
    /// scenario). The target must be the tail blob or a newer one (created as an orphan).
    pub(crate) async fn test_append_data(
        mut self,
        blob: u64,
        item: V,
    ) -> Result<(Self, u64, u32), Error> {
        let mut encoded = Vec::new();
        encode_frame_into(self.0.compression, &item, &mut encoded)?;
        let item_len = encoded.len() as u32;

        let tail_blob = self.0.blobs.tail_blob_index();
        if blob == tail_blob {
            let (blobs, offset) = self.0.blobs.append_owned(encoded.into()).await?;
            self.0.blobs = blobs;
            return Ok((self, offset, item_len));
        }
        assert!(blob > tail_blob, "cannot append to a sealed blob");
        let writer = self.0.blobs.open_blob(blob).await?;
        let (writer, offset) = writer.append(&encoded).await?;
        writer.sync().await?;
        Ok((self, offset, item_len))
    }

    /// Test helper: Sync one data blob.
    pub(crate) async fn test_sync_data_blob(mut self, blob: u64) -> Result<Self, Error> {
        self.0.blobs = self.0.blobs.sync_blob(blob).await?;
        Ok(self)
    }

    /// Test helper: Reopen a shorter prefix through recovery, releasing the previous owner.
    pub(crate) async fn test_truncate(mut self, cap: u64) -> Result<Self, Error> {
        self.0 = self.0.test_truncate(cap).await?;
        Ok(self)
    }

    /// Test helper. Truncate the internal offsets journal directly (simulates crash scenario).
    pub(crate) async fn test_truncate_offsets(mut self, position: u64) -> Result<Self, Error> {
        self.0.offsets = self.0.offsets.test_truncate(position).await?;
        Ok(self)
    }

    /// Drop the journal and truncate only its data, leaving stale offsets for recovery tests.
    async fn test_truncate_data(mut self, position: u64) -> Result<Partition<E>, Error> {
        let offset = self.0.offsets.reader().read(position).await?;
        let blob = position_to_blob(position, self.0.items_per_blob.get());
        let (context, name, cache, buffer) = self.0.blobs.test_configuration();
        let (blobs, sync) = self.0.blobs.start_sync().await?;
        self.0.blobs = blobs;
        sync.await?;
        drop(self);
        let partition = Partition::new(context, name, cache, buffer);
        let mut pending = partition.open_all().await?;
        Inner::<E, V>::remove_blobs_after(&partition, &mut pending, blob).await?;
        pending
            .remove(&blob)
            .expect("retained data blob")
            .truncate(offset)
            .await?;
        Ok(partition)
    }
}

#[cfg(test)]
impl<E: crate::Context, V: CodecShared> Inner<E, V> {
    /// Reopen a shorter prefix for recovery/fault fixtures, releasing the previous owner.
    async fn test_truncate(self: Box<Self>, cap: u64) -> Result<Box<Self>, Error> {
        let (context, name, page_cache, write_buffer) = self.blobs.test_configuration();
        let cfg = Config {
            partition: name.strip_suffix(DATA_SUFFIX).unwrap().to_owned(),
            items_per_section: self.items_per_blob,
            page_cache,
            write_buffer,
            replay_buffer: write_buffer,
            compression: self.compression,
            codec_config: self.codec_config.clone(),
        };
        _ = self.sync().await?;
        Ok(Box::new(
            Recovery::<E, V>::open(context, cfg, Some(cap))
                .await?
                .publish(cap)
                .await?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::{
            authenticated::{self, BackingRecovery as _},
            contiguous::{
                checkpoint::Checkpoint,
                tests::{
                    check_encoded_replay, replay_items, run_contiguous_tests, tear_page_rewrite,
                },
            },
        },
        utils::codec::View,
    };
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Metrics as _, ReadOptions, Runner, Spawner as _, Storage, Supervisor as _, WriteOptions,
        buffer::paged::{CacheRef, Writer, corrupt_page},
        deterministic,
        mocks::{
            DelayedReadContext, DelayedSyncContext, Gates, MutationFaultContext, MutationFaults,
            PendingSyncs, RecordingContext, drive_pending_syncs, fail_pending_syncs,
            next_pending_sync, release_pending_syncs,
        },
        reschedule,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, Widen, probability, sequence::FixedBytes};
    use futures::{FutureExt as _, StreamExt as _};
    use rand::Rng as _;
    use std::{num::NonZeroU16, time::Duration};

    // Use some jank sizes to exercise boundary conditions.
    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: usize = 2;
    // Larger page sizes for tests that need more buffer space.
    const LARGE_PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const SMALL_PAGE_SIZE: NonZeroU16 = NZU16!(512);

    fn initialization_cfg(partition: &str, items_per_section: u64) -> Config<()> {
        Config {
            partition: partition.into(),
            items_per_section: NonZeroU64::new(items_per_section).unwrap(),
            compression: None,
            codec_config: (),
            page_cache: CacheRef::new(NZU16!(16), NZUsize!(4)),
            write_buffer: NZUsize!(1),
            replay_buffer: NZUsize!(256),
        }
    }

    #[rstest::rstest]
    #[case::offset_blobs(false, [1, 150], &[])]
    #[case::dense_fallback(true, [1, 150], &[])]
    #[case::sparse_frames(false, [1, 80], &[1])]
    #[case::dense_span(true, [1, 80], &[1, 81])]
    fn test_variable_prefetch_reports_failure_while_another_read_is_pending(
        #[case] dense: bool,
        #[case] positions: [u64; 2],
        #[case] cached_offsets: &[u64],
    ) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Seal two blobs so both the data and their offsets can be prefetched. The cache is
            // large enough for the dense span to fit a single-use warm's budget.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(1024));
            let cfg = Config {
                partition: "prefetch-failures".into(),
                items_per_section: NZU64!(100),
                compression: None,
                codec_config: ((..=4096).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let gates = Gates::default();
            let storage = DelayedReadContext {
                inner: context.child("journal"),
                pending: gates.clone(),
            };
            let mut journal = Journal::<_, Vec<u8>>::init(storage, cfg).await.unwrap();
            for i in 0..250u32 {
                (journal, _) = journal.append(&vec![i as u8; 20]).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            let (journal, snapshot) = journal.snapshot().await.unwrap();

            // Hold the first offsets blob, a frame with known offsets, or a dense span.
            // In each case an independent offset read can still fail.
            cache.clear();
            for &position in cached_offsets {
                snapshot.offsets.read(position).await.unwrap();
            }
            let gate = gates.arm();
            context.storage().set_read_rate(Some(probability!(1.0)));
            let result = if dense {
                Contiguous::prefetch_dense(&snapshot, &positions).await
            } else {
                Contiguous::prefetch(&snapshot, &positions).await
            };
            context.storage().set_read_rate(None);
            gate.blocked.await.unwrap();
            assert!(gate.release.send(()).is_err());
            assert!(matches!(result, Err(RuntimeError::Io(_))), "{result:?}");

            // Only the failed read completed.
            let failures: u64 = context
                .encode()
                .lines()
                .filter(|l| l.contains("prefetch_failures") && !l.starts_with('#'))
                .map(|l| l.split_whitespace().last().unwrap().parse::<u64>().unwrap())
                .sum();
            assert_eq!(failures, 1);

            drop(snapshot);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prefetch_warms_sealed_frames() {
        deterministic::Runner::default().start(|context| async move {
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(256));
            let cfg = Config {
                partition: "prefetch".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: ((..=4096).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Frames of varying length span page boundaries in two sealed blobs and the tail.
            let items: Vec<Vec<u8>> = (0..25u8).map(|i| vec![i; 40 + 37 * i as usize]).collect();
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for item in &items {
                (journal, _) = journal.append(item).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // Prefetching serves later reads from the cache, in sealed blobs (including each
            // blob's last frame) and in the tail's written pages. Bytes still buffered are served
            // from memory.
            let positions = [0, 3, 9, 10, 19, 21, 24];
            cache.clear();
            let cold = journal.try_read_many_sync(&positions);
            assert!(cold[..6].iter().all(Option::is_none));
            journal.prefetch(&positions).await.unwrap();
            let served = journal.try_read_many_sync(&positions);
            for (&pos, item) in positions.iter().zip(&served) {
                assert_eq!(item.as_ref(), Some(&items[pos as usize]), "pos={pos}");
            }

            // Prefetch reads are counted, by the data journal and its offsets journal, and a
            // prefetch of cached frames reads nothing.
            let prefetched = || {
                context
                    .encode()
                    .lines()
                    .filter(|l| l.contains("prefetched_pages") && !l.starts_with('#'))
                    .map(|l| l.split_whitespace().last().unwrap().parse::<u64>().unwrap())
                    .sum::<u64>()
            };
            let read = prefetched();
            assert!(read > 0);
            let (journal, snapshot) = journal.snapshot().await.unwrap();
            snapshot.prefetch(&positions).await.unwrap();
            assert_eq!(prefetched(), read);
            drop(snapshot);

            // A prefetch outlives a prune that removes the blob it reads.
            cache.clear();
            let pending = journal.prefetch(&[1, 2]);
            let (journal, pruned) = journal.prune(10).await.unwrap();
            assert!(pruned);
            pending.await.unwrap();
            assert_eq!(journal.read(12).await.unwrap(), items[12]);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prefetch_dense_warms_spans() {
        deterministic::Runner::default().start(|context| async move {
            // A 10240-page cache gives a dense prefetch a budget of half of Small's 1024 pages,
            // enough for every span.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(10240));
            let cfg = Config {
                partition: "prefetch-dense".into(),
                items_per_section: NZU64!(40),
                compression: None,
                codec_config: ((..=4096).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items: Vec<Vec<u8>> = (0..90u8)
                .map(|i| vec![i; 40 + 37 * (i % 13) as usize])
                .collect();
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for item in &items {
                (journal, _) = journal.append(item).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // A dense prefetch serves its positions in sealed blobs from the cache. With the
            // offsets bounding each blob's span cached, it also warms the offsets between them
            // and serves every item from each blob's first position through its last.
            let prefetched = || {
                context
                    .encode()
                    .lines()
                    .filter(|l| l.contains("prefetched_pages") && !l.starts_with('#'))
                    .map(|l| l.split_whitespace().last().unwrap().parse::<u64>().unwrap())
                    .sum::<u64>()
            };
            let positions = [3, 9, 20, 33, 39, 40, 50, 66, 73];
            for bounds_cached in [true, false] {
                cache.clear();
                if bounds_cached {
                    for position in [3, 40, 74] {
                        journal.read(position).await.unwrap();
                    }
                }
                let expected: Vec<u64> = if bounds_cached {
                    (3..74).collect()
                } else {
                    positions.to_vec()
                };
                let cold = journal.try_read_many_sync(&expected);
                assert!(cold.iter().any(Option::is_none));
                let read = prefetched();
                journal.prefetch_dense(&positions).await.unwrap();
                assert!(prefetched() > read);
                let served = journal.try_read_many_sync(&expected);
                for (&pos, item) in expected.iter().zip(&served) {
                    assert_eq!(item.as_ref(), Some(&items[pos as usize]), "pos={pos}");
                }

                // Repeating the prefetch over its cached spans reads nothing. Without the bounding
                // offsets, the first prefetch read the positions' own offsets, so a repeat could
                // warm a span the first did not.
                if bounds_cached {
                    let read = prefetched();
                    journal.prefetch_dense(&positions).await.unwrap();
                    assert_eq!(prefetched(), read);
                }
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prefetch_dense_batches_frames_with_partly_cached_offsets() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(2048));
            let cfg = Config {
                partition: "cold-span".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: ((..=4096).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items: Vec<_> = (0..128u8)
                .map(|i| vec![i; if i == 84 { 2048 } else { 37 }])
                .collect();
            let journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            let (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            let (journal, snapshot) = journal.snapshot().await.unwrap();

            // Each batch records one read per range. Count a batch as one storage call.
            let calls = || {
                let snapshot = recordings.snapshot();
                snapshot.reads.len() - snapshot.batches.iter().sum::<usize>()
                    + snapshot.batches.len()
            };

            // Leave the end offset cold, or the start offset when the blob itself gives
            // the end. Position 84 spans whole pages that no requested frame needs.
            for (last, cached) in [(111, 65), (127, 100)] {
                cache.clear();
                snapshot.offsets.read(cached).await.unwrap();
                let positions: Vec<_> = (65..=last).filter(|&pos| pos != 84).collect();
                recordings.clear();
                snapshot.prefetch_dense(&positions).await.unwrap();
                assert_eq!(calls(), 2, "offsets and data");
                assert!(snapshot.try_read_sync(84).is_none());
                for (&pos, value) in positions
                    .iter()
                    .zip(snapshot.try_read_many_sync(&positions))
                {
                    assert_eq!(value.as_ref(), Some(&items[pos as usize]), "position {pos}");
                }
            }

            // Eight frames allow sixteen offsets of scratch, including the
            // successor. One more offset splits the data reads into frames
            // located immediately and frames that must wait for a cold offset.
            for (last, expected_calls) in [(79, 2), (80, 3)] {
                cache.clear();
                let positions = [65, 66, 67, 68, 69, 70, 71, last];
                snapshot.offsets.read(65).await.unwrap();
                assert!(snapshot.offsets.try_read_sync(72).is_some());
                assert!(snapshot.offsets.try_read_sync(last + 1).is_none());
                recordings.clear();
                snapshot.prefetch_dense(&positions).await.unwrap();
                assert_eq!(calls(), expected_calls, "last={last}");
                assert_eq!(
                    snapshot.try_read_many_sync(&positions),
                    positions.map(|pos| Some(items[pos as usize].clone()))
                );
            }

            // With the bounds cached, the span includes the pages of the large
            // intervening frame even when both requested frames can be located.
            cache.clear();
            snapshot.offsets.read_many(&[81, 82, 86, 87]).await.unwrap();
            assert!(snapshot.try_read_sync(84).is_none());
            snapshot.prefetch_dense(&[81, 86]).await.unwrap();
            for pos in 81..=86 {
                assert_eq!(
                    snapshot.try_read_sync(pos).as_ref(),
                    Some(&items[pos as usize])
                );
            }

            // Two dense clusters with an unused offset page between them. Warm neither
            // that page nor the corresponding frames.
            cache.clear();
            let clusters: Vec<_> = (1..20).chain(45..63).collect();
            snapshot.prefetch_dense(&clusters).await.unwrap();
            assert!(snapshot.offsets.try_read_sync(30).is_none());
            assert!(
                snapshot
                    .try_read_many_sync(&clusters)
                    .iter()
                    .all(Option::is_some)
            );

            // Pruning the first offset page while the warm is pending prevents a single
            // cache read of all offsets. Frames with later offsets can still be warmed.
            cache.clear();
            let pending = snapshot.prefetch_dense(&(65..112).collect::<Vec<_>>());
            let (offsets, _, _) = snapshot.offsets.immutable_span(65, 1).unwrap();
            offsets.prune(u64::from(PAGE_SIZE.get()));
            pending.await.unwrap();
            assert!(snapshot.try_read_sync(65).is_none());
            assert_eq!(snapshot.try_read_sync(100).as_ref(), Some(&items[100]));
            drop(offsets);

            // A pending warm owns the views it needs after pruning and dropping the snapshot.
            cache.clear();
            let pending = snapshot.prefetch_dense(&(1..48).collect::<Vec<_>>());
            drop(snapshot);
            let (journal, _) = journal.prune(64).await.unwrap();
            recordings.clear();
            pending.await.unwrap();
            assert_eq!(calls(), 2);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_dense_prefetch_uses_buffered_offsets() {
        deterministic::Runner::default().start(|context| async move {
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(2048));
            let cfg = Config {
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                ..initialization_cfg("buffered-offsets", 100)
            };
            let items: Vec<_> = (0..48u8).map(|i| FixedBytes::new([i; 80])).collect();
            let journal = Journal::<_, FixedBytes<80>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            let (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            let journal = journal.sync().await.unwrap();

            // The first offset page is cold. Offset 40 lies in the writer's partial
            // page, even though its frame is already on disk.
            cache.clear();
            let offsets = journal.0.offsets.reader();
            assert!(offsets.try_read_sync(0).is_none());
            assert!(offsets.try_read_sync(40).is_some());
            let probe = [0, 40];
            assert_eq!(journal.try_read_many_sync(&probe), [None, None]);
            journal
                .prefetch_dense(&(0..45).collect::<Vec<_>>())
                .await
                .unwrap();
            assert_eq!(
                journal.try_read_many_sync(&probe),
                [Some(items[0].clone()), Some(items[40].clone())]
            );
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prefetch_caps_offsets_across_offsets_blobs() {
        deterministic::Runner::default().start(|context| async move {
            // A 50-page cache gives each prefetch a budget of half of Main's 45 pages, of which
            // the offsets may use half (11 pages).
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            let cfg = Config {
                partition: "prefetch-offsets-share".into(),
                items_per_section: NZU64!(50),
                compression: None,
                codec_config: ((..=64).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for i in 0..2000u64 {
                (journal, _) = journal.append(&vec![i as u8; 10]).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // A cold, truncated prefetch of frames spread over many offsets blobs reads at most
            // the offsets' share of offset pages, and still warms its lowest frames.
            cache.clear();
            let positions: Vec<u64> = (0..150).map(|i| 13 * i).collect();
            journal.prefetch(&positions).await.unwrap();
            let pages = |prefix: &str| -> u64 {
                context
                    .encode()
                    .lines()
                    .filter(|l| l.starts_with(prefix))
                    .map(|l| l.split_whitespace().last().unwrap().parse::<u64>().unwrap())
                    .sum()
            };
            let offsets = pages("journal_offsets_prefetched_pages");
            let frames = pages("journal_prefetched_pages");
            assert!(offsets <= 11, "offsets={offsets} frames={frames}");
            assert!(offsets + frames <= 22, "offsets={offsets} frames={frames}");
            assert!(journal.try_read_many_sync(&positions)[0].is_some());

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prefetch_shares_its_budget_across_offsets_and_frames() {
        deterministic::Runner::default().start(|context| async move {
            // A 450-page cache gives each prefetch of pages expected to be read once a budget of
            // half of Small's 45 pages.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(450));
            let cfg = Config {
                partition: "prefetch-budget".into(),
                items_per_section: NZU64!(1000),
                compression: None,
                codec_config: ((..=64).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for i in 0..2000u64 {
                (journal, _) = journal.append(&vec![i as u8; 10]).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // With cold offsets, a dense prefetch falls back to individual frames. It reads at
            // most its budget across offset and frame pages and skips the rest.
            cache.clear();
            let positions: Vec<u64> = (0..60).map(|i| 13 * i).collect();
            journal.prefetch_dense(&positions).await.unwrap();
            let prefetched = || -> u64 {
                context
                    .encode()
                    .lines()
                    .filter(|l| l.contains("prefetched_pages") && !l.starts_with('#'))
                    .map(|l| l.split_whitespace().last().unwrap().parse::<u64>().unwrap())
                    .sum()
            };
            let read = prefetched();
            assert!(read > 0 && read <= 22, "read={read}");
            let served = journal.try_read_many_sync(&positions);
            assert!(served[0].is_some());
            assert!(served[40..].iter().all(Option::is_none));

            // A dense prefetch whose span between cached offsets needs more pages than its budget
            // prefetches the same frames item by item.
            cache.clear();
            for position in [0, 768] {
                journal.read(position).await.unwrap();
            }
            assert!(journal.try_read_many_sync(&positions)[1].is_none());
            journal.prefetch_dense(&positions).await.unwrap();
            let dense = prefetched() - read;
            assert!(dense > 0 && dense <= 22, "dense={dense}");
            assert!(journal.try_read_many_sync(&positions)[1].is_some());

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_dense_prefetch_spends_its_budget_on_the_lowest_positions() {
        deterministic::Runner::default().start(|context| async move {
            // A 450-page cache gives a dense prefetch a budget of half of Small's 45 pages.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(450));
            let cfg = Config {
                partition: "prefetch-dense-order".into(),
                items_per_section: NZU64!(1000),
                compression: None,
                codec_config: ((..=64).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for i in 0..2000u64 {
                (journal, _) = journal.append(&vec![i as u8; 10]).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            let prefetched = || -> u64 {
                context
                    .encode()
                    .lines()
                    .filter(|l| l.contains("prefetched_pages") && !l.starts_with('#'))
                    .map(|l| l.split_whitespace().last().unwrap().parse::<u64>().unwrap())
                    .sum()
            };

            // The first blob's span needs more pages than the budget and the second blob's fits,
            // with every bounding offset cached. The lowest positions are read first, so they must
            // get the budget even though the second blob could use it as one span.
            cache.clear();
            for position in [700, 1000, 1180] {
                journal.0.offsets.reader().read(position).await.unwrap();
            }
            let positions: Vec<u64> = (700..1180).collect();
            assert!(journal.try_read_many_sync(&positions[..1])[0].is_none());
            let read = prefetched();
            journal.prefetch_dense(&positions).await.unwrap();
            let dense = prefetched() - read;
            assert!(dense > 0 && dense <= 22, "dense={dense}");
            assert!(journal.try_read_many_sync(&positions[..1])[0].is_some());

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_dense_prefetch_falls_back_when_its_offsets_do_not_fit() {
        deterministic::Runner::default().start(|context| async move {
            // A 450-page cache gives a dense prefetch a budget of half of Small's 45 pages.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(450));
            let cfg = Config {
                partition: "prefetch-dense-offsets".into(),
                items_per_section: NZU64!(1000),
                compression: None,
                codec_config: ((..=64).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for i in 0..2000u64 {
                (journal, _) = journal.append(&vec![i as u8; 10]).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // The span's frames fit in the budget, but not together with the offsets that reading
            // them uses. Warming the frames alone would leave every item past the first offsets
            // page unreadable from the cache, so the positions are prefetched item by item.
            let positions: Vec<u64> = (100..250).collect();
            for cached_bounds in [false, true] {
                cache.clear();
                if cached_bounds {
                    for position in [100, 250] {
                        journal.0.offsets.reader().read(position).await.unwrap();
                    }
                }
                assert!(journal.try_read_many_sync(&positions[13..14])[0].is_none());
                journal.prefetch_dense(&positions).await.unwrap();
                let served = journal.try_read_many_sync(&positions[..14]);
                assert!(served.iter().all(Option::is_some));
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_dense_prefetch_fallback_survives_full_cache() {
        deterministic::Runner::default().start(|context| async move {
            // A 400-page cache admits demand-read pages, and pages prefetched once, through a
            // 40-page probation queue.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(400));
            let cfg = Config {
                partition: "prefetch-full".into(),
                items_per_section: NZU64!(1000),
                compression: None,
                codec_config: ((..=64).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items: Vec<Vec<u8>> = (0..4000u64).map(|i| vec![i as u8; 10]).collect();
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for item in &items {
                (journal, _) = journal.append(item).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // Fill the cache from the first three blobs, leaving the fourth blob's offsets cold.
            cache.clear();
            let filler: Vec<u64> = (0..3000).collect();
            journal.read_many(&filler).await.unwrap();

            // The missing first offset forces `prefetch_dense` to warm individual frames. Those
            // frames and their 9 offset pages fit in the 20-page budget.
            let positions: Vec<u64> = (0..8).map(|i| 3200 + 13 * i).collect();
            let offsets = journal.0.offsets.reader();
            assert!(offsets.try_read_sync(positions[0]).is_none());
            assert!(
                journal
                    .try_read_many_sync(&positions)
                    .iter()
                    .all(Option::is_none)
            );
            journal.prefetch_dense(&positions).await.unwrap();
            let served = journal.try_read_many_sync(&positions);
            for (&pos, item) in positions.iter().zip(&served) {
                assert_eq!(item.as_ref(), Some(&items[pos as usize]), "pos={pos}");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prefetch_survives_full_cache() {
        deterministic::Runner::default().start(|context| async move {
            // A 50-page cache admits demand-read pages through a 5-page probation queue.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            let cfg = Config {
                partition: "prefetch-full".into(),
                items_per_section: NZU64!(1000),
                compression: None,
                codec_config: ((..=64).into(), ()),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items: Vec<Vec<u8>> = (0..800u64).map(|i| vec![i as u8; 10]).collect();
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for item in &items {
                (journal, _) = journal.append(item).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // Fill the cache with other pages.
            let filler: Vec<u64> = (0..400).collect();
            journal.read_many(&filler).await.unwrap();

            // Prefetched frames whose offsets span 8 offset pages, more than the probation queue
            // holds, and whose offset and frame pages together fit in the prefetch budget (half of
            // Main's 45 pages), are all served from the cache.
            let positions: Vec<u64> = (0..8).map(|i| 500 + 13 * i).collect();
            assert!(
                journal
                    .try_read_many_sync(&positions)
                    .iter()
                    .all(Option::is_none)
            );
            journal.prefetch(&positions).await.unwrap();
            let served = journal.try_read_many_sync(&positions);
            for (&pos, item) in positions.iter().zip(&served) {
                assert_eq!(item.as_ref(), Some(&items[pos as usize]), "pos={pos}");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test]
    fn test_bounded_inspection_preserves_acknowledged_offsets_until_publication() {
        deterministic::Runner::default().start(|context| async move {
            // Acknowledge 20 items across four full sections, so the offsets watermark is 20.
            let cfg = initialization_cfg("inspection-preserves-offsets", 5);
            let offsets_partition = cfg.offsets_partition();
            let mut journal = Journal::<_, u64>::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            for item in 0..20u64 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            drop(journal.sync().await.unwrap());
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("synced"),
                    &offsets_partition
                )
                .await
                .unwrap(),
                Some(20)
            );

            // The cap clamps the recovery anchor to the ceiling, below the watermark, so inspection
            // rebuilds no offsets. It must leave the acknowledged offsets and their watermark for
            // publication to trim. Comparing offsets blob names before and after the open detects
            // any blob it removed.
            let offsets_blobs = format!("{offsets_partition}-blobs");
            let offsets = context.scan(&offsets_blobs).await.unwrap();
            let pending = Recovery::<_, u64>::open(context.child("bounded"), cfg.clone(), Some(10))
                .await
                .unwrap();
            assert_eq!(pending.bounds, 0..10);
            drop(pending);
            assert_eq!(context.scan(&offsets_blobs).await.unwrap(), offsets);
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("inspected"),
                    &offsets_partition
                )
                .await
                .unwrap(),
                Some(20)
            );

            // Abandoning the unpublished view leaves the full acknowledged history to the next
            // ordinary open.
            let journal = Journal::<_, u64>::init(context.child("retry"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..20);
            for item in 0..20 {
                assert_eq!(journal.read(item).await.unwrap(), item);
            }
            drop(journal);

            // Publishing the full history keeps the offsets watermark at the acknowledged end.
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("reopened"),
                    &offsets_partition
                )
                .await
                .unwrap(),
                Some(20)
            );
        });
    }

    #[test]
    fn test_bounded_inspection_preserves_data_above_watermark_until_publication() {
        deterministic::Runner::default().start(|context| async move {
            // Acknowledge 7 items with a full sync, so the offsets watermark is 7.
            let cfg = initialization_cfg("inspection-preserves-data", 5);
            let offsets_partition = cfg.offsets_partition();
            let data_partition = cfg.data_partition();
            let mut journal = Journal::<_, u64>::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            for item in 0..7u64 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Make 13 more items durable through start_sync, then crash before the next sync.
            // The watermark only advances to the previously proven size, so it stays at 7 while
            // data and offsets reach 20 across four full sections and an empty tail.
            for item in 7..20u64 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            let (journal, handle) = journal.start_sync().await.unwrap();
            handle.await.unwrap();
            drop(journal);
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("lagged"),
                    &offsets_partition
                )
                .await
                .unwrap(),
                Some(7)
            );

            // Record every data blob with its size. Comparing them after the open detects a
            // removed blob or a cut that drops a physical page, and the reads after the retry
            // catch any lost item.
            let mut data = Vec::new();
            for name in context.scan(&data_partition).await.unwrap() {
                let (_, size) = context.open(&data_partition, &name).await.unwrap();
                data.push((name, size));
            }
            data.sort();
            assert_eq!(data.len(), 5);

            // The cap lies above the watermark, so inspection rebuilds offsets 7..12 from data.
            // Blobs 3 and 4 start past the cap and blob 2 holds items past it. Publication owns
            // removing and truncating that data, so an open that never publishes must leave it.
            // Inspection also keeps the watermark at 7, so a retry replays the same frames.
            let pending = Recovery::<_, u64>::open(context.child("bounded"), cfg.clone(), Some(12))
                .await
                .unwrap();
            assert_eq!(pending.bounds, 0..12);
            assert_eq!(pending.discarded, vec![3, 4]);
            drop(pending);
            let mut inspected = Vec::new();
            for name in context.scan(&data_partition).await.unwrap() {
                let (_, size) = context.open(&data_partition, &name).await.unwrap();
                inspected.push((name, size));
            }
            inspected.sort();
            assert_eq!(inspected, data);
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("inspected"),
                    &offsets_partition
                )
                .await
                .unwrap(),
                Some(7)
            );

            // Abandoning the unpublished view leaves every durable item to the next ordinary
            // open.
            let journal = Journal::<_, u64>::init(context.child("retry"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..20);
            for item in 0..20 {
                assert_eq!(journal.read(item).await.unwrap(), item);
            }
            drop(journal);

            // Publishing the full history advances the offsets watermark to the recovered end.
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("reopened"),
                    &offsets_partition
                )
                .await
                .unwrap(),
                Some(20)
            );
        });
    }

    #[test]
    fn test_recovery_failure_must_not_clear_durable_data() {
        deterministic::Runner::default().start(|context| async move {
            let config = initialization_cfg("initialization-recovery-clear", 20);
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("seed"), config.clone(), 20)
                    .await
                    .unwrap();
            for value in 0..8 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            let (journal, handle) = journal.start_sync().await.unwrap();
            handle.await.unwrap();
            drop(journal);

            // An empty trailing data blob requires recovery to remove it.
            let (blob, _) = context
                .open(&config.data_partition(), &2u64.to_be_bytes())
                .await
                .unwrap();
            drop(blob);
            context.storage().set_config(deterministic::FaultConfig {
                remove_rate: Some(probability!(1.0)),
                ..Default::default()
            });

            let result =
                Journal::<_, u64>::init(context.child("interrupted"), config.clone()).await;
            assert!(matches!(result, Err(Error::Runtime(_))), "{result:?}");
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            let journal = Journal::<_, u64>::init(context.child("retry"), config)
                .await
                .unwrap();
            assert_eq!(
                journal.bounds(),
                20..28,
                "ordinary recovery must retain committed data after retry"
            );
            for pos in 20..28 {
                assert_eq!(journal.read(pos).await.unwrap(), pos - 20);
            }
        });
    }

    #[test]
    fn test_sync_rejects_missing_acknowledged_data() {
        deterministic::Runner::default().start(|context| async move {
            // Persist a data prefix and its acknowledged offsets.
            let config = initialization_cfg("initialization-missing-anchor", 5);
            let mut journal = Journal::<_, u64>::init(context.child("seed"), config.clone())
                .await
                .unwrap();
            for value in 0..20 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            _ = journal.sync().await.unwrap();

            // Remove acknowledged data while leaving its offsets and watermark intact.
            for section in 1u64..=4 {
                context
                    .remove(
                        "initialization-missing-anchor_data",
                        Some(&section.to_be_bytes()),
                    )
                    .await
                    .unwrap();
            }

            // The watermark makes this missing data fatal during recovery.
            let result = <Journal<_, u64> as authenticated::Backing<_>>::recover(
                context.child("sync"),
                config,
                Some(40),
            )
            .await;
            let error = result.err().expect("missing acknowledged data must fail");
            assert!(
                matches!(error, Error::Corruption(_)),
                "must reject missing data instead of authorizing a reset: {error}"
            );
        });
    }

    #[test]
    fn test_init_sync_rejects_acknowledged_offsets_without_data() {
        deterministic::Runner::default().start(|context| async move {
            // Acknowledge 20 items so the offsets watermark exceeds the retained start.
            let config = initialization_cfg("initialization-offsets-without-data", 5);
            let mut journal = Journal::<_, u64>::init(context.child("seed"), config.clone())
                .await
                .unwrap();
            for value in 0..20u64 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            drop(journal.sync().await.unwrap());

            // Record the offsets blob names to show below that nothing is cleared.
            let offsets_blobs = format!("{}-blobs", config.offsets_partition());
            let offsets = context.scan(&offsets_blobs).await.unwrap();

            // Remove every data blob with no clear staged. No crash cut reaches this state, so
            // this covers the corruption policy for external damage.
            context
                .remove(&config.data_partition(), None)
                .await
                .unwrap();

            // Without data blobs the span would collapse to the offsets start 0. Start 7 lies
            // inside the acknowledged range but an empty span at 0 does not cover it, so init_sync
            // would clear the acknowledged items. The span must report corruption instead.
            let result = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("sync"),
                config.clone(),
                7..27,
            )
            .await;
            assert!(
                matches!(
                    &result,
                    Err(Error::Corruption(message))
                        if message == "retained offsets have no data blobs"
                ),
                "{result:?}"
            );

            // Nothing was cleared. The offsets blobs and the acknowledged watermark remain.
            assert_eq!(context.scan(&offsets_blobs).await.unwrap(), offsets);
            assert_eq!(
                fixed::Journal::<_, u64>::persisted_watermark(
                    context.child("checkpoint"),
                    &config.offsets_partition()
                )
                .await
                .unwrap(),
                Some(20)
            );
        });
    }

    struct Counted(u64);

    impl commonware_codec::Write for Counted {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            commonware_codec::Write::write(&self.0, buf);
        }
    }

    impl commonware_codec::FixedSize for Counted {
        const SIZE: usize = 8;
    }

    impl commonware_codec::Read for Counted {
        type Cfg = Arc<std::sync::atomic::AtomicUsize>;

        fn read_cfg(
            buf: &mut impl commonware_codec::Buf,
            count: &Self::Cfg,
        ) -> Result<Self, commonware_codec::Error> {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Self(u64::read_cfg(buf, &())?))
        }
    }

    #[test]
    fn test_bounded_empty_prefix_at_maximum_position() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "maximum-empty-prefix".into(),
                items_per_section: NZU64!(1),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(8)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("seed"), cfg.clone(), u64::MAX - 1)
                    .await
                    .unwrap();
            (journal, _) = journal.append(&99).await.unwrap();
            (journal, _) = journal.prune(u64::MAX).await.unwrap();
            _ = journal.sync().await.unwrap();
            let journal =
                Journal::<_, u64>::init_at_most(context.child("capped"), cfg.clone(), u64::MAX)
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), u64::MAX..u64::MAX);
            drop(journal);
            let journal = Journal::<_, u64>::init(context.child("ordinary"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), u64::MAX..u64::MAX);
        });
    }

    fn check_bounded_empty_publish_retry(cap: Option<u64>) {
        fn config() -> Config<()> {
            Config {
                partition: "bounded-empty-publish-floor".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(16), NZUsize!(16)),
                write_buffer: NZUsize!(32),
                replay_buffer: NZUsize!(128),
            }
        }

        // First crash: the data blob below the prune target is gone while the offsets still
        // start at zero.
        let ((), checkpoint) =
            deterministic::Runner::default().start_and_recover(|context| async move {
                let cfg = config();
                let mut journal = Journal::<_, u64>::init(context.child("seed"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..15u64 {
                    (journal, _) = journal.append(&value).await.unwrap();
                }
                journal = journal.sync().await.unwrap();
                let halted = Arc::new(AtomicBool::new(false));
                journal.0.halt_before_offsets_prune = Some(halted.clone());
                {
                    let prune = journal.prune(10);
                    futures::pin_mut!(prune);
                    while !halted.load(Ordering::Acquire) {
                        assert!(futures::poll!(prune.as_mut()).is_pending());
                        reschedule().await;
                    }
                }
                assert_eq!(
                    context.scan(&cfg.data_partition()).await.unwrap(),
                    vec![1u64.to_be_bytes().to_vec()]
                );
            });

        // Second crash: a bounded publication of the empty prefix at the prune target stops right
        // after deleting the final data blob, before anything else is staged.
        let ((), checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let cfg = config();
                let mut recovery =
                    Recovery::<_, u64>::open(context.child("recover"), cfg.clone(), Some(10))
                        .await
                        .unwrap();
                assert_eq!(recovery.bounds, 10..10);
                assert_eq!(recovery.offsets.bounds(), 0..10);
                assert_eq!(recovery.discarded, vec![1]);
                assert!(recovery.pending.is_empty());
                recovery.offsets = recovery.offsets.truncate(10).await.unwrap();
                recovery.halt_after_data_removal = true;
                {
                    let publish = recovery.publish(10);
                    futures::pin_mut!(publish);
                    assert!(futures::poll!(publish.as_mut()).is_pending());
                }
                assert!(
                    context
                        .scan(&cfg.data_partition())
                        .await
                        .unwrap()
                        .is_empty()
                );
            });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let cfg = config();
            let metadata = Checkpoint::open(context.child("checkpoint"), &cfg.offsets_partition())
                .await
                .unwrap();
            assert_eq!(metadata.watermark(), Some(10));
            assert_eq!(metadata.clear_target(), None);
            drop(metadata);
            let result = match cap {
                Some(cap) => {
                    Journal::<_, u64>::init_at_most(context.child("retry"), cfg, cap).await
                }
                None => Journal::<_, u64>::init(context.child("retry"), cfg).await,
            };
            if cap == Some(9) {
                assert!(matches!(result, Err(Error::ItemPruned(9))));
            } else {
                let journal = result.expect("interrupted publication must remain recoverable");
                assert_eq!(journal.bounds(), 10..10);
                let (journal, pos) = journal.append(&99).await.unwrap();
                assert_eq!(pos, 10);
                assert_eq!(journal.read(10).await.unwrap(), 99);
            }
        });
    }

    #[test]
    fn test_bounded_empty_publish_same_cap() {
        check_bounded_empty_publish_retry(Some(10));
    }

    #[test]
    fn test_bounded_empty_publish_larger_cap() {
        check_bounded_empty_publish_retry(Some(11));
    }

    #[test]
    fn test_bounded_empty_publish_lower_cap() {
        check_bounded_empty_publish_retry(Some(9));
    }

    #[test]
    fn test_bounded_empty_publish_ordinary() {
        check_bounded_empty_publish_retry(None);
    }

    #[test]
    fn test_clean_initialization_cap_adds_no_syncs() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "clean-cap-syncs".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(8)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            for value in 0..13u64 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            _ = journal.sync().await.unwrap();
            let mut baseline = None;
            for cap in [None, Some(13), Some(u64::MAX)] {
                let syncs = PendingSyncs::default();
                syncs.unblock();
                let recovery_context = DelayedSyncContext {
                    inner: context.child("recover"),
                    pending: syncs.clone(),
                };
                let journal = match cap {
                    Some(cap) => {
                        Journal::<_, u64>::init_at_most(recovery_context, cfg.clone(), cap).await
                    }
                    None => Journal::<_, u64>::init(recovery_context, cfg.clone()).await,
                }
                .unwrap();
                assert_eq!(journal.bounds(), 0..13);
                assert_eq!(syncs.starts(), *baseline.get_or_insert(syncs.starts()));
                drop(journal);
            }
        });
    }

    #[test]
    fn test_selected_prefix_reuses_known_offsets() {
        for start in [0, 7] {
            for watermark in [start, 10, 13] {
                deterministic::Runner::default().start(|context| async move {
                    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let cfg = Config {
                        partition: "selected-offset".into(),
                        items_per_section: NZU64!(5),
                        compression: None,
                        codec_config: count.clone(),
                        page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(8)),
                        write_buffer: NZUsize!(1024),
                        replay_buffer: NZUsize!(1024),
                    };
                    let mut journal =
                        Journal::init_at_size(context.child("seed"), cfg.clone(), start)
                            .await
                            .unwrap();
                    for value in start..13 {
                        (journal, _) = journal.append(&Counted(value)).await.unwrap();
                    }
                    let journal = journal.sync().await.unwrap();
                    drop(
                        journal
                            .test_set_offsets_recovery_watermark(watermark)
                            .await
                            .unwrap(),
                    );
                    let pending =
                        Recovery::<_, Counted>::open(context.child("recover"), cfg, Some(12))
                            .await
                            .unwrap();
                    count.store(0, std::sync::atomic::Ordering::Relaxed);
                    // Every selectable end comes from a blob boundary, an acknowledged offset,
                    // or the inspection scan. Resolving it must not decode frames again.
                    for size in start..=12 {
                        let first = (size / 5 * 5).max(start);
                        assert_eq!(
                            pending.terminal_offset(size).await.unwrap(),
                            (size - first) * 9
                        );
                    }
                    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);
                    for value in start..12 {
                        assert_eq!(pending.read(value).await.unwrap().0, value);
                    }
                    assert_eq!(
                        count.load(std::sync::atomic::Ordering::Relaxed),
                        (12 - start) as usize
                    );
                    let journal = Journal(Box::new(pending.publish(7).await.unwrap()));
                    assert_eq!(journal.bounds(), start..7);
                    if start < 7 {
                        assert_eq!(journal.read(6).await.unwrap().0, 6);
                    }
                });
            }
        }
    }

    #[test]
    fn recovery_preserves_the_synced_prefix_across_a_torn_frame() {
        for (flush, end) in [(probability!(0.0), 2), (probability!(1.0), 5)] {
            deterministic::Runner::default().start(|context| async move {
                // Sync two nine-byte frames so recovery starts at the second frame.
                context.storage().set_reopen_flush_rate(flush);
                let cfg = initialization_cfg("torn-frame", 8);
                let journal = Journal::init(context.child("seed"), cfg.clone())
                    .await
                    .unwrap();
                let (journal, _) = journal.append_many(Many::Flat(&[0u64, 1])).await.unwrap();
                let journal = journal.sync().await.unwrap();

                // Only full pages reach the blob before the writer drops.
                //
                //     [0][1] | [2][3][4] [5... | ...5]
                //            18               48     54 bytes
                //           sync        page end     tip
                let (journal, _) = journal
                    .append_many(Many::Flat(&[2, 3, 4, 5]))
                    .await
                    .unwrap();
                drop(journal);

                // Keep each complete frame that reached storage and replace the torn one.
                let journal = Journal::<_, u64>::init(context.child("reopen"), cfg)
                    .await
                    .unwrap();
                assert_eq!(journal.bounds(), 0..end);
                for pos in 0..end {
                    assert_eq!(journal.read(pos).await.unwrap(), pos);
                }
                let (journal, pos) = journal.append(&99).await.unwrap();
                assert_eq!(pos, end);
                assert_eq!(journal.read(pos).await.unwrap(), 99);
            });
        }
    }

    #[rstest::rstest]
    #[case::first_frame(&[7])]
    #[case::second_frame(&[7, 9])]
    fn recovery_reads_an_offset_only_to_skip_frames(#[case] items: &'static [u8]) {
        deterministic::Runner::default().start(|context| async move {
            // The frames fit in the in-memory tail. Each offset fills a page.
            let mut cfg = initialization_cfg("offset-read", 8);
            cfg.page_cache = CacheRef::new(NZU16!(8), NZUsize!(4));
            let journal = Journal::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let (journal, _) = journal.append_many(Many::Flat(items)).await.unwrap();
            drop(journal.sync().await.unwrap());

            // Fail cold reads during inspection. The first frame always starts at byte zero.
            let recovery = Recovery::<_, u8>::open(context.child("open"), cfg.clone(), None)
                .await
                .unwrap();
            cfg.page_cache.clear();
            context.storage().set_read_rate(Some(probability!(1.0)));
            let result = recovery.inspect(u64::MAX).await;
            if items.len() == 1 {
                assert_eq!(result.unwrap().bounds, 0..1);
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Runtime(commonware_runtime::Error::Io(_)))
                ));
            }

            // A fresh open must recover every acknowledged frame.
            context.storage().set_read_rate(None);
            let journal = Journal::<_, u8>::init(context.child("retry"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..items.len() as u64);
            for (pos, &item) in items.iter().enumerate() {
                assert_eq!(journal.read(pos as u64).await.unwrap(), item);
            }
        });
    }

    #[test]
    fn test_initialization_decodes_each_recovery_frame_once() {
        for (cap, watermark, expected) in [
            (None, 13, 1),
            (None, 12, 2),
            (Some(13), 13, 3),
            (Some(u64::MAX), 13, 3),
            (Some(12), 13, 2),
            (None, 10, 3),
        ] {
            deterministic::Runner::default().start(|context| async move {
                let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let cfg = Config {
                    partition: "decode-once".into(),
                    items_per_section: NZU64!(5),
                    compression: None,
                    codec_config: count.clone(),
                    page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(8)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };
                let mut journal = Journal::init(context.child("seed"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..13 {
                    (journal, _) = journal.append(&Counted(value)).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(
                    journal
                        .test_set_offsets_recovery_watermark(watermark)
                        .await
                        .unwrap(),
                );
                count.store(0, std::sync::atomic::Ordering::Relaxed);
                let mut journal = match cap {
                    Some(cap) => {
                        Journal::<_, Counted>::init_at_most(context.child("recover"), cfg, cap)
                            .await
                    }
                    None => Journal::<_, Counted>::init(context.child("recover"), cfg).await,
                }
                .unwrap();
                assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), expected);
                let size = cap.unwrap_or(u64::MAX).min(13);
                assert_eq!(journal.bounds(), 0..size);
                for value in 0..size {
                    assert_eq!(journal.read(value).await.unwrap().0, value);
                }
                (journal, _) = journal.append(&Counted(99)).await.unwrap();
                assert_eq!(journal.read(size).await.unwrap().0, 99);
            });
        }
    }

    #[test]
    fn test_offset_rebuild_with_partial_final_page() {
        const PAGE_SIZE: usize = 4096;
        const WRITE_BUFFER: usize = 131072;
        const SECTIONS: u64 = 16;
        const CACHE_PAGES: usize = 4;

        fn config(items_per_section: u64) -> Config<()> {
            Config {
                partition: "offset-rebuild-buffers".into(),
                items_per_section: NonZeroU64::new(items_per_section).unwrap(),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(PAGE_SIZE as u16), NZUsize!(CACHE_PAGES)),
                write_buffer: NZUsize!(WRITE_BUFFER),
                replay_buffer: NZUsize!(PAGE_SIZE),
            }
        }

        // Exercise both page-aligned sections and sections with a final partial page.
        for items_per_section in [8192, 8193] {
            let size = SECTIONS * items_per_section;

            let ((), checkpoint) =
                deterministic::Runner::default().start_and_recover(move |context| async move {
                    let mut journal =
                        Journal::<_, u64>::init(context.child("seed"), config(items_per_section))
                            .await
                            .unwrap();
                    for value in 0..size {
                        (journal, _) = journal.append(&value).await.unwrap();
                    }
                    let journal = journal.commit().await.unwrap();
                    drop(journal);
                });

            deterministic::Runner::from(checkpoint).start(move |context| async move {
                let pending = Recovery::<_, u64>::open(
                    context.child("recover"),
                    config(items_per_section),
                    None,
                )
                .await
                .unwrap();
                assert_eq!(pending.bounds, 0..size);
                assert_eq!(pending.offsets.recovery_watermark(), 0);

                let journal = Journal(Box::new(pending.publish(size).await.unwrap()));
                for section in 0..SECTIONS {
                    for pos in [
                        section * items_per_section,
                        (section + 1) * items_per_section - 1,
                    ] {
                        assert_eq!(journal.read(pos).await.unwrap(), pos);
                    }
                }
            });
        }
    }

    #[test]
    fn test_interrupted_offset_rebuild_preserves_committed_data() {
        fn config() -> Config<<Counted as commonware_codec::Read>::Cfg> {
            Config {
                partition: "interrupted-offset-rebuild".into(),
                items_per_section: NZU64!(256),
                compression: None,
                codec_config: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(128),
                replay_buffer: NZUsize!(128),
            }
        }

        for start in [0, 7] {
            for retention_rate in [probability!(0.0), probability!(1.0)] {
                let ((), checkpoint) =
                    deterministic::Runner::default().start_and_recover(|context| async move {
                        let cfg = config();
                        let mut journal =
                            Journal::init_at_size(context.child("seed"), cfg.clone(), start)
                                .await
                                .unwrap();
                        for value in start..128 {
                            (journal, _) = journal.append(&Counted(value)).await.unwrap();
                        }
                        drop(journal.commit().await.unwrap());

                        let count = cfg.codec_config.clone();
                        count.store(0, std::sync::atomic::Ordering::Relaxed);
                        // The reopen discards the offsets left unsynced by the commit, so recovery
                        // must rebuild them.
                        context.storage().set_config(deterministic::FaultConfig {
                            write_rate: Some(deterministic::WriteConfig {
                                failure_rate: probability!(1.0),
                                retention_rate,
                                mode: deterministic::PartialWriteMode::Prefix,
                            }),
                            reopen_flush_rate: probability!(0.0),
                            ..Default::default()
                        });
                        assert!(
                            Recovery::<_, Counted>::open(context.child("faulted"), cfg, None)
                                .await
                                .is_err()
                        );

                        // The fault must interrupt replay after it starts and before it reaches
                        // the end, so this exercises a partially rebuilt offsets suffix.
                        let decoded = count.load(std::sync::atomic::Ordering::Relaxed);
                        assert!(decoded > 0 && decoded < (128 - start) as usize);
                    });

                deterministic::Runner::from(checkpoint).start(|context| async move {
                    context
                        .storage()
                        .set_config(deterministic::FaultConfig::default());
                    let cfg = config();
                    let checkpoint =
                        Checkpoint::open(context.child("checkpoint"), &cfg.offsets_partition())
                            .await
                            .unwrap();
                    assert_eq!(checkpoint.watermark(), Some(start));
                    assert_eq!(checkpoint.clear_target(), None);
                    drop(checkpoint);

                    let journal = Journal::<_, Counted>::init(context.child("retry"), cfg)
                        .await
                        .unwrap();
                    assert_eq!(journal.bounds(), start..128);
                    for value in start..128 {
                        assert_eq!(journal.read(value).await.unwrap().0, value);
                    }
                });
            }
        }
    }

    #[test]
    fn test_bounded_initialization_retries_after_storage_faults() {
        for start in [0, 7] {
            for kind in 0..3 {
                for numerator in [1, 3, 7, 10] {
                    let (succeeded, checkpoint) = deterministic::Runner::default()
                        .start_and_recover(|context| async move {
                            let cfg = Config {
                                partition: "capped-faults".into(),
                                items_per_section: NZU64!(5),
                                compression: None,
                                codec_config: (),
                                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(4)),
                                write_buffer: NZUsize!(128),
                                replay_buffer: NZUsize!(128),
                            };
                            let mut journal = Journal::<_, u64>::init_at_size(
                                context.child("seed"),
                                cfg.clone(),
                                start,
                            )
                            .await
                            .unwrap();
                            for value in start..13 {
                                (journal, _) = journal.append(&value).await.unwrap();
                            }
                            _ = journal.sync().await.unwrap();
                            let rate = commonware_utils::Probability::new(numerator, 10).unwrap();
                            context.storage().set_config(deterministic::FaultConfig {
                                sync_rate: (kind == 0).then_some(rate),
                                remove_rate: (kind == 1).then_some(rate),
                                resize_rate: (kind == 2).then_some(deterministic::ResizeConfig {
                                    failure_rate: rate,
                                    partial_rate: rate,
                                }),
                                ..Default::default()
                            });

                            // The failed initializer is consumed. Inspect only freshly opened
                            // storage.
                            Journal::<_, u64>::init_at_most(context.child("faulted"), cfg, 7)
                                .await
                                .is_ok()
                        });
                    deterministic::Runner::from(checkpoint).start(|context| async move {
                        context
                            .storage()
                            .set_config(deterministic::FaultConfig::default());
                        let cfg = Config {
                            partition: "capped-faults".into(),
                            items_per_section: NZU64!(5),
                            compression: None,
                            codec_config: (),
                            page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(4)),
                            write_buffer: NZUsize!(128),
                            replay_buffer: NZUsize!(128),
                        };
                        if succeeded {
                            let journal =
                                Journal::<_, u64>::init(context.child("ordinary"), cfg.clone())
                                    .await
                                    .unwrap();
                            assert_eq!(journal.bounds(), start..7);
                            drop(journal);
                        }
                        let journal =
                            Journal::<_, u64>::init_at_most(context.child("retry"), cfg.clone(), 7)
                                .await
                                .unwrap();
                        assert_eq!(journal.bounds(), start..7);
                        for value in start..7 {
                            assert_eq!(journal.read(value).await.unwrap(), value);
                        }
                        drop(journal);
                        let mut journal =
                            Journal::<_, u64>::init(context.child("restart"), cfg.clone())
                                .await
                                .unwrap();
                        assert_eq!(journal.bounds(), start..7);
                        (journal, _) = journal.append(&99).await.unwrap();
                        _ = journal.sync().await.unwrap();
                        let journal = Journal::<_, u64>::init(context.child("verify"), cfg)
                            .await
                            .unwrap();
                        assert_eq!(journal.bounds(), start..8);
                        assert_eq!(journal.read(7).await.unwrap(), 99);
                    });
                }
            }
        }
    }

    #[test]
    fn test_init_at_most_restart_and_append() {
        for compression in [None, Some(3)] {
            for start in [0, 7] {
                for cap in [0, 1, 5, 7, 8, 10, 13, 20, u64::MAX] {
                    deterministic::Runner::default().start(|context| async move {
                        let cfg = Config {
                            partition: "variable-cap".into(),
                            items_per_section: NZU64!(5),
                            compression,
                            codec_config: (),
                            page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(3)),
                            write_buffer: NZUsize!(2048),
                            replay_buffer: NZUsize!(2048),
                        };
                        let mut journal = Journal::<_, u64>::init_at_size(
                            context.child("storage"),
                            cfg.clone(),
                            start,
                        )
                        .await
                        .unwrap();
                        for value in start..13 {
                            (journal, _) = journal.append(&value).await.unwrap();
                        }
                        journal = journal.sync().await.unwrap();
                        drop(journal);

                        let opened = Journal::<_, u64>::init_at_most(
                            context.child("storage"),
                            cfg.clone(),
                            cap,
                        )
                        .await;
                        if cap < start {
                            assert!(
                                matches!(opened, Err(Error::ItemPruned(value)) if value == cap)
                            );
                            let journal = Journal::<_, u64>::init(context.child("storage"), cfg)
                                .await
                                .unwrap();
                            assert_eq!(journal.bounds(), start..13);
                            return;
                        }
                        let end = cap.min(13);
                        let journal = opened.unwrap();
                        assert_eq!(journal.bounds(), start..end);
                        for value in start..end {
                            assert_eq!(journal.read(value).await.unwrap(), value);
                        }
                        drop(journal);

                        // Opening alone must durably establish the selected prefix.
                        let mut journal =
                            Journal::<_, u64>::init(context.child("storage"), cfg.clone())
                                .await
                                .unwrap();
                        assert_eq!(journal.bounds(), start..end);
                        for value in end..end + 8 {
                            let pos;
                            (journal, pos) = journal.append(&(value + 100)).await.unwrap();
                            assert_eq!(pos, value);
                        }
                        journal = journal.sync().await.unwrap();
                        drop(journal);
                        let journal = Journal::<_, u64>::init(context.child("storage"), cfg)
                            .await
                            .unwrap();
                        for value in start..end + 8 {
                            let expected = if value < end { value } else { value + 100 };
                            assert_eq!(journal.read(value).await.unwrap(), expected);
                        }
                    });
                }
            }
        }
    }

    #[test]
    fn test_init_at_most_skips_discarded_blobs() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "variable-cap".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(3)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("storage"), cfg.clone())
                .await
                .unwrap();
            for value in 0..23 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            drop(journal);
            let (blob, _) = context
                .open(&cfg.data_partition(), &3u64.to_be_bytes())
                .await
                .unwrap();
            blob.resize(1).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let journal = Journal::<_, u64>::init_at_most(context.child("storage"), cfg.clone(), 7)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..7);
            drop(journal);
            let journal = Journal::<_, u64>::init(context.child("storage"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..7);
        });
    }

    #[test_traced]
    fn test_replay_read_options_reach_history_and_tip() {
        const PAGE_SIZE: NonZeroU16 = NZU16!(40);

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let page_cache = CacheRef::new(PAGE_SIZE, NZUsize!(8));
            let cfg = Config {
                partition: "variable-replay-read-options".into(),
                items_per_section: NZU64!(20),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("journal"), cfg)
                .await
                .unwrap();

            // The tip section's fifteen 9-byte frames fill three full pages and a partial page.
            for item in 0..35 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Sealed history receives the replay operation's read policy directly.
            page_cache.clear();
            {
                let stream = replay_items(
                    &journal,
                    0..journal.bounds().end,
                    NZUsize!(32),
                    ReadOptions::DONT_CACHE,
                )
                .await
                .unwrap();
                recordings.clear();
                futures::pin_mut!(stream);
                assert_eq!(stream.next().await.unwrap().unwrap(), (0, 0));

                let reads = recordings.snapshot().reads;
                assert!(!reads.is_empty());
                assert!(
                    reads
                        .iter()
                        .all(|options| *options == ReadOptions::DONT_CACHE)
                );
            }

            // A synced writable tip has no unwritten full page, so it is replayed like sealed
            // history and its full pages arrive in one read that carries the caller's policy.
            for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
                page_cache.clear();
                {
                    let stream =
                        replay_items(&journal, 20..journal.bounds().end, NZUsize!(2048), options)
                            .await
                            .unwrap();
                    recordings.clear();
                    futures::pin_mut!(stream);
                    for item in 20..35 {
                        assert_eq!(stream.next().await.unwrap().unwrap(), (item, item));
                    }
                    assert!(stream.next().await.is_none());
                    assert_eq!(recordings.snapshot().reads, vec![options]);
                }
                recordings.clear();
                assert_eq!(journal.read(20).await.unwrap(), 20);
                assert!(!recordings.snapshot().reads.is_empty());
                recordings.clear();
                assert_eq!(journal.read(20).await.unwrap(), 20);
                assert!(recordings.snapshot().reads.is_empty());
            }

            // An unwritten full page keeps replay on the writer's view. Even under the
            // default policy, the cache fetches the three full pages in one DONT_CACHE read.
            for item in 35..39 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            page_cache.clear();
            {
                let stream = replay_items(
                    &journal,
                    20..journal.bounds().end,
                    NZUsize!(2048),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                recordings.clear();
                futures::pin_mut!(stream);
                for item in 20..39 {
                    assert_eq!(stream.next().await.unwrap().unwrap(), (item, item));
                }
                assert!(stream.next().await.is_none());
                assert_eq!(recordings.snapshot().reads, vec![ReadOptions::DONT_CACHE]);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test]
    fn test_start_sync_keeps_predecessor_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "variable-start-sync-predecessor".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(Inner::<_, u64>::init(context, cfg).await.unwrap());

            (journal, _) = journal
                .append_many(Many::Flat(&[1, 2, 3, 4]))
                .await
                .unwrap();
            assert!(journal.blobs.has_tail_predecessor_sync());

            // Handle includes predecessor; slot drains later.
            let (journal, handle) = journal.start_sync().await.unwrap();
            assert!(journal.blobs.has_tail_predecessor_sync());
            handle.await.unwrap();
            assert!(journal.blobs.has_tail_predecessor_sync());

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_start_sync_stages_offsets_while_data_waits() {
        for release_data_first in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                let pending = PendingSyncs::default();
                let cfg = Config {
                    partition: "variable-concurrent-staging".into(),
                    items_per_section: NZU64!(100),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                    write_buffer: NZUsize!(2048),
                    replay_buffer: NZUsize!(2048),
                };
                let mut journal = Box::new(
                    Inner::<_, u64>::init(
                        DelayedSyncContext {
                            inner: context.child("journal"),
                            pending: pending.clone(),
                        },
                        cfg,
                    )
                    .await
                    .unwrap(),
                );
                (journal, _) = journal.append(&1).await.unwrap();
                let (mut journal, first) = journal.start_sync().await.unwrap();
                let prior_data = next_pending_sync(&pending);
                next_pending_sync(&pending).release.send(Ok(())).unwrap();

                // The prior data sync gates the next data flush, while offsets can be written.
                (journal, _) = journal.append(&2).await.unwrap();
                let starts = pending.starts();
                let mut starting = std::pin::pin!(journal.start_sync());
                while pending.starts() == starts {
                    assert!(futures::poll!(starting.as_mut()).is_pending());
                    reschedule().await;
                }
                assert_eq!(pending.starts(), starts + 1);
                prior_data.blocked.await.unwrap();
                let offsets = next_pending_sync(&pending);
                prior_data.release.send(Ok(())).unwrap();
                let (mut journal, handle) = starting.await.unwrap();
                first.await.unwrap();
                let data = next_pending_sync(&pending);
                release_pending_syncs(&pending);

                let (first, last) = if release_data_first {
                    (data, offsets)
                } else {
                    (offsets, data)
                };
                first.release.send(Ok(())).unwrap();
                let mut handle = std::pin::pin!(handle);
                assert!(futures::poll!(handle.as_mut()).is_pending());
                assert_eq!(journal.barrier.boundary(), 1);
                last.release.send(Ok(())).unwrap();
                handle.await.unwrap();
                assert_eq!(journal.barrier.boundary(), 2);
                journal.destroy().await.unwrap();
            });
        }
    }

    #[test_traced]
    fn test_start_sync_advances_offsets_watermark_lagged() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "variable-watermark-lagged".into(),
                items_per_section: NZU64!(100),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let make = |pending: PendingSyncs| {
                Inner::<_, u64>::init(
                    DelayedSyncContext {
                        inner: context.child("journal"),
                        pending,
                    },
                    cfg.clone(),
                )
            };
            let mut journal = Box::new(make(pending.clone()).await.unwrap());

            // Nothing proven while the first sync is parked: the anchor must not move.
            (journal, _) = journal.append_many(Many::Flat(&[1, 2, 3])).await.unwrap();
            let (mut journal, h1) = journal.start_sync().await.unwrap();
            assert_eq!(journal.offsets.recovery_watermark(), 0);

            release_pending_syncs(&pending);
            drive_pending_syncs(&pending, h1).await.unwrap();

            // The first sync is jointly proven (data and offsets), so the next call advances
            // the offsets watermark to its size, one interval behind the tip.
            (journal, _) = journal.append(&4).await.unwrap();
            let (journal, h2) = journal.start_sync().await.unwrap();
            assert_eq!(journal.offsets.recovery_watermark(), 3);
            drive_pending_syncs(&pending, h2).await.unwrap();

            // The advanced anchor is durable: a reopen replays only past it, then init's align
            // catches the anchor up to the recovered size.
            pending.unblock();
            drop(journal);
            let journal = make(pending.clone()).await.unwrap();
            assert_eq!(journal.offsets.recovery_watermark(), 4);
            assert_eq!(journal.bounds, 0..4);
            for i in 0..4u64 {
                assert_eq!(journal.reader().read(i).await.unwrap(), i + 1);
            }
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_start_sync_watermark_requires_joint_proof() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "variable-watermark-joint".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(
                Inner::<_, u64>::init(
                    DelayedSyncContext {
                        inner: context.child("journal"),
                        pending: pending.clone(),
                    },
                    cfg,
                )
                .await
                .unwrap(),
            );

            // Filling the first section seals it in the offsets journal and then in the data
            // blobs, starting each sealed blob's sync. The next start_sync syncs both fresh tails.
            (journal, _) = journal.append_many(Many::Flat(&[1, 2, 3])).await.unwrap();
            let (mut journal, h1) = journal.start_sync().await.unwrap();

            // Fail the sealed data blob's sync and let every other sync land.
            let offsets_sealed = next_pending_sync(&pending);
            let data_sealed = next_pending_sync(&pending);
            offsets_sealed.release.send(Ok(())).unwrap();
            data_sealed
                .release
                .send(Err(commonware_runtime::Error::Io(
                    std::io::Error::other("injected sync failure").into(),
                )))
                .unwrap();
            release_pending_syncs(&pending);
            assert!(h1.await.is_err());

            // Offsets durability alone proves nothing. The next call succeeds because both tail
            // syncs landed, but it must not advance the anchor, which would point recovery past
            // the surviving data.
            assert_eq!(journal.barrier.boundary(), 0);
            let (journal, h2) = journal.start_sync().await.unwrap();
            assert_eq!(journal.offsets.recovery_watermark(), 0);
            assert!(h2.await.is_err());
        });
    }

    #[test]
    fn test_truncate_truncates_durable_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "variable-rewind-truncate".into(),
                items_per_section: NZU64!(100),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(
                Inner::<_, u64>::init(
                    DelayedSyncContext {
                        inner: context.child("journal"),
                        pending: pending.clone(),
                    },
                    cfg,
                )
                .await
                .unwrap(),
            );

            (journal, _) = journal.append_many(Many::Flat(&[1, 2, 3])).await.unwrap();
            let journal = drive_pending_syncs(&pending, journal.sync()).await.unwrap();
            assert_eq!(journal.offsets.recovery_watermark(), 3);

            // Truncate discards the joint proof for position 2. Re-append it, then fail the data
            // sync while the offsets sync lands. The boundary must not trust the stale proof.
            let mut journal = drive_pending_syncs(&pending, journal.test_truncate(2))
                .await
                .unwrap();
            (journal, _) = journal.append(&9).await.unwrap();
            let (mut journal, h1) = journal.start_sync().await.unwrap();
            let data = next_pending_sync(&pending);
            release_pending_syncs(&pending);
            data.release
                .send(Err(commonware_runtime::Error::Io(
                    std::io::Error::other("injected sync failure").into(),
                )))
                .unwrap();
            assert!(h1.await.is_err());

            // The boundary stays at the truncate point, and the next call returns the retained
            // failure.
            assert_eq!(journal.barrier.boundary(), 2);
            assert_eq!(journal.offsets.recovery_watermark(), 2);
            assert!(journal.start_sync().await.is_err());
        });
    }

    #[test]
    fn test_start_sync_watermark_advance_deferred_failure() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "variable-watermark-deferred".into(),
                items_per_section: NZU64!(100),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(
                Inner::<_, u64>::init(
                    DelayedSyncContext {
                        inner: context.child("journal"),
                        pending: pending.clone(),
                    },
                    cfg,
                )
                .await
                .unwrap(),
            );

            (journal, _) = journal.append_many(Many::Flat(&[1, 2, 3])).await.unwrap();
            let (journal, h1) = journal.start_sync().await.unwrap();
            release_pending_syncs(&pending);
            h1.await.unwrap();

            // Only the advance's offsets-checkpoint fsync is in flight: its failure surfaces
            // on the journal handle even though the data is durable.
            let (mut journal, h2) = journal.start_sync().await.unwrap();
            fail_pending_syncs(&pending);
            assert!(h2.await.is_err());

            // The checkpoint store retained the failure: commit (which does not write the
            // checkpoint) still succeeds, and the next operation that does fails.
            (journal, _) = journal.append(&4).await.unwrap();
            let journal = drive_pending_syncs(&pending, journal.commit())
                .await
                .unwrap();
            assert!(drive_pending_syncs(&pending, journal.sync()).await.is_err());
        });
    }

    /// A failed flush inside `start_sync` returns an error.
    #[test_traced]
    fn test_variable_start_sync_flush_failure_returns_err() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "variable-start-sync-flush-failure".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(
                Inner::<_, u64>::init(context.child("journal"), cfg)
                    .await
                    .unwrap(),
            );

            // Buffer an item so start_sync must flush it.
            (journal, _) = journal.append(&0).await.unwrap();

            // The flush inside start_sync fails.
            context.storage().set_config(deterministic::FaultConfig {
                write_rate: Some(deterministic::WriteConfig {
                    failure_rate: probability!(1.0),
                    retention_rate: probability!(0.0),
                    mode: deterministic::PartialWriteMode::Prefix,
                }),
                ..Default::default()
            });
            assert!(matches!(journal.start_sync().await, Err(Error::Runtime(_))));
        });
    }

    /// A failed data tail sync whose handle was dropped surfaces at the next rollover.
    #[test_traced]
    fn test_variable_dropped_failed_start_sync_surfaces_after_rollover() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "variable-dropped-failed-sync".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(
                Inner::<_, u64>::init(
                    DelayedSyncContext {
                        inner: context.child("journal"),
                        pending: pending.clone(),
                    },
                    cfg,
                )
                .await
                .unwrap(),
            );

            // Buffer an item and drop the started sync's handle unobserved. Fail the data tail
            // sync and let the offsets sync land.
            (journal, _) = journal.append(&0).await.unwrap();
            let (journal, handle) = journal.start_sync().await.unwrap();
            drop(handle);
            next_pending_sync(&pending)
                .release
                .send(Err(commonware_runtime::Error::Io(
                    std::io::Error::other("injected sync failure").into(),
                )))
                .unwrap();
            release_pending_syncs(&pending);

            // Appending through the blob boundary must surface the failure.
            assert!(matches!(
                journal.append_many(Many::Flat(&[1, 2, 3])).await,
                Err(Error::Runtime(_))
            ));
        });
    }

    /// A failed offsets sync whose handle was dropped is reported by the next start_sync.
    #[test_traced]
    fn test_variable_dropped_failed_offsets_sync_fails_next_start_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = Config {
                partition: "variable-dropped-failed-offsets-sync".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Box::new(
                Inner::<_, u64>::init(
                    DelayedSyncContext {
                        inner: context.child("journal"),
                        pending: pending.clone(),
                    },
                    cfg,
                )
                .await
                .unwrap(),
            );

            // Buffer an item and drop the started sync's handle unobserved. Let the data tail
            // sync land and fail the offsets sync.
            (journal, _) = journal.append(&0).await.unwrap();
            let (journal, handle) = journal.start_sync().await.unwrap();
            drop(handle);
            next_pending_sync(&pending).release.send(Ok(())).unwrap();
            next_pending_sync(&pending)
                .release
                .send(Err(commonware_runtime::Error::Io(
                    std::io::Error::other("injected sync failure").into(),
                )))
                .unwrap();
            release_pending_syncs(&pending);

            // The data sync landed, so commit succeeds.
            let journal = journal.commit().await.unwrap();

            // The next start_sync observes the failed offsets sync before starting new syncs.
            assert!(matches!(journal.start_sync().await, Err(Error::Runtime(_))));
        });
    }

    /// Extract a metric counter's value from encoded metrics output.
    fn counter(buffer: &str, name: &str) -> u64 {
        buffer
            .lines()
            .find(|l| l.contains(name) && !l.starts_with('#'))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse().ok())
            .expect("counter missing")
    }

    #[test_traced]
    fn test_variable_init_syncs_adopted_data_before_offsets_watermark_advance() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-adopted-variable".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, FixedBytes<32>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            (journal, _) = journal.append(&FixedBytes::new([1; 32])).await.unwrap();
            (journal, _) = journal.append(&FixedBytes::new([2; 32])).await.unwrap();
            let journal = journal.sync().await.unwrap();
            // Simulate the state left by a crash after item 2's data became visible to recovery,
            // but before the offsets journal's recovery watermark advanced past item 1.
            let journal = journal
                .test_set_offsets_recovery_watermark(1)
                .await
                .unwrap();
            drop(journal);

            // Regression: init used to rebuild and sync offsets through item 2 without first
            // syncing the adopted data range they point at. A sync fault scoped only to the data
            // partition would therefore be missed. With the fix, init must sync data before the
            // rebuilt offsets become durable, so this reopen fails.
            let data_partition = format!("{}{}", cfg.partition, DATA_SUFFIX);
            let context = commonware_runtime::mocks::SyncFaultContext {
                inner: context,
                fail_partition: data_partition,
            };
            assert!(
                Journal::<_, FixedBytes<32>>::init(context.child("second"), cfg.clone())
                    .await
                    .is_err(),
                "init must sync adopted data before advancing rebuilt offsets"
            );
        });
    }

    #[test_traced]
    fn test_variable_append_many_compressed() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "append-many-compressed".into(),
                items_per_section: NZU64!(3),
                compression: Some(1),
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, FixedBytes<32>>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            let items = [
                FixedBytes::new([0; 32]),
                FixedBytes::new([1; 32]),
                FixedBytes::new([2; 32]),
                FixedBytes::new([3; 32]),
                FixedBytes::new([4; 32]),
            ];

            let last;
            (journal, last) = journal.append_many(Many::Flat(&items)).await.unwrap();
            assert_eq!(last, 4);
            for (pos, item) in items.iter().enumerate() {
                assert_eq!(journal.read(pos as u64).await.unwrap(), *item);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prepared_compressed_capacity() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                partition: "prepared-compressed-capacity".into(),
                items_per_section: NZU64!(1024),
                compression: Some(3),
                codec_config: (..).into(),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let journal = Journal::<_, Bytes>::init(context.child("journal"), cfg)
                .await
                .unwrap();

            // A highly compressible large record, small records whose buffer grows
            // geometrically, and small records followed by a large one.
            let large = Bytes::from(vec![0xAB; 1 << 20]);
            let small: Vec<_> = (0..4096)
                .map(|_| {
                    let mut record = vec![0; 64];
                    context.fill_bytes(&mut record);
                    Bytes::from(record)
                })
                .collect();
            let mixed: Vec<_> = small[..64].iter().cloned().chain([large.clone()]).collect();

            // Immediate appends retain capacity even when a deferred batch would be compacted.
            let immediate = journal
                .0
                .prepare_append::<false>(Many::Flat(std::slice::from_ref(&large)))
                .unwrap();
            let len = immediate.encoded.len();
            let spare = immediate.encoded.capacity() - len;
            assert!(spare > PREPARED_SPARE_LIMIT.max(len.saturating_mul(3)));

            // Compaction must not change the frames.
            for batch in [vec![large], small, mixed] {
                let prepared = journal.prepare_append(Many::Flat(&batch)).unwrap();
                let mut expected = Vec::new();
                let mut starts = Vec::new();
                for record in &batch {
                    starts.push(expected.len());
                    let mut frame = Vec::new();
                    encode_frame_into(Some(3), record, &mut frame).unwrap();
                    expected.extend_from_slice(&frame);
                }
                assert_eq!(prepared.encoded, expected);
                assert_eq!(prepared.item_starts, starts);

                let len = prepared.encoded.len();
                let spare = prepared.encoded.capacity() - len;
                assert!(
                    spare <= PREPARED_SPARE_LIMIT.max(len.saturating_mul(3)),
                    "{spare} unused bytes for {len} encoded bytes"
                );
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_compressed_frames_cross_pages() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let cfg = Config {
                partition: "compressed-cross-pages".into(),
                items_per_section: NZU64!(3),
                compression: Some(3),
                codec_config: ((..=4096).into(), ()),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(64),
            };

            // Random items stay larger than a page after compression, so their frames span
            // checksummed page boundaries. Repeated items compress to a few bytes.
            let items: Vec<Vec<u8>> = (0..10)
                .map(|i| {
                    let mut item = vec![i as u8; 1500 + i * 97];
                    if i % 3 != 2 {
                        context.fill_bytes(&mut item);
                    }
                    item
                })
                .collect();
            let mut journal = Journal::<_, Vec<u8>>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for item in &items {
                (journal, _) = journal.append(item).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            drop(journal);

            // Reopen with an empty cache so reads decode frames from the blobs. Sealed sections
            // replay pages directly, and the tail replays through the writer.
            let cfg = Config {
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                ..cfg
            };
            let journal = Journal::<_, Vec<u8>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            {
                let stream = replay_items(
                    &journal,
                    0..journal.bounds().end,
                    NZUsize!(64),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                let mut expected = 0u64;
                while let Some(result) = stream.next().await {
                    let (pos, item) = result.unwrap();
                    assert_eq!(pos, expected);
                    assert_eq!(item, items[pos as usize]);
                    expected += 1;
                }
                assert_eq!(expected, items.len() as u64);
            }
            for (pos, item) in items.iter().enumerate() {
                assert_eq!(&journal.read(pos as u64).await.unwrap(), item);
            }
            let positions: Vec<u64> = (0..items.len() as u64).collect();
            assert_eq!(journal.read_many(&positions).await.unwrap(), items);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_append_many_exceeding_write_buffer_reopens_across_sections() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "append-many-exceeds-buffer".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(512),
                replay_buffer: NZUsize!(512),
            };
            let items = (0..13)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();

            let mut journal =
                Journal::<_, FixedBytes<300>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            let appended;
            (journal, appended) = journal.append_many(Many::Flat(&items)).await.unwrap();
            assert_eq!(appended, 12);
            journal.sync().await.unwrap();

            let journal = Journal::<_, FixedBytes<300>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..13);
            for (pos, item) in items.iter().enumerate() {
                assert_eq!(journal.read(pos as u64).await.unwrap(), *item);
            }
            assert_eq!(
                journal.read_many(&[0, 4, 5, 9, 10, 12]).await.unwrap(),
                vec![
                    items[0].clone(),
                    items[4].clone(),
                    items[5].clone(),
                    items[9].clone(),
                    items[10].clone(),
                    items[12].clone(),
                ]
            );

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_init_at_max_size_rejected() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-max".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // init_at_size rejects a maximal size before opening the offsets checkpoint.
            assert!(matches!(
                Journal::<_, u64>::init_at_size(context.child("max"), cfg, u64::MAX).await,
                Err(Error::SizeOverflow)
            ));
        });
    }

    #[test_traced]
    fn test_variable_append_size_overflow() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "append-size-overflow".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize one item shy of the maximum size.
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("near_max"), cfg, u64::MAX - 1)
                    .await
                    .unwrap();

            // The first append fills the last representable position.
            let appended;
            (journal, appended) = journal.append(&7).await.unwrap();
            assert_eq!(appended, u64::MAX - 1);
            assert_eq!(journal.size(), u64::MAX);

            // The next append would overflow the size; it must return a recoverable error
            // rather than panicking.
            assert!(matches!(journal.append(&8).await, Err(Error::SizeOverflow)));
        });
    }

    #[test_traced]
    fn test_variable_replay_near_max_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay-near-max-size".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("near_max"), cfg, u64::MAX - 1)
                    .await
                    .unwrap();
            let appended;
            (journal, appended) = journal.append(&7).await.unwrap();
            assert_eq!(appended, u64::MAX - 1);

            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let stream = replay_items(
                    &reader,
                    u64::MAX - 1..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                let (pos, item) = stream.next().await.unwrap().unwrap();
                assert_eq!(pos, u64::MAX - 1);
                assert_eq!(item, 7);
                assert!(stream.next().await.is_none());
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_sync_read_preserves_byte_fields() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "sync-read-ownership".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: ((..).into(), ()),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(8)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let value = vec![View::new(1), View::new(2)];
            let mut journal = Journal::<_, Vec<View>>::init(context, cfg).await.unwrap();
            (journal, _) = journal.append(&value).await.unwrap();
            journal = journal.sync().await.unwrap();
            let (journal, reader) = journal.snapshot().await.unwrap();
            drop(reader.read(0).await.unwrap());
            let offset = reader.offsets.try_read_sync(0).unwrap();
            let decoded = reader
                .try_read_frame_sync(0, offset, &mut BytesMut::new())
                .unwrap();
            drop(reader);
            journal.destroy().await.unwrap();
            assert_eq!(decoded.len(), 2);
            for (field, expected) in decoded.iter().zip([1u64, 2]) {
                assert_eq!(field.bytes.as_ref(), &expected.to_be_bytes());
                field.assert_shared();
            }
        });
    }

    #[test_traced]
    fn test_variable_read_many_buffer_len() {
        assert_eq!(read_buffer_len([]), Some(0));
        assert_eq!(read_buffer_len([0, 302, 0, 302]), Some(604));
        assert_eq!(
            read_buffer_len([MAX_ALLOCATION_BYTES - 1, 1]),
            Some(MAX_ALLOCATION_BYTES)
        );
        assert_eq!(read_buffer_len([MAX_ALLOCATION_BYTES, 1]), None);
        assert_eq!(
            read_buffer_len([MAX_ALLOCATION_BYTES, MAX_ALLOCATION_BYTES, 2]),
            None
        );
    }

    #[test_traced]
    fn test_variable_read_many_preserves_byte_fields() {
        deterministic::Runner::default().start(|context| async move {
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(8));
            let cfg = Config {
                partition: "read-many-ownership".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: ((..).into(), ()),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let values: Vec<Vec<View>> = (0..6)
                .map(|position| {
                    (0..40)
                        .map(|field| View::new(position * 40 + field))
                        .collect()
                })
                .collect();
            let mut frame = Vec::new();
            encode_frame_into(None, &values[0], &mut frame).unwrap();
            let frame_len = frame.len();
            let mut journal = Journal::<_, Vec<View>>::init(context, cfg).await.unwrap();
            for value in &values {
                (journal, _) = journal.append(value).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            let (journal, reader) = journal.snapshot().await.unwrap();
            let positions = [0, 1, 2];

            // These frames occupy sealed pages, so clearing the cache forces the async batch.
            page_cache.clear();
            assert!(
                reader
                    .try_read_many_sync(&positions)
                    .iter()
                    .all(Option::is_none)
            );
            let cold = reader.read_many(&positions).await.unwrap();
            let probed: Vec<_> = reader
                .try_read_many_sync(&positions)
                .into_iter()
                .map(|item| item.expect("cached frame is served"))
                .collect();
            let warm = reader.read_many(&positions).await.unwrap();
            drop(reader);
            journal.destroy().await.unwrap();

            // Every frame has a successor in its blob, so all three cold items decode from one
            // batch buffer, and the cached items from one cache read. In both cases adjacent
            // items sit back to back in that buffer.
            for (decoded, shared) in [(cold, 3), (probed, 3), (warm, 3)] {
                assert_eq!(decoded.len(), positions.len());
                for (item, expected) in decoded.iter().zip(&values) {
                    assert_eq!(item.len(), expected.len());
                    for (field, expected) in item.iter().zip(expected) {
                        assert_eq!(field.bytes, expected.bytes);
                    }
                }
                for field in decoded[..shared].iter().flatten() {
                    field.assert_shared();
                }
                for pair in decoded.windows(2) {
                    assert_eq!(
                        pair[1][0].bytes.as_ptr(),
                        pair[0][0].bytes.as_ptr().wrapping_add(frame_len)
                    );
                }
            }
        });
    }

    #[test]
    fn test_variable_frame_span_preserves_byte_fields() {
        let fields = vec![Bytes::from_static(b"hello"), Bytes::from_static(b"world")];
        let mut frame = Vec::new();
        encode_frame_into(None, &fields, &mut frame).unwrap();
        let source = Bytes::from(frame);
        let range = source.as_ptr_range();
        let decoded = decode_frame_span::<Vec<Bytes>>(
            Viewing::new(&source),
            0,
            0,
            &((..).into(), (..).into()),
            false,
        )
        .unwrap();
        assert_eq!(decoded, fields);
        assert!(decoded.iter().all(|field| range.contains(&field.as_ptr())));
    }

    #[test_traced]
    fn test_variable_try_read_many_sync_matches_read_many() {
        // Cached positions are served synchronously and match the async batched read.
        // Positions that fail validation are misses rather than errors.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-sync".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(64)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items = (0..13)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            journal = journal.sync().await.unwrap();

            let positions: Vec<u64> = (0..items.len() as u64).collect();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            // Warm both the offsets and data page caches, then expect every position to be
            // served synchronously.
            let expected = reader.read_many(&positions).await.unwrap();
            let served = reader.try_read_many_sync(&positions);
            assert_eq!(served.len(), positions.len());
            for (item, expected) in served.iter().zip(&expected) {
                assert_eq!(item.as_ref().expect("cached position is served"), expected);
            }

            // Blob-final frames need no successor lookup. Invalid positions are misses
            // without affecting valid positions in the same offsets blob.
            let positions = [0, 4, 6, 9, 11, 12, 13, u64::MAX];
            let before = context.encode();
            let served = reader.try_read_many_sync(&positions);
            assert_eq!(served.len(), positions.len());
            for (&position, item) in positions.iter().zip(&served) {
                if position < items.len() as u64 {
                    assert_eq!(item.as_ref(), Some(&items[position as usize]));
                } else {
                    assert!(item.is_none());
                }
            }
            let after = context.encode();
            assert_eq!(
                counter(&after, "offsets_items_read_total")
                    - counter(&before, "offsets_items_read_total"),
                8
            );
            assert_eq!(
                counter(&after, "j_cache_hits") - counter(&before, "j_cache_hits"),
                6
            );
            drop(served);
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_probe_serves_cached_part_of_a_run() {
        // Only the data page holding item 0 is cached, so a run of consecutive frames is partly
        // cached. Probing the run serves exactly the frames probing each alone serves.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache = CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(64));
            let cfg = Config {
                partition: "probe-run".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: (),
                page_cache: cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items = (0..40)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            journal = journal.sync().await.unwrap();

            let (journal, reader) = journal.snapshot().await.unwrap();
            cache.clear();
            assert_eq!(reader.read(0).await.unwrap(), items[0]);
            let positions: Vec<u64> = (0..30).collect();
            let batched = reader.try_read_many_sync(&positions);
            let alone: Vec<_> = positions
                .iter()
                .map(|&position| reader.try_read_many_sync(&[position]).remove(0))
                .collect();
            assert_eq!(batched, alone);
            assert_eq!(batched[0].as_ref(), Some(&items[0]));
            assert!(batched.iter().any(Option::is_none));
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prune_drops_cached_pages_below_position() {
        // Pruning makes every position below the requested one unreadable and drops the retained
        // blob's cached data and offsets pages holding only such positions. A snapshot taken
        // before the prune keeps the removed blob's pages and still reads every position.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "prune-evicts".into(),
                items_per_section: NZU64!(16),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(256)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items = (0..37)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            journal = journal.sync().await.unwrap();

            // Warm the cache through a snapshot that outlives the prune.
            let snapshot;
            (journal, snapshot) = journal.snapshot().await.unwrap();
            let positions: Vec<u64> = (0..Widen::widen(items.len())).collect();
            assert_eq!(snapshot.read_many(&positions).await.unwrap(), items);
            assert!(
                positions
                    .iter()
                    .all(|&p| snapshot.try_read_sync(p).is_some())
            );

            // Position 30 is the fifteenth item of the second blob, so pruning to it removes
            // the first blob and drops the pages of the second that hold only earlier items.
            // A blob's 16 offsets fill one page plus a partial page, so the full offsets page
            // is dropped while position 30's offset stays readable from the partial page.
            (journal, _) = journal.prune(30).await.unwrap();
            assert_eq!(journal.bounds(), 30..37);
            assert!(matches!(journal.read(29).await, Err(Error::ItemPruned(29))));
            assert!(journal.try_read_sync(29).is_none());
            for (position, item) in items.iter().enumerate().take(16) {
                let position = Widen::widen(position);
                assert_eq!(snapshot.try_read_sync(position).as_ref(), Some(item));
            }
            for position in 16..30 {
                assert!(snapshot.try_read_sync(position).is_none());
            }
            for (position, item) in items.iter().enumerate().skip(30) {
                let position = Widen::widen(position);
                assert_eq!(journal.try_read_sync(position).as_ref(), Some(item));
            }
            assert!(snapshot.offsets.try_read_sync(16).is_none());
            assert!(snapshot.offsets.try_read_sync(30).is_some());

            // The snapshot still reads every position, and the pages the prune dropped stay out
            // of the cache.
            assert_eq!(snapshot.read_many(&positions).await.unwrap(), items);
            for position in 16..30 {
                assert!(snapshot.try_read_sync(position).is_none());
            }
            assert!(snapshot.offsets.try_read_sync(16).is_none());

            // Pruning to the end removes the second blob. The tail becomes the oldest retained
            // blob with every item below the boundary, so all of its full pages are dropped
            // without reading an offset. The snapshot keeps the removed blobs' pages and still
            // reads every position, serving positions 0 through 15 from the cache.
            (journal, _) = journal.prune(37).await.unwrap();
            assert_eq!(journal.bounds(), 37..37);
            assert!(matches!(journal.read(36).await, Err(Error::ItemPruned(36))));
            assert!(journal.try_read_sync(36).is_none());
            for position in 32..37 {
                assert!(snapshot.try_read_sync(position).is_none());
            }
            assert_eq!(snapshot.read_many(&positions).await.unwrap(), items);
            for position in 32..37 {
                assert!(snapshot.try_read_sync(position).is_none());
            }

            drop(snapshot);
            journal.destroy().await.unwrap();
        });
    }

    /// Every read path rejects a position below the pruning boundary whose data and offsets
    /// pages stay cached, while a snapshot taken before the prune still serves it from the
    /// cache.
    #[test_traced]
    fn test_variable_prune_rejects_cached_items_below_position() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Sixteen 9-byte frames and sixteen 8-byte offsets per blob each fill one page
            // plus a partial page.
            let cfg = Config {
                partition: "prune-rejects-cached".into(),
                items_per_section: NZU64!(16),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(16)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..37u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Warm the cache through a snapshot that outlives the prune.
            let snapshot;
            (journal, snapshot) = journal.snapshot().await.unwrap();
            let positions: Vec<u64> = (0..37).collect();
            snapshot.read_many(&positions).await.unwrap();

            // Position 20 is the fifth item of the second blob. Pruning to it removes the first
            // blob and drops no page of the second, because items 16 through 19 share their
            // data page and their offsets page with item 20.
            (journal, _) = journal.prune(20).await.unwrap();
            assert_eq!(journal.bounds(), 20..37);
            let below: Vec<u64> = (16..20).collect();
            for &position in &below {
                assert_eq!(snapshot.try_read_sync(position), Some(position * 100));
                assert!(matches!(
                    journal.read(position).await,
                    Err(Error::ItemPruned(p)) if p == position
                ));
                assert!(journal.try_read_sync(position).is_none());
            }
            assert!(matches!(
                journal.read_many(&below).await,
                Err(Error::ItemPruned(16))
            ));
            assert_eq!(
                journal.try_read_many_sync(&[19, 20]),
                vec![None, Some(2000)]
            );
            assert!(matches!(
                journal
                    .replay(16..37, NZUsize!(1024), ReadOptions::default())
                    .await,
                Err(Error::ItemPruned(16))
            ));

            drop(snapshot);
            journal.destroy().await.unwrap();
        });
    }

    /// A prune to the first item of a blob finds that item at byte 0 of its data blob, so it
    /// succeeds on a cold cache while every storage read fails.
    #[test_traced]
    fn test_variable_prune_reads_nothing() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let target = 16;
            let config = || Config {
                partition: "prune-reads-nothing".into(),
                items_per_section: NZU64!(16),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(256)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items = (0..37)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("seed"), config())
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            journal = journal.sync().await.unwrap();
            drop(journal);

            // Reopening leaves the target's offset uncached.
            let journal = Journal::<_, FixedBytes<300>>::init(context.child("reopen"), config())
                .await
                .unwrap();
            assert!(journal.0.offsets.reader().try_read_sync(target).is_none());

            context.storage().set_read_rate(Some(probability!(1.0)));
            let (journal, pruned) = journal.prune(target).await.unwrap();
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            assert!(pruned);
            assert_eq!(journal.bounds(), target..37);
            assert_eq!(journal.read(target).await.unwrap(), items[target as usize]);
            journal.destroy().await.unwrap();
        });
    }

    /// A prune that releases no blob and leaves the boundary where it was reads nothing, so it
    /// succeeds while every storage read fails even when the boundary's offset is not cached.
    #[test_traced]
    fn test_variable_prune_keeping_boundary_reads_nothing() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let config = || Config {
                partition: "prune-keeping-boundary".into(),
                items_per_section: NZU64!(16),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let items = (0..37)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("seed"), config())
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            journal = journal.sync().await.unwrap();
            drop(journal);

            // Reopen with a cold cache and prune inside the second blob, which reads the
            // boundary's offset from storage. Reading later items then evicts that offset's page
            // from the small cache.
            let mut journal =
                Journal::<_, FixedBytes<300>>::init(context.child("reopen"), config())
                    .await
                    .unwrap();
            let pruned;
            (journal, pruned) = journal.prune(20).await.unwrap();
            assert!(pruned);
            for position in 28..37 {
                assert_eq!(
                    journal.read(position).await.unwrap(),
                    items[position as usize]
                );
            }
            assert!(journal.0.offsets.reader().try_read_sync(20).is_none());

            // Pruning to the boundary again, or below it, moves nothing.
            context.storage().set_read_rate(Some(probability!(1.0)));
            for target in [20, 5] {
                let pruned;
                (journal, pruned) = journal.prune(target).await.unwrap();
                assert!(!pruned);
                assert_eq!(journal.bounds(), 20..37);
            }
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            assert_eq!(journal.read(20).await.unwrap(), items[20]);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prune_reads_uncached_boundary_offset() {
        // A prune whose boundary offset is not cached reads it from storage and prunes the oldest
        // retained data blob. A snapshot taken before the prune reads the pruned items without
        // caching their pages, while reads at and above the boundary cache theirs.
        fn config() -> Config<()> {
            Config {
                partition: "prune-uncached-offset".into(),
                items_per_section: NZU64!(16),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(256)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            }
        }

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Sections of 16 items put positions 0-15, 16-31, and 32-36 in three data blobs.
            let items = (0..37)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("seed"), config())
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            journal = journal.sync().await.unwrap();
            drop(journal);

            // Reopening with a cold cache leaves the full offsets page holding position 20's
            // offset uncached. The boundary sits in a full page because offsets in a blob's
            // partial last page stay in memory.
            let mut journal =
                Journal::<_, FixedBytes<300>>::init(context.child("reopen"), config())
                    .await
                    .unwrap();
            assert!(journal.0.offsets.reader().try_read_sync(20).is_none());

            // Prune to 20, removing the first blob, while a snapshot taken before the prune keeps
            // the old boundary.
            let snapshot;
            (journal, snapshot) = journal.snapshot().await.unwrap();
            (journal, _) = journal.prune(20).await.unwrap();
            assert_eq!(journal.bounds(), 20..37);

            // The snapshot reads items 16 through 18 from storage. Their data pages lie below the
            // boundary's offset, so they stay out of the cache.
            for (position, item) in items.iter().enumerate().take(19).skip(16) {
                let position = Widen::widen(position);
                assert_eq!(&snapshot.read(position).await.unwrap(), item);
                let offset = snapshot.offsets.read(position).await.unwrap();
                assert!(
                    snapshot
                        .try_read_frame_sync(position, offset, &mut BytesMut::new())
                        .is_none()
                );
            }

            // Reading the second blob's retained items caches their pages.
            for (position, item) in items.iter().enumerate().take(32).skip(20) {
                let position = Widen::widen(position);
                assert_eq!(&journal.read(position).await.unwrap(), item);
                assert_eq!(journal.try_read_sync(position).as_ref(), Some(item));
            }

            drop(snapshot);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    #[should_panic(expected = "positions must be strictly increasing")]
    fn test_variable_read_many_rejects_unsorted_positions() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-unsorted".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..5u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            let (_journal, reader) = journal.snapshot().await.unwrap();
            let _ = reader.read_many(&[2, 1]).await;
        });
    }

    #[test_traced]
    #[should_panic(expected = "positions must be strictly increasing")]
    fn test_variable_read_many_rejects_duplicate_positions() {
        // Duplicates are not strictly increasing either.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-duplicate".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..5u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            let (_journal, reader) = journal.snapshot().await.unwrap();
            let _ = reader.read_many(&[1, 1]).await;
        });
    }

    #[test_traced]
    fn test_variable_probe_then_read_many_matches_read_many() {
        // A probe completed by one batched read over its declined positions returns the same
        // items as read_many, cold and warm.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-probe-complete".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..12u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            let positions: Vec<u64> = (0..12).collect();
            let expected: Vec<u64> = (0..12).map(|i| i * 100).collect();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            for _ in 0..2 {
                let mut served = reader.try_read_many_sync(&positions);
                let misses: Vec<u64> = positions
                    .iter()
                    .zip(&served)
                    .filter_map(|(&pos, item)| item.is_none().then_some(pos))
                    .collect();
                let mut fetched = reader.read_many(&misses).await.unwrap().into_iter();
                for item in served.iter_mut().filter(|item| item.is_none()) {
                    *item = fetched.next();
                }
                let completed: Vec<_> = served.into_iter().map(Option::unwrap).collect();
                assert_eq!(completed, expected);
            }
            assert_eq!(reader.read_many(&positions).await.unwrap(), expected);
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_reuses_probed_offset() {
        // read_many's sync pass resolves frame offsets even when the frame itself misses. The
        // completion must reuse them instead of consulting the offsets journal again.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Sections of 128 make section 0's offsets exactly fill two flushed pages, so a
            // section-0 offset lookup can genuinely miss (a sealed blob serves a partial
            // trailing page from memory, never the page cache).
            let cfg = Config {
                partition: "read-many-offset-reuse".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(4)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..140)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            journal = journal.sync().await.unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();

            // Position 0's frame page already left the 4-page cache during the writes. Its
            // single Small slot evicts each flushed page when the next one arrives. Churn the
            // cache with section-1 frames (five data pages), then warm the offsets page shared
            // by positions 0..64 without touching position 0's frame page (302-byte frames put
            // frame 0 in page 0 and frame 4 in page 2).
            let (items, _) = reader.probe_parts::<FixedBytes<300>>(&[0], &());
            assert!(items[0].is_none());
            reader
                .read_many(&(128..136).collect::<Vec<u64>>())
                .await
                .unwrap();
            reader.read(4).await.unwrap();

            // The sync pass resolves position 0's offset but cannot serve its frame.
            let (items, misses) = reader.probe_parts::<FixedBytes<300>>(&[0], &());
            assert!(items[0].is_none());
            assert_eq!(misses[0].offset, Some(0));

            // read_many consults the offsets journal only in its sync pass (position 0 and
            // its successor, both cache hits): completion reuses the carried offset rather
            // than resolving it again.
            let before = context.encode();
            assert_eq!(
                reader.read_many(&[0]).await.unwrap(),
                vec![appended[0].clone()]
            );
            let after = context.encode();
            assert_eq!(
                counter(&after, "offsets_items_read_total"),
                counter(&before, "offsets_items_read_total") + 2
            );
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_reuses_probed_successor() {
        // A frame's extent comes from two offsets entries. When the sync pass finds only the
        // successor's (its own page is cold while the next page is warm), completion must keep
        // it and fetch just the start.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Sections of 128 fill two whole offsets pages that the cache can evict, and a
            // 512-byte page holds 64 offsets, so positions 63 and 64 sit on different pages.
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16));
            let cfg = Config {
                partition: "read-many-successor-reuse".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..128)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();

            // Warm only the offsets page holding position 64, leaving position 63's offset and
            // frame cold.
            page_cache.clear();
            reader.offsets.read(64).await.unwrap();
            assert!(reader.offsets.try_read_sync(63).is_none());
            assert!(reader.offsets.try_read_sync(64).is_some());
            let (items, misses) = reader.probe_parts::<FixedBytes<300>>(&[63], &());
            assert!(items[0].is_none());
            assert!(misses[0].offset.is_none());
            assert!(misses[0].end.is_some());

            // The sync pass reads the successor's offset and completion reads only the start.
            let before = context.encode();
            assert_eq!(
                reader.read_many(&[63]).await.unwrap(),
                vec![appended[63].clone()]
            );
            let after = context.encode();
            assert_eq!(
                counter(&after, "offsets_items_read_total"),
                counter(&before, "offsets_items_read_total") + 2
            );
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_cached_frame_with_cold_successor() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16));
            let cfg = Config {
                partition: "read-many-cached-frame-cold-successor".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..128)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();

            // Position 62 spans both data pages needed by frames 62 and 63. Its offset page
            // holds entries 0 through 63, so reading it leaves position 64's offset cold.
            page_cache.clear();
            assert_eq!(reader.read(62).await.unwrap(), appended[62]);
            assert!(reader.offsets.try_read_sync(63).is_some());
            assert!(reader.offsets.try_read_sync(64).is_none());
            assert_eq!(reader.try_read_sync(63), Some(appended[63].clone()));

            recordings.clear();
            let before = context.encode();
            let positions = [62, 63];
            let expected = &appended[62..64];
            assert_eq!(
                reader.try_read_many_sync(&positions),
                expected.iter().cloned().map(Some).collect::<Vec<_>>()
            );
            assert_eq!(reader.read_many(&positions).await.unwrap(), expected);
            let after = context.encode();
            assert_eq!(
                counter(&after, "j_cache_hits") - counter(&before, "j_cache_hits"),
                4
            );
            let recorded = recordings.snapshot();
            assert!(recorded.reads.is_empty());
            assert!(recorded.batches.is_empty());
            assert!(reader.offsets.try_read_sync(64).is_none());

            // Frame 63's cached prefix bounds the next range even though offset 64 is cold.
            let start = reader.offsets.try_read_sync(63).unwrap();
            let len = start - reader.offsets.try_read_sync(62).unwrap();
            let ranges = |next| {
                reader.cached_frame_extents(
                    &[63, 65],
                    &[63, 64, 65, 66],
                    &[Some(start), None, Some(next), Some(next + len)],
                )
            };
            assert!(ranges(start).is_empty());
            assert!(ranges(start + len - 1).is_empty());
            assert_eq!(ranges(start + len).len(), 2);
            assert_eq!(ranges(start + len + 1).len(), 2);

            assert_eq!(
                reader.try_read_many_sync(&[63, 64]),
                vec![Some(appended[63].clone()), None]
            );
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_last_frame_uses_blob_size() {
        // A blob's last readable frame has no successor offset, so its extent ends at the
        // reader's blob size. A snapshot keeps the size it was taken at while the journal grows,
        // and a reopen capped at four items ends the blob after frame 3.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16));
            let cfg = Config {
                partition: "read-many-last-frame".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..6)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg.clone())
                .await
                .unwrap();
            (journal, _) = journal
                .append_many(Many::Flat(&appended[..4]))
                .await
                .unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            (journal, _) = journal
                .append_many(Many::Flat(&appended[4..]))
                .await
                .unwrap();

            // Frame 3 straddles cold page 1 and the snapshot's in-memory partial page, so its read
            // goes through the batched read. Its extent ends at the blob size the snapshot was
            // taken at.
            page_cache.clear();
            assert_eq!(reader.try_read_many_sync(&[2, 3]), vec![None, None]);
            assert_eq!(reader.read_many(&[2, 3]).await.unwrap(), appended[2..4]);
            assert_eq!(
                reader.try_read_many_sync(&[3]),
                vec![Some(appended[3].clone())]
            );
            drop(reader);
            journal = journal.sync().await.unwrap();
            drop(journal);

            // A reopen capped at four items discards frames 4 and 5, so frame 3 again ends at the
            // blob's size.
            let mut journal =
                Journal::<_, FixedBytes<300>>::init_at_most(context.child("j"), cfg, 4)
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), 0..4);
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            page_cache.clear();
            assert_eq!(reader.try_read_many_sync(&[3]), vec![None]);
            assert_eq!(reader.read_many(&[3]).await.unwrap(), appended[3..4]);
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_rejects_inconsistent_offsets() {
        // Offsets that run backwards, overlap, or point past the blob must never reach the batched
        // read. The sync pass serves nothing from a batch that holds one, and completion reports it
        // as `Error::Corruption` once it sees every frame's extent. A successor offset that only
        // disagrees with the frame's own length prefix is caught when the frame decodes.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16));
            let cfg = Config {
                partition: "read-many-inconsistent".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..4)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            journal = journal.sync().await.unwrap();

            // Pair the real data with an offsets journal of the test's choosing. Frames are
            // 302 bytes, so the consistent offsets are 0, 302, 604 and 906.
            let tampered = |label: &'static str, offsets: &'static [u64]| {
                let context = context.child(label);
                async move {
                    let offsets_cfg = fixed::Config {
                        partition: format!("read-many-inconsistent-{label}"),
                        items_per_blob: NZU64!(128),
                        page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16)),
                        write_buffer: NZUsize!(1024),
                        replay_buffer: NZUsize!(1024),
                    };
                    let mut offsets_journal = fixed::Journal::<_, u64>::init(context, offsets_cfg)
                        .await
                        .unwrap();
                    (offsets_journal, _) = offsets_journal
                        .append_many(Many::Flat(offsets))
                        .await
                        .unwrap();
                    let (_, offsets) = offsets_journal.snapshot().await.unwrap();
                    offsets
                }
            };
            let reader = |offsets| Reader::<_, FixedBytes<300>> {
                data: journal.0.blobs.reader(),
                bounds: 0..4,
                offsets,
                items_per_blob: NZU64!(128),
                codec_config: (),
                compressed: false,
                metrics: journal.0.metrics.clone(),
            };

            // Frame 1 would end at offset 100, before it starts, and frame 2 would start inside
            // frame 0. The sync pass serves none of frames 0 to 2, and completion reports
            // corruption. Without frame 1 in the request, completion rejects the overlap alone.
            let backwards = reader(tampered("backwards", &[0, 302, 100, 906]).await);
            assert_eq!(
                backwards.try_read_many_sync(&[0, 1, 2]),
                vec![None, None, None]
            );
            assert!(matches!(
                backwards.read_many(&[0, 1, 2]).await,
                Err(Error::Corruption(_))
            ));
            page_cache.clear();
            assert!(matches!(
                backwards.read_many(&[0, 2]).await,
                Err(Error::Corruption(_))
            ));

            // Frame 2 claims frame 0's bytes. The overlap must be reported whether frame 0 is cold
            // or cached, and a cached frame 0 is not served from a batch that holds the overlap.
            let aliased = reader(tampered("aliased", &[0, 302, 0, 302]).await);
            page_cache.clear();
            assert!(matches!(
                aliased.read_many(&[0, 2]).await,
                Err(Error::Corruption(_))
            ));
            assert_eq!(aliased.read_many(&[0]).await.unwrap(), appended[0..1]);
            assert_eq!(aliased.try_read_many_sync(&[0, 2]), vec![None, None]);
            assert!(matches!(
                aliased.read_many(&[0, 2]).await,
                Err(Error::Corruption(_))
            ));

            // Frame 2's successor offset lies far past the blob.
            let oversized = reader(tampered("oversized", &[0, 302, 604, u64::MAX / 2]).await);
            assert_eq!(oversized.try_read_many_sync(&[2]), vec![None]);
            assert!(matches!(
                oversized.read_many(&[2]).await,
                Err(Error::Corruption(_))
            ));

            // Frame 1's successor offset is one byte short of the frame. Only the frame's own
            // length prefix reveals that.
            let short = reader(tampered("short", &[0, 302, 603, 906]).await);
            assert_eq!(short.try_read_many_sync(&[1]), vec![None]);
            assert!(matches!(
                short.read_many(&[1]).await,
                Err(Error::OffsetDataMismatch {
                    section: 0,
                    offset: 302,
                    expected_len: 301,
                    actual_len: 302,
                })
            ));
            drop(backwards);
            drop(aliased);
            drop(oversized);
            drop(short);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_rejects_overlapping_prefix_frame() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-overlapping-prefix".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..128)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            journal = journal.sync().await.unwrap();

            // Frames are 302 bytes. Point frame 63 at frame 0's bytes.
            let mut offsets: Vec<u64> = (0..128).map(|i| i * 302).collect();
            offsets[63] = 0;
            // One offset per page lets either frame's successor be cold independently.
            let offsets_cache = CacheRef::new(NZU16!(8), NZUsize!(16));
            let mut offsets_journal = fixed::Journal::<_, u64>::init(
                context.child("offsets"),
                fixed::Config {
                    partition: "read-many-overlapping-prefix-offsets".into(),
                    items_per_blob: NZU64!(128),
                    page_cache: offsets_cache.clone(),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
            )
            .await
            .unwrap();
            (offsets_journal, _) = offsets_journal
                .append_many(Many::Flat(&offsets))
                .await
                .unwrap();
            let (_, offsets) = offsets_journal.snapshot().await.unwrap();
            let reader = Reader::<_, FixedBytes<300>> {
                data: journal.0.blobs.reader(),
                bounds: 0..128,
                offsets,
                items_per_blob: NZU64!(128),
                codec_config: (),
                compressed: false,
                metrics: journal.0.metrics.clone(),
            };

            // The overlap must be rejected whether the first or the second frame uses its prefix.
            assert_eq!(reader.read(0).await.unwrap(), appended[0]);
            for (warm_end, cold_end) in [(1, 64), (64, 1)] {
                offsets_cache.clear();
                for position in [0, 63, warm_end] {
                    reader.offsets.read(position).await.unwrap();
                }
                assert_eq!(reader.try_read_sync(0), Some(appended[0].clone()));
                assert!(reader.offsets.try_read_sync(warm_end).is_some());
                assert!(reader.offsets.try_read_sync(cold_end).is_none());
                assert_eq!(reader.try_read_many_sync(&[0, 63]), vec![None, None]);
                assert!(matches!(
                    reader.read_many(&[0, 63]).await,
                    Err(Error::Corruption(_))
                ));
            }
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_batches_cold_misses() {
        // Cold frames in one data blob, its last readable frame included, must be read with one
        // batched blob read of the pages they need and no single-page reads.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16));
            let cfg = Config {
                partition: "read-many-batches".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..4)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            journal = journal.sync().await.unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();

            // Frame 0 lies in page 0. Frame 3 is the last readable frame and straddles page 1 and
            // the in-memory partial page. With both pages cold and the offsets warm, the only blob
            // access must be one batched read of those two pages.
            page_cache.clear();
            reader
                .offsets
                .read_many_inner::<u64>(&[0, 1, 3])
                .await
                .unwrap();
            recordings.clear();
            assert_eq!(
                reader.read_many(&[0, 3]).await.unwrap(),
                vec![appended[0].clone(), appended[3].clone()]
            );
            let snapshot = recordings.snapshot();
            assert_eq!(snapshot.batches, vec![2]);
            assert_eq!(snapshot.reads.len(), 2);
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_consecutive_after_reopen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-consecutive-after-reopen".into(),
                items_per_section: NZU64!(20),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            let cfg = Config {
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                ..cfg
            };
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            let positions: Vec<u64> = (3..10).collect();
            let items = reader.read_many(&positions).await.unwrap();
            assert_eq!(items, vec![300, 400, 500, 600, 700, 800, 900]);
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_scattered_single_runs_across_blobs() {
        // Read a batch where cache hits are interleaved with non-consecutive misses spanning
        // several blobs. Each blob's misses are fetched in one batched read, and every item
        // must land in the correct result slot between the cached items. Every item's payload
        // encodes its position, so a wrong frame boundary or a misplaced result fails the value
        // assertions.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "read-many-scattered-runs".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Each item's frame is 302 bytes, so a 5-item blob spans two full 512-byte pages plus
            // a partial page. Full pages are served through the page cache and go cold on reopen,
            // which is what lets this test stage misses at all.
            let items = (0..30)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal =
                Journal::<_, FixedBytes<300>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            for item in &items {
                (journal, _) = journal.append(item).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Reopen with a fresh page cache so sealed-blob full pages are cold.
            let cfg = Config {
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16)),
                ..cfg
            };
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("second"), cfg)
                .await
                .unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();

            // Warm blobs 1 (positions 5..10) and 3 (positions 15..20) with one read each. The
            // faulted pages cover the neighboring positions asserted below.
            reader.read(6).await.unwrap();
            reader.read(16).await.unwrap();

            // Prove the interleave the batch will see: warm-blob positions are sync hits, and the
            // scattered positions in blobs 0, 2, and 4 are misses. The hit pass in read_many runs
            // before any miss I/O, so this is exactly the hit/miss split the call resolves.
            for hit in [5, 6, 15, 17] {
                assert!(reader.try_read_sync(hit).is_some(), "position {hit}");
            }
            let misses = [0, 3, 10, 12, 20, 21, 23];
            for miss in misses {
                assert!(reader.try_read_sync(miss).is_none(), "position {miss}");
            }

            // The misses form five single frames and one adjacent pair ([20, 21]) across three
            // blobs, with hits interleaved between them.
            let positions = [0, 3, 5, 6, 10, 12, 15, 17, 20, 21, 23];
            let expected: Vec<_> = positions
                .iter()
                .map(|&p| items[p as usize].clone())
                .collect();
            let before = context.encode();
            assert_eq!(reader.read_many(&positions).await.unwrap(), expected);

            // The batch's hit/miss accounting must match the staged interleave exactly.
            let after = context.encode();
            assert_eq!(
                counter(&after, "second_cache_hits") - counter(&before, "second_cache_hits"),
                4
            );
            assert_eq!(
                counter(&after, "second_cache_misses") - counter(&before, "second_cache_misses"),
                misses.len() as u64
            );

            // A second pass serves the now-cached positions through the hit path and must agree.
            let before = context.encode();
            assert_eq!(reader.read_many(&positions).await.unwrap(), expected);
            let after = context.encode();
            assert_eq!(
                counter(&after, "second_cache_hits") - counter(&before, "second_cache_hits"),
                positions.len() as u64
            );
            assert_eq!(
                counter(&after, "second_cache_misses"),
                counter(&before, "second_cache_misses")
            );
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_read_many_cold_offsets_across_blobs() {
        // Completion looks up every start and end the sync pass did not find. Adjacent cold
        // positions share a lookup (p's end is p + 1's start), so the list must be deduplicated
        // before the offsets journal's batched read. The batch mixes adjacent and scattered
        // positions, blob-final frames (127, 255) and the journal's final frame (257) across
        // three blobs, with every item's payload encoding its position.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let page_cache = CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(256));
            let cfg = Config {
                partition: "read-many-cold-offsets".into(),
                items_per_section: NZU64!(128),
                compression: None,
                codec_config: (),
                page_cache: page_cache.clone(),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..258u64)
                .map(|p| {
                    let mut bytes = [p as u8; 300];
                    bytes[..8].copy_from_slice(&p.to_be_bytes());
                    FixedBytes::new(bytes)
                })
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            let positions = [0, 1, 3, 62, 63, 64, 65, 126, 127, 128, 129, 255, 256, 257];
            let expected: Vec<_> = positions
                .iter()
                .map(|&p| appended[p as usize].clone())
                .collect();

            // With the cache cold, only the tail blob's offsets (held in memory) are found.
            page_cache.clear();
            let (items, misses) = reader.probe_parts::<FixedBytes<300>>(&positions, &());
            assert!(items.iter().all(Option::is_none));
            let miss = |p: u64| misses.iter().find(|miss| miss.position == p).unwrap();
            assert!(miss(0).offset.is_none() && miss(0).end.is_none());
            assert!(miss(255).offset.is_none() && miss(255).end.is_none());
            assert!(miss(257).offset.is_some() && miss(257).end.is_none());
            assert_eq!(
                complete(&reader, items, misses, &()).await.unwrap(),
                expected
            );

            // With only the offsets page for positions 64 to 127 warm, position 63 knows its end
            // but not its start, 64 to 126 know both, and 127 knows only its start because it
            // ends its blob.
            page_cache.clear();
            reader.offsets.read(64).await.unwrap();
            let (items, misses) = reader.probe_parts::<FixedBytes<300>>(&positions, &());
            assert!(items.iter().all(Option::is_none));
            let miss = |p: u64| misses.iter().find(|miss| miss.position == p).unwrap();
            assert!(miss(63).offset.is_none() && miss(63).end.is_some());
            assert!(miss(64).offset.is_some() && miss(64).end.is_some());
            assert!(miss(127).offset.is_some() && miss(127).end.is_none());
            assert_eq!(
                complete(&reader, items, misses, &()).await.unwrap(),
                expected
            );
            drop(reader);

            journal.destroy().await.unwrap();
        });
    }

    /// Test that complete offsets partition loss after pruning is detected as unrecoverable.
    ///
    /// When the offsets partition is completely lost and the data has been pruned, we cannot
    /// rebuild the index with correct position alignment (would require creating placeholder blobs).
    /// This is a genuine external failure that should be detected and reported clearly.
    #[test_traced]
    fn test_variable_offsets_partition_loss_after_prune_unrecoverable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "offsets-loss-after-prune".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 40 items across 4 blobs (0-3)
            for i in 0..40u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Prune to position 20 (removes blobs 0-1, keeps blobs 2-3)
            let (journal, _) = journal.prune(20).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.start, 20);
            assert_eq!(bounds.end, 40);

            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Remove both the offsets data partition and its metadata partition
            context
                .remove(&format!("{}-blobs", cfg.offsets_partition()), None)
                .await
                .expect("Failed to remove offsets blobs partition");
            context
                .remove(&format!("{}-metadata", cfg.offsets_partition()), None)
                .await
                .expect("Failed to remove offsets metadata partition");

            // Without the offsets partition the pruned prefix cannot be reconciled, so init reports
            // corruption.
            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    /// Test that init aligns state when data is pruned/lost but offsets survives.
    ///
    /// This handles both:
    /// 1. Crash during prune-all (data pruned, offsets not yet)
    /// 2. External data partition loss
    ///
    /// In both cases, we align by pruning offsets to match.
    #[test_traced]
    fn test_variable_align_data_offsets_mismatch() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "data-loss-test".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut variable = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 20 items across 2 blobs
            for i in 0..20u64 {
                (variable, _) = variable.append(&(i * 100)).await.unwrap();
            }

            let variable = variable.sync().await.unwrap();
            drop(variable);

            // Lose the data partition while the offsets still describe every item.
            context
                .remove(&cfg.data_partition(), None)
                .await
                .expect("Failed to remove data partition");

            // Init aligns the offsets to the missing data, so the size survives but every item is
            // pruned.
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .expect("Should align offsets to match empty data");

            // Size should be preserved
            assert_eq!(journal.size(), 20);

            // But no items remain (both journals pruned)
            assert!(journal.bounds().is_empty());

            // All reads should fail with ItemPruned
            for i in 0..20 {
                assert!(matches!(
                    journal.read(i).await,
                    Err(crate::journal::Error::ItemPruned(_))
                ));
            }

            // Can append new data starting at position 20
            let pos;
            (journal, pos) = journal.append(&999).await.unwrap();
            assert_eq!(pos, 20);
            assert_eq!(journal.read(20).await.unwrap(), 999);

            journal.destroy().await.unwrap();
        });
    }

    /// Replay yields exactly the requested positions, spanning blob boundaries, and
    /// validates the range against `bounds()`.
    #[test_traced]
    fn test_variable_replay_range() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay-range".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context, cfg).await.unwrap();

            // Append 40 items across 4 blobs.
            for i in 0..40u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // A mid-journal range crossing blob boundaries yields exactly [start, end).
            {
                let stream = replay_items(&journal, 7..25, NZUsize!(20), ReadOptions::default())
                    .await
                    .unwrap();
                futures::pin_mut!(stream);
                for i in 7..25u64 {
                    let (pos, item) = stream.next().await.unwrap().unwrap();
                    assert_eq!(pos, i);
                    assert_eq!(item, i * 100);
                }
                assert!(stream.next().await.is_none());
            }

            // An empty range yields an empty stream.
            {
                let stream = replay_items(&journal, 5..5, NZUsize!(20), ReadOptions::default())
                    .await
                    .unwrap();
                futures::pin_mut!(stream);
                assert!(stream.next().await.is_none());
            }

            // A range past the journal's end is rejected.
            let res = replay_items(&journal, 0..41, NZUsize!(20), ReadOptions::default())
                .await
                .map(|_| ());
            assert!(matches!(
                res,
                Err(crate::journal::Error::ItemOutOfRange(41))
            ));

            // An inverted range is rejected.
            #[allow(clippy::reversed_empty_ranges)]
            let res = replay_items(&journal, 10..5, NZUsize!(20), ReadOptions::default())
                .await
                .map(|_| ());
            assert!(matches!(
                res,
                Err(crate::journal::Error::ItemOutOfRange(10))
            ));

            journal.destroy().await.unwrap();
        });
    }

    /// A replay of part of a journal reads the pages that hold that part and none after them,
    /// however large its buffer.
    #[test_traced]
    fn test_variable_replay_reads_only_its_range() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Two blobs of 1,000 frames each, written and reopened so that the replay reads
            // every page from storage.
            let cfg = Config {
                partition: "replay-reads".into(),
                items_per_section: NZU64!(1000),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(4)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("writer"), cfg.clone())
                .await
                .unwrap();
            for i in 0..2000u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            drop(journal.sync().await.unwrap());
            let journal = Journal::<_, u64>::init(context.child("reader"), cfg)
                .await
                .unwrap();

            // The stored data pages that hold frames `[start, end)` of one blob. A frame is a
            // length byte and the eight bytes of its item. A blob's frames end inside a page,
            // which is held in memory and never read.
            const FRAME: u64 = 9;
            let page = PAGE_SIZE.get() as u64;
            let physical_page = page + commonware_runtime::buffer::paged::CHECKSUM_SIZE;
            let stored = 1000 * FRAME / page;
            let pages = |start: u64, end: u64| {
                (end * FRAME).div_ceil(page).min(stored) - start * FRAME / page
            };

            // The offsets pages that hold the eight-byte entry of position `pos`.
            let entry = |pos: u64| {
                let at = pos % 1000 * 8;
                (at + 8).div_ceil(page) - at / page
            };

            // Ranges inside a blob, up to the end of a blob, and across two blobs. A replay
            // also looks up where its first frame starts and, unless its range ends with a
            // blob, where its last one ends.
            for (range, data_pages, lookup_pages) in [
                (100..110u64, pages(100, 110), entry(100) + entry(110)),
                (990..1000, pages(990, 1000), entry(990)),
                (
                    995..1010,
                    pages(995, 1000) + pages(0, 10),
                    entry(995) + entry(1010),
                ),
            ] {
                let before = context.encode();
                {
                    let stream = replay_items(
                        &journal,
                        range.clone(),
                        NZUsize!(1 << 16),
                        ReadOptions::DONT_CACHE,
                    )
                    .await
                    .unwrap();
                    futures::pin_mut!(stream);
                    for i in range.clone() {
                        let (pos, item) = stream.next().await.unwrap().unwrap();
                        assert_eq!(pos, i);
                        assert_eq!(item, i * 100);
                    }
                    assert!(stream.next().await.is_none());
                }
                let after = context.encode();
                let read =
                    counter(&after, "storage_read_bytes") - counter(&before, "storage_read_bytes");

                // Every data page is read. An offsets page may already be cached.
                assert!(
                    read >= data_pages * physical_page
                        && read <= (data_pages + lookup_pages) * physical_page,
                    "range {range:?} read {read} bytes"
                );
            }

            journal.destroy().await.unwrap();
        });
    }

    /// Replay every range of `journal`, whose item at position `i` is `i`, and check that each
    /// yields exactly its items.
    async fn check_every_range(journal: &Journal<deterministic::Context, u8>) {
        let end = journal.bounds().end;
        for start in 0..=end {
            for stop in start..=end {
                let stream =
                    replay_items(journal, start..stop, NZUsize!(64), ReadOptions::DONT_CACHE)
                        .await
                        .unwrap();
                futures::pin_mut!(stream);
                for i in start..stop {
                    let (pos, item) = stream.next().await.unwrap().unwrap();
                    assert_eq!((pos, item), (i, i as u8), "range {start}..{stop}");
                }
                assert!(stream.next().await.is_none(), "range {start}..{stop}");

                // The visitor must see the same bytes even when the frames are compressed.
                check_encoded_replay(journal, start..stop, NZUsize!(64), |pos| [pos as u8]).await;
            }
        }
    }

    #[test]
    fn replay_reports_a_cut_frame_header_as_corruption() {
        deterministic::Runner::default().start(|context| async move {
            // The first 143-byte frame leaves one byte of the ninth page for
            // the second frame's two-byte header. Seal the blob and sync its successor.
            let cfg = initialization_cfg("cut-header", 2);
            let item = FixedBytes::new([7u8; 141]);
            let mut journal = Journal::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            for _ in 0..3 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            drop(journal.sync().await.unwrap());

            // Keep the complete pages through that first header byte, including their checksums.
            let (blob, _) = context
                .open(&cfg.data_partition(), &0u64.to_be_bytes())
                .await
                .unwrap();
            blob.resize(9 * (16 + commonware_runtime::buffer::paged::CHECKSUM_SIZE))
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);
            let journal = Journal::<_, FixedBytes<141>>::init(context.child("reopen"), cfg)
                .await
                .unwrap();

            // Both replays deliver the first item, then fail on the incomplete header.
            let stream = journal
                .replay(0..2, NZUsize!(16), ReadOptions::default())
                .await
                .unwrap();
            futures::pin_mut!(stream);
            assert_eq!(stream.next().await.unwrap().unwrap().items, [item]);
            assert!(matches!(
                stream.next().await.unwrap(),
                Err(Error::Corruption(_))
            ));
            assert!(stream.next().await.is_none());
            let mut visited = Vec::new();
            let result = journal
                .replay_encoded(
                    0..2,
                    NZUsize!(16),
                    ReadOptions::default(),
                    |pos, bytes, ()| {
                        visited.push((pos, bytes.to_vec()));
                        Ok(())
                    },
                )
                .await;
            assert_eq!(visited, [(0, vec![7; 141])]);
            assert!(matches!(result, Err(Error::Corruption(_))), "{result:?}");
        });
    }

    #[rstest::rstest]
    fn encoded_replay_stops_at_visitor_error(#[values(None, Some(3))] compression: Option<u8>) {
        deterministic::Runner::default().start(|context| async move {
            // Without compression the first 143-byte frame leaves one byte of its last
            // 16-byte page for the next two-byte header.
            let mut cfg = initialization_cfg("split-frames", 4);
            cfg.compression = compression;
            let mut journal = Journal::init(context, cfg).await.unwrap();
            for i in 0..3u8 {
                (journal, _) = journal.append(&FixedBytes::new([i; 141])).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // The callback sees complete payloads and can stop before the third.
            let mut next = 0;
            let result = journal
                .replay_encoded(
                    0..3,
                    NZUsize!(16),
                    ReadOptions::default(),
                    |pos, bytes, ()| {
                        assert_eq!(pos, next);
                        assert_eq!(bytes, [pos as u8; 141]);
                        next += 1;
                        if pos == 1 {
                            Err(Error::ReplayInterrupted)
                        } else {
                            Ok(())
                        }
                    },
                )
                .await;
            assert!(matches!(result, Err(Error::ReplayInterrupted)));
            assert_eq!(next, 2);
        });
    }

    /// A replay yields exactly the items of its range wherever the range ends: in the middle of
    /// a blob before a frame shorter than the widest length prefix, at the end of a blob, and at
    /// the journal's end inside a partly filled blob. This holds while the last blob holds items
    /// not yet synced, after a reopen, and with compression.
    #[test_traced]
    fn test_variable_replay_of_every_range() {
        for compression in [None, Some(3)] {
            let executor = deterministic::Runner::default();
            executor.start(move |context| async move {
                // Pages of 16 bytes, so that uncompressed blobs of 20 two-byte frames end inside
                // their third page.
                let cfg = Config {
                    partition: "every-range".into(),
                    items_per_section: NZU64!(20),
                    compression,
                    codec_config: (),
                    page_cache: CacheRef::new(NZU16!(16), NZUsize!(4)),
                    write_buffer: NZUsize!(64),
                    replay_buffer: NZUsize!(64),
                };

                // Two full blobs and seven items synced, then four more not yet synced.
                let mut journal = Journal::<_, u8>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                for i in 0..47u8 {
                    (journal, _) = journal.append(&i).await.unwrap();
                }
                journal = journal.sync().await.unwrap();
                for i in 47..51u8 {
                    (journal, _) = journal.append(&i).await.unwrap();
                }
                check_every_range(&journal).await;

                // After a reopen, every page but each blob's last partial one is read from
                // storage.
                drop(journal.sync().await.unwrap());
                let journal = Journal::<_, u8>::init(context.child("second"), cfg)
                    .await
                    .unwrap();
                check_every_range(&journal).await;
                journal.destroy().await.unwrap();
            });
        }
    }

    /// A replay rejects as corruption an offset for the frame after its range that does not lie
    /// past the range's first frame in that frame's blob, rather than replay nothing and report
    /// the data blob short.
    #[test_traced]
    fn test_variable_replay_rejects_inconsistent_end_offset() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay-inconsistent-end".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let appended = (0..6)
                .map(|i| FixedBytes::new([i as u8; 300]))
                .collect::<Vec<_>>();
            let mut journal = Journal::<_, FixedBytes<300>>::init(context.child("j"), cfg)
                .await
                .unwrap();
            (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            journal = journal.sync().await.unwrap();

            // Pair the real data with an offsets journal of the test's choosing. Frames are 302
            // bytes and three fill a blob, so the consistent offsets are 0, 302 and 604 in each
            // blob. A replay of position 0 starts with its blob and ends where position 1 starts.
            // A replay of position 1 starts 302 bytes into its blob and ends where position 2
            // starts. A replay of positions 2 and 3 ends in the second blob, where position 4
            // starts.
            for (label, offsets, at_start, mid_blob, across_blobs) in [
                ("consistent", [0, 302, 604, 0, 302, 604], true, true, true),
                ("at_start", [0, 0, 604, 0, 302, 604], false, true, true),
                // Position 2's offset lies past its blob's start, so only the comparison with
                // position 1's offset rejects it.
                ("mid_blob", [0, 302, 100, 0, 302, 604], true, false, true),
                ("across_blobs", [0, 302, 604, 0, 0, 604], true, true, false),
            ] {
                let offsets_cfg = fixed::Config {
                    partition: format!("replay-inconsistent-end-{label}"),
                    items_per_blob: NZU64!(3),
                    page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(16)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };
                let mut offsets_journal =
                    fixed::Journal::<_, u64>::init(context.child(label), offsets_cfg)
                        .await
                        .unwrap();
                (offsets_journal, _) = offsets_journal
                    .append_many(Many::Flat(&offsets))
                    .await
                    .unwrap();
                let (_, offsets) = offsets_journal.snapshot().await.unwrap();
                let reader = Reader::<_, FixedBytes<300>> {
                    data: journal.0.blobs.reader(),
                    bounds: 0..6,
                    offsets,
                    items_per_blob: NZU64!(3),
                    codec_config: (),
                    compressed: false,
                    metrics: journal.0.metrics.clone(),
                };

                for (range, consistent) in
                    [(0..1, at_start), (1..2, mid_blob), (2..4, across_blobs)]
                {
                    let states = reader
                        .replay_states(range.clone(), NZUsize!(1024), ReadOptions::default())
                        .await;
                    match states {
                        Ok(_) => assert!(consistent, "{label} {range:?} was accepted"),
                        Err(Error::Corruption(message)) => {
                            assert!(!consistent, "{label} {range:?}: {message}");
                            assert!(message.contains("inconsistent offsets"), "{message}");
                        }
                        Err(err) => panic!("{label} {range:?}: {err}"),
                    }
                }
            }

            journal.destroy().await.unwrap();
        });
    }

    /// Test replay behavior for variable-length items.
    #[test_traced]
    fn test_variable_replay() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize journal
            let mut journal = Journal::<_, u64>::init(context, cfg).await.unwrap();

            // Append 40 items across 4 blobs (0-3)
            for i in 0..40u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Test 1: Full replay
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let stream = replay_items(
                    &reader,
                    0..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                for i in 0..40u64 {
                    let (pos, item) = stream.next().await.unwrap().unwrap();
                    assert_eq!(pos, i);
                    assert_eq!(item, i * 100);
                }
                assert!(stream.next().await.is_none());
            }

            // Test 2: Partial replay from middle of blob
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let stream = replay_items(
                    &reader,
                    15..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                for i in 15..40u64 {
                    let (pos, item) = stream.next().await.unwrap().unwrap();
                    assert_eq!(pos, i);
                    assert_eq!(item, i * 100);
                }
                assert!(stream.next().await.is_none());
            }

            // Test 3: Partial replay from blob boundary
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let stream = replay_items(
                    &reader,
                    20..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                for i in 20..40u64 {
                    let (pos, item) = stream.next().await.unwrap().unwrap();
                    assert_eq!(pos, i);
                    assert_eq!(item, i * 100);
                }
                assert!(stream.next().await.is_none());
            }

            // Test 4: Prune and verify replay from pruned
            (journal, _) = journal.prune(20).await.unwrap();
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let res = replay_items(
                    &reader,
                    0..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await;
                assert!(matches!(res, Err(crate::journal::Error::ItemPruned(_))));
            }
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let res = replay_items(
                    &reader,
                    19..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await;
                assert!(matches!(res, Err(crate::journal::Error::ItemPruned(_))));
            }

            // Test 5: Replay from exactly at pruning boundary after prune
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let stream = replay_items(
                    &reader,
                    20..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                for i in 20..40u64 {
                    let (pos, item) = stream.next().await.unwrap().unwrap();
                    assert_eq!(pos, i);
                    assert_eq!(item, i * 100);
                }
                assert!(stream.next().await.is_none());
            }

            // Test 6: Replay from the end
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let stream = replay_items(
                    &reader,
                    40..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                assert!(stream.next().await.is_none());
            }

            // Test 7: Replay beyond the end (should error)
            {
                let reader;
                (journal, reader) = journal.snapshot().await.unwrap();
                let res = replay_items(
                    &reader,
                    41..reader.bounds().end,
                    NZUsize!(20),
                    ReadOptions::default(),
                )
                .await;
                assert!(matches!(
                    res,
                    Err(crate::journal::Error::ItemOutOfRange(41))
                ));
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_replay_stops_after_error() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay-stops-after-error".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("journal"), cfg.clone())
                .await
                .unwrap();
            for i in 0..30u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            let (blob, _) = context
                .open(&cfg.data_partition(), &1u64.to_be_bytes())
                .await
                .unwrap();
            blob.write_at(0, vec![0xFF; 1], WriteOptions::SYNC)
                .await
                .unwrap();

            drop(blob);
            {
                let cache = CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10));
                let mut writers = Vec::new();
                for blob_index in 0..3u64 {
                    let (blob, size) = context
                        .open(&cfg.data_partition(), &blob_index.to_be_bytes())
                        .await
                        .unwrap();
                    writers.push(
                        Writer::new(blob, size, cfg.write_buffer.get(), cache.clone())
                            .await
                            .unwrap(),
                    );
                }

                let mut states = Vec::new();
                for (blob_index, writer) in writers.iter().enumerate() {
                    let blob = blob_index as u64;
                    states.push(ReplayState::<_, u64> {
                        blob,
                        replay: Blob::Writer(writer)
                            .replay_range(0..u64::MAX, NZUsize!(1024), ReadOptions::default())
                            .unwrap(),
                        budget: 1024,
                        pos: blob * 10,
                        end_pos: (blob + 1) * 10,
                        most_items: 0,
                        offset: 0,
                        codec_config: (),
                        compressed: false,
                        _marker: PhantomData,
                    });
                }

                // The intact first blob is yielded in full, the corrupt second blob ends the
                // stream, and the intact third blob is never reached.
                let stream = crate::journal::contiguous::replay_stream_from_states(states);
                futures::pin_mut!(stream);

                let mut next = 0u64;
                while next < 10 {
                    let batch = stream.next().await.unwrap().unwrap();
                    assert_eq!(batch.start, next);
                    assert!(!batch.items.is_empty());
                    next = batch.start + batch.items.len() as u64;
                    for (position, item) in batch {
                        assert_eq!(item, position * 100);
                    }
                }
                assert_eq!(next, 10);
                assert!(matches!(
                    stream.next().await.unwrap(),
                    Err(Error::Corruption(_))
                ));
                assert!(stream.next().await.is_none());
            }
        });
    }

    /// Replay all of `journal` with `buffer` and check how each batch was sized. A blob's first
    /// batch grows from empty as it fills. Every later batch starts with room for as many items
    /// as the blob's largest batch before it held and a sixteenth more, capped at the items the
    /// blob has left. Returns the length of each batch.
    async fn replay_batch_lens<J: Contiguous>(
        journal: &J,
        items_per_blob: u64,
        buffer: NonZeroUsize,
        item: fn(u64) -> J::Item,
    ) -> Vec<usize>
    where
        J::Item: PartialEq + std::fmt::Debug,
    {
        let end = journal.bounds().end;
        let stream = journal
            .replay(0..end, buffer, ReadOptions::default())
            .await
            .unwrap();
        futures::pin_mut!(stream);
        let mut lens = Vec::new();
        let mut most = 0;
        let mut next = 0u64;
        while let Some(batch) = stream.next().await {
            let batch = batch.unwrap();
            assert_eq!(batch.start, next);
            let blob_end = ((batch.start / items_per_blob + 1) * items_per_blob).min(end);
            let left = (blob_end - batch.start) as usize;
            let (len, capacity) = (batch.items.len(), batch.items.capacity());
            if batch.start % items_per_blob == 0 {
                let mut grown = Vec::new();
                for position in 0..len as u64 {
                    grown.push(item(position));
                }
                assert_eq!(capacity, grown.capacity());
                most = 0;
            } else {
                assert_eq!(capacity, (most + most / 16).min(left));
            }
            most = most.max(len);
            lens.push(len);
            for (position, got) in batch {
                assert_eq!(got, item(position));
                next = position + 1;
            }
        }
        assert_eq!(next, end);
        lens
    }

    #[test_traced]
    fn test_variable_replay_batches_start_sized() {
        // Every frame is a one-byte length and an eight-byte item. A batch ends with the frame
        // that reaches the budget, so a budget of 33 frames yields batches of 33 and a budget of
        // 80 bytes yields batches of 9. The first batch of a blob grows as it fills. Each later
        // batch starts with room for a full batch and a sixteenth more, capped at the items the
        // blob has left.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay-batches-start-sized".into(),
                items_per_section: NZU64!(100),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(4096),
            };
            let mut journal = Journal::<_, u64>::init(context.child("journal"), cfg.clone())
                .await
                .unwrap();
            for i in 0..250u64 {
                (journal, _) = journal.append(&i).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            let cache = CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10));
            let mut writers = Vec::new();
            for blob_index in 0..3u64 {
                let (blob, size) = context
                    .open(&cfg.data_partition(), &blob_index.to_be_bytes())
                    .await
                    .unwrap();
                writers.push(
                    Writer::new(blob, size, cfg.write_buffer.get(), cache.clone())
                        .await
                        .unwrap(),
                );
            }
            for (budget, full) in [(33 * 9, 33usize), (80, 9)] {
                let mut states = Vec::new();
                for (blob_index, writer) in writers.iter().enumerate() {
                    let blob = blob_index as u64;
                    states.push(ReplayState::<_, u64> {
                        blob,
                        replay: Blob::Writer(writer)
                            .replay_range(0..u64::MAX, NZUsize!(4096), ReadOptions::default())
                            .unwrap(),
                        budget,
                        pos: blob * 100,
                        end_pos: ((blob + 1) * 100).min(250),
                        most_items: 0,
                        offset: 0,
                        codec_config: (),
                        compressed: false,
                        _marker: PhantomData,
                    });
                }

                let stream = crate::journal::contiguous::replay_stream_from_states(states);
                futures::pin_mut!(stream);
                let mut next = 0u64;
                while let Some(batch) = stream.next().await {
                    let batch = batch.unwrap();
                    assert_eq!(batch.start, next);
                    let left = (((batch.start / 100 + 1) * 100).min(250) - batch.start) as usize;
                    let (len, capacity) = (batch.items.len(), batch.items.capacity());
                    assert_eq!(len, full.min(left));
                    if batch.start % 100 == 0 {
                        assert!(capacity > len);
                    } else {
                        assert_eq!(capacity, (full + full / 16).min(left));
                    }
                    for (position, item) in batch {
                        assert_eq!(item, position);
                        next = position + 1;
                    }
                }
                assert_eq!(next, 250);
            }
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6055.
    ///
    /// The batch after one that ends short of the byte budget, where a read of the blob ends,
    /// starts with room for the items a batch has held, not for a full budget of them.
    #[test_traced]
    fn issue_6055_regression() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "replay-batches-end-with-a-read".into(),
                items_per_section: NZU64!(4500),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(4096),
            };
            let mut journal = Journal::<_, u16>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            for i in 0..10_000u64 {
                (journal, _) = journal.append(&(i as u16)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // The replay reads a quarter of its buffer at a time, here at most two of the seven
            // pages that fit in it. A frame is three bytes, fewer than a length prefix can take,
            // so every batch ends where the buffered bytes run out, far short of the budget. The
            // batches of a full blob hold 682, 682, 683, 683, 682 and 683 items before its last
            // pages, so the sixth starts sized for 683 items, not for the 682 before it.
            let budget = 8192;
            let lens = replay_batch_lens(&journal, 4500, NZUsize!(budget), |i| i as u16).await;
            assert_eq!(lens[..6], [682, 682, 683, 683, 682, 683]);
            assert!(lens.iter().all(|len| len * 3 <= budget / 2));
        });
    }

    #[test_traced]
    fn test_variable_contiguous() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            run_contiguous_tests(move |test_name: String, idx: usize, cap: Option<u64>| {
                let label = test_name.replace('-', "_");
                let context = context
                    .child("test")
                    .with_attribute("name", &label)
                    .with_attribute("index", idx);
                async move {
                    let cfg = Config {
                        partition: format!("generic-test-{test_name}"),
                        items_per_section: NZU64!(10),
                        compression: None,
                        codec_config: (),
                        page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                        write_buffer: NZUsize!(1024),
                        replay_buffer: NZUsize!(1024),
                    };
                    match cap {
                        Some(size) => Journal::<_, u64>::init_at_most(context, cfg, size).await,
                        None => Journal::<_, u64>::init(context, cfg).await,
                    }
                }
                .boxed()
            })
            .await;
        });
    }

    /// A prune that returns true has made every pre-prune item durable: a crash immediately
    /// after must recover the full pre-prune size even when every unsynced write is lost.
    #[test_traced]
    fn test_variable_prune_durability_survives_crash() {
        fn cfg() -> Config<()> {
            Config {
                partition: "variable-prune-durability".into(),
                items_per_section: NZU64!(3),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            }
        }

        let executor = deterministic::Runner::default();
        let (_, checkpoint) = executor.start_and_recover(|context| async move {
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg())
                .await
                .unwrap();

            // Fill two sections plus an unsynced tail, then prune into section 1. The crash
            // drops every write not covered by a completed sync, so the prune's internal
            // sync is the only durability point covering these items.
            for i in 0..8u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let (journal, pruned) = journal.prune(3).await.unwrap();
            assert!(pruned);
            drop(journal);
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let journal = Journal::<_, u64>::init(context.child("recover"), cfg())
                .await
                .unwrap();
            assert_eq!(
                journal.bounds(),
                3..8,
                "pruned journal lost acknowledged items"
            );
            for i in 3..8u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            journal.destroy().await.unwrap();
        });
    }

    /// Test multiple sequential prunes with Variable-specific guarantees.
    #[test_traced]
    fn test_variable_multiple_sequential_prunes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "sequential-prunes".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context, cfg).await.unwrap();

            // Append items across 4 blobs: [0-9], [10-19], [20-29], [30-39]
            for i in 0..40u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Initial state: all items accessible
            let bounds = journal.bounds();
            assert_eq!(bounds.start, 0);
            assert_eq!(bounds.end, 40);

            // First prune: remove blob 0 (positions 0-9)
            let pruned;
            (journal, pruned) = journal.prune(10).await.unwrap();
            assert!(pruned);

            // Variable-specific guarantee: oldest is EXACTLY at blob boundary
            assert_eq!(journal.bounds().start, 10);

            // Items 0-9 should be pruned, 10+ should be accessible
            assert!(matches!(
                journal.read(0).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));
            assert_eq!(journal.read(10).await.unwrap(), 1000);
            assert_eq!(journal.read(19).await.unwrap(), 1900);

            // Second prune: remove blob 1 (positions 10-19)
            let pruned;
            (journal, pruned) = journal.prune(20).await.unwrap();
            assert!(pruned);

            // Variable-specific guarantee: oldest is EXACTLY at blob boundary
            assert_eq!(journal.bounds().start, 20);

            // Items 0-19 should be pruned, 20+ should be accessible
            assert!(matches!(
                journal.read(10).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));
            assert!(matches!(
                journal.read(19).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));
            assert_eq!(journal.read(20).await.unwrap(), 2000);
            assert_eq!(journal.read(29).await.unwrap(), 2900);

            // Third prune: remove blob 2 (positions 20-29)
            let pruned;
            (journal, pruned) = journal.prune(30).await.unwrap();
            assert!(pruned);

            // Variable-specific guarantee: oldest is EXACTLY at blob boundary
            assert_eq!(journal.bounds().start, 30);

            // Items 0-29 should be pruned, 30+ should be accessible
            assert!(matches!(
                journal.read(20).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));
            assert!(matches!(
                journal.read(29).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));
            assert_eq!(journal.read(30).await.unwrap(), 3000);
            assert_eq!(journal.read(39).await.unwrap(), 3900);

            // Size should still be 40 (pruning doesn't affect size)
            assert_eq!(journal.size(), 40);

            journal.destroy().await.unwrap();
        });
    }

    /// Test that pruning all data and re-initializing preserves positions.
    #[test_traced]
    fn test_variable_prune_all_then_reinit() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "prune-all-reinit".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Fill the journal so pruning everything leaves a nonzero size with nothing to read.
            for i in 0..100u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 100);
            assert_eq!(bounds.start, 0);

            // Pruning everything keeps the size at 100 and leaves no readable position.
            let pruned;
            (journal, pruned) = journal.prune(100).await.unwrap();
            assert!(pruned);

            // All data is pruned, so no items remain
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 100);
            assert!(bounds.is_empty());

            // All reads should fail with ItemPruned
            for i in 0..100 {
                assert!(matches!(
                    journal.read(i).await,
                    Err(crate::journal::Error::ItemPruned(_))
                ));
            }

            // A reopen must recover the size and the empty bounds without any data blobs.
            journal.sync().await.unwrap();
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Size should be preserved, but no items remain
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 100);
            assert!(bounds.is_empty());

            // All reads should still fail
            for i in 0..100 {
                assert!(matches!(
                    journal.read(i).await,
                    Err(crate::journal::Error::ItemPruned(_))
                ));
            }

            // The next append continues at position 100, which becomes the only retained item.
            (journal, _) = journal.append(&10000).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 101);
            // Now we have one item at position 100
            assert_eq!(bounds.start, 100);

            // Can read the new item
            assert_eq!(journal.read(100).await.unwrap(), 10000);

            // Old positions still fail
            assert!(matches!(
                journal.read(99).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));

            journal.destroy().await.unwrap();
        });
    }

    /// Test recovery from crash after data blobs pruned but before offsets journal.
    #[test_traced]
    fn test_variable_recovery_prune_crash_offsets_behind() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-prune-crash".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut variable = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 40 items across 4 blobs to both journals
            for i in 0..40u64 {
                (variable, _) = variable.append(&(i * 100)).await.unwrap();
            }

            // Prune to position 10 normally (both data and offsets journals pruned)
            let (mut variable, _) = variable.prune(10).await.unwrap();
            assert_eq!(variable.bounds().start, 10);

            // Persist data pruning to position 20 while offsets still retain positions 10-19.
            (variable, _) = variable.test_prune_data(2).await.unwrap();
            variable.sync().await.unwrap();

            // Reopen to reconcile the offsets with the retained data.
            let (recovery_context, recordings) = RecordingContext::new(context.child("second"));
            let variable = Journal::<_, u64>::init(recovery_context, cfg.clone())
                .await
                .unwrap();

            // Loading the checkpoint retains encoded mirrors of both metadata blobs, so both
            // reads request DONT_CACHE.
            let reads = recordings.snapshot().reads;
            assert!(reads.len() > 2);
            let (metadata_reads, recovery_reads) = reads.split_at(2);
            assert_eq!(metadata_reads, [ReadOptions::DONT_CACHE; 2]);

            // Data-page validation uses the default options so alignment can reuse those pages
            // during recovery.
            assert!(
                recovery_reads
                    .iter()
                    .all(|options| *options == ReadOptions::default())
            );

            // Init should auto-repair: offsets journal pruned to match data blobs
            let bounds = variable.bounds();
            assert_eq!(bounds.start, 20);
            assert_eq!(bounds.end, 40);

            // Reads before position 20 should fail (pruned from both journals)
            assert!(matches!(
                variable.read(10).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));

            // Reads at position 20+ should succeed
            assert_eq!(variable.read(20).await.unwrap(), 2000);
            assert_eq!(variable.read(39).await.unwrap(), 3900);

            variable.destroy().await.unwrap();
        });
    }

    /// A crash after data pruning but before offsets pruning must remain recoverable even when
    /// the last durable offsets end is below the new data boundary.
    #[test_traced]
    fn test_variable_recovery_prune_crash_offsets_end_behind() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Discard unsynced offsets on reopen so recovery must handle offsets ending behind the
            // pruned data boundary.
            context.storage().set_reopen_flush_rate(probability!(0.0));
            let cfg = Config {
                partition: "recovery-prune-offsets-end-behind".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Persist offsets only through position 7, then append enough unsynced items for a
            // prune to advance the data boundary beyond that durable offsets end.
            for i in 0..7u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let mut journal = journal.sync().await.unwrap();
            for i in 7..12u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Drop the production prune future while it is parked after the data-blob
            // removal, before offsets.prune has made the appended offsets durable: a
            // genuine cancellation at that await.
            let halted = Arc::new(AtomicBool::new(false));
            journal.0.halt_before_offsets_prune = Some(halted.clone());
            {
                let fut = journal.prune(10);
                futures::pin_mut!(fut);
                while !halted.load(Ordering::Acquire) {
                    assert!(
                        futures::poll!(fut.as_mut()).is_pending(),
                        "prune must park before offsets.prune"
                    );
                    reschedule().await;
                }
            }

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .expect("prune crash must leave a recoverable journal");
            assert_eq!(journal.bounds(), 10..12);
            for i in 10..12u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            journal.destroy().await.unwrap();
        });
    }

    /// Test recovery detects corruption when offsets journal pruned ahead of data blobs.
    ///
    /// Simulates an impossible state (offsets journal pruned more than data blobs) which
    /// should never happen due to write ordering. Verifies that init() returns corruption error.
    #[test_traced]
    fn test_variable_recovery_offsets_ahead_corruption() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-offsets-ahead".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut variable = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 40 items across 4 blobs to both journals
            for i in 0..40u64 {
                (variable, _) = variable.append(&(i * 100)).await.unwrap();
            }

            // Put offsets ahead of the data floor. Normal pruning cannot produce this state.
            let (mut variable, _) = variable.test_prune_offsets(20).await.unwrap();
            (variable, _) = variable.test_prune_data(1).await.unwrap();

            let variable = variable.sync().await.unwrap();
            drop(variable);

            // Recovery must reject the contradictory floors.
            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    /// Offsets journal is empty but in a different blob than data. This is an impossible state:
    /// both journals are always created in the same blob by init or init_at_size.
    #[test_traced]
    fn test_variable_recovery_offsets_empty_different_blob_is_corruption() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "offsets-empty-diff-blob".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..15u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let mut journal = journal.sync().await.unwrap();

            // Clear offsets to blob 2 (position 20) while data starts at blob 0.
            // This puts them in different blobs with offsets empty (bounds 20..20).
            journal.0.offsets = journal.0.offsets.clear_to_size(20).await.unwrap();
            drop(journal);

            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    /// Offsets journal ends before data oldest position (offsets_bounds.end < data_oldest_pos).
    /// This is an impossible/corrupted state.
    #[test_traced]
    fn test_variable_recovery_offsets_end_behind_data_oldest_is_corruption() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "offsets-end-behind-data-oldest".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..15u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let mut journal = journal.sync().await.unwrap();

            // Prune data to blob 1 (position 10), but truncate offsets to 5. The offsets range
            // then ends before the oldest retained data position.
            (journal, _) = journal.test_prune_data(1).await.unwrap();
            let journal = journal.test_truncate_offsets(5).await.unwrap();
            drop(journal);

            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    /// A bound equal to the retained start must still reject offsets that end before the oldest
    /// data blob, as the unbounded open does.
    #[test_traced]
    fn test_variable_bounded_recovery_offsets_end_behind_data_oldest_is_corruption() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "bounded-offsets-end-behind-data-oldest".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..15u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let mut journal = journal.sync().await.unwrap();

            // Prune data to blob 1 (position 10) but rewind offsets to 5, so the retained start is
            // 10 while the offsets end at 5.
            (journal, _) = journal.test_prune_data(1).await.unwrap();
            let journal = journal.test_truncate_offsets(5).await.unwrap();
            drop(journal);

            let result = Journal::<_, u64>::init_at_most(context.child("second"), cfg, 10).await;
            assert!(matches!(result, Err(Error::Corruption(_))), "{result:?}");
        });
    }

    /// Offsets start is mid-blob ahead of data's blob-aligned start, but in the same
    /// blob. This is the valid state left by init_at_size.
    #[test_traced]
    fn test_variable_recovery_offsets_start_mid_blob_ahead_of_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "offsets-mid-blob-ahead".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // init_at_size(7) creates offsets starting at position 7 (mid-blob 0), while
            // data's first blob is blob 0 (position 0). offsets.start > data_oldest_pos
            // but same blob.
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 7)
                    .await
                    .unwrap();
            for i in 0..5u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal.sync().await.unwrap();

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 7..12);
            assert_eq!(journal.read(7).await.unwrap(), 0);
            assert_eq!(journal.read(11).await.unwrap(), 400);
            journal.destroy().await.unwrap();
        });
    }

    /// The offsets recovery watermark is below the offsets pruning boundary. This can happen if
    /// prune moved the boundary forward but sync (which advances the watermark) didn't run.
    /// Recovery falls back to rebuilding from the offsets start.
    #[test_traced]
    fn test_variable_recovery_watermark_below_offsets_start() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "watermark-below-start".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // Prune to blob 1 (position 10), then set watermark below the new start.
            let (journal, _) = journal.prune(10).await.unwrap();
            let journal = journal
                .test_set_offsets_recovery_watermark(5)
                .await
                .unwrap();
            drop(journal);

            // Recovery detects stale watermark and rebuilds from offsets start.
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 10..25);
            assert_eq!(journal.read(10).await.unwrap(), 1000);
            assert_eq!(journal.read(24).await.unwrap(), 2400);
            journal.destroy().await.unwrap();
        });
    }

    /// Test recovery from crash after appending to data blobs but before appending to offsets journal.
    #[test_traced]
    fn test_variable_recovery_append_crash_offsets_behind() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-append-crash".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut variable = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 15 items to both journals (fills blob 0, partial blob 1)
            for i in 0..15u64 {
                (variable, _) = variable.append(&(i * 100)).await.unwrap();
            }

            assert_eq!(variable.size(), 15);

            // Manually append 5 more items directly to data blobs only
            for i in 15..20u64 {
                (variable, _, _) = variable.test_append_data(1, i * 100).await.unwrap();
            }
            // Offsets journal still has only 15 entries

            // A reopen rebuilds the missing offsets by replaying the data blobs.
            variable.sync().await.unwrap();
            let variable = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Init should rebuild offsets journal from data blobs replay
            let bounds = variable.bounds();
            assert_eq!(bounds.end, 20);
            assert_eq!(bounds.start, 0);

            // All items should be readable from both journals
            for i in 0..20u64 {
                assert_eq!(variable.read(i).await.unwrap(), i * 100);
            }

            // Offsets journal should be fully rebuilt to match data blobs
            assert_eq!(variable.test_offsets_size(), 20);

            variable.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_recovery_rejects_overlong_data_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-overlong-data-blob".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..11u64 {
                (journal, _, _) = journal.test_append_data(0, i * 100).await.unwrap();
            }
            let (blobs, sync) = journal.0.blobs.start_sync().await.unwrap();
            journal.0.blobs = blobs;
            sync.await.unwrap();
            drop(journal);

            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    /// Over-capacity non-newest data blob detected during offset rebuild replay.
    /// The preflight check (`items_in_newest`) only validates the newest blob. This test
    /// overfills blob 0, adds a valid blob 1, and leaves offsets empty so rebuild_offsets
    /// replays from blob 0 and hits the over-capacity branch.
    #[test_traced]
    fn test_variable_recovery_rejects_over_capacity_non_newest_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-over-capacity-non-newest".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Overfill blob 0 with 11 items (capacity is 10).
            for i in 0..11u64 {
                (journal, _, _) = journal.test_append_data(0, i * 100).await.unwrap();
            }
            // Sync blob 0 so the data survives reopen, then add one valid item in blob 1
            // (synced on creation) so blob 0 is not the newest.
            let (blobs, sync) = journal.0.blobs.start_sync().await.unwrap();
            journal.0.blobs = blobs;
            sync.await.unwrap();
            (journal, _, _) = journal.test_append_data(1, 9999).await.unwrap();
            // Offsets is empty, so rebuild replays from blob 0.
            drop(journal);

            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    #[test_traced]
    fn test_variable_recovery_preserves_rolled_predecessors_without_commit() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "recovery-empty-data-tail".into(),
                items_per_section: NZU64!(1),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("journal"), cfg.clone())
                .await
                .unwrap();

            // First persist a prefix, then append across multiple blob boundaries without calling
            // commit/sync. Rollover starts predecessor syncs, so the filled predecessor blobs are
            // recoverable even though the offsets watermark is not advanced.
            let appended;
            (journal, appended) = journal.append(&10).await.unwrap();
            assert_eq!(appended, 0);
            journal = journal.sync().await.unwrap();
            let appended;
            (journal, appended) = journal.append(&20).await.unwrap();
            assert_eq!(appended, 1);
            let appended;
            (journal, appended) = journal.append(&30).await.unwrap();
            assert_eq!(appended, 2);
            drop(journal);

            let data_partition = cfg.data_partition();
            let mut data_blobs = context.scan(&data_partition).await.unwrap();
            data_blobs.sort();
            assert_eq!(data_blobs.len(), 4);
            for name in &data_blobs[..3] {
                let (_, size) = context.open(&data_partition, name).await.unwrap();
                assert!(size > 0);
            }
            let (_, size) = context.open(&data_partition, &data_blobs[3]).await.unwrap();
            assert_eq!(size, 0);

            // Recovery should preserve the filled predecessors plus the empty tail.
            let cfg = Config {
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                ..cfg
            };
            let mut journal = Journal::<_, u64>::init(context.child("recovered"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..3);
            assert_eq!(journal.read(0).await.unwrap(), 10);
            assert_eq!(journal.read(1).await.unwrap(), 20);
            assert_eq!(journal.read(2).await.unwrap(), 30);
            let appended;
            (journal, appended) = journal.append(&42).await.unwrap();
            assert_eq!(appended, 3);
            assert_eq!(journal.read(3).await.unwrap(), 42);
            drop(journal);

            // Recovery should preserve the filled predecessors plus the fresh empty tail.
            let data_blobs = context.scan(&cfg.data_partition()).await.unwrap();
            assert_eq!(data_blobs.len(), 5);

            let journal = Journal::<_, u64>::init(context.child("recovered"), cfg)
                .await
                .unwrap();
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_recovery_preserves_first_rollover_without_commit() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "recovery-empty-data-no-items".into(),
                items_per_section: NZU64!(1),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("journal"), cfg.clone())
                .await
                .unwrap();

            // Append across multiple blob boundaries without ever calling commit/sync. Rollover
            // starts predecessor syncs, so filled predecessors remain recoverable.
            let appended;
            (journal, appended) = journal.append(&10).await.unwrap();
            assert_eq!(appended, 0);
            let appended;
            (journal, appended) = journal.append(&20).await.unwrap();
            assert_eq!(appended, 1);
            drop(journal);

            let data_partition = cfg.data_partition();
            let mut data_blobs = context.scan(&data_partition).await.unwrap();
            data_blobs.sort();
            assert_eq!(data_blobs.len(), 3);
            for name in &data_blobs[..2] {
                let (_, size) = context.open(&data_partition, name).await.unwrap();
                assert!(size > 0);
            }
            let (_, size) = context.open(&data_partition, &data_blobs[2]).await.unwrap();
            assert_eq!(size, 0);

            let cfg = Config {
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                ..cfg
            };
            let mut journal = Journal::<_, u64>::init(context.child("recovered"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..2);
            let appended;
            (journal, appended) = journal.append(&42).await.unwrap();
            assert_eq!(appended, 2);
            assert_eq!(journal.read(2).await.unwrap(), 42);
            journal.destroy().await.unwrap();
        });
    }

    /// A crash during the rollover fsync can persist a valid last page above a lost interior
    /// page, which `Writer::new`'s backward scan cannot see. Recovery must truncate the suspect
    /// blob at the hole instead of failing on an unreadable page.
    #[test_traced]
    fn test_variable_recovery_truncates_torn_interior_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "variable-torn-interior".into(),
                items_per_section: NZU64!(30),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..33u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal.commit().await.unwrap();

            // Data blob 0 holds 30 9-byte frames (270 bytes) across 5 pages; tear page 2.
            corrupt_page(&context, &cfg.data_partition(), &0u64.to_be_bytes(), 2, 64).await;

            // Pages 0-1 hold 128 bytes = 14 whole frames; the 2 leftover bytes are torn junk
            // and the gap makes blob 1 unreachable.
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..14);
            for i in 0..14u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            let appended;
            (journal, appended) = journal.append(&4242).await.unwrap();
            assert_eq!(appended, 14);
            journal.destroy().await.unwrap();
        });
    }

    /// A torn interior page in the tail data blob truncates the append frontier without
    /// disturbing its full predecessors.
    #[test_traced]
    fn test_variable_recovery_truncates_torn_interior_page_in_tail() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "variable-torn-interior-tail".into(),
                items_per_section: NZU64!(30),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..50u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal.commit().await.unwrap();

            // Data blob 1 holds 20 9-byte frames (180 bytes) across 3 pages; tear page 1.
            corrupt_page(&context, &cfg.data_partition(), &1u64.to_be_bytes(), 1, 64).await;

            // Blob 1 keeps page 0 only: 64 bytes = 7 whole frames after blob 0's 30.
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..37);
            for i in 0..37u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            let appended;
            (journal, appended) = journal.append(&4242).await.unwrap();
            assert_eq!(appended, 37);
            journal.destroy().await.unwrap();
        });
    }

    /// Configuration for the torn-rewrite tests. Its 32-byte items are 33-byte frames, so 33
    /// frames leave 89 acknowledged bytes in data page 10, and 33 8-byte offsets leave 64 in
    /// offsets page 2.
    fn torn_rewrite_cfg(partition: &str) -> Config<()> {
        Config {
            partition: partition.into(),
            items_per_section: NZU64!(64),
            compression: None,
            codec_config: (),
            page_cache: CacheRef::new(NZU16!(100), NZUsize!(3)),
            write_buffer: NZUsize!(2048),
            replay_buffer: NZUsize!(2048),
        }
    }

    /// Acknowledge 33 items, append five more, and make their pages durable without advancing
    /// the watermark, modeling the flush a crash interrupts.
    async fn torn_rewrite_journal(
        context: &deterministic::Context,
        cfg: &Config<()>,
    ) -> Journal<deterministic::Context, FixedBytes<32>> {
        let mut journal = Journal::<_, FixedBytes<32>>::init(context.child("seed"), cfg.clone())
            .await
            .unwrap();
        for i in 0..33u64 {
            (journal, _) = journal
                .append(&FixedBytes::new([i as u8; 32]))
                .await
                .unwrap();
        }
        journal = journal.sync().await.unwrap();
        for i in 33..38u64 {
            (journal, _) = journal
                .append(&FixedBytes::new([i as u8; 32]))
                .await
                .unwrap();
        }
        let (journal, handle) = journal.start_sync().await.unwrap();
        handle.await.unwrap();
        journal
    }

    /// A bounded open repairs a torn data page before serving reads, since reads before
    /// publication go through the page cache, which refuses a short interior page.
    #[test_traced]
    fn test_variable_bounded_recovery_reads_torn_rewrite_before_publish() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = torn_rewrite_cfg("variable-torn-rewrite-read");
            let journal = torn_rewrite_journal(&context, &cfg).await;
            drop(journal);

            // Lose one byte of data page 10's rewrite beyond its 89 durable bytes.
            tear_page_rewrite(
                &context,
                &cfg.data_partition(),
                &0u64.to_be_bytes(),
                10,
                95,
                100,
            )
            .await;

            let recovery =
                Recovery::<_, FixedBytes<32>>::open(context.child("capped"), cfg.clone(), Some(33))
                    .await
                    .unwrap();
            assert_eq!(recovery.bounds(), 0..33);
            assert_eq!(
                recovery.read(32).await.unwrap(),
                FixedBytes::new([32u8; 32])
            );
            assert_eq!(recovery.last_matching(33, |_| true).await.unwrap(), 33);
            let journal = recovery.finish(33).await.unwrap();
            assert_eq!(journal.bounds(), 0..33);
            assert_eq!(journal.read(32).await.unwrap(), FixedBytes::new([32u8; 32]));
            journal.destroy().await.unwrap();
        });
    }

    /// A bounded open repairs torn rewrites in both blobs. The offsets journal's bounded open
    /// truncates its torn page even though the page's durable prefix reaches the cap, so the
    /// acknowledged-floor check can read the last acknowledged offset.
    #[test_traced]
    fn test_variable_bounded_open_repairs_torn_rewrites() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = torn_rewrite_cfg("variable-torn-rewrites");
            let journal = torn_rewrite_journal(&context, &cfg).await;
            drop(journal);

            // Lose one new byte of each blob's rewritten page, in data page 10 beyond its 89
            // durable bytes and in offsets page 2 beyond its 64.
            tear_page_rewrite(
                &context,
                &cfg.data_partition(),
                &0u64.to_be_bytes(),
                10,
                95,
                100,
            )
            .await;
            tear_page_rewrite(
                &context,
                &format!("{}-blobs", cfg.offsets_config().partition),
                &0u64.to_be_bytes(),
                2,
                70,
                100,
            )
            .await;

            let journal =
                Journal::<_, FixedBytes<32>>::init_at_most(context.child("capped"), cfg, 33)
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), 0..33);
            for i in 0..33u64 {
                assert_eq!(
                    journal.read(i).await.unwrap(),
                    FixedBytes::new([i as u8; 32])
                );
            }
            journal.destroy().await.unwrap();
        });
    }

    /// A torn page beneath the offsets recovery watermark is external corruption, not a crash
    /// artifact: the watermark only advances after the covering data fsync completes. Recovery
    /// never re-reads blobs wholly below the floor's blob, so it adopts the journal unchanged
    /// and the damage surfaces as read errors on the affected items.
    #[test_traced]
    fn test_variable_recovery_adopts_torn_page_below_watermark() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "variable-torn-below-watermark".into(),
                items_per_section: NZU64!(30),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..33u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            // Unlike the torn-interior tests above, advance the offsets watermark past blob 0.
            journal.sync().await.unwrap();

            // Data blob 0 holds 30 9-byte frames (270 bytes) across 5 pages; tear page 2.
            corrupt_page(&context, &cfg.data_partition(), &0u64.to_be_bytes(), 2, 64).await;
            let size_before = context
                .logical_blob(&cfg.data_partition(), &0u64.to_be_bytes())
                .unwrap()
                .len();

            // The watermark (33) anchors recovery in blob 1 and every blob-0 page had its
            // covering fsync complete, so recovery never revisits blob 0: the journal is
            // adopted unchanged and the damage surfaces as read errors on affected items.
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .expect("acknowledged damage must not fail recovery");
            let size_after = context
                .logical_blob(&cfg.data_partition(), &0u64.to_be_bytes())
                .unwrap()
                .len();
            assert_eq!(
                size_after, size_before,
                "adoption must preserve the evidence"
            );
            let mut damaged = 0;
            for i in 0..30u64 {
                match journal.read(i).await {
                    Ok(item) => assert_eq!(item, i * 100),
                    Err(_) => damaged += 1,
                }
            }
            assert!(damaged > 0, "the torn page must surface as read errors");
            for i in 30..33u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            drop(journal);

            // A retry adopts the same state without mutating it.
            let _ = Journal::<_, u64>::init(context.child("third"), cfg.clone())
                .await
                .unwrap();
            let size_retry = context
                .logical_blob(&cfg.data_partition(), &0u64.to_be_bytes())
                .unwrap()
                .len();
            assert_eq!(size_retry, size_before);
        });
    }

    /// A blob cleanly shortened beneath the watermark is out-of-model damage to acknowledged
    /// data. Recovery adopts the watermark without re-reading acknowledged blobs, so init
    /// succeeds and the missing items surface as read errors while the surviving prefix and
    /// every other blob stay readable.
    #[test_traced]
    fn test_variable_recovery_adopts_shortened_blob_below_watermark() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "variable-short-below-watermark".into(),
                items_per_section: NZU64!(30),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..33u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal.sync().await.unwrap();

            // Cut blob 0 to two whole physical pages (128 logical bytes = 14 whole frames), so
            // every surviving page stays well-formed.
            let physical_page_size = 64 + 12;
            let (blob, size) = context
                .open(&cfg.data_partition(), &0u64.to_be_bytes())
                .await
                .unwrap();
            assert!(size > 2 * physical_page_size);
            blob.resize(2 * physical_page_size).await.unwrap();
            blob.sync().await.unwrap();

            drop(blob);
            let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.size(), 33);
            for i in 0..14u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            assert!(journal.read(20).await.is_err());
            for i in 30..33u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
        });
    }

    /// An externally shortened blob below the watermark is adopted (not re-read) even when it
    /// is older than the two blobs the interior-hole scan reads, and its missing items surface
    /// as read errors.
    #[test_traced]
    fn test_variable_recovery_adopts_shortened_old_blob_below_watermark() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "variable-short-old-below-watermark".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal.sync().await.unwrap();

            // Blob 0 holds 10 9-byte frames (90 bytes) across 2 pages, and is older than both
            // scan suspects (blobs 1 and 2). Cut it to one whole physical page (64 logical
            // bytes = 7 whole frames), leaving the surviving page well-formed.
            let physical_page_size = 64 + 12;
            let (blob, size) = context
                .open(&cfg.data_partition(), &0u64.to_be_bytes())
                .await
                .unwrap();
            assert!(size > physical_page_size);
            blob.resize(physical_page_size).await.unwrap();
            blob.sync().await.unwrap();

            drop(blob);
            let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.size(), 25);
            for i in 0..7u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            assert!(journal.read(8).await.is_err());
            for i in 10..25u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
        });
    }

    /// A torn page below a mid-blob watermark is rejected without truncating the blob's
    /// acknowledged prefix, and retries fail identically.
    #[test_traced]
    fn test_variable_recovery_rejects_torn_page_below_mid_blob_watermark() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config::<()> {
                partition: "variable-torn-mid-blob-watermark".into(),
                items_per_section: NZU64!(30),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(10)),
                write_buffer: NZUsize!(2048),
                replay_buffer: NZUsize!(2048),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            // The watermark (20) sits mid-blob: blob 0 holds 20 9-byte frames across 3 pages.
            journal.sync().await.unwrap();

            // Tear page 1 (bytes 64..128), beneath the acknowledged frames ending at byte 180.
            corrupt_page(&context, &cfg.data_partition(), &0u64.to_be_bytes(), 1, 64).await;
            let (_, size_before) = context
                .open(&cfg.data_partition(), &0u64.to_be_bytes())
                .await
                .unwrap();

            for child in ["second", "retry"] {
                let result = Journal::<_, u64>::init(context.child(child), cfg.clone()).await;
                assert!(matches!(result, Err(Error::Corruption(_))));
            }

            // The rejection must not truncate the blob's acknowledged prefix.
            let (_, size_after) = context
                .open(&cfg.data_partition(), &0u64.to_be_bytes())
                .await
                .unwrap();
            assert_eq!(size_after, size_before);
        });
    }

    /// Test that a durable data blob above the sync watermark, sitting beyond an empty
    /// intermediate blob, is rolled back to the contiguous boundary during recovery.
    ///
    /// This constructs an external physical gap by emptying blob 1 while leaving blob 2 durable.
    /// Recovery anchors at the durable watermark and replays the data forward with a strict
    /// blob-contiguity check, so the post-gap blob is truncated and recovery returns only the
    /// synced prefix.
    #[test_traced]
    fn test_variable_recovery_rolls_back_durable_blob_after_gap() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-rollback-after-gap".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Durably commit blob 0 (positions 0..10), advancing the recovery watermark to 10.
            for i in 0..10u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Append blobs 1 and 2 without committing. Then corrupt blob 1 back to empty while
            // keeping blob 2 durable, creating a gap recovery must reject.
            for i in 10..30u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.test_sync_data_blob(2).await.unwrap();
            drop(journal);
            let data_partition = cfg.data_partition();
            let (blob, _) = context
                .open(&data_partition, &1u64.to_be_bytes())
                .await
                .unwrap();
            blob.resize(0).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            // Durable state: blob 0 (10 items), blob 1 (empty, lost), blob 2 (10
            // items), blob 3 (the empty tail).
            let mut names = context.scan(&data_partition).await.unwrap();
            names.sort();
            assert_eq!(names.len(), 4);
            let sizes = {
                let mut sizes = Vec::new();
                for name in &names {
                    let (_, size) = context.open(&data_partition, name).await.unwrap();
                    sizes.push(size);
                }
                sizes
            };
            assert!(sizes[0] > 0, "blob 0 should be durable");
            assert_eq!(sizes[1], 0, "blob 1 should be the gap");
            assert!(sizes[2] > 0, "blob 2 should be incidentally durable");
            assert_eq!(sizes[3], 0, "blob 3 should be the empty tail");

            // Recovery rolls back to the watermark boundary: only the synced prefix survives and the
            // gapped blob 2 is truncated away.
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..10);
            for i in 0..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            assert!(matches!(
                journal.read(10).await,
                Err(Error::ItemOutOfRange(10))
            ));

            // The orphaned blob 2 is gone. The repair truncates blob 1 in place, so its
            // emptied blob remains as the recovered tail.
            let data_blobs = context.scan(&cfg.data_partition()).await.unwrap();
            assert_eq!(data_blobs.len(), 2);

            // Appends resume cleanly from the recovered boundary.
            let appended;
            (journal, appended) = journal.append(&1234).await.unwrap();
            assert_eq!(appended, 10);
            assert_eq!(journal.read(10).await.unwrap(), 1234);

            journal.destroy().await.unwrap();
        });
    }

    /// Test recovery when the oldest data blob is empty but a newer blob still holds
    /// durable items and the offsets journal is gone.
    ///
    /// A contiguous journal can only populate a later blob after filling the earlier one, so an
    /// empty oldest blob with a populated newer blob is an orphaned gap. Replaying from the
    /// empty oldest blob immediately yields the newer blob's items, which are "ahead" of the
    /// expected blob, so recovery truncates everything past the gap and aligns the journal to
    /// empty. This regresses a bad invariant that asserted offsets must be non-empty after
    /// alignment.
    #[test_traced]
    fn test_variable_recovery_empty_oldest_blob_orphaned_newer_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-empty-oldest-blob".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Durably persist blobs 0 and 1 (positions 0..20).
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Empty the oldest data blob in place, leaving blob 1's items orphaned past the
            // gap, then drop the offsets journal so recovery rebuilds from the data alone.
            let data_partition = cfg.data_partition();
            let mut names = context.scan(&data_partition).await.unwrap();
            names.sort();
            assert_eq!(names.len(), 3);
            let (blob0, size0) = context.open(&data_partition, &names[0]).await.unwrap();
            assert!(size0 > 0, "blob 0 should start durable");
            blob0.resize(0).await.unwrap();
            blob0.sync().await.unwrap();
            context
                .remove(&format!("{}-blobs", cfg.offsets_partition()), None)
                .await
                .unwrap();
            context
                .remove(&format!("{}-metadata", cfg.offsets_partition()), None)
                .await
                .unwrap();

            // Recovery aligns to an empty journal instead of panicking.
            drop(blob0);
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..0);
            assert!(matches!(
                journal.read(0).await,
                Err(Error::ItemOutOfRange(0))
            ));

            // The orphaned newer blob is truncated away and appends resume from position 0.
            let appended;
            (journal, appended) = journal.append(&42).await.unwrap();
            assert_eq!(appended, 0);
            assert_eq!(journal.read(0).await.unwrap(), 42);
            let data_blobs = context.scan(&cfg.data_partition()).await.unwrap();
            assert_eq!(
                data_blobs.len(),
                1,
                "orphaned newer blob should be truncated away"
            );

            journal.destroy().await.unwrap();
        });
    }

    /// Test recovery when the oldest data blob ends at a clean page boundary but is still short.
    ///
    /// No trailing bytes are repaired in this case: the data blob simply contains fewer complete
    /// items than its capacity. Replaying from the start must still detect the jump to the newer
    /// blob and truncate it instead of skipping missing logical positions.
    #[test_traced]
    fn test_variable_recovery_clean_short_oldest_blob_orphaned_newer_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-clean-short-oldest-blob".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Build two durable data blobs. Blob 1 is only reachable if replay incorrectly
            // skips the missing tail of blob 0.
            let mut journal =
                Journal::<_, FixedBytes<31>>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
            for i in 0..128u8 {
                (journal, _) = journal.append(&FixedBytes::new([i; 31])).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            let physical_page_size = LARGE_PAGE_SIZE.get() as u64 + 12;
            let items_in_page = LARGE_PAGE_SIZE.get() as u64 / 32;
            assert!(items_in_page < cfg.items_per_section.get());

            let data_partition = cfg.data_partition();
            let mut names = context.scan(&data_partition).await.unwrap();
            names.sort();
            assert_eq!(names.len(), 3);

            // Truncate at a valid physical page boundary. This leaves a clean short data blob,
            // not trailing corruption.
            let (blob0, size0) = context.open(&data_partition, &names[0]).await.unwrap();
            assert!(size0 > physical_page_size);
            blob0.resize(physical_page_size).await.unwrap();
            blob0.sync().await.unwrap();

            // Remove offsets so recovery must rebuild by replaying data and checking blob
            // continuity.
            context
                .remove(&format!("{}-blobs", cfg.offsets_partition()), None)
                .await
                .unwrap();
            context
                .remove(&format!("{}-metadata", cfg.offsets_partition()), None)
                .await
                .unwrap();

            // Recovery must stop at the short non-tail blob rather than accepting blob 1's
            // items as later logical positions.
            drop(blob0);
            let mut journal =
                Journal::<_, FixedBytes<31>>::init(context.child("second"), cfg.clone())
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), 0..items_in_page);
            assert_eq!(
                journal.read(items_in_page - 1).await.unwrap(),
                FixedBytes::new([(items_in_page - 1) as u8; 31])
            );
            assert!(matches!(
                journal.read(items_in_page).await,
                Err(Error::ItemOutOfRange(pos)) if pos == items_in_page
            ));

            let data_blobs = context.scan(&cfg.data_partition()).await.unwrap();
            assert_eq!(
                data_blobs.len(),
                1,
                "orphaned newer blob should be truncated away"
            );

            // Appends resume directly after the recovered prefix.
            let pos;
            (journal, pos) = journal.append(&FixedBytes::new([42; 31])).await.unwrap();
            assert_eq!(pos, items_in_page);
            assert_eq!(
                journal.read(items_in_page).await.unwrap(),
                FixedBytes::new([42; 31])
            );

            journal.destroy().await.unwrap();
        });
    }

    /// Test that recovery preserves exactly the durable contiguous prefix when the tail blob's
    /// items and the offsets journal were never synced: blobs 0 and 1 are durable, blob 2's
    /// items were only buffered.
    #[test_traced]
    fn test_variable_recovery_unsynced_tail_keeps_contiguous_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-partial-sync-loop".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Fill blobs 0 and 1 and partially fill blob 2 (positions 20..25). Rollover has
            // already made blobs 0 and 1 durable; blob 2's items sit in the write buffer only.
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Wait for blobs 0 and 1 to become durable, then drop without flushing
            // blob 2 or the offsets journal.
            journal = journal.test_sync_data_blob(0).await.unwrap();
            journal = journal.test_sync_data_blob(1).await.unwrap();
            drop(journal);

            // The durable data is exactly the contiguous prefix: blobs 0 and 1 hold items,
            // blob 2 is an empty trailing blob, and offsets never synced.
            let data_partition = cfg.data_partition();
            let mut names = context.scan(&data_partition).await.unwrap();
            names.sort();
            assert_eq!(names.len(), 3);
            for (blob, name) in names.iter().enumerate() {
                let (_, size) = context.open(&data_partition, name).await.unwrap();
                if blob < 2 {
                    assert!(size > 0, "blob {blob} should be durable");
                } else {
                    assert_eq!(size, 0, "blob {blob} should be empty");
                }
            }

            // Recovery trims the empty trailing blob, rebuilds offsets from the durable data, and
            // exposes exactly the contiguous prefix 0..20.
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..20);
            for i in 0..20u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            assert!(matches!(
                journal.read(20).await,
                Err(Error::ItemOutOfRange(20))
            ));

            // The empty trailing blob is adopted as the tail; appends continue from the
            // recovered end.
            let data_blobs = context.scan(&cfg.data_partition()).await.unwrap();
            assert_eq!(data_blobs.len(), 3);
            let appended;
            (journal, appended) = journal.append(&2000).await.unwrap();
            assert_eq!(appended, 20);
            assert_eq!(journal.read(20).await.unwrap(), 2000);

            journal.destroy().await.unwrap();
        });
    }

    /// Test recovery from multiple prune operations with crash.
    #[test_traced]
    fn test_variable_recovery_multiple_prunes_crash() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-multiple-prunes".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut variable = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 50 items across 5 blobs to both journals
            for i in 0..50u64 {
                (variable, _) = variable.append(&(i * 100)).await.unwrap();
            }

            // Prune to position 10 normally (both data and offsets journals pruned)
            let (mut variable, _) = variable.prune(10).await.unwrap();
            assert_eq!(variable.bounds().start, 10);

            // Persist data pruning to position 30 while offsets still start at position 10.
            (variable, _) = variable.test_prune_data(3).await.unwrap();
            variable.sync().await.unwrap();

            // Reopen to reconcile the offsets with the retained data.
            let variable = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Init should auto-repair: offsets journal pruned to match data blobs
            let bounds = variable.bounds();
            assert_eq!(bounds.start, 30);
            assert_eq!(bounds.end, 50);

            // Reads before position 30 should fail (pruned from both journals)
            assert!(matches!(
                variable.read(10).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));
            assert!(matches!(
                variable.read(20).await,
                Err(crate::journal::Error::ItemPruned(_))
            ));

            // Reads at position 30+ should succeed
            assert_eq!(variable.read(30).await.unwrap(), 3000);
            assert_eq!(variable.read(49).await.unwrap(), 4900);

            variable.destroy().await.unwrap();
        });
    }

    /// Test recovery when the offsets journal is behind the data blobs.
    ///
    /// This creates a situation where offsets are missing while the data blobs still contain
    /// items across multiple blobs. Verifies that init() rebuilds the offsets suffix across all
    /// remaining data blobs.
    #[test_traced]
    fn test_variable_recovery_offsets_behind_data_multi_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-rewind-crash".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut variable = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 25 items across 3 blobs (blob 0: 0-9, blob 1: 10-19, blob 2: 20-24)
            for i in 0..25u64 {
                (variable, _) = variable.append(&(i * 100)).await.unwrap();
            }

            assert_eq!(variable.size(), 25);

            // Keep offsets for positions 0-4, while data still contains all 25 items.
            let variable = variable.test_truncate_offsets(5).await.unwrap();

            // A reopen rebuilds the truncated offsets from every data blob.
            variable.sync().await.unwrap();
            let mut variable = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Init should rebuild offsets[5-24] from data blobs across all 3 blobs
            let bounds = variable.bounds();
            assert_eq!(bounds.end, 25);
            assert_eq!(bounds.start, 0);

            // All items should be readable, with offsets rebuilt correctly across all blobs
            for i in 0..25u64 {
                assert_eq!(variable.read(i).await.unwrap(), i * 100);
            }

            // Verify offsets journal fully rebuilt
            assert_eq!(variable.test_offsets_size(), 25);

            // Verify next append gets position 25
            let pos;
            (variable, pos) = variable.append(&2500).await.unwrap();
            assert_eq!(pos, 25);
            assert_eq!(variable.read(25).await.unwrap(), 2500);

            variable.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_recovery_rejects_watermark_beyond_retained_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-anchor-too-far".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // The offsets watermark is in-bounds, but vouches for acknowledged data that no
            // longer exists.
            let journal = journal
                .test_set_offsets_recovery_watermark(15)
                .await
                .unwrap();
            journal.test_truncate_data(12).await.unwrap();

            // Missing acknowledged data remains an error on every recovery attempt.
            for child in ["second", "retry"] {
                match Journal::<_, u64>::init(context.child(child), cfg.clone()).await {
                    Err(Error::Corruption(message)) => assert!(message.starts_with(
                        "offsets recovery watermark 15 exceeds retained data end 12 ("
                    )),
                    Err(error) => panic!("unexpected error: {error}"),
                    Ok(_) => panic!("missing acknowledged data was accepted"),
                }
            }
        });
    }

    #[test_traced]
    fn test_variable_recovery_rejects_missing_data_below_watermark() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-short-middle-retry".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..30u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // Keep the offsets watermark in bounds and within the retained data end bound, but make
            // the data blob that contains the watermark too short to reach it.
            let journal = journal
                .test_set_offsets_recovery_watermark(15)
                .await
                .unwrap();
            let partition = journal.test_truncate_data(12).await.unwrap();
            let mut orphan = partition.open_recovery(2).await.unwrap();
            let mut encoded = Vec::new();
            encode_frame_into(None, &9999u64, &mut encoded).unwrap();
            (orphan, _) = orphan.append(&encoded).await.unwrap();
            orphan = orphan.sync().await.unwrap();
            drop(orphan);

            // Rebuilding from watermark 15 cannot skip five items in blob 1 because only
            // positions 10 and 11 survive. Recovery must fail without deleting the orphaned
            // blob 2, and the same evidence must remain visible on retry.
            for child in ["second", "retry"] {
                match Journal::<_, u64>::init(context.child(child), cfg.clone()).await {
                    Err(Error::Corruption(message)) => assert_eq!(
                        message,
                        "data blobs shorter than offsets recovery watermark 15"
                    ),
                    Err(error) => panic!("unexpected error: {error}"),
                    Ok(_) => panic!("missing acknowledged data was accepted"),
                }
            }

            let data_blobs = context.scan(&cfg.data_partition()).await.unwrap();
            assert_eq!(
                data_blobs.len(),
                3,
                "corruption evidence should not be removed"
            );
        });
    }

    /// Reopen at a page-aligned bound, append over the freed data pages, then crash with the
    /// appends retained and any unsynced resize lost. Recovery must not join the new frames with
    /// the discarded suffix.
    #[test_traced]
    fn test_variable_init_at_most_truncation_survives_crash() {
        // A u64 frame is nine bytes, so four frames fill a 36-byte page and the eight-item bound
        // is page aligned. The two-page write buffer floor sends a nine-item append down the
        // direct path: eight items land in two full pages and the ninth stays buffered, so the
        // old pages behind them are never rewritten.
        const PAGE_SIZE: NonZeroU16 = NZU16!(36);
        const BOUND: u64 = 8;

        fn cfg() -> Config<()> {
            Config {
                partition: "variable-init-at-most-truncation-crash".into(),
                items_per_section: NZU64!(100),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(3)),
                write_buffer: NZUsize!(1),
                replay_buffer: NZUsize!(2048),
            }
        }
        let appended: Vec<u64> = (100..109).collect();

        let executor = deterministic::Runner::default();
        let (appended, checkpoint) = executor.start_and_recover(|context| async move {
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg())
                .await
                .unwrap();
            for value in 0..24u64 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Keep unsynced writes and drop unsynced resizes at the crash.
            context.storage().set_config(deterministic::FaultConfig {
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
            });
            let journal = Journal::<_, u64>::init_at_most(context.child("cap"), cfg(), BOUND)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..BOUND);
            let (journal, _) = journal.append_many(Many::Flat(&appended)).await.unwrap();
            drop(journal);
            appended
        });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            let journal = Journal::<_, u64>::init(context.child("recover"), cfg())
                .await
                .unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.start, 0);
            assert!(
                (BOUND..=BOUND + appended.len() as u64).contains(&bounds.end),
                "recovered size {} is not a prefix of the new history",
                bounds.end
            );
            for pos in 0..BOUND {
                assert_eq!(journal.read(pos).await.unwrap(), pos);
            }
            for pos in BOUND..bounds.end {
                assert_eq!(
                    journal.read(pos).await.unwrap(),
                    appended[(pos - BOUND) as usize],
                    "content at retained position {pos} was never written there"
                );
            }
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_init_at_most_commit_reopen() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "rewind-commit-reopen".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            let journal = {
                _ = journal.sync().await.unwrap();
                Journal::<_, u64>::init_at_most(context.child("cap"), cfg.clone(), 12).await
            }
            .unwrap();
            journal.commit().await.unwrap();

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..12);
            for i in 0..12u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            assert!(matches!(
                journal.read(12).await,
                Err(Error::ItemOutOfRange(12))
            ));

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_recovery_rejects_synced_data_truncate_to_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-boundary-data-rewind".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            journal.test_truncate_data(10).await.unwrap();

            // The watermark proves positions through 20 were acknowledged. Losing the second
            // blob is corruption, including when the surviving data ends exactly at a boundary.
            // The recovery anchor compares the watermark against the retained data end (both
            // already in hand) and rejects the truncate.
            for child in ["second", "retry"] {
                match Journal::<_, u64>::init(context.child(child), cfg.clone()).await {
                    Err(Error::Corruption(message)) => assert_eq!(
                        message,
                        "offsets recovery watermark 20 exceeds retained data end 10 (offsets \
                         bounds 0..20)"
                    ),
                    Err(error) => panic!("unexpected error: {error}"),
                    Ok(_) => panic!("missing acknowledged data was accepted"),
                }
            }
        });
    }

    #[test_traced]
    fn test_variable_recovery_truncates_short_data_blob_after_anchor() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-short-blob-after-anchor".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Simulate a crash after the previous recovery checkpoint where blob 1 was only
            // partly durable but blob 2 was present. Recovery should keep the contiguous prefix
            // and discard blob 2 rather than treating the blob jump as hard corruption.
            let journal = journal
                .test_set_offsets_recovery_watermark(10)
                .await
                .unwrap();
            let offset = journal.0.offsets.reader().read(12).await.unwrap();
            drop(journal);

            // Truncate blob 1 in place (keeping blob 2) by reopening its blob directly.
            let (blob, size) = context
                .open(&cfg.data_partition(), &1u64.to_be_bytes())
                .await
                .unwrap();
            let mut writer = PagedRecovery::open(blob, size, 1024, cfg.page_cache.clone())
                .await
                .unwrap();
            writer = writer.truncate(offset).await.unwrap();
            writer = writer.sync().await.unwrap();
            drop(writer);

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..12);
            assert_eq!(journal.test_offsets_size(), 12);
            for i in 0..12u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            assert!(matches!(
                journal.read(12).await,
                Err(Error::ItemOutOfRange(12))
            ));

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_init_persists_offsets_trailing_item_repair() {
        let executor = deterministic::Runner::default();
        let ((offsets_blob_partition, expected_size), checkpoint) =
            executor.start_and_recover(|context| async move {
                let cfg = Config {
                    partition: "offsets-init-repair-sync".into(),
                    items_per_section: NZU64!(10),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };
                let offsets_blob_partition = format!("{}-blobs", cfg.offsets_partition());
                let expected_size = 2 * std::mem::size_of::<u64>() as u64;

                let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                (journal, _) = journal.append(&10).await.unwrap();
                (journal, _) = journal.append(&20).await.unwrap();
                let journal = journal.sync().await.unwrap();
                drop(journal);

                let (blob, raw_size) = context
                    .open(&offsets_blob_partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                let mut append = Writer::new(
                    blob,
                    raw_size,
                    2048,
                    CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                )
                .await
                .unwrap();
                assert_eq!(append.size(), expected_size);
                (append, _) = append.append(&[0]).await.unwrap();
                append = append.sync().await.unwrap();
                drop(append);

                let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                    .await
                    .unwrap();
                assert_eq!(journal.bounds(), 0..2);
                drop(journal);

                (offsets_blob_partition, expected_size)
            });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (blob, raw_size) = context
                .open(&offsets_blob_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            let append = Writer::new(
                blob,
                raw_size,
                2048,
                CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
            )
            .await
            .unwrap();
            assert_eq!(append.size(), expected_size);
        });
    }

    #[test_traced]
    fn test_variable_init_persists_data_tail_repair() {
        let executor = deterministic::Runner::default();
        let ((data_partition, expected_size), checkpoint) =
            executor.start_and_recover(|context| async move {
                let cfg = Config {
                    partition: "data-init-repair-sync".into(),
                    items_per_section: NZU64!(10),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };
                let data_partition = cfg.data_partition();

                let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                (journal, _) = journal.append(&10).await.unwrap();
                (journal, _) = journal.append(&20).await.unwrap();
                let journal = journal.sync().await.unwrap();
                drop(journal);

                let (blob, raw_size) = context
                    .open(&data_partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                let mut append = Writer::new(
                    blob,
                    raw_size,
                    2048,
                    CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                )
                .await
                .unwrap();
                let expected_size = append.size();
                (append, _) = append.append(&[0xFF, 0xFF]).await.unwrap();
                append = append.sync().await.unwrap();
                drop(append);

                let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                    .await
                    .unwrap();
                assert_eq!(journal.bounds(), 0..2);
                drop(journal);

                (data_partition, expected_size)
            });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            let (blob, raw_size) = context
                .open(&data_partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            let append = Writer::new(
                blob,
                raw_size,
                2048,
                CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
            )
            .await
            .unwrap();
            assert_eq!(append.size(), expected_size);
        });
    }

    /// Test recovery from crash after data sync but before offsets sync when journal was
    /// previously emptied by pruning.
    #[test_traced]
    fn test_variable_recovery_empty_offsets_after_prune_and_append() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-empty-after-prune".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append 10 items (positions 0-9), fills blob 0
            for i in 0..10u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert_eq!(bounds.start, 0);

            // Pruning the only blob leaves an empty journal whose size is still 10.
            (journal, _) = journal.prune(10).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert!(bounds.is_empty()); // Empty!

            // Manually append to data blobs only (bypassing Variable's append logic)
            // This simulates the case where data was synced but offsets wasn't
            for i in 10..20u64 {
                (journal, _, _) = journal.test_append_data(1, i * 100).await.unwrap();
            }
            // Sync the data blobs (blob 1)
            let (blobs, sync) = journal.0.blobs.start_sync().await.unwrap();
            journal.0.blobs = blobs;
            sync.await.unwrap();

            // Leave the offsets journal unsynced to simulate a crash before `offsets.sync()`.

            // Close without syncing offsets
            drop(journal);

            // A reopen must recover the unsynced offsets from the data appended after the prune.
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .expect("Should recover from crash after data sync but before offsets sync");

            // All data should be recovered
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 20);
            assert_eq!(bounds.start, 10);

            // All items from position 10-19 should be readable
            for i in 10..20u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            // Items 0-9 should be pruned
            for i in 0..10 {
                assert!(matches!(journal.read(i).await, Err(Error::ItemPruned(_))));
            }

            journal.destroy().await.unwrap();
        });
    }

    /// Test that offsets index is rebuilt from data after sync writes data but not offsets.
    #[test_traced]
    fn test_variable_concurrent_sync_recovery() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "concurrent-sync-recovery".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Append items across a blob boundary
            for i in 0..15u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Manually sync only data to simulate crash during concurrent sync
            let journal = journal.commit().await.unwrap();

            // Simulate a crash (offsets not synced)
            drop(journal);

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Data should be intact and offsets rebuilt
            assert_eq!(journal.size(), 15);
            for i in 0..15u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_recovery_from_mid_blob_durable_anchor() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "mid-blob-durable-anchor".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 7)
                    .await
                    .unwrap();
            let appended;
            (journal, appended) = journal.append(&700).await.unwrap();
            assert_eq!(appended, 7);
            journal = journal.sync().await.unwrap();

            for i in 1..6u64 {
                let appended;
                (journal, appended) = journal.append(&(700 + i)).await.unwrap();
                assert_eq!(appended, 7 + i);
            }
            journal.commit().await.unwrap();

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 7..13);
            for i in 0..6u64 {
                assert_eq!(journal.read(7 + i).await.unwrap(), 700 + i);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_rejects_conflicting_offsets_partitions() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-conflicting-offsets".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let legacy_partition = cfg.offsets_partition();
            let blobs_partition = format!("{legacy_partition}-blobs");

            for partition in [&legacy_partition, &blobs_partition] {
                let (blob, _) = context.open(partition, &0u64.to_be_bytes()).await.unwrap();
                blob.write_at(0, vec![0], WriteOptions::SYNC).await.unwrap();
            }

            let result = Journal::<_, u64>::init_at_size(context.child("storage"), cfg, 7).await;
            assert!(matches!(result, Err(Error::Corruption(_))));

            // The consistency check must fail before staging a reset, which would erase the
            // conflicting partitions and their corruption evidence.
            assert_eq!(context.scan(&legacy_partition).await.unwrap().len(), 1);
            assert_eq!(context.scan(&blobs_partition).await.unwrap().len(), 1);
        });
    }

    #[test_traced]
    fn test_init_at_size_zero() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-zero".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("storage"), cfg.clone(), 0)
                    .await
                    .unwrap();

            // Size should be 0
            assert_eq!(journal.size(), 0);

            // No oldest retained position (empty journal)
            assert!(journal.bounds().is_empty());

            // Next append should get position 0
            let pos;
            (journal, pos) = journal.append(&100).await.unwrap();
            assert_eq!(pos, 0);
            assert_eq!(journal.size(), 1);
            assert_eq!(journal.read(0).await.unwrap(), 100);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_blob_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-boundary".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 10 (exactly at blob 1 boundary with items_per_section=5)
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("storage"), cfg.clone(), 10)
                    .await
                    .unwrap();

            // Size should be 10
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);

            // No data yet, so no oldest retained position
            assert!(bounds.is_empty());

            // Next append should get position 10
            let pos;
            (journal, pos) = journal.append(&1000).await.unwrap();
            assert_eq!(pos, 10);
            assert_eq!(journal.size(), 11);
            assert_eq!(journal.read(10).await.unwrap(), 1000);

            // Can continue appending
            let pos;
            (journal, pos) = journal.append(&1001).await.unwrap();
            assert_eq!(pos, 11);
            assert_eq!(journal.read(11).await.unwrap(), 1001);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_mid_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-mid".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 7 (middle of blob 1 with items_per_section=5)
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("storage"), cfg.clone(), 7)
                    .await
                    .unwrap();

            // Size should be 7
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 7);

            // No data yet, so no oldest retained position
            assert!(bounds.is_empty());

            // Next append should get position 7
            let pos;
            (journal, pos) = journal.append(&700).await.unwrap();
            assert_eq!(pos, 7);
            assert_eq!(journal.size(), 8);
            assert_eq!(journal.read(7).await.unwrap(), 700);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_persistence() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-persist".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 15
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 15)
                    .await
                    .unwrap();

            // Append some items
            for i in 0..5u64 {
                let pos;
                (journal, pos) = journal.append(&(1500 + i)).await.unwrap();
                assert_eq!(pos, 15 + i);
            }

            assert_eq!(journal.size(), 20);

            // Sync and reopen
            journal.sync().await.unwrap();

            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Size and data should be preserved
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 20);
            assert_eq!(bounds.start, 15);

            // Verify data
            for i in 0..5u64 {
                assert_eq!(journal.read(15 + i).await.unwrap(), 1500 + i);
            }

            // Can continue appending
            let pos;
            (journal, pos) = journal.append(&9999).await.unwrap();
            assert_eq!(pos, 20);
            assert_eq!(journal.read(20).await.unwrap(), 9999);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_persistence_without_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-persist-empty".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 15
            let journal = Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 15)
                .await
                .unwrap();

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 15);
            assert!(bounds.is_empty());

            // Drop without writing any data
            drop(journal);

            // Reopen and verify size persisted
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 15);
            assert!(bounds.is_empty());

            // Can append starting at position 15
            let pos;
            (journal, pos) = journal.append(&1500).await.unwrap();
            assert_eq!(pos, 15);
            assert_eq!(journal.read(15).await.unwrap(), 1500);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_clears_existing_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-clears-existing".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..12u64 {
                (journal, _) = journal.append(&(100 + i)).await.unwrap();
            }
            journal.sync().await.unwrap();

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("reset"), cfg.clone(), 7)
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), 7..7);
            let appended;
            (journal, appended) = journal.append(&700).await.unwrap();
            assert_eq!(appended, 7);
            journal.sync().await.unwrap();

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 7..8);
            assert_eq!(journal.read(7).await.unwrap(), 700);
            assert!(matches!(journal.read(6).await, Err(Error::ItemPruned(6))));
            assert!(matches!(
                journal.read(8).await,
                Err(Error::ItemOutOfRange(8))
            ));

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_stages_reset_before_clearing_data() {
        let partition = "init-at-size-stage-before-clear-failure".to_string();
        let executor = deterministic::Runner::default();
        let ((), checkpoint) = executor.start_and_recover({
            let partition = partition.clone();
            |context| async move {
                let cfg = Config {
                    partition,
                    items_per_section: NZU64!(5),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };

                let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                for i in 0..12u64 {
                    (journal, _) = journal.append(&(100 + i)).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(journal);

                context.storage().set_config(deterministic::FaultConfig {
                    sync_rate: Some(probability!(1.0)),
                    ..Default::default()
                });
                assert!(
                    Journal::<_, u64>::init_at_size(context.child("reset"), cfg, 7)
                        .await
                        .is_err()
                );
            }
        });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            let cfg = Config {
                partition,
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let journal = Journal::<_, u64>::init(context.child("recover"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..12);
            for i in 0..12u64 {
                assert_eq!(journal.read(i).await.unwrap(), 100 + i);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_clear_to_size_stages_reset_before_clearing_data() {
        let partition = "clear-to-size-stage-before-clear-failure".to_string();
        let executor = deterministic::Runner::default();
        let ((), checkpoint) = executor.start_and_recover({
            let partition = partition.clone();
            |context| async move {
                let cfg = Config {
                    partition,
                    items_per_section: NZU64!(5),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };

                let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                for i in 0..12u64 {
                    (journal, _) = journal.append(&(100 + i)).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();

                // Fail the offsets metadata sync inside `stage_clear_intent` so `clear_to_size`
                // aborts before any data is cleared. The reset intent never becomes durable.
                context.storage().set_config(deterministic::FaultConfig {
                    sync_rate: Some(probability!(1.0)),
                    ..Default::default()
                });
                assert!(journal.0.clear_to_size(17).await.is_err());
            }
        });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            let cfg = Config {
                partition,
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let journal = Journal::<_, u64>::init(context.child("recover"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..12);
            for i in 0..12u64 {
                assert_eq!(journal.read(i).await.unwrap(), 100 + i);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_clear_to_size_crash_after_staging_completes_on_init() {
        let partition = "clear-to-size-crash-after-staging".to_string();
        let executor = deterministic::Runner::default();
        let ((), checkpoint) = executor.start_and_recover({
            let partition = partition.clone();
            |context| async move {
                let cfg = Config {
                    partition,
                    items_per_section: NZU64!(5),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };

                let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                for i in 0..12u64 {
                    (journal, _) = journal.append(&(100 + i)).await.unwrap();
                }
                journal = journal.sync().await.unwrap();

                // Let `stage_clear_intent` (a metadata sync) persist the reset intent, but fail the
                // subsequent `data.clear()` (a blob remove) so `clear_to_size` aborts after the
                // intent is durable but before the data is cleared.
                context.storage().set_config(deterministic::FaultConfig {
                    remove_rate: Some(probability!(1.0)),
                    ..Default::default()
                });
                assert!(journal.0.clear_to_size(17).await.is_err());
            }
        });

        deterministic::Runner::from(checkpoint).start(move |context| async move {
            context
                .storage()
                .set_config(deterministic::FaultConfig::default());
            let cfg = Config {
                partition,
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // `init` finds the staged intent, discards the stale data, and completes the reset.
            let mut journal = Journal::<_, u64>::init(context.child("recover"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 17..17);
            let appended;
            (journal, appended) = journal.append(&700).await.unwrap();
            assert_eq!(appended, 17);
            journal.sync().await.unwrap();

            // Reopen: the completed reset persists and no stale data was replayed.
            let journal = Journal::<_, u64>::init(context.child("reopen"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 17..18);
            assert_eq!(journal.read(17).await.unwrap(), 700);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_recovers_staged_reset_crash_points() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            for (index, clear_data) in [false, true].into_iter().enumerate() {
                let cfg = Config {
                    partition: format!("init-at-size-staged-reset-crash-{index}"),
                    items_per_section: NZU64!(5),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                };

                let mut journal = Journal::<_, u64>::init(
                    context.child("first").with_attribute("index", index),
                    cfg.clone(),
                )
                .await
                .unwrap();
                for i in 0..12u64 {
                    (journal, _) = journal.append(&(100 + i)).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(journal);

                let offsets_cfg = fixed::Config {
                    partition: cfg.offsets_partition(),
                    items_per_blob: cfg.items_per_section,
                    page_cache: cfg.page_cache.clone(),
                    write_buffer: cfg.write_buffer,
                    replay_buffer: cfg.replay_buffer,
                };
                // Simulate a crash mid-`init_at_size`: stage a clear intent in the offsets
                // checkpoint but leave data untouched (clear_data=false) or also clear data
                // (clear_data=true) so we cover both crash points.
                let intent_ctx = context.child("intent").with_attribute("index", index);
                fixed::Journal::<_, u64>::test_stage_clear(
                    intent_ctx.child("meta"),
                    &offsets_cfg.partition,
                    7,
                )
                .await
                .unwrap();

                if clear_data {
                    Partition::<deterministic::Context>::remove_all(
                        &context,
                        &cfg.data_partition(),
                    )
                    .await
                    .unwrap();
                }

                let mut journal = Journal::<_, u64>::init(
                    context.child("recover").with_attribute("index", index),
                    cfg.clone(),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), 7..7);
                let appended;
                (journal, appended) = journal.append(&700).await.unwrap();
                assert_eq!(appended, 7);
                journal.sync().await.unwrap();

                let journal = Journal::<_, u64>::init(
                    context.child("reopen").with_attribute("index", index),
                    cfg.clone(),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), 7..8);
                assert_eq!(journal.read(7).await.unwrap(), 700);

                journal.destroy().await.unwrap();
            }
        });
    }

    #[test_traced]
    fn test_init_at_size_overwrites_pending_clear_target() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-overwrites-pending-target".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..12u64 {
                (journal, _) = journal.append(&(100 + i)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Simulate a prior `clear_to_size(5)` that crashed after staging its intent: the offsets
            // checkpoint carries a clear target of 5 while the data blobs still holds all 12 items.
            let offsets_cfg = fixed::Config {
                partition: cfg.offsets_partition(),
                items_per_blob: cfg.items_per_section,
                page_cache: cfg.page_cache.clone(),
                write_buffer: cfg.write_buffer,
                replay_buffer: cfg.replay_buffer,
            };
            let stale_ctx = context.child("stale");
            fixed::Journal::<_, u64>::test_stage_clear(
                stale_ctx.child("meta"),
                &offsets_cfg.partition,
                5,
            )
            .await
            .unwrap();

            // init_at_size(10) overwrites the pending target of 5 and resets to 10.
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("reset"), cfg.clone(), 10)
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), 10..10);
            let appended;
            (journal, appended) = journal.append(&700).await.unwrap();
            assert_eq!(appended, 10);
            journal.sync().await.unwrap();

            // Reopen: target 10 (not 5) persisted and no stale data was replayed.
            let journal = Journal::<_, u64>::init(context.child("reopen"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 10..11);
            assert_eq!(journal.read(10).await.unwrap(), 700);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_discards_same_blob_stale_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-discards-same-blob-stale-data".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 5)
                    .await
                    .unwrap();
            for i in 0..4u64 {
                let appended;
                (journal, appended) = journal.append(&(500 + i)).await.unwrap();
                assert_eq!(appended, 5 + i);
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            Journal::<_, u64>::init_at_size(context.child("reset"), cfg.clone(), 7)
                .await
                .unwrap();

            let mut journal = Journal::<_, u64>::init(context.child("after_reset"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 7..7);
            assert!(matches!(
                journal.read(7).await,
                Err(Error::ItemOutOfRange(7))
            ));

            let appended;
            (journal, appended) = journal.append(&700).await.unwrap();
            assert_eq!(appended, 7);
            journal.sync().await.unwrap();

            let journal = Journal::<_, u64>::init(context.child("after_append"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 7..8);
            assert_eq!(journal.read(7).await.unwrap(), 700);
            assert!(matches!(
                journal.read(8).await,
                Err(Error::ItemOutOfRange(8))
            ));

            journal.destroy().await.unwrap();
        });
    }

    /// Test init_at_size with mid-blob value persists correctly across restart.
    #[test_traced]
    fn test_init_at_size_mid_blob_persistence() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-mid-blob".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 7 (mid-blob, 7 % 5 = 2)
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 7)
                    .await
                    .unwrap();

            // Append 3 items at positions 7, 8, 9 (fills rest of blob 1)
            for i in 0..3u64 {
                let pos;
                (journal, pos) = journal.append(&(700 + i)).await.unwrap();
                assert_eq!(pos, 7 + i);
            }

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert_eq!(bounds.start, 7);

            // Sync and reopen
            journal.sync().await.unwrap();

            // Reopen
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Size and bounds.start should be preserved correctly
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert_eq!(bounds.start, 7);

            // Verify data
            for i in 0..3u64 {
                assert_eq!(journal.read(7 + i).await.unwrap(), 700 + i);
            }

            // Positions before 7 should be pruned
            assert!(matches!(journal.read(6).await, Err(Error::ItemPruned(6))));

            journal.destroy().await.unwrap();
        });
    }

    /// Test init_at_size mid-blob with data spanning multiple blobs.
    #[test_traced]
    fn test_init_at_size_mid_blob_multi_blob_persistence() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-multi-blob".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 7 (mid-blob)
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 7)
                    .await
                    .unwrap();

            // Append 8 items: positions 7-14 (blob 1: 3 items, blob 2: 5 items)
            for i in 0..8u64 {
                let pos;
                (journal, pos) = journal.append(&(700 + i)).await.unwrap();
                assert_eq!(pos, 7 + i);
            }

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 15);
            assert_eq!(bounds.start, 7);

            // Sync and reopen
            journal.sync().await.unwrap();

            // Reopen
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Verify state preserved
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 15);
            assert_eq!(bounds.start, 7);

            // Verify all data
            for i in 0..8u64 {
                assert_eq!(journal.read(7 + i).await.unwrap(), 700 + i);
            }

            journal.destroy().await.unwrap();
        });
    }

    /// Regression test: data-empty crash repair must preserve mid-blob pruning boundary.
    #[test_traced]
    fn test_align_journals_data_empty_mid_blob_pruning_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "align-journals-mid-blob-pruning-boundary".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Phase 1: Create data and offsets, then simulate data-only pruning crash.
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..7u64 {
                (journal, _) = journal.append(&(100 + i)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Simulate crash after data was cleared but before offsets were pruned.
            drop(journal);
            Partition::<deterministic::Context>::remove_all(&context, &cfg.data_partition())
                .await
                .unwrap();

            // Phase 2: Init triggers data-empty repair and should treat journal as fully pruned at size 7.
            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 7);
            assert!(bounds.is_empty());

            // Append one item at position 7.
            let pos;
            (journal, pos) = journal.append(&777).await.unwrap();
            assert_eq!(pos, 7);
            assert_eq!(journal.size(), 8);
            assert_eq!(journal.read(7).await.unwrap(), 777);

            // Sync only the data blobs to simulate a crash before offsets are synced.
            let (blobs, sync) = journal.0.blobs.start_sync().await.unwrap();
            journal.0.blobs = blobs;
            sync.await.unwrap();
            drop(journal);

            // Phase 3: Reopen and verify we did not lose the appended item.
            let journal = Journal::<_, u64>::init(context.child("third"), cfg.clone())
                .await
                .unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 8);
            assert_eq!(bounds.start, 7);
            assert_eq!(journal.read(7).await.unwrap(), 777);

            journal.destroy().await.unwrap();
        });
    }

    /// Test crash recovery: init_at_size + append + crash with data synced but offsets not.
    #[test_traced]
    fn test_init_at_size_crash_data_synced_offsets_not() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-crash-recovery".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 7 (mid-blob)
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 7)
                    .await
                    .unwrap();

            // Append 3 items
            for i in 0..3u64 {
                (journal, _) = journal.append(&(700 + i)).await.unwrap();
            }

            // Sync only the data blobs, not offsets (simulate crash). The appended items
            // live in (sealed) blob 1.
            journal = journal.test_sync_data_blob(1).await.unwrap();

            // Don't sync offsets. This simulates a crash after the data write but before the
            // offsets write.
            drop(journal);

            // Reopening should recover by rebuilding offsets from data
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Verify recovery
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert_eq!(bounds.start, 7);

            // Verify data is accessible
            for i in 0..3u64 {
                assert_eq!(journal.read(7 + i).await.unwrap(), 700 + i);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_prune_does_not_move_oldest_retained_backwards() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "prune-no-backwards".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), 7)
                    .await
                    .unwrap();

            // Append a few items at positions 7..9
            for i in 0..3u64 {
                let pos;
                (journal, pos) = journal.append(&(700 + i)).await.unwrap();
                assert_eq!(pos, 7 + i);
            }
            assert_eq!(journal.bounds().start, 7);

            // Pruning within the same blob moves the boundary to the position.
            (journal, _) = journal.prune(8).await.unwrap();
            assert_eq!(journal.bounds().start, 8);
            assert!(matches!(journal.read(7).await, Err(Error::ItemPruned(7))));
            assert_eq!(journal.read(8).await.unwrap(), 701);

            // Pruning below the boundary, or to it, leaves it in place.
            for position in [0, 7, 8] {
                let pruned;
                (journal, pruned) = journal.prune(position).await.unwrap();
                assert!(!pruned);
                assert_eq!(journal.bounds().start, 8);
                assert!(matches!(journal.read(7).await, Err(Error::ItemPruned(7))));
                assert_eq!(journal.read(8).await.unwrap(), 701);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_recovery_near_max_data_synced_offsets_not() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "near-max-data-synced-offsets-not".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("first"), cfg.clone(), u64::MAX - 1)
                    .await
                    .unwrap();
            let appended;
            (journal, appended) = journal.append(&7).await.unwrap();
            assert_eq!(appended, u64::MAX - 1);
            journal = journal
                .test_sync_data_blob(position_to_blob(u64::MAX - 1, cfg.items_per_section.get()))
                .await
                .unwrap();
            drop(journal);

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), (u64::MAX - 1)..u64::MAX);
            assert_eq!(journal.read(u64::MAX - 1).await.unwrap(), 7);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_large_offset() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-large".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at a large position (position 1000)
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("storage"), cfg.clone(), 1000)
                    .await
                    .unwrap();

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 1000);
            // No data yet, so no oldest retained position
            assert!(bounds.is_empty());

            // Next append should get position 1000
            let pos;
            (journal, pos) = journal.append(&100000).await.unwrap();
            assert_eq!(pos, 1000);
            assert_eq!(journal.read(1000).await.unwrap(), 100000);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_init_at_size_prune_and_append() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "init-at-size-prune".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(SMALL_PAGE_SIZE, NZUsize!(2)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            // Initialize at position 20
            let mut journal =
                Journal::<_, u64>::init_at_size(context.child("storage"), cfg.clone(), 20)
                    .await
                    .unwrap();

            // Append items 20-29
            for i in 0..10u64 {
                (journal, _) = journal.append(&(2000 + i)).await.unwrap();
            }

            assert_eq!(journal.size(), 30);

            // Prune to position 25
            (journal, _) = journal.prune(25).await.unwrap();

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 30);
            assert_eq!(bounds.start, 25);

            // Verify remaining items are readable
            for i in 25..30u64 {
                assert_eq!(journal.read(i).await.unwrap(), 2000 + (i - 20));
            }

            // Continue appending
            let pos;
            (journal, pos) = journal.append(&3000).await.unwrap();
            assert_eq!(pos, 30);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` when there is no existing data on disk.
    #[test_traced]
    fn test_init_sync_no_existing_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-fresh-start".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Initialize journal with sync boundaries when no existing data exists
            let lower_bound = 10;
            let upper_bound = 26;
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("storage"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to initialize journal with sync boundaries");

            let bounds = journal.bounds();
            assert_eq!(bounds.end, lower_bound);
            assert!(bounds.is_empty());

            // Append items using the contiguous API
            let pos1;
            (journal, pos1) = journal.append(&42u64).await.unwrap();
            assert_eq!(pos1, lower_bound);
            assert_eq!(journal.read(pos1).await.unwrap(), 42u64);

            let pos2;
            (journal, pos2) = journal.append(&43u64).await.unwrap();
            assert_eq!(pos2, lower_bound + 1);
            assert_eq!(journal.read(pos2).await.unwrap(), 43u64);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` when there is existing data that overlaps with the sync target range.
    #[test_traced]
    fn test_init_sync_existing_data_overlap() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-overlap".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Create initial journal with data in multiple blobs
            let mut journal =
                Journal::<deterministic::Context, u64>::init(context.child("storage"), cfg.clone())
                    .await
                    .expect("Failed to create initial journal");

            // Add data at positions 0-19 (blobs 0-3 with items_per_section=5)
            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Initialize with sync boundaries that overlap with existing data
            // lower_bound: 8 (blob 1), upper_bound: 31 (last location 30, blob 6)
            let lower_bound = 8;
            let upper_bound = 31;
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("storage"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to initialize journal with overlap");

            assert_eq!(journal.size(), 20);

            // Operations before the lower bound stay until the synced database prunes them
            assert_eq!(journal.bounds().start, 0);
            assert_eq!(journal.read(0).await.unwrap(), 0);
            assert_eq!(journal.read(4).await.unwrap(), 400);

            // Positions 5-19 should be accessible
            assert_eq!(journal.read(5).await.unwrap(), 500);
            assert_eq!(journal.read(8).await.unwrap(), 800);
            assert_eq!(journal.read(19).await.unwrap(), 1900);

            // Position 20+ should not exist yet
            assert!(matches!(
                journal.read(20).await,
                Err(Error::ItemOutOfRange(_))
            ));

            // Assert journal can accept new items
            let pos;
            (journal, pos) = journal.append(&999).await.unwrap();
            assert_eq!(pos, 20);
            assert_eq!(journal.read(20).await.unwrap(), 999);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` with invalid parameters.
    #[should_panic]
    #[test_traced]
    fn test_init_sync_invalid_parameters() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-invalid".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            #[allow(clippy::reversed_empty_ranges)]
            let _result = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("storage"),
                cfg,
                10..5, // invalid range: lower > upper
            )
            .await;
        });
    }

    /// Test `init_sync` when existing data exactly matches the sync range.
    #[test_traced]
    fn test_init_sync_existing_data_exact_match() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let items_per_section = NZU64!(5);
            let cfg = Config {
                partition: "test-exact-match".into(),
                items_per_section,
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Create initial journal with data exactly matching sync range
            let mut journal =
                Journal::<deterministic::Context, u64>::init(context.child("storage"), cfg.clone())
                    .await
                    .expect("Failed to create initial journal");

            // Add data at positions 0-19 (blobs 0-3 with items_per_section=5)
            for i in 0..20u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Initialize with sync boundaries that exactly match existing data
            let lower_bound = 5; // blob 1
            let upper_bound = 20; // blob 3
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("storage"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to initialize journal with exact match");

            assert_eq!(journal.size(), 20);

            // Operations before the lower bound stay until the synced database prunes them
            assert_eq!(journal.bounds().start, 0);
            assert_eq!(journal.read(0).await.unwrap(), 0);
            assert_eq!(journal.read(4).await.unwrap(), 400);

            // Positions 5-19 should be accessible
            assert_eq!(journal.read(5).await.unwrap(), 500);
            assert_eq!(journal.read(10).await.unwrap(), 1000);
            assert_eq!(journal.read(19).await.unwrap(), 1900);

            // Position 20+ should not exist yet
            assert!(matches!(
                journal.read(20).await,
                Err(Error::ItemOutOfRange(_))
            ));

            // Assert journal can accept new operations
            let pos;
            (journal, pos) = journal.append(&999).await.unwrap();
            assert_eq!(pos, 20);
            assert_eq!(journal.read(20).await.unwrap(), 999);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` truncates data that exceeds the sync target range.
    #[test_traced]
    fn test_init_sync_truncates_data_exceeding_upper_bound() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let items_per_section = NZU64!(5);
            let cfg = Config {
                partition: "test-unexpected-data".into(),
                items_per_section,
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Create initial journal with data beyond sync range
            let mut journal =
                Journal::<deterministic::Context, u64>::init(context.child("initial"), cfg.clone())
                    .await
                    .expect("Failed to create initial journal");

            // Add data at positions 0-29 (blobs 0-5 with items_per_section=5)
            for i in 0..30u64 {
                (journal, _) = journal.append(&(i * 1000)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Initialize with sync boundaries that are exceeded by existing data.
            let lower_bound = 8; // blob 1
            let upper_bound = 20;
            let journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("sync"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to truncate journal to the older sync range");

            assert_eq!(journal.bounds(), 0..upper_bound);
            for i in lower_bound..upper_bound {
                assert_eq!(journal.read(i).await.unwrap(), i * 1000);
            }
            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` repairs an empty journal recovered at a stale position beyond the range.
    #[test_traced]
    fn test_init_sync_empty_stale_position_beyond_upper_bound() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-empty-stale-position".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            let stale_size = 30;
            let journal = Journal::<deterministic::Context, u64>::init_at_size(
                context.child("first"),
                cfg.clone(),
                stale_size,
            )
            .await
            .expect("Failed to create stale empty journal");
            assert_eq!(journal.size(), stale_size);
            assert!(journal.bounds().is_empty());
            drop(journal);

            let lower_bound = 10;
            let upper_bound = 26;
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("second"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to repair stale empty journal");

            assert_eq!(journal.size(), lower_bound);
            assert!(journal.bounds().is_empty());

            let pos;
            (journal, pos) = journal.append(&999).await.unwrap();
            assert_eq!(pos, lower_bound);
            assert_eq!(journal.read(pos).await.unwrap(), 999);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` repairs an empty journal recovered after a `clear_to_size` crash.
    #[test_traced]
    fn test_init_sync_recovers_from_stale_clear_to_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "test-stale-clear-to-size".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            let journal = Journal::<deterministic::Context, u64>::init_at_size(
                context.child("first"),
                cfg.clone(),
                9,
            )
            .await
            .expect("Failed to create stale empty journal");
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Simulate clear_to_size(7) crashing after clearing data, but before offsets were
            // re-cleared. Recovery will initially see the old empty offsets boundary at 9.
            match context.remove(&cfg.data_partition(), None).await {
                Ok(()) | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                Err(error) => panic!("failed to clear data partition: {error}"),
            }

            let lower_bound = 7;
            let upper_bound = 20;
            let journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("second"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to repair stale empty journal");

            assert_eq!(journal.size(), lower_bound);
            let bounds = journal.bounds();
            assert!(bounds.is_empty());
            assert_eq!(bounds.start, lower_bound);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` as the first open after a clear crashed with its intent staged.
    #[rstest::rstest]
    fn test_init_sync_after_interrupted_clear(
        #[values(7, 50, 60)] start: u64,
        #[values(false, true)] removed: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let cfg = Config {
                partition: "test-interrupted-clear".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Persist 30 items across six sections.
            let mut journal = Journal::<_, u64>::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            for value in 0..30u64 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            drop(journal.sync().await.unwrap());

            // Crash a clear to 50 after it durably staged its intent, either before or after it
            // removed the data partition. Staging writes only the offsets checkpoint, so the
            // offsets blobs survive in both cuts.
            fixed::Journal::<_, u64>::test_stage_clear(
                context.child("intent"),
                &cfg.offsets_partition(),
                50,
            )
            .await
            .unwrap();
            if removed {
                context.remove(&cfg.data_partition(), None).await.unwrap();
            }

            // No ordinary open consumes the intent first. The span of a staged clear is empty at
            // its target, so only a start of 50 calls `recover`, which completes the staged clear.
            // Starts 7 and 60 call `clear`, which replaces the intent with a clear to the start.
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("sync"),
                cfg.clone(),
                start..start + 20,
            )
            .await
            .unwrap();
            assert_eq!(journal.bounds(), start..start);

            // The reset journal appends from the sync start. Values from 1000 differ from every
            // stale value, so the reads below tell new items from stale ones.
            for value in 0..3u64 {
                let pos;
                (journal, pos) = journal.append(&(1000 + value)).await.unwrap();
                assert_eq!(pos, start + value);
            }
            drop(journal.sync().await.unwrap());

            // Reopening retains only the new items.
            let journal = Journal::<_, u64>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), start..start + 3);
            for value in 0..3u64 {
                assert_eq!(journal.read(start + value).await.unwrap(), 1000 + value);
            }

            // Positions below the start are pruned and positions past the new items are out of
            // range, so no stale item from before the clear is readable.
            for pos in 0..30 {
                let result = journal.read(pos).await;
                if pos < start {
                    assert!(
                        matches!(result, Err(Error::ItemPruned(_))),
                        "{pos}: {result:?}"
                    );
                } else if pos >= start + 3 {
                    assert!(
                        matches!(result, Err(Error::ItemOutOfRange(_))),
                        "{pos}: {result:?}"
                    );
                }
            }

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` when all existing data is stale (before lower bound).
    #[test_traced]
    fn test_init_sync_existing_data_stale() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let items_per_section = NZU64!(5);
            let cfg = Config {
                partition: "test-stale".into(),
                items_per_section,
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Create initial journal with stale data
            let mut journal =
                Journal::<deterministic::Context, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .expect("Failed to create initial journal");

            // Add data at positions 0-9 (blobs 0-1 with items_per_section=5)
            for i in 0..10u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Initialize with sync boundaries beyond all existing data
            let lower_bound = 15; // blob 3
            let upper_bound = 26; // last element in blob 5
            let journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("second"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to initialize journal with stale data");

            assert_eq!(journal.size(), 15);

            // Verify fresh journal (all old data destroyed, starts at position 15)
            assert!(journal.bounds().is_empty());

            // Verify old positions don't exist
            assert!(matches!(journal.read(0).await, Err(Error::ItemPruned(_))));
            assert!(matches!(journal.read(9).await, Err(Error::ItemPruned(_))));
            assert!(matches!(journal.read(14).await, Err(Error::ItemPruned(_))));

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` with blob boundary edge cases.
    #[test_traced]
    fn test_init_sync_blob_boundaries() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let items_per_section = NZU64!(5);
            let cfg = Config {
                partition: "test-boundaries".into(),
                items_per_section,
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Create journal with data at blob boundaries
            let mut journal =
                Journal::<deterministic::Context, u64>::init(context.child("storage"), cfg.clone())
                    .await
                    .expect("Failed to create initial journal");

            // Add data at positions 0-24 (blobs 0-4 with items_per_section=5)
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Test sync boundaries exactly at blob boundaries
            let lower_bound = 15; // Exactly at blob boundary (15/5 = 3)
            let upper_bound = 25; // Last element exactly at blob boundary (24/5 = 4)
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("storage"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to initialize journal at boundaries");

            assert_eq!(journal.size(), 25);

            // Operations before the lower bound stay until the synced database prunes them
            assert_eq!(journal.bounds().start, 0);
            assert_eq!(journal.read(0).await.unwrap(), 0);
            assert_eq!(journal.read(14).await.unwrap(), 1400);

            // Verify positions 15-24 are accessible
            assert_eq!(journal.read(15).await.unwrap(), 1500);
            assert_eq!(journal.read(20).await.unwrap(), 2000);
            assert_eq!(journal.read(24).await.unwrap(), 2400);

            // Position 25+ should not exist yet
            assert!(matches!(
                journal.read(25).await,
                Err(Error::ItemOutOfRange(_))
            ));

            // Assert journal can accept new operations
            let pos;
            (journal, pos) = journal.append(&999).await.unwrap();
            assert_eq!(pos, 25);
            assert_eq!(journal.read(25).await.unwrap(), 999);

            journal.destroy().await.unwrap();
        });
    }

    /// Test `init_sync` when range.start and range.end-1 are in the same blob.
    #[test_traced]
    fn test_init_sync_same_blob_bounds() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let items_per_section = NZU64!(5);
            let cfg = Config {
                partition: "test-same-blob".into(),
                items_per_section,
                compression: None,
                codec_config: (),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
            };

            // Create journal with data in multiple blobs
            let mut journal =
                Journal::<deterministic::Context, u64>::init(context.child("storage"), cfg.clone())
                    .await
                    .expect("Failed to create initial journal");

            // Add data at positions 0-14 (blobs 0-2 with items_per_section=5)
            for i in 0..15u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Test sync boundaries within the same blob
            let lower_bound = 10; // operation 10 (blob 2: 10/5 = 2)
            let upper_bound = 15; // Last operation 14 (blob 2: 14/5 = 2)
            let mut journal = authenticated::init_sync::<_, Journal<_, u64>>(
                context.child("storage"),
                cfg.clone(),
                lower_bound..upper_bound,
            )
            .await
            .expect("Failed to initialize journal with same-blob bounds");

            assert_eq!(journal.size(), 15);

            // Operations before the lower bound stay until the synced database prunes them
            assert_eq!(journal.bounds().start, 0);
            assert_eq!(journal.read(0).await.unwrap(), 0);
            assert_eq!(journal.read(9).await.unwrap(), 900);

            // Verify positions 10-14 are accessible
            assert_eq!(journal.read(10).await.unwrap(), 1000);
            assert_eq!(journal.read(11).await.unwrap(), 1100);
            assert_eq!(journal.read(14).await.unwrap(), 1400);

            // Position 15+ should not exist yet
            assert!(matches!(
                journal.read(15).await,
                Err(Error::ItemOutOfRange(_))
            ));

            // Assert journal can accept new operations
            let pos;
            (journal, pos) = journal.append(&999).await.unwrap();
            assert_eq!(pos, 15);
            assert_eq!(journal.read(15).await.unwrap(), 999);

            journal.destroy().await.unwrap();
        });
    }

    /// A config that stores one item per section under the given partition.
    fn single_item_per_section_config() -> Config<()> {
        Config {
            partition: "single-item-per-blob".into(),
            items_per_section: NZU64!(1),
            compression: None,
            codec_config: (),
            page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
        }
    }

    /// With one item per section, appends, tail reads, pruning, appends past the prune, and a
    /// restart all keep every retained position readable and the bounds intact.
    #[test_traced]
    fn test_single_item_per_blob() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = single_item_per_section_config();

            // A fresh journal starts empty, and its first synced item is readable at the tail.
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();

            // Verify empty state
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 0);
            assert!(bounds.is_empty());

            // Append 1 item (value = position * 100, so position 0 has value 0)
            let pos;
            (journal, pos) = journal.append(&0).await.unwrap();
            assert_eq!(pos, 0);
            assert_eq!(journal.size(), 1);

            // Sync
            journal = journal.sync().await.unwrap();

            // Read from size() - 1
            let value = journal.read(journal.size() - 1).await.unwrap();
            assert_eq!(value, 0);

            // Each further append fills its own section, and the tail stays readable at size() - 1.
            for i in 1..10u64 {
                let pos;
                (journal, pos) = journal.append(&(i * 100)).await.unwrap();
                assert_eq!(pos, i);
                assert_eq!(journal.size(), i + 1);

                // Verify we can read the just-appended item at size() - 1
                let value = journal.read(journal.size() - 1).await.unwrap();
                assert_eq!(value, i * 100);
            }

            // Verify all items can be read
            for i in 0..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            // Pruning the first five positions keeps the size but moves the start. Reads below the
            // start report ItemPruned while the tail stays readable.
            journal = journal.sync().await.unwrap();
            let pruned;
            (journal, pruned) = journal.prune(5).await.unwrap();
            assert!(pruned);

            // Size should still be 10
            assert_eq!(journal.size(), 10);

            // bounds.start should be 5
            assert_eq!(journal.bounds().start, 5);

            // Reading from bounds.end - 1 (position 9) should still work
            let value = journal.read(journal.size() - 1).await.unwrap();
            assert_eq!(value, 900);

            // Reading from pruned positions should return ItemPruned
            for i in 0..5 {
                assert!(matches!(
                    journal.read(i).await,
                    Err(crate::journal::Error::ItemPruned(_))
                ));
            }

            // Reading from retained positions should work
            for i in 5..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            // Appends after the prune continue at the old size, each readable at the tail.
            for i in 10..15u64 {
                let pos;
                (journal, pos) = journal.append(&(i * 100)).await.unwrap();
                assert_eq!(pos, i);

                // Verify we can read from size() - 1
                let value = journal.read(journal.size() - 1).await.unwrap();
                assert_eq!(value, i * 100);
            }

            // A reopen recovers the size and pruned start, so every retained position reads back.
            journal.sync().await.unwrap();
            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();

            // Verify size is preserved
            assert_eq!(journal.size(), 15);

            // Verify bounds.start is preserved
            assert_eq!(journal.bounds().start, 5);

            // Reading from bounds.end - 1 should work after restart
            let value = journal.read(journal.size() - 1).await.unwrap();
            assert_eq!(value, 1400);

            // Reading all retained positions should work
            for i in 5..15u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            journal.destroy().await.unwrap();

            // Destroy removes the journal state, so the same config reopens empty and accepts new
            // writes.
            let mut journal = Journal::<_, u64>::init(context.child("after_destroy"), cfg)
                .await
                .unwrap();
            assert!(journal.bounds().is_empty());
            assert_eq!(journal.size(), 0);
            for i in 0..10u64 {
                (journal, _) = journal.append(&((i + 1000) * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            assert_eq!(journal.bounds().end, 10);
            for i in 0..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), (i + 1000) * 100);
            }
            journal.destroy().await.unwrap();
        });
    }

    /// A one-item-per-section journal that is pruned and reopened keeps its bounds and reads every
    /// retained position, including the tail. Reading the tail after a prune and restart once
    /// failed for this configuration.
    #[test_traced]
    fn test_single_item_per_blob_restart_after_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = single_item_per_section_config();

            let mut journal = Journal::<_, u64>::init(context.child("third"), cfg.clone())
                .await
                .unwrap();

            // Append 10 items (positions 0-9)
            for i in 0..10u64 {
                (journal, _) = journal.append(&(i * 1000)).await.unwrap();
            }

            // Prune to position 5 (removes positions 0-4)
            (journal, _) = journal.prune(5).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert_eq!(bounds.start, 5);

            // Sync and restart
            journal.sync().await.unwrap();

            // Re-open journal
            let journal = Journal::<_, u64>::init(context.child("fourth"), cfg.clone())
                .await
                .unwrap();

            // Verify state after restart
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 10);
            assert_eq!(bounds.start, 5);

            // KEY TEST: Reading from bounds.end - 1 (position 9) should work
            let value = journal.read(journal.size() - 1).await.unwrap();
            assert_eq!(value, 9000);

            // Verify all retained positions (5-9) work
            for i in 5..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 1000);
            }

            journal.destroy().await.unwrap();

            // Destroy removes the journal state, so the same config reopens empty and accepts new
            // writes.
            let mut journal = Journal::<_, u64>::init(context.child("after_destroy"), cfg)
                .await
                .unwrap();
            assert!(journal.bounds().is_empty());
            assert_eq!(journal.size(), 0);
            for i in 0..10u64 {
                (journal, _) = journal.append(&((i + 1000) * 1000)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();
            assert_eq!(journal.bounds().end, 10);
            for i in 0..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), (i + 1000) * 1000);
            }
            journal.destroy().await.unwrap();
        });
    }

    /// Pruning every item of a one-item-per-section journal keeps its size, empties its bounds, and
    /// reports the tail position as pruned until a new append.
    #[test_traced]
    fn test_single_item_per_blob_prune_all() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = single_item_per_section_config();

            // Callers must check bounds().is_empty() before reading once everything is pruned.
            let mut journal = Journal::<_, u64>::init(context.child("fifth"), cfg.clone())
                .await
                .unwrap();

            for i in 0..5u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // Prune all items
            (journal, _) = journal.prune(5).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 5); // Size unchanged
            assert!(bounds.is_empty()); // All pruned

            // bounds.end - 1 = 4, but position 4 is pruned
            let result = journal.read(journal.size() - 1).await;
            assert!(matches!(result, Err(crate::journal::Error::ItemPruned(4))));

            // After appending, reading works again
            (journal, _) = journal.append(&500).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.start, 5);
            assert_eq!(journal.read(bounds.end - 1).await.unwrap(), 500);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_journal_clear_to_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "clear-test".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("journal"), cfg.clone())
                .await
                .unwrap();

            // Append 25 items (spanning multiple blobs)
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 25);
            assert_eq!(bounds.start, 0);
            journal = journal.sync().await.unwrap();

            // Clear to position 100, effectively resetting the journal
            journal.0 = journal.0.clear_to_size(100).await.unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 100);
            assert!(bounds.is_empty());

            // Old positions should fail
            for i in 0..25 {
                assert!(matches!(
                    journal.read(i).await,
                    Err(crate::journal::Error::ItemPruned(_))
                ));
            }

            // Verify size persists after restart without writing any data
            drop(journal);
            let mut journal =
                Journal::<_, u64>::init(context.child("journal_after_clear"), cfg.clone())
                    .await
                    .unwrap();
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 100);
            assert!(bounds.is_empty());

            // Append new data starting at position 100
            for i in 100..105u64 {
                let pos;
                (journal, pos) = journal.append(&(i * 100)).await.unwrap();
                assert_eq!(pos, i);
            }
            let bounds = journal.bounds();
            assert_eq!(bounds.end, 105);
            assert_eq!(bounds.start, 100);

            // New positions should be readable
            for i in 100..105u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            // Sync and re-init to verify persistence
            journal.sync().await.unwrap();

            let journal = Journal::<_, u64>::init(context.child("journal_reopened"), cfg)
                .await
                .unwrap();

            let bounds = journal.bounds();
            assert_eq!(bounds.end, 105);
            assert_eq!(bounds.start, 100);
            for i in 100..105u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_journal_clear_to_size_rejects_backward_without_mutation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "clear-to-size-backward".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..2 {
                (journal, _) = journal.append(&(100 + i)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            assert!(matches!(
                journal.0.clear_to_size(1).await,
                Err(Error::ItemOutOfRange(1))
            ));

            let journal = Journal::<_, u64>::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..2);
            assert_eq!(journal.read(0).await.unwrap(), 100);
            assert_eq!(journal.read(1).await.unwrap(), 101);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_journal_metrics() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "metrics".into(),
                items_per_section: NZU64!(2),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("variable_metrics"), cfg)
                .await
                .unwrap();

            let items = [0, 1, 2, 3, 4];
            (journal, _) = journal.append_many(Many::Flat(&items)).await.unwrap();
            (journal, _) = journal.append(&5).await.unwrap();
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            reader.read(0).await.unwrap();
            reader.read_many(&[1, 2]).await.unwrap();
            reader.try_read_sync(3).unwrap();
            drop(reader);
            journal = journal.commit().await.unwrap();
            journal = journal.sync().await.unwrap();
            let handle;
            (journal, handle) = journal.start_sync().await.unwrap();
            handle.await.unwrap();
            (journal, _) = journal.prune(2).await.unwrap();

            let buffer = context.encode();
            for expected in [
                "variable_metrics_size 6",
                "variable_metrics_pruning_boundary 2",
                "variable_metrics_retained 4",
                "variable_metrics_tail_items 2",
                "variable_metrics_append_calls_total 1",
                "variable_metrics_append_many_calls_total 1",
                "variable_metrics_read_calls_total 1",
                "variable_metrics_read_many_calls_total 1",
                "variable_metrics_items_read_total 4",
                "variable_metrics_start_sync_calls_total 1",
                "variable_metrics_commit_calls_total 1",
                "variable_metrics_sync_calls_total 1",
                "variable_metrics_append_duration_count 1",
                "variable_metrics_append_many_duration_count 1",
                "variable_metrics_read_duration_count 0",
                "variable_metrics_read_many_duration_count 1",
                "variable_metrics_commit_duration_count 1",
                "variable_metrics_sync_duration_count 1",
                "variable_metrics_cache_hits_total 4",
                "variable_metrics_cache_misses_total 0",
                "variable_metrics_data_tracked",
                "variable_metrics_offsets_size 6",
                "variable_metrics_offsets_blobs_tracked",
            ] {
                assert!(buffer.contains(expected), "{expected}\n{buffer}");
            }

            // A prune inside the oldest retained blob removes no blob. It moves the pruning
            // boundary, while the retained count still runs from the retained start and grows with
            // later appends.
            let (journal, pruned) = journal.prune(3).await.unwrap();
            assert!(!pruned);
            let after_prune = context.encode();
            let (journal, _) = journal.append(&6).await.unwrap();
            let after_append = context.encode();

            // Pruning to the end removes every blob before the tail, and the tail keeps item 6.
            let (journal, pruned) = journal.prune(7).await.unwrap();
            assert!(pruned);
            let after_tail_prune = context.encode();
            for (buffer, expected) in [
                (&after_prune, "variable_metrics_pruning_boundary 3"),
                (&after_prune, "variable_metrics_retained 4"),
                (&after_append, "variable_metrics_pruning_boundary 3"),
                (&after_append, "variable_metrics_retained 5"),
                (&after_append, "variable_metrics_tail_items 1"),
                (&after_tail_prune, "variable_metrics_pruning_boundary 7"),
                (&after_tail_prune, "variable_metrics_retained 1"),
                (&after_tail_prune, "variable_metrics_tail_items 1"),
            ] {
                assert!(buffer.contains(expected), "{expected}\n{buffer}");
            }

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_journal_read_miss_timed() {
        // Reads served from storage record a read_duration sample; cache hits do not.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Blobs span multiple full pages so their data must go through the (evictable)
            // page cache rather than staying resident in each blob's partial tail page.
            let cfg = Config {
                partition: "miss".into(),
                items_per_section: NZU64!(50),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("miss"), cfg)
                .await
                .unwrap();
            for i in 0..200u64 {
                (journal, _) = journal.append(&i).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            // The page cache cannot hold every page, so some position must be cold.
            let reader;
            (journal, reader) = journal.snapshot().await.unwrap();
            let pos = (0..200)
                .find(|&pos| reader.try_read_sync(pos).is_none())
                .expect("some position should be cold");
            assert_eq!(reader.read(pos).await.unwrap(), pos);
            drop(reader);

            let buffer = context.encode();
            assert!(buffer.contains("miss_read_duration_count 1"), "{buffer}");

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_snapshot_frozen_across_roll() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "snapshot-frozen".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..7u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            let snapshot;
            (journal, snapshot) = journal.snapshot().await.unwrap();
            assert_eq!(snapshot.bounds(), 0..7);

            // Appending past the blob boundary rolls the snapshot's tail blob into
            // history; the snapshot keeps reading it through its own handle.
            for i in 7..23u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            assert_eq!(snapshot.bounds(), 0..7);
            for i in 0..7u64 {
                assert_eq!(snapshot.read(i).await.unwrap(), i * 100);
            }
            assert!(matches!(
                snapshot.read(7).await,
                Err(Error::ItemOutOfRange(7))
            ));

            let fresh;
            (journal, fresh) = journal.snapshot().await.unwrap();
            assert_eq!(fresh.bounds(), 0..23);
            assert_eq!(fresh.read(22).await.unwrap(), 2200);

            drop(snapshot);
            drop(fresh);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_prune_under_snapshot() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "snapshot-prune".into(),
                items_per_section: NZU64!(5),
                compression: Some(3),
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..17u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            journal = journal.sync().await.unwrap();

            let snapshot;
            (journal, snapshot) = journal.snapshot().await.unwrap();
            let pruned;
            (journal, pruned) = journal.prune(12).await.unwrap();
            assert!(pruned);

            // The straggler reads the pruned range through its own handles.
            assert_eq!(snapshot.bounds(), 0..17);
            for i in 0..17u64 {
                assert_eq!(snapshot.read(i).await.unwrap(), i * 100);
            }
            assert_eq!(
                snapshot.read_many(&[1, 2, 3, 11, 16]).await.unwrap(),
                vec![100, 200, 300, 1100, 1600]
            );

            let fresh;
            (journal, fresh) = journal.snapshot().await.unwrap();
            assert_eq!(fresh.bounds(), 12..17);
            assert!(matches!(fresh.read(3).await, Err(Error::ItemPruned(3))));

            drop(snapshot);
            drop(fresh);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_snapshots_readable_during_concurrent_appends() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "snapshot-concurrent".into(),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();

            let (mut tx, mut rx) =
                futures::channel::mpsc::channel::<Reader<'static, deterministic::Context, u64>>(8);
            let validator = context.child("validator").spawn(|_| async move {
                let mut validated = 0usize;
                while let Some(snapshot) = rx.next().await {
                    let bounds = snapshot.bounds();
                    for i in bounds.clone() {
                        assert_eq!(snapshot.read(i).await.unwrap(), i * 100);
                    }
                    validated += (bounds.end - bounds.start) as usize;
                }
                validated
            });

            for i in 0..40u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
                if i % 7 == 0 {
                    let snapshot;
                    (journal, snapshot) = journal.snapshot().await.unwrap();
                    if tx.try_send(snapshot).is_err() {
                        break;
                    }
                }
            }
            drop(tx);
            assert!(validator.await.unwrap() > 0);

            journal.destroy().await.unwrap();
        });
    }

    #[rstest::rstest]
    #[test_traced]
    fn test_variable_replay_from_stale_snapshot(#[values(None, Some(3))] compression: Option<u8>) {
        let executor = deterministic::Runner::default();
        executor.start(move |context| async move {
            let cfg = Config {
                partition: "snapshot-replay".into(),
                items_per_section: NZU64!(5),
                compression,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };
            let mut journal = Journal::<_, u64>::init(context.child("j"), cfg)
                .await
                .unwrap();
            for i in 0..7u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }

            // Positions 5..7 live in the snapshot's tail blob.
            let snapshot;
            (journal, snapshot) = journal.snapshot().await.unwrap();
            assert_eq!(snapshot.bounds(), 0..7);

            // Roll the snapshot's tail into history, then prune both of its blobs away.
            for i in 7..23u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let pruned;
            (journal, pruned) = journal.prune(12).await.unwrap();
            assert!(pruned);

            // Both replay paths must still see the captured tail.
            check_encoded_replay(&snapshot, 0..7, NZUsize!(32), |pos| {
                (pos * 100).to_be_bytes()
            })
            .await;
            {
                let stream = replay_items(
                    &snapshot,
                    0..snapshot.bounds().end,
                    NZUsize!(1024),
                    ReadOptions::default(),
                )
                .await
                .unwrap();
                futures::pin_mut!(stream);
                let mut expected = 0u64;
                while let Some(result) = stream.next().await {
                    let (pos, item) = result.unwrap();
                    assert_eq!(pos, expected);
                    assert_eq!(item, pos * 100);
                    expected += 1;
                }
                assert_eq!(expected, 7);
            }

            drop(snapshot);
            journal.destroy().await.unwrap();
        });
    }

    /// A journal written before eager tail creation can end with a full newest blob and no
    /// successor file; recovery opens the missing tail.
    #[test_traced]
    fn test_variable_recovery_full_newest_blob_without_successor() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-full-newest-no-successor".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..10u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Remove the empty tail blob, leaving only the full blob 0 (the layout written
            // before eager tail creation).
            let data_partition = cfg.data_partition();
            context
                .remove(&data_partition, Some(&1u64.to_be_bytes()))
                .await
                .unwrap();

            let mut journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..10);
            for i in 0..10u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }
            let appended;
            (journal, appended) = journal.append(&1000).await.unwrap();
            assert_eq!(appended, 10);
            assert_eq!(journal.read(10).await.unwrap(), 1000);

            journal.destroy().await.unwrap();
        });
    }

    /// A crash after initialization lowered and truncated the offsets journal but before the data
    /// was truncated leaves offsets behind data. Recovery rebuilds the offsets suffix, restoring
    /// the pre-truncate state with every item readable.
    #[test_traced]
    fn test_variable_truncate_crash_before_data_truncation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "rewind-crash-offsets-only".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();

            // Initialization truncates offsets (lowering the watermark) before the data. Simulate a
            // crash in between.
            let journal = journal.test_truncate_offsets(12).await.unwrap();
            drop(journal);

            let journal = Journal::<_, u64>::init(context.child("second"), cfg.clone())
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..25);
            for i in 0..25u64 {
                assert_eq!(journal.read(i).await.unwrap(), i * 100);
            }

            journal.destroy().await.unwrap();
        });
    }

    /// Retained data blobs must be contiguous; recovery rejects a missing interior blob.
    #[test_traced]
    fn test_variable_recovery_rejects_gap_in_retained_blobs() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                partition: "recovery-gap-in-retained-blobs".into(),
                items_per_section: NZU64!(10),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(10)),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            };

            let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                .await
                .unwrap();
            for i in 0..25u64 {
                (journal, _) = journal.append(&(i * 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Remove blob 1, leaving a gap in the retained data blobs.
            context
                .remove(&cfg.data_partition(), Some(&1u64.to_be_bytes()))
                .await
                .unwrap();

            let result = Journal::<_, u64>::init(context.child("second"), cfg.clone()).await;
            assert!(matches!(result, Err(Error::Corruption(_))));
        });
    }

    /// A failed offsets watermark advance that nobody observed surfaces at destroy before any
    /// data blob is removed, so the journal reopens with every durable item.
    #[test_traced]
    fn test_variable_destroy_observes_failed_watermark_sync_before_removal() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = initialization_cfg("destroy-failed-watermark", 100);
            let data_partition = cfg.data_partition();
            let mut journal = Journal::<_, u64>::init(
                DelayedSyncContext {
                    inner: context.child("journal"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            for item in 1..=3u64 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            journal = drive_pending_syncs(&pending, journal.sync()).await.unwrap();

            // Make item 4 durable without advancing the watermark, then start the advance to 4,
            // drop its handle, and fail its checkpoint sync, the only sync that advance starts.
            (journal, _) = journal.append(&4).await.unwrap();
            let (journal, handle) = journal.start_sync().await.unwrap();
            release_pending_syncs(&pending);
            handle.await.unwrap();
            let (journal, handle) = journal.start_sync().await.unwrap();
            drop(handle);
            assert_eq!(pending.lock().len(), 1);
            fail_pending_syncs(&pending);

            assert!(journal.destroy().await.is_err());
            assert!(
                context
                    .scan(&data_partition)
                    .await
                    .is_ok_and(|names| names.len() == 1)
            );
            let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..4);
            journal.destroy().await.unwrap();
        });
    }

    /// A failed offsets blob sync that nobody observed surfaces at destroy before any data blob
    /// is removed, so the journal reopens with every durable item.
    #[test_traced]
    fn test_variable_destroy_observes_failed_offsets_blob_sync_before_removal() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let pending = PendingSyncs::default();
            let cfg = initialization_cfg("destroy-failed-offsets-blob", 100);
            let data_partition = cfg.data_partition();
            let mut journal = Journal::<_, u64>::init(
                DelayedSyncContext {
                    inner: context.child("journal"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            for item in 1..=3u64 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            journal = drive_pending_syncs(&pending, journal.sync()).await.unwrap();

            // A commit makes item 4's data durable while leaving its offset unsynced and the
            // watermark at 3, so the next advance starts only the offsets blob sync. Fail it.
            (journal, _) = journal.append(&4).await.unwrap();
            journal = drive_pending_syncs(&pending, journal.commit())
                .await
                .unwrap();
            let (journal, handle) = journal.start_sync().await.unwrap();
            drop(handle);
            assert_eq!(pending.lock().len(), 1);
            fail_pending_syncs(&pending);

            assert!(journal.destroy().await.is_err());
            assert!(
                context
                    .scan(&data_partition)
                    .await
                    .is_ok_and(|names| names.len() == 1)
            );
            let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..4);
            journal.destroy().await.unwrap();
        });
    }

    /// A failed data tail sync that nobody observed surfaces at destroy before anything is
    /// removed or staged, so the journal reopens with every durable item.
    #[test_traced]
    fn test_variable_destroy_observes_failed_data_sync_before_removal() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Pin the reopen that discards unsynced writes, so it shows only the synced items.
            context.storage().set_reopen_flush_rate(probability!(0.0));

            // Make three items durable.
            let pending = PendingSyncs::default();
            let cfg = initialization_cfg("destroy-failed-data", 100);
            let mut journal = Journal::<_, u64>::init(
                DelayedSyncContext {
                    inner: context.child("journal"),
                    pending: pending.clone(),
                },
                cfg.clone(),
            )
            .await
            .unwrap();
            for item in 1..=3u64 {
                (journal, _) = journal.append(&item).await.unwrap();
            }
            journal = drive_pending_syncs(&pending, journal.sync()).await.unwrap();

            // Start a sync of item 4 and drop its handle. The data tail sync starts first. Fail
            // it and let every offsets sync land.
            (journal, _) = journal.append(&4).await.unwrap();
            let (journal, handle) = journal.start_sync().await.unwrap();
            drop(handle);
            next_pending_sync(&pending)
                .release
                .send(Err(commonware_runtime::Error::Io(
                    std::io::Error::other("injected sync failure").into(),
                )))
                .unwrap();
            pending.unblock();

            // Destroy returns the failure and the synced items survive it.
            assert!(journal.destroy().await.is_err());
            let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 0..3);
            journal.destroy().await.unwrap();
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5668.
    ///
    /// A destroy interrupted at any point leaves a journal that reopens as a crash would recover it
    /// or as a fresh journal, and that a retried destroy removes.
    #[test_traced]
    fn issue_5668_regression_variable_interrupted_destroy_reopens() {
        const SECTIONS: u64 = 4;

        // Stop the destroy before its first mutation, then its second, and so on until one
        // destroy completes.
        let (mut unchanged, mut emptied) = (0, 0);
        let mut interrupted = 0;
        loop {
            let executor = deterministic::Runner::default();
            let reopened = executor.start(|context| async move {
                // Record the digest of empty storage. A completed destroy must restore it.
                let empty = context.storage_audit();

                let faults = MutationFaults::default();
                let context = MutationFaultContext {
                    inner: context,
                    faults: faults.clone(),
                };

                // Sync twice around a prune, leaving seven items in four sections above a
                // pruned boundary.
                let cfg = initialization_cfg("interrupted-destroy", 2);
                let mut journal = Journal::<_, u64>::init(context.child("first"), cfg.clone())
                    .await
                    .unwrap();
                for item in 0..7u64 {
                    (journal, _) = journal.append(&item).await.unwrap();
                }
                journal = journal.sync().await.unwrap();
                (journal, _) = journal.prune(4).await.unwrap();
                for item in 7..11u64 {
                    (journal, _) = journal.append(&item).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                assert_eq!(journal.bounds(), 4..11);
                let sections = context.scan(&cfg.data_partition()).await.unwrap();
                assert_eq!(sections.len() as u64, SECTIONS);

                // Destroy fails exactly when one of its mutations was refused.
                faults.allow(interrupted);
                let destroyed = journal.destroy().await.is_ok();
                let stopped = faults.failed();
                faults.disarm();
                let scenario = format!("stopped after {interrupted} mutations");
                assert_eq!(destroyed, !stopped, "{scenario}");
                if destroyed {
                    assert_eq!(context.inner.storage_audit(), empty, "{scenario}");
                    return None;
                }

                // The reopened journal is the synced one or a fresh one.
                let journal = Journal::<_, u64>::init(context.child("second"), cfg)
                    .await
                    .unwrap_or_else(|err| panic!("{scenario}: must reopen: {err}"));
                let bounds = journal.bounds();
                if bounds == (4..11) {
                    for pos in bounds.clone() {
                        assert_eq!(journal.read(pos).await.unwrap(), pos, "{scenario}");
                    }
                } else {
                    assert_eq!(bounds, 0..0, "{scenario}: must reopen unchanged or empty");
                }

                // A retried destroy completes and leaves no blob behind.
                journal.destroy().await.unwrap();
                assert_eq!(context.inner.storage_audit(), empty, "{scenario}");
                Some(bounds)
            });
            let Some(bounds) = reopened else {
                break;
            };

            // Once a stop leaves the journal empty, no later stop leaves it unchanged.
            if bounds.is_empty() {
                emptied += 1;
            } else {
                assert_eq!(emptied, 0, "stopped after {interrupted} mutations");
                unchanged += 1;
            }
            interrupted += 1;
        }
        assert!(
            unchanged > 0 && emptied > 0,
            "both outcomes must occur: unchanged {unchanged} emptied {emptied}"
        );

        // Destroy stages the clear, removes every data section and the data partition, then
        // removes the blobs and the checkpoint of the offsets journal, so it can stop at least
        // once before each.
        assert!(interrupted >= SECTIONS + 4, "{interrupted}");
    }

    /// A bounded open whose cap lies in a page below the watermark's page truncates the torn
    /// data page at once, since the data scan covers the whole blob and the page's durable slot
    /// holds every acknowledged frame, but repairs the offsets journal only through the cap's
    /// page. The torn rewrite of the watermark's offsets page stays for a later open, and
    /// widening the view recovers every acknowledged item.
    #[test_traced]
    fn test_variable_bounded_open_below_torn_watermark_page_widens() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = torn_rewrite_cfg("variable-torn-watermark-page");
            let journal = torn_rewrite_journal(&context, &cfg).await;
            drop(journal);

            // Lose one new byte of each blob's rewritten page, as in the repair tests above.
            tear_page_rewrite(
                &context,
                &cfg.data_partition(),
                &0u64.to_be_bytes(),
                10,
                95,
                100,
            )
            .await;
            let offsets_partition = format!("{}-blobs", cfg.offsets_config().partition);
            tear_page_rewrite(
                &context,
                &offsets_partition,
                &0u64.to_be_bytes(),
                2,
                70,
                100,
            )
            .await;

            // Cap 10 ends in offsets page 0, while the watermark's last offset is in page 2.
            let recovery =
                Recovery::<_, FixedBytes<32>>::open(context.child("capped"), cfg.clone(), Some(10))
                    .await
                    .unwrap();
            assert_eq!(recovery.bounds(), 0..10);
            assert_eq!(recovery.read(9).await.unwrap(), FixedBytes::new([9u8; 32]));

            // The data blob ends at page 10's 89 durable bytes, while offsets page 2 still
            // validates only its 64 durable bytes with page 3 behind it.
            let physical = (100 + commonware_runtime::buffer::paged::CHECKSUM_SIZE) as usize;
            assert_eq!(
                context
                    .logical_blob(&cfg.data_partition(), &0u64.to_be_bytes())
                    .unwrap()
                    .len(),
                11 * physical
            );
            let bytes = context
                .logical_blob(&offsets_partition, &0u64.to_be_bytes())
                .unwrap();
            assert!(bytes.len() >= 4 * physical);
            assert_eq!(
                commonware_runtime::buffer::paged::page_len(
                    &bytes[2 * physical..3 * physical],
                    100
                ),
                Some(64)
            );

            let recovery = recovery.unbounded().await.unwrap();
            assert_eq!(recovery.bounds(), 0..33);
            for i in 0..33u64 {
                assert_eq!(
                    recovery.read(i).await.unwrap(),
                    FixedBytes::new([i as u8; 32])
                );
            }
        });
    }
}
