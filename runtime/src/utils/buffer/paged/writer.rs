//! Single-owner, append-only access to a [Blob].
//!
//! A [Writer] exclusively owns its blob and cannot be cloned. Appended bytes can be read back
//! immediately but are not durable until a sync completes ([Writer::sync], or the handles
//! returned by [Writer::start_sync] and [Writer::seal]).
//!
//! # Snapshot
//!
//! [Writer::snapshot] returns the writer with a logical read view.
//!
//! # Seal
//!
//! [Writer::seal] ends writing, returning an immutable [super::Sealed] view plus a completion
//! handle for the sync it starts.
//!
//! # Paging
//!
//! Callers append and read logical bytes; the blob stores physical pages in the format described
//! in [`super`]. Appends accumulate in a write buffer and reach the blob in pages. Buffered bytes
//! are readable immediately but durable only after `sync`. Full pages read from the blob are
//! cached in a shared page cache, so reads are served from the write buffer, the page cache, or
//! the blob itself. Large appends bypass the write buffer and write whole pages directly to the
//! blob.
//!
//! # Checksums
//!
//! Each physical page ends in a two-slot CRC record. The slots let a partial page be rewritten
//! without clobbering its last durable contents, so an interrupted write loses at most unsynced
//! bytes. [Writer::new] backs up over any trailing bytes not covered by a valid checksum,
//! treating them as an incomplete write. On a partial last page, it also zeroes a checksum slot
//! that such a write left behind, so a later interrupted write cannot bring those bytes back.
//!
//! # Recovery
//!
//! [Recovery::open] trims an invalid tail and [Recovery::truncate] makes the selected prefix
//! durable before returning. Conversion into an append-only [Writer] gives up permission to
//! shorten the blob.
//!
//! # Raw [Blob] handles
//!
//! The [Writer] owns the page layout, page cache entries, and durability bookkeeping of its
//! [Blob]. Raw handles shared before the writer existed see physical bytes, including CRC
//! records, and do not observe buffered bytes until they are flushed. They must not mutate the
//! blob while a [Writer] exists: such writes bypass the write buffer and page cache and can
//! invalidate checksum recovery.

use super::{
    Sealed,
    cache::PageLease,
    read::{Malformed, PageReader, Replay},
    tip::Buffer,
    view::{Tail, View},
};
use crate::{
    Blob, Error, Handle, IoBuf, IoBufMut, IoBufs, ReadOptions, WriteOptions,
    buffer::{
        SyncState,
        paged::{ActiveChecksum, CHECKSUM_SIZE, CacheRef, Checksum, Slot},
    },
};
use bytes::BufMut;
use commonware_codec::{EncodeSize, Write};
use commonware_cryptography::Hasher;
use commonware_cryptography_crc::Crc32;
use commonware_utils::Widen;
use std::{
    marker::PhantomData,
    num::{NonZeroU16, NonZeroUsize},
    sync::Arc,
};
use tracing::warn;

/// Adjusts a requested write-buffer `capacity` upward to the value the buffer actually uses,
/// applying two upward adjustments:
///
/// - Rounds up to a whole multiple of `page_size`, so the buffer always holds an exact number of
///   pages. Callers can then drain and bulk-cache full pages without re-rounding the capacity.
/// - Raises the result to a floor of two pages, so the buffer can hold at least one full page of
///   new data even while caching a nearly-full page of already written data.
fn adjusted_capacity(capacity: usize, page_size: u64) -> usize {
    let page_size = page_size as usize;
    let rounded = capacity.next_multiple_of(page_size);
    let floor = page_size * 2;
    if rounded < floor {
        warn!(
            floor,
            "requested buffer capacity is too low, increasing it to floor"
        );
    }
    rounded.max(floor)
}

/// Returns whether appending `append_len` bytes should bypass the write buffer and write whole
/// pages directly: the append would overflow capacity, and at least one whole page remains to
/// write after filling the current page up to a boundary.
///
/// Larger appends bypass the buffer, so a buffered append exceeds `capacity` by less than one
/// page (given `capacity` is a whole number of pages; see [adjusted_capacity]). The write
/// buffer's peak size therefore stays under `capacity + page_size`.
const fn too_big_for_buffer(
    buffer_len: usize,
    buffer_capacity: usize,
    append_len: usize,
    page_size: usize,
) -> bool {
    let fill = buffer_len.next_multiple_of(page_size) - buffer_len;
    let overflows_capacity = buffer_len + append_len > buffer_capacity;
    let has_full_page_after_fill = append_len >= fill + page_size;

    overflows_capacity && has_full_page_after_fill
}

/// An initialized, append-only paged blob.
pub struct Append;

/// A paged blob whose retained prefix is still being selected.
pub struct Recovering;

/// Exclusive initialization owner for selecting and durably publishing a retained prefix.
///
/// All previous writers and disk-backed readers must close before recovery opens.
/// Only recovery may shorten the retained logical prefix.
///
/// A recovery cannot prune, because it may still truncate the blob below the pruned offset:
///
/// ```compile_fail,E0599
/// use commonware_runtime::{Blob, buffer::paged::Recovery};
///
/// fn prune<B: Blob>(recovery: &Recovery<B>) {
///     recovery.prune(0);
/// }
/// ```
pub type Recovery<B> = Writer<B, Recovering>;

/// Unique writer to a cache-wrapped [Blob].
///
/// Storage-mutating functions consume the writer and return it only on success: an error (or a
/// dropped future) destroys the handle.
pub struct Writer<B: Blob, Phase = Append> {
    /// Distinguishes the recovery owner from the append-only writer.
    phase: PhantomData<Phase>,

    /// The underlying blob being wrapped.
    blob: Arc<B>,

    /// The page where the next appended byte will be written to.
    current_page: u64,

    /// The active checksum of the partial page in the blob, if any.
    partial_page_state: Option<ActiveChecksum>,

    /// The durable checksum of the page a partial-page flush would rewrite, if any.
    ///
    /// Rewrites preserve this slot byte-identically so a torn rewrite can never lose the page's
    /// last durable contents. It trails [Self::partial_page_state] until a completed sync proves
    /// the flushed state durable: an unsynced flush ([Self::replay], [Self::start_sync]) must not
    /// advance it, or a later rewrite would evict the durable checksum and a crash cutting both
    /// writes could leave no slot covering the synced prefix.
    durable_page_state: Option<ActiveChecksum>,

    /// Durability state for plain writes, resizes, and range-sync writes.
    sync_state: SyncState,

    /// The blob's page-cache identity. The writer reads and fills the page cache through it, and
    /// every sealed handle the writer produces shares it.
    lease: Arc<PageLease>,

    /// The write buffer containing any logical bytes following the last full page boundary in the
    /// underlying blob.
    buffer: Buffer,
}

impl<B: Blob> Recovery<B> {
    /// Open `blob` for initialization repair.
    ///
    /// `blob` must already hold `original_blob_size` physical bytes. Reads are cached through
    /// `cache_ref` and appends stage in a write buffer of capacity `capacity`. Trims any invalid
    /// tail so the blob ends at a checksum-validated page. If that page is partial, also zeroes a
    /// checksum slot that an interrupted write or shrink left behind. Earlier pages are not
    /// scanned.
    ///
    /// Before appending, the tail-page contents must be durable: either pass a blob with no writes
    /// since it was opened or call [Self::sync]. Until then, recovery may read or truncate the
    /// blob. The discovered checksum slot seeds durable-slot tracking, so appending over a
    /// still-volatile tail can overwrite the only durable slot.
    pub async fn open(
        blob: B,
        original_blob_size: u64,
        capacity: usize,
        cache_ref: CacheRef,
    ) -> Result<Self, Error> {
        let blob = Arc::new(blob);
        let page_size: u64 = cache_ref.page_size().widen();
        let (partial_page_state, pages, invalid_data_found) =
            Writer::<B>::read_last_valid_page(&blob, original_blob_size, page_size).await?;
        if invalid_data_found {
            // Invalid data was detected, trim it from the blob.
            let new_blob_size = pages * (page_size + CHECKSUM_SIZE);
            warn!(
                original_blob_size,
                new_blob_size, "truncating blob to remove invalid data"
            );
            blob.resize(new_blob_size).await?;
            blob.sync().await?;
        }
        let capacity = adjusted_capacity(capacity, page_size);

        // A valid tail may still include unsynced writes from the wrapped blob handle.
        let mut sync_state = if invalid_data_found {
            SyncState::Clean
        } else {
            SyncState::Dirty
        };

        // The next rewrite of a partial tail page lands its checksum in the other slot. If a torn
        // write left part of a checksum there, a second torn write could complete it over bytes
        // beyond the valid length, so that slot is zeroed before the page can be rewritten.
        if let Some((_, active, false)) = &partial_page_state {
            let slot_offset = pages * (page_size + CHECKSUM_SIZE) - CHECKSUM_SIZE
                + Widen::<u64>::widen(active.slot.other().offset());
            warn!(
                page = pages - 1,
                "zeroing checksum slot left by a torn write"
            );
            sync_state
                .write_at(
                    &blob,
                    slot_offset,
                    Checksum::slot_bytes(0, 0).to_vec(),
                    WriteOptions::SYNC | WriteOptions::DONT_CACHE,
                )
                .await?;
        }

        // Retain a partial page in the tip buffer; complete pages remain backed by the blob.
        let (current_page, partial_page_state, partial_data) = match partial_page_state {
            Some((partial_page, crc_record, _)) => {
                (pages - 1, Some(crc_record), Some(partial_page))
            }
            None => (pages, None, None),
        };

        let buffer = Buffer::from(
            current_page * page_size,
            partial_data.unwrap_or_default().as_ref(),
            capacity,
            NonZeroUsize::from(cache_ref.page_size()),
        );

        Ok(Self {
            phase: PhantomData,
            blob,
            current_page,
            partial_page_state,
            durable_page_state: partial_page_state,
            sync_state,
            lease: Arc::new(PageLease::new(cache_ref)),
            buffer,
        })
    }

    /// Durably rewrite a committed page to a shorter partial length.
    async fn sync_shrunk_page(
        &mut self,
        page: u64,
        page_size: u64,
        new_len: u16,
        new_crc: u32,
        old_checksum: &ActiveChecksum,
    ) -> Result<ActiveChecksum, Error> {
        // Recovery chooses the valid slot with the larger length. While shrinking, the new
        // checksum must be made durable without becoming authoritative until the old longer slot
        // can be disabled. The sequence below therefore lets recovery observe either the old page
        // or the new shorter page, but not a footer where both slots were damaged by
        // one torn write.
        let physical_page_size = page_size
            .checked_add(CHECKSUM_SIZE)
            .ok_or(Error::OffsetOverflow)?;
        let crc_start = page
            .checked_mul(physical_page_size)
            .and_then(|start| start.checked_add(page_size))
            .ok_or(Error::OffsetOverflow)?;
        let old_slot = old_checksum.slot;
        let new_slot = old_slot.other();

        // Stage the new slot with a 0 length and the shrunken page CRC. A crash here can leave the
        // new slot as it was, staged, or torn between the two. None of those raises its length. If
        // it did not exceed the old slot's before, recovery keeps the old length.
        let new_slot_offset = crc_start
            .checked_add(new_slot.offset() as u64)
            .ok_or(Error::OffsetOverflow)?;
        let staged_slot = Checksum::slot_bytes(0, new_crc);
        self.sync_state
            .write_at(
                &self.blob,
                new_slot_offset,
                staged_slot.to_vec(),
                WriteOptions::SYNC | WriteOptions::DONT_CACHE,
            )
            .await?;

        // Publish the new shrunken length. If a crash happens before the old slot is invalidated,
        // both slots may be valid, but recovery still chooses the old longer length.
        let published_len = Checksum::slot_len_bytes(new_len);
        self.sync_state
            .write_at(
                &self.blob,
                new_slot_offset,
                published_len.to_vec(),
                WriteOptions::SYNC | WriteOptions::DONT_CACHE,
            )
            .await?;

        // Clear the old slot entirely. The write stays within the old slot, so it cannot damage
        // the already-durable shorter checksum, and zeroing the CRC alongside the length keeps a
        // later torn rewrite of this page from reassembling the retired longer checksum over the
        // pre-shrink bytes still on the page. Once this lands, the shrunken slot wins.
        let old_slot_offset = crc_start
            .checked_add(old_slot.offset() as u64)
            .ok_or(Error::OffsetOverflow)?;
        self.sync_state
            .write_at(
                &self.blob,
                old_slot_offset,
                Checksum::slot_bytes(0, 0).to_vec(),
                WriteOptions::SYNC | WriteOptions::DONT_CACHE,
            )
            .await?;

        Ok(ActiveChecksum::new(new_slot, new_len, new_crc))
    }

    /// Shrink the retained logical prefix to `target_size`. A page-boundary shrink leaves its
    /// resize for the caller's sync.
    async fn shrink(mut self, target_size: u64) -> Result<Self, Error> {
        let page_size: u64 = self.lease.cache_ref().page_size().widen();
        let physical_page_size = page_size
            .checked_add(CHECKSUM_SIZE)
            .ok_or(Error::OffsetOverflow)?;

        // Partial-page truncation requires a durable source page.
        self = self.sync().await?;

        // Calculate the physical size needed for the new size.
        let full_pages = target_size / page_size;
        let partial_bytes = target_size % page_size;
        let physical_pages = full_pages
            .checked_add(u64::from(partial_bytes > 0))
            .ok_or(Error::OffsetOverflow)?;
        let new_physical_size = physical_pages
            .checked_mul(physical_page_size)
            .ok_or(Error::OffsetOverflow)?;
        let tail_offset = full_pages
            .checked_mul(page_size)
            .ok_or(Error::OffsetOverflow)?;
        let current_physical_size = if self.partial_page_state.is_some() {
            self.current_page
                .checked_add(1)
                .and_then(|pages| pages.checked_mul(physical_page_size))
                .ok_or(Error::OffsetOverflow)?
        } else {
            self.current_page
                .checked_mul(physical_page_size)
                .ok_or(Error::OffsetOverflow)?
        };

        // A logical shrink can leave the physical page count unchanged. Only real physical
        // resizes need to create a pending sync.
        if new_physical_size != current_physical_size {
            self.sync_state
                .resize(&self.blob, new_physical_size)
                .await?;
        }
        if partial_bytes > 0 {
            self.shrink_to_partial(full_pages, partial_bytes, page_size, tail_offset)
                .await?;
            return Ok(self);
        }

        // Shrink the blob to a page boundary, which requires no CRC-slot rewrite.
        self.partial_page_state = None;
        self.durable_page_state = None;
        self.current_page = full_pages;
        self.buffer.replace(tail_offset, &[]);

        Ok(self)
    }

    /// Perform a shrink to a partial page tip and make the shorter CRC slot authoritative.
    async fn shrink_to_partial(
        &mut self,
        full_pages: u64,
        partial_bytes: u64,
        page_size: u64,
        tail_offset: u64,
    ) -> Result<(), Error> {
        // The truncated page becomes the blob's tip. Its data is validated before the shorter
        // checksum record is published.
        self.current_page = full_pages;

        // The retained prefix becomes the authoritative tip buffer, so this
        // page need not remain in the OS page cache.
        let (page_data, old_checksum) = super::get_page_with_checksum_from_blob(
            &self.blob,
            full_pages,
            page_size,
            ReadOptions::DONT_CACHE,
        )
        .await?;

        // Ensure the validated data covers what we need.
        if (page_data.len() as u64) < partial_bytes {
            return Err(Error::InvalidChecksum);
        }

        let new_data = &page_data.as_ref()[..partial_bytes as usize];
        self.buffer.replace(tail_offset, new_data);

        let final_record = self
            .sync_shrunk_page(
                full_pages,
                page_size,
                partial_bytes as u16,
                Crc32::checksum(new_data),
                &old_checksum,
            )
            .await?;

        // Both active and durable state now identify the published shorter record.
        self.partial_page_state = Some(final_record);
        self.durable_page_state = Some(final_record);

        Ok(())
    }

    /// Durably retain at most `size` logical bytes.
    ///
    /// A size above the current length leaves the length unchanged. Pending writes are synchronized
    /// even when the length does not change.
    ///
    /// Outstanding replays that cover the shortened or rewritten suffix are invalidated and must
    /// not be consumed afterward.
    pub async fn truncate(mut self, size: u64) -> Result<Self, Error> {
        if size < self.size() {
            self = self.shrink(size).await?;
        }
        self.sync().await
    }
}

impl<B: Blob> From<Recovery<B>> for Writer<B> {
    /// Convert recovery into a live writer without flushing or syncing.
    ///
    /// Truncation is already durable. Bytes appended since the last completed sync remain unsynced.
    fn from(recovery: Recovery<B>) -> Self {
        Self {
            phase: PhantomData,
            blob: recovery.blob,
            current_page: recovery.current_page,
            partial_page_state: recovery.partial_page_state,
            durable_page_state: recovery.durable_page_state,
            sync_state: recovery.sync_state,
            lease: recovery.lease,
            buffer: recovery.buffer,
        }
    }
}

impl<B: Blob> Writer<B> {
    /// Open a paged blob, repairing incomplete tail pages before publishing its writer.
    /// The existing tail must be durable, and no previous writer or disk-backed reader may
    /// access this storage incarnation during initialization.
    pub async fn new(
        blob: B,
        size: u64,
        capacity: usize,
        cache_ref: CacheRef,
    ) -> Result<Self, Error> {
        Ok(Recovery::open(blob, size, capacity, cache_ref)
            .await?
            .into())
    }

    /// Scans backwards from the end of the blob, stopping when it finds a valid page.
    ///
    /// # Returns
    ///
    /// A tuple of `(partial_page, page_count, invalid_data_found)`:
    ///
    /// - `partial_page`: If the last valid page is partial (contains fewer than `page_size` logical
    ///   bytes), returns `Some((data, checksum, inert))` containing the logical data, its active
    ///   checksum, and whether the page's other checksum slot is zeroed or covers a prefix of that
    ///   data. Returns `None` if the last valid page is full or if no valid pages exist.
    ///
    /// - `page_count`: The number of pages in the blob up to and including the last valid page
    ///   found (whether or not it's partial). Note that it's possible earlier pages may be invalid
    ///   since this function stops scanning when it finds one valid page.
    ///
    /// - `invalid_data_found`: `true` if there are any bytes in the blob that follow the last valid
    ///   page. Typically the blob should be resized to eliminate them since their integrity cannot
    ///   be guaranteed.
    async fn read_last_valid_page(
        blob: &B,
        blob_size: u64,
        page_size: u64,
    ) -> Result<(Option<(IoBuf, ActiveChecksum, bool)>, u64, bool), Error> {
        let physical_page_size = page_size + CHECKSUM_SIZE;
        let partial_bytes = blob_size % physical_page_size;
        let mut last_page_end = blob_size - partial_bytes;

        // If the last physical page in the blob is truncated, it can't have a valid CRC record and
        // must be invalid.
        let mut invalid_data_found = partial_bytes != 0;

        while last_page_end != 0 {
            // Read the last page and parse its CRC record.
            // A valid full page remains disk-authoritative and may be read again after startup.
            let page_start = last_page_end - physical_page_size;
            let buf = blob
                .read_at(
                    page_start,
                    physical_page_size as usize,
                    ReadOptions::default(),
                )
                .await?
                .coalesce()
                .freeze();

            match Checksum::validate_page(buf.as_ref()) {
                Some(checksum) => {
                    // Found a valid page.
                    let len = checksum.len as u64;
                    if len != page_size {
                        // The page is partial (logical data doesn't fill the page).
                        let inert = Checksum::other_slot_is_inert(buf.as_ref(), &checksum);
                        let logical_bytes = buf.slice(..len as usize);
                        return Ok((
                            Some((logical_bytes, checksum, inert)),
                            last_page_end / physical_page_size,
                            invalid_data_found,
                        ));
                    }
                    // The page is full.
                    return Ok((None, last_page_end / physical_page_size, invalid_data_found));
                }
                None => {
                    // The page is invalid.
                    last_page_end = page_start;
                    invalid_data_found = true;
                }
            }
        }

        // No valid page exists in the blob.
        Ok((None, 0, invalid_data_found))
    }

    /// Return a [Sealed] view of the full pages already written to the blob, excluding the write
    /// buffer. The view reads through the page cache under the writer's cache id.
    ///
    /// Written pages never change under that id, so the view stays valid while the writer
    /// appends, and pages it warms into the cache stay correct.
    pub fn written(&self) -> Sealed<B> {
        Sealed::new(
            self.blob.clone(),
            self.buffer.offset,
            None,
            self.lease.clone(),
        )
    }

    /// Capture an immutable [`Sealed`] view of the logical bytes.
    ///
    /// Buffered full pages are written to the blob, and the partial page is copied into the view.
    /// Neither is made durable. Call [`Self::sync`] if the returned handle's bytes must survive a
    /// crash.
    ///
    /// Later appends preserve this view, including its frozen partial page.
    pub async fn snapshot(mut self) -> Result<(Self, Sealed<B>), Error> {
        // Write complete pages before capturing the view, which owns a copy of the partial tail.
        self.flush_internal(false, false).await?;
        let sealed = self.sealed_handle();
        Ok((self, sealed))
    }

    /// Capture an immutable [`Sealed`] view of the logical bytes without writing to the blob.
    ///
    /// This is [`Self::snapshot`] without its flush. It returns the same view when every full
    /// page is already in the blob, and `None` while the write buffer holds a full page that has
    /// not been written.
    pub fn try_snapshot(&self) -> Option<Sealed<B>> {
        if self.has_flush_work(false) {
            return None;
        }
        Some(self.sealed_handle())
    }

    /// Drop every page that lies entirely below logical `offset` (clamped to [Self::size]) from the
    /// page cache, and never cache it again. This applies to every handle to the blob, not only
    /// this one.
    ///
    /// The bytes are not deleted and stay readable, but reads of them bypass the cache. Only whole
    /// pages are dropped, so a prune does nothing unless it covers a page no earlier prune covered.
    /// A prune at or below an earlier offset, or to a higher offset in the same page, has no
    /// effect. A prune can return while an earlier prune of the same blob is still removing lower
    /// pages.
    ///
    /// The call is synchronous and performs no I/O. Its cost is bounded by the size of the cache.
    pub fn prune(&self, offset: u64) {
        let offset = offset.min(self.buffer.size());
        self.lease.evict(offset);
    }

    /// Read and validate one page, returning its logical bytes and the range they cover.
    async fn read_page(
        blob: &B,
        page: u64,
        page_size: u64,
        read_options: ReadOptions,
    ) -> Result<(IoBuf, u64, u64), Error> {
        let (logical, _) =
            super::get_page_with_checksum_from_blob(blob, page, page_size, read_options).await?;
        let start = page.checked_mul(page_size).ok_or(Error::OffsetOverflow)?;
        let len: u64 = Widen::widen(logical.len());
        let end = start.checked_add(len).ok_or(Error::OffsetOverflow)?;
        Ok((logical, start, end))
    }

    /// Read a logical range directly from a raw paged blob, validating every page it spans.
    ///
    /// Returns [Error::BlobInsufficientLength] when valid page contents do not cover the whole
    /// range, and [Error::OffsetOverflow] when its end or page offsets overflow.
    pub async fn read_range(
        blob: &B,
        logical_page_size: NonZeroU16,
        offset: u64,
        len: usize,
        read_options: ReadOptions,
    ) -> Result<IoBufs, Error> {
        // Resolve the requested range before allocating or reading any pages.
        let len_u64: u64 = Widen::widen(len);
        let end = offset.checked_add(len_u64).ok_or(Error::OffsetOverflow)?;
        if len == 0 {
            return Ok(IoBufs::default());
        }

        // Identify the inclusive logical page range spanning the requested bytes.
        let logical_page_size: u64 = logical_page_size.widen();
        let first_page = offset / logical_page_size;
        let last_page = (end - 1) / logical_page_size;
        let mut out = IoBufs::default();

        // Validate every spanning page and append only its intersection with the requested range.
        for page in first_page..=last_page {
            let (logical, page_start, page_end) =
                Self::read_page(blob, page, logical_page_size, read_options).await?;
            let overlap_start = offset.max(page_start);
            let overlap_end = end.min(page_end);
            if overlap_start >= overlap_end {
                return Err(Error::BlobInsufficientLength);
            }
            let start = (overlap_start - page_start) as usize;
            let end = (overlap_end - page_start) as usize;
            out.append(logical.slice(start..end));
        }

        // A short terminal page can leave the requested range only partially covered.
        if out.len() != len {
            return Err(Error::BlobInsufficientLength);
        }
        Ok(out)
    }

    /// Read the terminal logical range of a raw paged blob and return its logical size.
    ///
    /// The blob must contain only complete physical pages. The last page is validated first to
    /// determine the logical end. If `len` crosses a page boundary, preceding pages are validated
    /// with [Self::read_range].
    pub async fn read_tail(
        blob: &B,
        physical_size: u64,
        logical_page_size: NonZeroU16,
        len: usize,
        read_options: ReadOptions,
    ) -> Result<(u64, IoBufs), Error> {
        if physical_size == 0 {
            return if len == 0 {
                Ok((0, IoBufs::default()))
            } else {
                Err(Error::BlobInsufficientLength)
            };
        }

        // A trailing partial page means the caller did not size the blob to complete physical
        // pages, so there is no trusted terminal page to read the logical end from.
        let page_size: u64 = logical_page_size.widen();
        let physical_page_size = page_size
            .checked_add(CHECKSUM_SIZE)
            .ok_or(Error::OffsetOverflow)?;
        if !physical_size.is_multiple_of(physical_page_size) {
            return Err(Error::BlobInsufficientLength);
        }

        // The checksum length on the terminal page determines the blob's logical end.
        let page = physical_size / physical_page_size - 1;
        let (tail, page_start, logical_size) =
            Self::read_page(blob, page, page_size, read_options).await?;
        let len_u64: u64 = Widen::widen(len);
        let offset = logical_size
            .checked_sub(len_u64)
            .ok_or(Error::BlobInsufficientLength)?;

        // Read only the portion preceding the terminal page, then append its already-validated
        // suffix. This keeps a terminal item wholly within the last page to one blob read.
        let mut out = if offset < page_start {
            let prefix_len =
                usize::try_from(page_start - offset).map_err(|_| Error::OffsetOverflow)?;
            Self::read_range(blob, logical_page_size, offset, prefix_len, read_options).await?
        } else {
            IoBufs::default()
        };
        let tail_start = usize::try_from(offset.max(page_start) - page_start)
            .map_err(|_| Error::OffsetOverflow)?;
        out.append(tail.slice(tail_start..));
        assert_eq!(out.len(), len);
        Ok((logical_size, out))
    }

    /// Construct an immutable read handle for the current blob state, sharing the blob's lease.
    fn sealed_handle(&self) -> Sealed<B> {
        let page_size: u64 = self.lease.cache_ref().page_size().widen();
        let full_pages = self.current_page;
        assert_eq!(
            full_pages.checked_mul(page_size),
            Some(self.buffer.offset),
            "flushed page count is inconsistent with the buffer offset"
        );

        // Readers own their partial page so appends can reuse the writer's unique mutable tail.
        let partial_page = if self.buffer.is_empty() {
            None
        } else {
            Some(IoBuf::copy_from_slice(self.buffer.partial()))
        };
        Sealed::new(
            self.blob.clone(),
            self.buffer.size(),
            partial_page,
            self.lease.clone(),
        )
    }

    /// Consume the write handle, flushing buffered bytes and beginning a sync of the blob.
    ///
    /// Returns an immutable [`Sealed`] read handle plus a completion handle for the started sync.
    /// Reads through the [`Sealed`] handle observe flushed bytes immediately.
    /// Durability isn't guaranteed until the sync handle completes.
    pub async fn seal(mut self) -> Result<(Sealed<B>, Handle<()>), Error> {
        // Complete earlier syncs before flushing the final bytes under this writer's ownership.
        self.sync_state.wait_for_pending().await?;
        self.flush_internal(true, false).await?;

        // Transfer reads to an immutable view while the runtime completes its durability barrier.
        let handle = self.sync_state.start_sync(&self.blob).await;
        Ok((self.sealed_handle(), handle))
    }
}

impl<B: Blob, Phase> Writer<B, Phase> {
    /// Append all bytes in `buf` to the tip of the blob, returning the logical offset at which
    /// the first byte was written.
    pub async fn append(mut self, buf: &[u8]) -> Result<(Self, u64), Error> {
        let page_size: usize = self.lease.cache_ref().page_size().widen();

        // Bypass the write buffer and write whole pages directly when `buf` is large.
        if too_big_for_buffer(
            self.buffer.len(),
            self.buffer.capacity,
            buf.len(),
            page_size,
        ) {
            return self.append_owned(IoBuf::copy_from_slice(buf)).await;
        }

        let offset = self.buffer.size();
        if self.buffer.append(buf) {
            self.flush_internal(false, false).await?;
        }
        Ok((self, offset))
    }

    /// Append `buf` to the write buffer if it fits.
    ///
    /// Returns its logical offset on success. Returns `None` without changing the writer when
    /// there is insufficient buffer space. Performs no I/O and does not make the append durable.
    /// Callers can fall back to [`Self::append_owned`] when it does not fit.
    pub fn try_append(&mut self, buf: &[u8]) -> Option<u64> {
        self.buffer.try_append(buf)
    }

    /// Encode a value directly into the write buffer if it fits.
    ///
    /// Returns its logical offset on success. Returns `None` without encoding or changing the
    /// writer when there is insufficient buffer space. Performs no I/O and does not make the
    /// append durable. Callers can fall back to [`Self::append_owned`] when it does not fit.
    ///
    /// # Panics
    ///
    /// Panics if the encoder writes a different number of bytes than [`EncodeSize::encode_size`].
    pub fn try_append_value<T: EncodeSize + Write>(&mut self, value: &T) -> Option<u64> {
        self.buffer.try_append_value(value)
    }

    /// Append owned bytes to the tip of the blob.
    ///
    /// Large appends fill the current tip to a page boundary, write complete pages directly to the
    /// blob, and leave only a sub-page suffix in the write buffer. This avoids copying full-page
    /// payloads while preserving the invariant that the buffer starts at `current_page`.
    pub async fn append_owned(mut self, buf: IoBuf) -> Result<(Self, u64), Error> {
        let page_size: usize = self.lease.cache_ref().page_size().widen();
        let offset = self.buffer.size();

        // Buffer the append unless `buf` is too big for the buffer.
        if !too_big_for_buffer(
            self.buffer.len(),
            self.buffer.capacity,
            buf.len(),
            page_size,
        ) {
            if self.buffer.append(buf.as_ref()) {
                self.flush_internal(false, false).await?;
            }
            return Ok((self, offset));
        }

        // Bytes needed to fill current page to a page boundary (0 if already aligned).
        let fill = self.buffer.len().next_multiple_of(page_size) - self.buffer.len();

        // Top up the tip to a page boundary so its contents flush as full pages, leaving any
        // partial-page CRC handling to the regular flush path.
        if fill > 0 {
            self.buffer.append(&buf.as_ref()[..fill]);
        }
        let boundary = self.buffer.size();
        if !self.buffer.is_empty() {
            self.flush_internal(false, false).await?;
            assert!(
                self.buffer.size() == boundary && self.buffer.is_empty(),
                "flush left unexpected buffered bytes before a direct-path append"
            );
        }

        // Prepare physical pages for the whole pages remaining in `buf` without copying logical
        // payload bytes.
        let bulk_len = (buf.len() - fill) / page_size * page_size;
        let bulk = buf.slice(fill..fill + bulk_len);
        let mut physical_pages = IoBufs::default();
        self.append_full_pages(std::iter::once(&bulk), None, None, &mut physical_pages);

        assert!(
            self.partial_page_state.is_none(),
            "an empty tip implies no partial page state"
        );

        // Direct blob writes must not overtake an earlier started sync barrier.
        self.sync_state.wait_for_pending().await?;

        // Cache the pages before `replace` publishes the new size, so reads of the bulk range are
        // served from the cache while the blob write is still in flight. Insert in
        // write-buffer-sized chunks. The capacity is a whole number of pages (see
        // [adjusted_capacity]), so each chunk is page-aligned.
        let chunk_len = self.buffer.capacity;
        let mut cache_offset = boundary;
        for chunk in bulk.as_ref().chunks(chunk_len) {
            let remaining = self.lease.cache(chunk, cache_offset);
            assert_eq!(remaining, 0, "cached bulk pages must be page-aligned");
            cache_offset += chunk.len() as u64;
        }

        // Update state before writing. Copy the suffix into at most one page so the tip never
        // retains the input's larger backing.
        self.current_page += (bulk_len / page_size) as u64;
        self.buffer
            .replace(boundary + bulk_len as u64, &buf.as_ref()[fill + bulk_len..]);

        // Make sure the buffer offset and underlying blob agree on the state of the tip.
        let page_size: u64 = self.lease.cache_ref().page_size().widen();
        assert_eq!(self.current_page * page_size, self.buffer.offset);

        let physical_page_size = page_size + CHECKSUM_SIZE;
        let write_at_offset = boundary / page_size * physical_page_size;
        self.sync_state
            .write_at(
                &self.blob,
                write_at_offset,
                physical_pages,
                WriteOptions::DONT_CACHE,
            )
            .await?;

        Ok((self, offset))
    }

    /// Whether a flush would emit any physical page write.
    fn has_flush_work(&self, write_partial_page: bool) -> bool {
        let len = self.buffer.len();
        if write_partial_page {
            // The flushed prefix is shorter than one page and stays at the start of the buffer.
            len > self.partial_page_state.map_or(0, |s| usize::from(s.len))
        } else {
            len >= usize::from(self.lease.cache_ref().page_size().get())
        }
    }

    /// Flush all full pages from the buffer to disk, resetting the buffer to contain only the bytes
    /// in any final partial page.
    ///
    /// If `write_partial_page` is true, the partial page will be written to the blob as well along
    /// with a CRC record.
    ///
    /// A flush emits one write covering whole physical pages. A previously written partial page
    /// is rewritten in full, preserving its durable bytes and protected checksum slot.
    ///
    /// If `sync` is true, the emitted write is made durable immediately. When an earlier mutation
    /// is pending, the write is followed by a blob sync instead of relying on per-write durability.
    ///
    /// Returns `true` if the flush made its writes durable, so no additional sync is needed.
    async fn flush_internal(
        &mut self,
        write_partial_page: bool,
        sync: bool,
    ) -> Result<bool, Error> {
        // If there's nothing to write, return early without observing any pending barrier (an
        // empty start_sync must remain a cheap re-observation of the in-flight sync).
        if !self.has_flush_work(write_partial_page) {
            return Ok(false);
        }

        // A flush mutates the blob, so first resolve any outstanding start_sync barrier. Once
        // no unsynced mutation remains, the last flushed partial state is durable and becomes
        // the checksum the rewrite below must preserve.
        self.sync_state.wait_for_pending().await?;
        if self.sync_state.is_clean() {
            self.durable_page_state = self.partial_page_state;
        }

        // Capture the full pages' original range before draining advances the tip. Their backing
        // moves into the flush, and the partial page is detached from any larger allocation.
        let page_size: usize = self.lease.cache_ref().page_size().widen();
        let pages_to_cache = self.buffer.len() / page_size;
        let cache_offset = self.buffer.offset;
        let full_pages = self.buffer.drain_full_pages();
        let new_offset = self.buffer.offset;

        // Rewrites preserve the durable checksum, not merely the last flushed one: an unsynced
        // flush may have rewritten the partial page without making its checksum durable.
        let (physical_pages, partial_page_state) = self.to_physical_pages(
            &full_pages,
            self.buffer.partial(),
            write_partial_page,
            self.partial_page_state.as_ref(),
            self.durable_page_state.as_ref(),
        );
        assert!(
            !physical_pages.is_empty(),
            "flush work predicate must match physical page construction"
        );

        // Cache full pages before publishing the new blob state so reads don't observe stale
        // persisted bytes during the handoff from tip to cache.
        if pages_to_cache > 0 {
            let consumed = self.lease.cache_pages(
                full_pages
                    .iter()
                    .flat_map(|chunk| chunk.as_ref().chunks_exact(page_size)),
                cache_offset,
            );
            assert_eq!(consumed, pages_to_cache * page_size);
        }

        let physical_page_size = page_size + CHECKSUM_SIZE as usize;
        let write_at_offset = self.current_page * physical_page_size as u64;

        // Update state before writing. No blob mutation follows a failed write: the failing
        // method drops the writer.
        self.current_page += pages_to_cache as u64;
        self.partial_page_state = partial_page_state;

        // A new tip page has no durable contents to preserve yet.
        if pages_to_cache > 0 {
            self.durable_page_state = None;
        }

        // Make sure the buffer offset and underlying blob agree on the state of the tip.
        let page_size: u64 = self.lease.cache_ref().page_size().widen();
        assert_eq!(self.current_page * page_size, new_offset);

        // Rewriting a physical page resubmits its durable bytes and protected checksum
        // unchanged, so a torn write leaves the durable state recoverable.
        if sync {
            // Publish the flushed checksum as durable only after the write's barrier completes.
            self.sync_state
                .write_at(
                    &self.blob,
                    write_at_offset,
                    physical_pages,
                    WriteOptions::SYNC | WriteOptions::DONT_CACHE,
                )
                .await?;
            self.durable_page_state = partial_page_state;
        } else {
            // An unsynced write retains the checksum protecting the last durable prefix.
            self.sync_state
                .write_at(
                    &self.blob,
                    write_at_offset,
                    physical_pages,
                    WriteOptions::DONT_CACHE,
                )
                .await?;
        }
        Ok(sync)
    }

    /// Returns the size of the blob.
    pub const fn size(&self) -> u64 {
        self.buffer.size()
    }

    /// Whether [Self::sync] would write buffered bytes, sync the blob, or observe a started sync.
    pub fn needs_sync(&self) -> bool {
        !self.sync_state.is_clean() || self.has_flush_work(true)
    }

    /// Returns a borrowed view over this blob.
    fn view(&self) -> View<'_, B> {
        View {
            blob: &self.blob,
            lease: &self.lease,
            size: self.buffer.size(),
            tail_offset: self.buffer.offset,
            tail: Tail::Buffered(&self.buffer),
        }
    }

    /// Read into `buf` if it can be done synchronously without I/O. Returns `true` only if all
    /// `buf.len()` bytes were satisfied from the page cache and/or the in-memory tail. When `false`
    /// is returned, the contents of `buf` are unspecified.
    pub fn try_read_sync_into(&self, buf: &mut [u8], offset: u64) -> bool {
        self.view().try_read_sync_into(buf, offset)
    }

    /// Read exactly `len` immutable bytes starting at `offset`. A zero-length read succeeds at any
    /// offset.
    pub async fn read_at(&self, offset: u64, len: usize) -> Result<IoBufs, Error> {
        self.view().read_at(offset, len).await
    }

    /// Reads up to `len` bytes starting at `offset`, but only as many as are available.
    ///
    /// Returns the buffer (truncated to actual bytes read) and the number of bytes read. A
    /// zero-length read returns `Ok((bufs, 0))` at any offset. Otherwise returns an error if no
    /// bytes are available at the given offset.
    ///
    /// # Panics
    ///
    /// Panics if `bufs` has less capacity than the number of bytes read, the smaller of `len` and
    /// the bytes available at `offset`.
    pub async fn read_up_to(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufMut> + Send,
    ) -> Result<(IoBufMut, usize), Error> {
        self.view().read_up_to(offset, len, bufs).await
    }

    /// Read multiple fixed-size items at sorted byte offsets into a contiguous caller buffer.
    ///
    /// `buf` must be exactly `offsets.len() * item_size` bytes. All offsets must be sorted,
    /// non-overlapping, and within bounds.
    ///
    /// Returns the number of items fully served without a blob read (from the in-memory tail and the
    /// page cache). The remaining items required at least one blob read.
    pub async fn read_many_into(
        &self,
        buf: &mut [u8],
        offsets: &[u64],
        item_size: NonZeroUsize,
    ) -> Result<usize, Error> {
        self.view().read_many_into(buf, offsets, item_size).await
    }

    /// Like [`Self::read_many_into`], but each `(offset, len)` range has its own length. `buf`
    /// holds the ranges back to back.
    ///
    /// Returns how many ranges were served entirely from the in-memory tail and page cache before
    /// any blob read. Empty ranges count as served, at any offset.
    ///
    /// # Panics
    ///
    /// Panics if a range starts before the previous range ends, or if `buf` is not the ranges'
    /// total length.
    pub async fn read_ranges_into(
        &self,
        buf: &mut [u8],
        ranges: &[(u64, usize)],
    ) -> Result<usize, Error> {
        self.view().read_ranges_into(buf, ranges).await
    }

    /// Like [`Self::read_many_into`], but synchronous and cache-only. Returns the indices of
    /// items that require a blob read. Their slots in `buf` hold unspecified bytes.
    pub fn try_read_many_sync_into(
        &self,
        buf: &mut [u8],
        offsets: &[u64],
        item_size: NonZeroUsize,
    ) -> Vec<usize> {
        self.view().try_read_many_sync_into(buf, offsets, item_size)
    }

    /// Like [`Self::try_read_many_sync_into`], but for variable-length `(offset, len)` ranges:
    /// `buf` holds one slot per range, back to back.
    pub fn try_read_ranges_sync_into(&self, buf: &mut [u8], ranges: &[(u64, usize)]) -> Vec<usize> {
        self.view().try_read_ranges_sync_into(buf, ranges)
    }

    /// Reads bytes starting at `offset` into `buf`. An empty `buf` succeeds at any offset.
    pub async fn read_into(&self, buf: &mut [u8], offset: u64) -> Result<(), Error> {
        self.view().read_into(buf, offset).await
    }

    /// Prepare physical-page writes for a batch selected by [`Self::has_flush_work`].
    ///
    /// Each physical page contains one logical page plus CRC record. If the last page is not yet
    /// full, it will be included only if `include_partial_page` is true.
    ///
    /// # Arguments
    ///
    /// * `full_pages` - Page-aligned chunks containing complete logical pages
    /// * `partial_page` - The trailing bytes that do not fill a page
    /// * `include_partial_page` - Whether to include a partial page if one exists
    /// * `flushed` - The active checksum of the last flushed partial page, if any. Its length
    ///   identifies the prefix already covered by its CRC.
    /// * `durable` - The durable checksum of the page being rewritten, if any. When present, the
    ///   first page's CRC record preserves it in its original slot and places the new checksum
    ///   in the other slot.
    ///
    /// Returns the physical pages to write and, for any included partial page, its new active
    /// checksum.
    fn to_physical_pages(
        &self,
        full_pages: &IoBufs,
        partial_page: &[u8],
        include_partial_page: bool,
        mut flushed: Option<&ActiveChecksum>,
        mut durable: Option<&ActiveChecksum>,
    ) -> (IoBufs, Option<ActiveChecksum>) {
        let page_size: usize = self.lease.cache_ref().page_size().widen();
        let physical_page_size = page_size + CHECKSUM_SIZE as usize;
        let mut write_buffer = IoBufs::default();

        // Both checksums belong to the first page, even if an append filled it.
        if !full_pages.is_empty() {
            self.append_full_pages(
                full_pages.iter(),
                flushed.take(),
                durable.take(),
                &mut write_buffer,
            );
        }

        // An included tail either grew past the flushed prefix or starts on a new page.
        if !include_partial_page || partial_page.is_empty() {
            return (write_buffer, None);
        }
        let partial_len = partial_page.len();
        let (crc_record, active_checksum) = Self::build_crc_record(partial_page, flushed, durable);

        // A persisted partial page still occupies one full physical page:
        // [partial logical bytes, zero padding, crc record].
        let mut padded = IoBufMut::with_capacity(physical_page_size);
        padded.put_slice(partial_page);
        let zero_count = page_size - partial_len;
        if zero_count > 0 {
            padded.put_bytes(0, zero_count);
        }
        padded.put_slice(&crc_record.to_bytes());
        write_buffer.append(padded.freeze());

        (write_buffer, Some(active_checksum))
    }

    /// Append page-aligned chunks in on-disk format, with one payload slice and CRC per page.
    /// Only the first page can extend a flushed prefix or preserve a durable slot.
    fn append_full_pages<'a>(
        &self,
        data: impl Iterator<Item = &'a IoBuf> + Clone,
        mut flushed: Option<&ActiveChecksum>,
        mut durable: Option<&ActiveChecksum>,
        write_buffer: &mut IoBufs,
    ) {
        let page_size: usize = self.lease.cache_ref().page_size().widen();
        let pages = data
            .clone()
            .map(|chunk| {
                assert!(chunk.len().is_multiple_of(page_size));
                chunk.len() / page_size
            })
            .sum::<usize>();
        assert!(pages > 0);

        // Store the batch's CRC records in one allocation, in the same order as the payload pages.
        let mut crcs = IoBufMut::with_capacity(CHECKSUM_SIZE as usize * pages);
        for logical_page in data
            .clone()
            .flat_map(|chunk| chunk.as_ref().chunks_exact(page_size))
        {
            let (crc_record, _) =
                Self::build_crc_record(logical_page, flushed.take(), durable.take());
            crcs.put_slice(&crc_record.to_bytes());
        }
        let crc_blob = crcs.freeze();

        // Interleave payload pages and CRC records in physical write order. Slicing retains the
        // original payload chunks and the shared CRC allocation without copying their bytes.
        let mut crc_start = 0;
        for chunk in data {
            for start in (0..chunk.len()).step_by(page_size) {
                write_buffer.append(chunk.slice(start..start + page_size));
                write_buffer.append(crc_blob.slice(crc_start..crc_start + CHECKSUM_SIZE as usize));
                crc_start += CHECKSUM_SIZE as usize;
            }
        }
    }

    /// Extend the last flushed prefix and preserve the last durable slot.
    fn build_crc_record(
        page: &[u8],
        flushed: Option<&ActiveChecksum>,
        durable: Option<&ActiveChecksum>,
    ) -> (Checksum, ActiveChecksum) {
        // Appends only add bytes. A shrink installs the CRC of the retained prefix.
        let new_len = u16::try_from(page.len()).expect("page length must fit in the CRC record");
        let new_crc = flushed.map_or_else(
            || Crc32::checksum(page),
            |prefix| {
                let mut hasher = Crc32::resume(prefix.crc);
                hasher.update(&page[usize::from(prefix.len)..]);
                hasher.finalize().1.as_u32()
            },
        );

        // An unsynced flush may have advanced past the durable prefix.
        let Some(old_checksum) = durable else {
            return (
                Checksum::new(new_len, new_crc),
                ActiveChecksum::new(Slot::First, new_len, new_crc),
            );
        };

        let new_slot = old_checksum.slot.other();
        let record = match old_checksum.slot {
            Slot::First => Checksum {
                len1: old_checksum.len,
                crc1: old_checksum.crc,
                len2: new_len,
                crc2: new_crc,
            },
            Slot::Second => Checksum {
                len1: new_len,
                crc1: new_crc,
                len2: old_checksum.len,
                crc2: old_checksum.crc,
            },
        };
        (record, ActiveChecksum::new(new_slot, new_len, new_crc))
    }

    /// Flushes any buffered data, then returns the writer with a [Replay] for the underlying blob.
    ///
    /// The returned replay validates that every stored page holds a full page and retains a
    /// frozen copy of the current partial page. CRCs are not included in the output. Every
    /// underlying blob read performed by the returned replay uses `read_options`, including
    /// refills after seeking.
    ///
    /// Pages are read in batches as for [`Sealed::replay`], which describes what `buffer_size`
    /// bounds.
    ///
    /// This does not establish durability. Use [`sync`](Self::sync) if the replayed bytes must
    /// survive a crash.
    pub async fn replay(
        self,
        buffer_size: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<(Self, Replay<B>), Error> {
        self.replay_with(buffer_size, read_options, Malformed::Fail)
            .await
    }

    /// Like [`Self::replay`], but a stored page that fails validation ends the replay instead of
    /// failing it: before a page whose checksum fails, and after the valid bytes of a page holding
    /// fewer than a full page. The replay then never yields the frozen partial page.
    /// [`Replay::malformed_at`] reports the logical length where it ended.
    pub async fn replay_recoverable(
        self,
        buffer_size: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<(Self, Replay<B>), Error> {
        self.replay_with(buffer_size, read_options, Malformed::End)
            .await
    }

    /// Shared body of [`Self::replay`] and [`Self::replay_recoverable`].
    async fn replay_with(
        mut self,
        buffer_size: NonZeroUsize,
        read_options: ReadOptions,
        malformed: Malformed,
    ) -> Result<(Self, Replay<B>), Error> {
        // Flush the live tip so every full page is on the blob, then freeze the partial tail so
        // later rewrites cannot shorten the replay's view.
        self.flush_internal(true, false).await?;
        let page_size = self.lease.cache_ref().page_size();
        let logical_size = self.size();
        let physical_page_size = u64::from(page_size.get()) + CHECKSUM_SIZE;
        let pages = logical_size.div_ceil(u64::from(page_size.get()));
        let physical_size = pages
            .checked_mul(physical_page_size)
            .ok_or(Error::OffsetOverflow)?;
        let buffer_pages = (buffer_size.get() / physical_page_size as usize).max(1);
        let partial_page = (logical_size > self.buffer.offset)
            .then(|| IoBuf::copy_from_slice(self.buffer.partial()));
        let replay = Replay::new(PageReader::new(
            self.blob.clone(),
            physical_size,
            logical_size,
            partial_page,
            buffer_pages,
            page_size,
            read_options,
            malformed,
        ));
        Ok((self, replay))
    }

    /// Flushes buffered data and makes all pending mutations durable.
    ///
    /// A newly flushed write can carry [`WriteOptions::SYNC`] when no earlier mutation is pending.
    /// Otherwise, [`Blob::sync`] provides the barrier for all pending mutations.
    pub async fn sync(mut self) -> Result<Self, Error> {
        // Flush any buffered data, including any partial page. A flush that writes to the blob
        // makes that write durable itself and returns true.
        if self.flush_internal(true, true).await? {
            return Ok(self);
        }

        // The flush had nothing to write. Sync only if a durability barrier is still pending.
        // Everything flushed is durable once it completes.
        self.sync_state.sync(&self.blob).await?;
        self.durable_page_state = self.partial_page_state;
        Ok(self)
    }

    /// Flushes buffered data and begins making all pending mutations durable, returning a
    /// completion handle.
    ///
    /// Awaiting the returned [`Handle`] waits for the same durability guarantee as [`Self::sync`]
    /// for the state flushed by this call. Later calls to [`Self::sync`] and writer methods that
    /// mutate the blob first wait for any outstanding start_sync handles. A failure of the started
    /// sync is reported by the handle and by the next such call. Flush errors are returned
    /// directly.
    pub async fn start_sync(mut self) -> Result<(Self, Handle<()>), Error> {
        // Finish writes before handing their durability barrier to the runtime.
        self.flush_internal(true, false).await?;
        let handle = self.sync_state.start_sync(&self.blob).await;
        Ok((self, handle))
    }

    /// Length of the longest contiguous prefix of well-formed pages on the blob.
    ///
    /// [`Recovery::open`] sizes a blob by scanning backward to its last valid page, which cannot
    /// detect an earlier page that was lost or corrupted. This scans forward instead, stopping
    /// at the first invalid or short page.
    ///
    /// Expects all appended bytes to have reached the blob (as after recovery): a partial page
    /// still buffered in this writer is unreadable from the blob and fails the scan. `buffer_size`
    /// bounds each blob read, with a minimum of one physical page. Applies `read_options` to
    /// every blob read.
    ///
    /// `proven` is a logical byte offset already known valid (a durability watermark or a
    /// replay-validated prefix). Pages wholly below it are accepted without reading, and the
    /// scan starts at the page containing it. A proof past the blob's content clamps to the
    /// full pages that exist. A partial tail must be read to determine its valid length.
    pub async fn recoverable_prefix_len(
        &self,
        proven: u64,
        buffer_size: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<u64, Error> {
        self.recoverable_prefix_len_at_most(proven, u64::MAX, buffer_size, read_options)
            .await
    }

    /// Like [`Self::recoverable_prefix_len`], but returns at most `max_size` logical bytes.
    ///
    /// Reads only pages intersecting the prefix below `max_size`. A cap inside a page requires
    /// validating that entire page's checksum. Zero requires no reads. A cap above the stored end
    /// does not extend the prefix. `proven` has the same meaning as in the unbounded scan.
    pub async fn recoverable_prefix_len_at_most(
        &self,
        proven: u64,
        max_size: u64,
        buffer_size: NonZeroUsize,
        read_options: ReadOptions,
    ) -> Result<u64, Error> {
        let logical_page_size: u64 = self.lease.cache_ref().page_size().widen();
        let total_pages = (self.current_page + u64::from(self.partial_page_state.is_some()))
            .min(max_size.div_ceil(logical_page_size));
        let physical_page_size = logical_page_size
            .checked_add(CHECKSUM_SIZE)
            .ok_or(Error::OffsetOverflow)?;
        let physical_page_size_usize =
            usize::try_from(physical_page_size).map_err(|_| Error::OffsetOverflow)?;
        let max_batch_pages: u64 =
            Widen::widen((buffer_size.get() / physical_page_size_usize).max(1));

        // Pages below the proof are accepted without reading. Clamp the starting page to the
        // full pages present: the partial tail must be read to determine how many bytes it adds
        // to the valid prefix.
        let start_page = (proven / logical_page_size)
            .min(self.current_page)
            .min(total_pages);
        let mut valid_len = start_page
            .checked_mul(logical_page_size)
            .ok_or(Error::OffsetOverflow)?;
        let mut page = start_page;
        while page < total_pages {
            // Bound each read while deriving its physical range with checked arithmetic.
            let batch_pages = max_batch_pages.min(total_pages - page);
            let batch_end = page.checked_add(batch_pages).ok_or(Error::OffsetOverflow)?;
            let physical_offset = page
                .checked_mul(physical_page_size)
                .ok_or(Error::OffsetOverflow)?;
            let physical_len = batch_pages
                .checked_mul(physical_page_size)
                .ok_or(Error::OffsetOverflow)?;
            let physical_len = usize::try_from(physical_len).map_err(|_| Error::OffsetOverflow)?;

            // Coalesce once so each physical page can be checksum-validated in place.
            let physical = self
                .blob
                .read_at(physical_offset, physical_len, read_options)
                .await?
                .coalesce();

            // The first invalid page terminates the only recoverable contiguous prefix.
            for physical_page in physical.as_ref().chunks_exact(physical_page_size_usize) {
                let Some(checksum) = Checksum::validate_page(physical_page) else {
                    return Ok(valid_len.min(max_size));
                };
                let len = u64::from(checksum.len);
                valid_len = valid_len.checked_add(len).ok_or(Error::OffsetOverflow)?;

                // A valid partial logical page ends the contiguous prefix wherever it appears.
                if len < logical_page_size {
                    return Ok(valid_len.min(max_size));
                }
            }
            page = batch_end;
        }
        Ok(valid_len.min(max_size))
    }

    /// Wait for any started sync to complete without starting a new sync.
    pub async fn wait_for_sync(mut self) -> Result<Self, Error> {
        self.sync_state.wait_for_pending().await?;
        Ok(self)
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use crate::{
        Buf, Handle, IoBufsMut, Runner as _, Spawner as _, Storage as _, Supervisor as _,
        buffer::{
            paged::{CHECKSUM_SLOT_LEN_SIZE, CHECKSUM_SLOT_SIZE},
            tests::SyncTrackingBlob,
        },
        deterministic,
        mocks::{
            DelayedSyncBlob, RecordingContext, WriteFaultContext, WriteFaults, next_pending_sync,
        },
    };
    use commonware_codec::{Copying, FixedSize, ReadExt};
    use commonware_macros::test_traced;
    use commonware_utils::{NZU16, NZUsize, channel::oneshot, probability, sync::Mutex};
    use futures::FutureExt as _;
    use std::{
        cell::Cell,
        num::NonZeroU16,
        ops::Range,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    impl<B: Blob, Phase> Writer<B, Phase> {
        /// Return the page-cache id used for reads.
        pub(in super::super) fn cache_id(&self) -> u64 {
            self.lease.id()
        }

        /// Whether page `page` of this blob is cached.
        fn is_cached(&self, page: u64) -> bool {
            self.lease.cache_ref().is_cached(self.lease.id(), page)
        }
    }

    const PAGE_SIZE: NonZeroU16 = NZU16!(103); // janky size to ensure we test page alignment
    const BUFFER_SIZE: usize = PAGE_SIZE.get() as usize * 2;

    /// `try_append` buffers bytes within the flush threshold at the writer's size and leaves the
    /// writer unchanged otherwise.
    #[test_traced]
    fn test_try_append_capacity() {
        deterministic::Runner::default().start(|context| async move {
            let (blob, size) = context.open("try_append", b"blob").await.unwrap();
            let cache = CacheRef::new(NZU16!(16), NZUsize!(4));
            let mut writer = Writer::new(blob, size, 32, cache).await.unwrap();

            // Bytes within the threshold are buffered at the current size.
            assert_eq!(writer.try_append(&[1; 20]), Some(0));
            assert_eq!(writer.try_append(&[2; 12]), Some(20));
            assert_eq!(writer.size(), 32);

            // Bytes past the threshold are refused without changing the writer.
            assert_eq!(writer.try_append(&[3]), None);
            assert_eq!(writer.size(), 32);

            // The refused bytes take the ordinary flushing path, and everything reads back.
            let (writer, offset) = writer.append(&[3]).await.unwrap();
            assert_eq!(offset, 32);
            let read = writer.read_at(0, 33).await.unwrap().coalesce();
            assert_eq!(&read.as_ref()[..20], &[1; 20]);
            assert_eq!(&read.as_ref()[20..32], &[2; 12]);
            assert_eq!(read.as_ref()[32], 3);
        });
    }

    #[test_traced]
    fn test_append_value_capacity_snapshot_and_recovery() {
        deterministic::Runner::default().start(|context| async move {
            struct MustNotEncode<const SIZE: usize>;
            impl<const SIZE: usize> FixedSize for MustNotEncode<SIZE> {
                const SIZE: usize = SIZE;
            }
            impl<const SIZE: usize> Write for MustNotEncode<SIZE> {
                fn write(&self, _: &mut impl BufMut) {
                    panic!("insufficient capacity must not invoke the encoder");
                }
            }

            let (blob, size) = context.open("append_value", b"blob").await.unwrap();
            let cache = CacheRef::new(NZU16!(16), NZUsize!(4));
            let mut writer = Writer::new(blob, size, 32, cache.clone()).await.unwrap();
            assert_eq!(writer.try_append_value(&0u64), Some(0));
            assert_eq!(writer.try_append_value(&MustNotEncode::<25>), None);
            let (mut writer, snapshot) = writer.snapshot().await.unwrap();
            for i in 1..4u64 {
                assert_eq!(writer.try_append_value(&i), Some(i * 8));
            }

            assert_eq!(writer.try_append_value(&MustNotEncode::<8>), None);
            assert_eq!(writer.size(), 32);
            assert_eq!(
                snapshot.read_at(0, 8).await.unwrap().coalesce().as_ref(),
                &0u64.to_be_bytes()
            );

            // The rejected value can use the ordinary crossing path without losing data.
            let (writer, offset) = writer.append(&4u64.to_be_bytes()).await.unwrap();
            assert_eq!(offset, 32);
            let writer = writer.sync().await.unwrap();

            // The snapshot shares the writer's blob, so drop both before reopening. The reopened
            // writer must recover all five synced values.
            drop(snapshot);
            drop(writer);
            let (blob, size) = context.open("append_value", b"blob").await.unwrap();
            let writer = Writer::new(blob, size, 32, cache).await.unwrap();
            assert_eq!(writer.size(), 40);
            let expected: Vec<_> = (0..5u64).flat_map(u64::to_be_bytes).collect();
            assert_eq!(
                writer.read_at(0, 40).await.unwrap().coalesce().as_ref(),
                expected
            );
        });
    }

    #[test_traced]
    fn test_append_variable_value_encodes_in_place() {
        // Record encoder calls and the first writable address to detect staging copies.
        struct Value {
            size: usize,
            size_calls: Cell<usize>,
            writes: Cell<usize>,
            destination: Cell<usize>,
        }

        impl EncodeSize for Value {
            fn encode_size(&self) -> usize {
                self.size_calls.set(self.size_calls.get() + 1);
                self.size
            }
        }

        impl Write for Value {
            fn write(&self, buf: &mut impl BufMut) {
                self.writes.set(self.writes.get() + 1);
                if self.size > 0 {
                    self.destination.set(buf.chunk_mut().as_mut_ptr() as usize);
                }
                buf.put_bytes(7, self.size);
            }
        }

        deterministic::Runner::default().start(|context| async move {
            let (blob, size) = context.open("variable_value", b"blob").await.unwrap();
            let cache = CacheRef::new(NZU16!(16), NZUsize!(4));
            let mut writer = Writer::new(blob, size, 64, cache.clone()).await.unwrap();
            let mut value = Value {
                size: 3,
                size_calls: Cell::new(0),
                writes: Cell::new(0),
                destination: Cell::new(0),
            };

            // The encoder writes into the tip itself, including when it crosses into a new
            // allocation and the old tail joins the full-page prefix.
            assert_eq!(writer.try_append_value(&value), Some(0));
            let tail = writer.buffer.parts().1.as_ptr() as usize;
            assert_eq!(value.destination.get(), tail);
            value.size = 5;
            assert_eq!(writer.try_append_value(&value), Some(3));
            assert_eq!(value.destination.get(), tail + 3);
            value.size = 17;
            assert_eq!(writer.try_append_value(&value), Some(8));
            assert_eq!(value.destination.get(), tail + 8);
            assert_eq!(
                writer.buffer.parts().0.chunk_at(0).unwrap().as_ptr() as usize,
                tail
            );

            // Empty values are valid. Sizing happens once per attempt, and a capacity miss
            // never invokes the encoder or changes the writer.
            value.size = 0;
            assert_eq!(writer.try_append_value(&value), Some(25));
            value.size = 39;
            assert_eq!(writer.try_append_value(&value), Some(25));
            for size in [1, usize::MAX] {
                value.size = size;
                assert_eq!(writer.try_append_value(&value), None);
            }
            value.size = 0;
            assert_eq!(writer.try_append_value(&value), Some(64));
            assert_eq!(value.size_calls.get(), 8);
            assert_eq!(value.writes.get(), 6);
            assert_eq!(writer.size(), 64);

            // Reopen the blob to verify that directly encoded bytes persist.
            writer = writer.sync().await.unwrap();
            drop(writer);
            let (blob, size) = context.open("variable_value", b"blob").await.unwrap();
            let writer = Writer::new(blob, size, 64, cache).await.unwrap();
            assert_eq!(writer.size(), 64);
            assert_eq!(
                writer.read_at(0, 64).await.unwrap().coalesce().as_ref(),
                &[7; 64]
            );
        });
    }

    #[test_traced("DEBUG")]
    fn test_writes_use_uncached_hint() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            writer = writer.sync().await.unwrap();

            (writer, _) = writer.append(b"first").await.unwrap();
            writer = writer.sync().await.unwrap();
            assert_eq!(blob.uncached_snapshot(), (0, 1));

            (writer, _) = writer.append(b"second").await.unwrap();
            let (_, sync) = writer.seal().await.unwrap();
            sync.await.unwrap();
            assert_eq!(blob.uncached_snapshot(), (1, 1));
        });
    }

    /// Unsynced partial-page flushes ([Writer::replay]) rewrite the tail page without a durability
    /// barrier. Every rewrite must keep the page's durable checksum slot byte-identical: a crash
    /// can cut the unsynced rewrites per byte, and whichever bytes land, the footer must still
    /// validate the synced prefix.
    #[test_traced("DEBUG")]
    fn test_unsynced_flushes_preserve_durable_checksum_slot() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let page_size = PAGE_SIZE.get() as usize;
            let physical_page = page_size + CHECKSUM_SIZE as usize;
            let (blob, blob_size) = context
                .open("test_partition", b"replay_torn")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob.clone(), blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Make a mid-page prefix durable and capture the page's durable image.
            let synced: Vec<u8> = (1u8..=24).collect();
            (writer, _) = writer.append(&synced).await.unwrap();
            writer = writer.sync().await.unwrap();
            let durable_image = blob
                .read_at(0, physical_page, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();

            // Two unsynced rewrites of the same page.
            (writer, _) = writer.append(&[25u8; 8]).await.unwrap();
            (writer, _) = writer
                .replay(NZUsize!(BUFFER_SIZE), ReadOptions::default())
                .await
                .unwrap();
            (writer, _) = writer.append(&[26u8; 8]).await.unwrap();
            writer
                .replay(NZUsize!(BUFFER_SIZE), ReadOptions::default())
                .await
                .unwrap();
            let torn_image = blob
                .read_at(0, physical_page, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();

            // The latest slot covers both appends even though neither was synced.
            assert_eq!(
                Checksum::validate_page(torn_image.as_ref()).unwrap().len,
                40
            );

            // Crash: of the unsynced rewrites, only the final one's footer bytes land, while
            // the logical region keeps its durable bytes.
            let mut crash = durable_image.as_ref().to_vec();
            crash[page_size..].copy_from_slice(&torn_image.as_ref()[page_size..]);
            let (crashed, _) = context
                .open("test_partition", b"replay_crash")
                .await
                .unwrap();
            crashed
                .write_at(0, crash, WriteOptions::default())
                .await
                .unwrap();
            crashed.sync().await.unwrap();

            // The synced prefix must recover through the preserved durable slot.
            let recovered = Writer::new(crashed, physical_page as u64, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(recovered.size(), synced.len() as u64);
            let read = recovered.read_at(0, synced.len()).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), synced.as_slice());
        });
    }

    /// `recoverable_prefix_len` returns the full logical size when every page is well-formed.
    #[test_traced("DEBUG")]
    fn test_recoverable_prefix_len_clean() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let (blob, blob_size) = context
                .open("test_partition", b"prefix_clean")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(
                writer
                    .recoverable_prefix_len(0, NZUsize!(BUFFER_SIZE), ReadOptions::default())
                    .await
                    .unwrap(),
                0
            );

            let total = PAGE_SIZE.get() as usize * 2 + 50;
            let data: Vec<u8> = (0u8..=255).cycle().take(total).collect();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();

            // Prefix validation uses the default options so recovery can reuse the validated pages.
            recordings.clear();
            assert_eq!(
                writer
                    .recoverable_prefix_len(0, NZUsize!(BUFFER_SIZE), ReadOptions::default())
                    .await
                    .unwrap(),
                total as u64
            );
            let reads = recordings.snapshot().reads;
            assert!(!reads.is_empty());
            assert!(
                reads
                    .iter()
                    .all(|options| *options == ReadOptions::default())
            );

            drop(writer);
            let (blob, blob_size) = context
                .open("test_partition", b"prefix_clean")
                .await
                .unwrap();

            // Reopening also validates the disk-authoritative tail with the default options.
            recordings.clear();
            let _recovered = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let reads = recordings.snapshot().reads;
            assert!(!reads.is_empty());
            assert!(
                reads
                    .iter()
                    .all(|options| *options == ReadOptions::default())
            );
        });
    }

    /// The scan stops at the first torn page even when later pages remain valid, catching the
    /// interior hole the backward scan in `Writer::new` misses.
    #[test_traced("DEBUG")]
    fn test_recoverable_prefix_len_torn_interior_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"prefix_torn")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob.clone(), blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let total = PAGE_SIZE.get() as usize * 3 + 10;
            let data: Vec<u8> = (0u8..=255).cycle().take(total).collect();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();

            // Tear page 1, leaving pages 0 and 2+ valid.
            let physical_page_size = PAGE_SIZE.get() as u64 + CHECKSUM_SIZE;
            let offset = physical_page_size + 7;
            let byte = blob
                .read_at(offset, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            blob.write_at(
                offset,
                vec![byte.as_ref()[0] ^ 0xFF],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            assert_eq!(
                writer
                    .recoverable_prefix_len(0, NZUsize!(BUFFER_SIZE), ReadOptions::default())
                    .await
                    .unwrap(),
                PAGE_SIZE.get() as u64
            );
        });
    }

    /// A proven prefix skips its pages without reading them: a scan started past a torn page
    /// accepts the caller's proof, and a proof past the blob's end clamps without panicking.
    #[test_traced("DEBUG")]
    fn test_recoverable_prefix_len_proven_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"prefix_proven")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob.clone(), blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let total = PAGE_SIZE.get() as usize * 4;
            let data: Vec<u8> = (0u8..=255).cycle().take(total).collect();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();

            // Tear page 1, leaving pages 0 and 2+ valid.
            let physical_page_size = PAGE_SIZE.get() as u64 + CHECKSUM_SIZE;
            let offset = physical_page_size + 7;
            let byte = blob
                .read_at(offset, 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            blob.write_at(
                offset,
                vec![byte.as_ref()[0] ^ 0xFF],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            // An unproven scan stops at the torn page. A proof past it skips the damage and
            // scans the remainder, and a mid-page proof rescans the page containing it.
            let page = u64::from(PAGE_SIZE.get());
            for (proven, expected) in [
                (0, page),
                (page, page),
                (2 * page, 4 * page),
                (2 * page + 3, 4 * page),
                (total as u64, 4 * page),
            ] {
                assert_eq!(
                    writer
                        .recoverable_prefix_len(
                            proven,
                            NZUsize!(BUFFER_SIZE),
                            ReadOptions::default()
                        )
                        .await
                        .unwrap(),
                    expected,
                    "proven {proven}"
                );
            }

            // A proof past the blob clamps to the pages that exist. Callers only pass proven
            // prefixes, and storage-level guards reject a prefix the blob cannot back.
            assert_eq!(
                writer
                    .recoverable_prefix_len(
                        100 * page,
                        NZUsize!(BUFFER_SIZE),
                        ReadOptions::default()
                    )
                    .await
                    .unwrap(),
                4 * page
            );

            // A partial tail is still read when the proof overshoots the blob: the clamp stops
            // at the full pages, so the tail contributes its logical length, not a full page.
            (writer, _) = writer.append(&data[..20]).await.unwrap();
            writer = writer.sync().await.unwrap();
            for proven in [4 * page + 20, 5 * page, 100 * page] {
                assert_eq!(
                    writer
                        .recoverable_prefix_len(
                            proven,
                            NZUsize!(BUFFER_SIZE),
                            ReadOptions::default()
                        )
                        .await
                        .unwrap(),
                    4 * page + 20,
                    "proven {proven}"
                );
            }
        });
    }

    /// A valid-but-short interior page ends the prefix: a partial page's durable state can
    /// survive a crash while its extension to a full page is lost.
    #[test_traced("DEBUG")]
    fn test_recoverable_prefix_len_stale_short_interior_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"prefix_stale")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob.clone(), blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Persist a partial first page and capture its physical bytes.
            let total = PAGE_SIZE.get() as usize * 2;
            let data: Vec<u8> = (0u8..=255).cycle().take(total).collect();
            (writer, _) = writer.append(&data[..20]).await.unwrap();
            writer = writer.sync().await.unwrap();
            let physical_page_size = (PAGE_SIZE.get() as u64 + CHECKSUM_SIZE) as usize;
            let stale = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let stale = stale.as_ref().to_vec();

            // Extend past the first page, persist, then restore page 0 to its stale partial
            // state as if the extension never reached disk.
            (writer, _) = writer.append(&data[20..]).await.unwrap();
            writer = writer.sync().await.unwrap();
            blob.write_at(0, stale, WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            assert_eq!(
                writer
                    .recoverable_prefix_len(0, NZUsize!(BUFFER_SIZE), ReadOptions::default())
                    .await
                    .unwrap(),
                20
            );
        });
    }

    /// A clean scan derives its read batches from the supplied byte budget while always making
    /// progress by at least one page.
    #[test_traced("DEBUG")]
    fn test_recoverable_prefix_len_batches_reads() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let (blob, blob_size) = context
                .open("test_partition", b"prefix_batches")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob.clone(), blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Eight full pages plus a partial tail span three batches under a three-page budget.
            let total = PAGE_SIZE.get() as usize * 8 + 10;
            let data: Vec<u8> = (0u8..=255).cycle().take(total).collect();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();

            // A sub-page budget falls back to one page per read.
            recordings.clear();
            assert_eq!(
                writer
                    .recoverable_prefix_len(0, NZUsize!(1), ReadOptions::default())
                    .await
                    .unwrap(),
                total as u64
            );
            assert_eq!(recordings.snapshot().reads.len(), 9);

            // A three-page budget coalesces the same scan into three reads.
            recordings.clear();
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;
            let scan_buffer = NonZeroUsize::new(physical_page_size * 3).unwrap();
            assert_eq!(
                writer
                    .recoverable_prefix_len(0, scan_buffer, ReadOptions::default())
                    .await
                    .unwrap(),
                total as u64
            );
            assert_eq!(recordings.snapshot().reads.len(), 3);
        });
    }

    #[test_traced("DEBUG")]
    fn test_recoverable_prefix_len_at_most() {
        deterministic::Runner::default().start(|context| async move {
            let (context, recordings) = RecordingContext::new(context);
            let (blob, size) = context.open("bounded_prefix", b"blob").await.unwrap();
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob, size, BUFFER_SIZE, cache).await.unwrap();
            let page = u64::from(PAGE_SIZE.get());
            let total = page * 8 + 10;
            (writer, _) = writer.append(&vec![7; total as usize]).await.unwrap();
            writer = writer.sync().await.unwrap();

            // One-page reads make touching any page beyond the cap observable.
            for (cap, proven, expected_reads) in [
                (0, 0, 0),
                (1, 0, 1),
                (page, 0, 1),
                (page + 1, 0, 2),
                (page * 3, page, 2),
                (1, u64::MAX, 0),
                (total - 1, 0, 9),
                (total, 0, 9),
                (total + 1, 0, 9),
                (u64::MAX, 0, 9),
                (u64::MAX, u64::MAX, 1),
            ] {
                recordings.clear();
                assert_eq!(
                    writer
                        .recoverable_prefix_len_at_most(
                            proven,
                            cap,
                            NZUsize!(1),
                            ReadOptions::DONT_CACHE,
                        )
                        .await
                        .unwrap(),
                    cap.min(total),
                    "cap {cap}, proven {proven}",
                );
                let reads = recordings.snapshot().reads;
                assert_eq!(reads.len(), expected_reads, "cap {cap}, proven {proven}");
                assert!(
                    reads
                        .iter()
                        .all(|options| *options == ReadOptions::DONT_CACHE)
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_empty() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            (append, _) = append.append(&[0u8; 8]).await.unwrap();
            assert_eq!(append.size(), 8);

            // Empty offsets should succeed immediately.
            let mut buf = [];
            append
                .read_many_into(&mut buf, &[], NZUsize!(4))
                .await
                .unwrap();
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_all_in_tip() {
        // All items reside in the unflushed tip buffer.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..20).collect();
            (append, _) = append.append(&data).await.unwrap();
            assert_eq!(append.size(), 20);

            // Read 4-byte items at offsets 0, 4, 8, 12, 16.
            let offsets = [0u64, 4, 8, 12, 16];
            let mut buf = vec![0u8; 5 * 4];
            append
                .read_many_into(&mut buf, &offsets, NZUsize!(4))
                .await
                .unwrap();

            for (i, &off) in offsets.iter().enumerate() {
                assert_eq!(
                    &buf[i * 4..(i + 1) * 4],
                    &data[off as usize..off as usize + 4],
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_try_read_sync_all_in_tip() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"try_read_sync_tip")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..20).collect();
            (append, _) = append.append(&data).await.unwrap();

            let mut buf = vec![0u8; data.len()];
            assert!(append.try_read_sync_into(&mut buf, 0));
            assert_eq!(buf, data);
        });
    }

    #[test_traced("DEBUG")]
    fn test_try_read_sync_cache_miss() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"try_read_sync_cache_miss")
                .await
                .unwrap();

            // A one-page cache lets us prime the first page while leaving the second uncached.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let page_size = PAGE_SIZE.get() as usize;
            let data: Vec<u8> = (0u8..=255).cycle().take(page_size * 2).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            let _ = append.read_at(0, page_size).await.unwrap();

            // A read straddling the cached first page and the uncached second page misses.
            let mut buf = vec![0xAA; 4];
            assert!(!append.try_read_sync_into(&mut buf, (page_size - 2) as u64));
        });
    }

    #[test_traced("DEBUG")]
    fn test_cached_pages_retire_with_last_handle() {
        // A blob's cached pages outlive the writer while a snapshot or a sealed handle shares its
        // lease, and are retired with the last of them.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size: u64 = PAGE_SIZE.widen();
            let data: Vec<u8> = (0..page_size * 7 / 2).map(|i| (i % 251) as u8).collect();

            // A snapshot taken from the writer keeps the pages after the writer is dropped.
            let (blob, blob_size) = context.open("test_partition", b"snapshot").await.unwrap();
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();
            let id = append.lease.id();
            assert!((0..3).all(|page| cache_ref.is_cached(id, page)));
            let snapshot = append.try_snapshot().unwrap();
            drop(append);
            assert!((0..3).all(|page| cache_ref.is_cached(id, page)));
            assert_eq!(cache_ref.retired_pages(), 0);
            assert_eq!(
                snapshot.read_at(0, data.len()).await.unwrap().coalesce(),
                &data[..]
            );
            drop(snapshot);
            assert_eq!(cache_ref.retired_pages(), 3);

            // The pages the next blob caches take the place of the retired ones. Sealing keeps
            // the pages until every clone of the sealed handle is gone.
            let (blob, blob_size) = context.open("test_partition", b"seal").await.unwrap();
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data).await.unwrap();
            let retired = id;
            let id = append.lease.id();
            let (sealed, sync) = append.seal().await.unwrap();
            sync.await.unwrap();
            assert!((0..3).all(|page| cache_ref.is_cached(id, page)));
            assert!((0..3).all(|page| !cache_ref.is_cached(retired, page)));
            let reader = sealed.clone();
            drop(sealed);
            assert!((0..3).all(|page| cache_ref.is_cached(id, page)));
            assert_eq!(cache_ref.retired_pages(), 0);
            drop(reader);
            assert_eq!(cache_ref.retired_pages(), 3);
        });
    }

    #[test]
    fn test_reopened_blob_does_not_reach_retired_pages() {
        // A blob reopened after its last handle dropped leases a new id, so it reads from
        // storage and caches its own pages while the pages cached under the old id await
        // removal.
        deterministic::Runner::default().start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size: u64 = PAGE_SIZE.widen();
            let data: Vec<u8> = (0..page_size * 3).map(|i| (i % 251) as u8).collect();
            let (blob, size) = context.open("test_partition", b"reopen").await.unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();
            let retired = append.cache_id();
            drop(append);
            assert_eq!(cache_ref.retired_pages(), 3);

            let (blob, size) = context.open("test_partition", b"reopen").await.unwrap();
            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_ne!(append.cache_id(), retired);
            assert!((0..3).all(|page| !append.is_cached(page)));
            let read = append.read_at(0, data.len()).await.unwrap().coalesce();
            assert_eq!(read, &data[..]);
            assert!((0..3).all(|page| append.is_cached(page)));
            assert_eq!(cache_ref.retired_pages(), 0);
        });
    }

    #[test]
    fn test_truncated_cached_suffix_retires_with_handle() {
        // Pages cached above a later truncation are still retired with the handle.
        deterministic::Runner::default().start(|context| async move {
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let (blob, size) = context.open("recovery-cache", b"drop").await.unwrap();
            let mut recovery = Recovery::open(blob, size, BUFFER_SIZE, cache.clone())
                .await
                .unwrap();
            let page: usize = PAGE_SIZE.widen();
            let data: Vec<u8> = (0..3 * page).map(|i| (i % 251) as u8).collect();
            (recovery, _) = recovery.append(&data).await.unwrap();
            recovery = recovery.sync().await.unwrap();
            let id = recovery.lease.id();
            let cached = |page_num: u64| cache.is_cached(id, page_num);
            assert!((0..3).all(&cached));

            // Truncating to one page leaves all three pages cached, with pages 1 and 2
            // unreachable, until the handle drops.
            let recovery = recovery.truncate(Widen::widen(page)).await.unwrap();
            assert!((0..3).all(&cached));
            assert_eq!(cache.retired_pages(), 0);
            drop(recovery);
            assert_eq!(cache.retired_pages(), 3);
        });
    }

    #[test_traced("DEBUG")]
    fn test_prune_drops_pages_below_offset() {
        // Pruning drops the cached pages lying entirely below the offset and keeps them out. The
        // bytes stay readable from the blob and the retained partial page.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"evict").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let page_size: u64 = PAGE_SIZE.widen();
            let data: Vec<u8> = (0..page_size * 7 / 2).map(|i| (i % 251) as u8).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();
            assert!((0..3).all(|page| append.is_cached(page)));

            // Pages 0 and 1 end at or below the offset, and page 2 ends beyond it.
            append.prune(2 * page_size);
            assert!(!append.is_cached(0));
            assert!(!append.is_cached(1));
            assert!(append.is_cached(2));
            append.prune(u64::MAX);
            assert!((0..3).all(|page| !append.is_cached(page)));

            // Clearing the cache keeps the pruning bound, so reading the pruned bytes fetches
            // them without caching them again.
            append.lease.cache_ref().clear();
            let read = append.read_at(0, data.len()).await.unwrap().coalesce();
            assert_eq!(read, &data[..]);
            assert!((0..3).all(|page| !append.is_cached(page)));

            // A batched read of the pruned pages fetches them without caching them again.
            let offsets = [0, page_size, 2 * page_size];
            let mut buf = vec![0u8; offsets.len() * 4];
            append
                .read_many_into(&mut buf, &offsets, NZUsize!(4))
                .await
                .unwrap();
            for (item, &offset) in buf.chunks(4).zip(&offsets) {
                let offset = offset as usize;
                assert_eq!(item, &data[offset..offset + 4]);
            }
            assert!((0..3).all(|page| !append.is_cached(page)));
        });
    }

    #[test_traced("DEBUG")]
    fn test_prune_refuses_buffered_pages_at_flush() {
        // Full pages still buffered when the writer is pruned past them stay out of the cache
        // when they flush. The page holding the prune offset is cached once later appends
        // complete and flush it.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"prune-buffered")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size: usize = PAGE_SIZE.widen();
            let mut append = Writer::new(blob, blob_size, 8 * page_size, cache_ref)
                .await
                .unwrap();

            // Three full pages and a partial page, all still buffered.
            let page_size: u64 = PAGE_SIZE.widen();
            let data: Vec<u8> = (0..page_size * 7 / 2).map(|i| (i % 251) as u8).collect();
            (append, _) = append.append(&data).await.unwrap();
            assert!((0..3).all(|page| !append.is_cached(page)));

            // The prune clamps to the buffered size, so the bound covers pages 0 through 2.
            append.prune(u64::MAX);
            append = append.sync().await.unwrap();
            assert!((0..3).all(|page| !append.is_cached(page)));
            let read = append.read_at(0, data.len()).await.unwrap().coalesce();
            assert_eq!(read, &data[..]);

            // Completing page 3 after the prune caches it when it flushes.
            let partial = Widen::widen(data.len()) % page_size;
            let fill = vec![7u8; (page_size - partial) as usize];
            (append, _) = append.append(&fill).await.unwrap();
            append = append.sync().await.unwrap();
            assert!(append.is_cached(3));
            assert!((0..3).all(|page| !append.is_cached(page)));
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_all_from_cache() {
        // Synced bytes remain readable from the retained partial tip.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..20).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();
            assert_eq!(append.size(), 20);

            let offsets = [0u64, 8, 16];
            let mut buf = vec![0u8; 3 * 4];
            append
                .read_many_into(&mut buf, &offsets, NZUsize!(4))
                .await
                .unwrap();

            for (i, &off) in offsets.iter().enumerate() {
                assert_eq!(
                    &buf[i * 4..(i + 1) * 4],
                    &data[off as usize..off as usize + 4],
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_mixed_tip_and_cache() {
        // Synced and unsynced bytes share the same partial tip.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let first: Vec<u8> = (0..16).collect();
            (append, _) = append.append(&first).await.unwrap();
            append = append.sync().await.unwrap();

            let second: Vec<u8> = (16..32).collect();
            (append, _) = append.append(&second).await.unwrap();
            assert_eq!(append.size(), 32);

            // Offsets span both synced and unsynced regions.
            let offsets = [0u64, 4, 16, 24];
            let mut buf = vec![0u8; 4 * 4];
            append
                .read_many_into(&mut buf, &offsets, NZUsize!(4))
                .await
                .unwrap();

            let all: Vec<u8> = (0..32).collect();
            for (i, &off) in offsets.iter().enumerate() {
                assert_eq!(
                    &buf[i * 4..(i + 1) * 4],
                    &all[off as usize..off as usize + 4],
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_out_of_bounds() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            (append, _) = append.append(&[0u8; 8]).await.unwrap();
            assert_eq!(append.size(), 8);

            // Last offset's end (8 + 4 = 12) exceeds size (8).
            let mut buf = vec![0u8; 4];
            let err = append
                .read_many_into(&mut buf, &[8], NZUsize!(4))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::BlobInsufficientLength));
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_single_item() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data = vec![0xAA; 8];
            (append, _) = append.append(&data).await.unwrap();
            assert_eq!(append.size(), 8);

            let mut buf = vec![0u8; 8];
            append
                .read_many_into(&mut buf, &[0], NZUsize!(8))
                .await
                .unwrap();
            assert_eq!(&buf, &data);
        });
    }

    #[test_traced("DEBUG")]
    #[should_panic(expected = "buf must hold one slot per range totaling its length")]
    fn test_read_many_into_rejects_invalid_buffer_len() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..16).collect();
            (append, _) = append.append(&data).await.unwrap();

            let offsets = [0u64, 4];
            let mut buf = vec![0u8; 7];
            let _ = append.read_many_into(&mut buf, &offsets, NZUsize!(4)).await;
        });
    }

    #[test_traced("DEBUG")]
    #[should_panic(expected = "ranges must be sorted and non-overlapping")]
    fn test_read_many_into_rejects_unsorted_offsets() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..16).collect();
            (append, _) = append.append(&data).await.unwrap();

            let mut buf = vec![0u8; 8];
            let _ = append.read_many_into(&mut buf, &[8, 4], NZUsize!(4)).await;
        });
    }

    #[test_traced("DEBUG")]
    #[should_panic(expected = "ranges must be sorted and non-overlapping")]
    fn test_read_many_into_rejects_overlapping_offsets() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..16).collect();
            (append, _) = append.append(&data).await.unwrap();

            let mut buf = vec![0u8; 8];
            let _ = append.read_many_into(&mut buf, &[2, 4], NZUsize!(4)).await;
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_rejects_offset_overflow() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0..16).collect();
            (append, _) = append.append(&data).await.unwrap();

            let mut buf = vec![0u8; 8];
            let err = append
                .read_many_into(&mut buf, &[u64::MAX - 1, 4], NZUsize!(4))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::OffsetOverflow));
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_matches_read_at() {
        // Verify read_many_into returns the same bytes as individual read_at calls.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Write enough data to span multiple pages (PAGE_SIZE=103).
            let data: Vec<u8> = (0u8..=255).cycle().take(300).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            // Add more in tip buffer.
            let more: Vec<u8> = (0u8..50).collect();
            (append, _) = append.append(&more).await.unwrap();
            assert_eq!(append.size(), 350);

            let item_size = 10;
            let offsets: Vec<u64> = (0..35).map(|i| i * item_size as u64).collect();
            let mut batch_buf = vec![0u8; offsets.len() * item_size];
            append
                .read_many_into(&mut batch_buf, &offsets, NZUsize!(item_size))
                .await
                .unwrap();

            // Compare each item against individual read_at.
            for (i, &off) in offsets.iter().enumerate() {
                let single = append.read_at(off, item_size).await.unwrap().coalesce();
                assert_eq!(
                    &batch_buf[i * item_size..(i + 1) * item_size],
                    single.as_ref(),
                    "mismatch at offset {off}",
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_scattered_cache_misses() {
        // Exercises all three source paths in a single read_many_into call:
        // tip buffer, page cache hit, and page cache miss (blob I/O).
        // The tip holds a partial page so one item straddles the tip boundary.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rmany").await.unwrap();

            // Small cache: only 2 pages, so we can force eviction.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Write 3 pages of data and sync to disk.
            let synced: Vec<u8> = (0u8..=255)
                .cycle()
                .take(PAGE_SIZE.get() as usize * 3)
                .collect();
            (append, _) = append.append(&synced).await.unwrap();
            append = append.sync().await.unwrap();

            // Write a partial page that stays in the tip buffer. The item_size
            // is chosen so the last item straddles the synced/tip boundary.
            let item_size = 10;
            let tip_len = PAGE_SIZE.get() as usize / 2;
            let tip: Vec<u8> = (100u8..=255).cycle().take(tip_len).collect();
            (append, _) = append.append(&tip).await.unwrap();

            // Prime pages 0 and 2 into cache, leaving page 1 uncached.
            let _ = append.read_at(0, item_size).await.unwrap();
            let _ = append
                .read_at(PAGE_SIZE.get() as u64 * 2, item_size)
                .await
                .unwrap();

            // Offset that straddles the synced/tip boundary: starts in the last
            // synced page, ends in the tip buffer.
            let straddle_off = synced.len() as u64 - (item_size as u64 / 2);
            let tip_off = synced.len() as u64 + item_size as u64;
            let offsets = [
                0u64,                       // page 0 (cached)
                PAGE_SIZE.get() as u64,     // page 1 (not cached - blob I/O)
                PAGE_SIZE.get() as u64 * 2, // page 2 (cached)
                straddle_off,               // straddles synced/tip boundary
                tip_off,                    // entirely in tip buffer
            ];
            let mut buf = vec![0u8; offsets.len() * item_size];
            append
                .read_many_into(&mut buf, &offsets, NZUsize!(item_size))
                .await
                .unwrap();

            let read: Vec<u8> = synced.iter().chain(tip.iter()).copied().collect();
            for (i, &off) in offsets.iter().enumerate() {
                assert_eq!(
                    &buf[i * item_size..(i + 1) * item_size],
                    &read[off as usize..off as usize + item_size],
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_many_into_straddle_prefix_miss() {
        // A straddling item whose synced prefix page is NOT in the page cache: the
        // suffix is copied from the tip buffer and the prefix is read from the blob
        // without clobbering it, and the item is counted as a blob read.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"rmany_smiss")
                .await
                .unwrap();

            // Single-page cache so residency is deterministic.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Write 3 pages and sync, then a partial page that stays in the tip.
            let synced: Vec<u8> = (0u8..=255)
                .cycle()
                .take(PAGE_SIZE.get() as usize * 3)
                .collect();
            (append, _) = append.append(&synced).await.unwrap();
            append = append.sync().await.unwrap();
            let item_size = 10;
            let tip: Vec<u8> = (100u8..=255)
                .cycle()
                .take(PAGE_SIZE.get() as usize / 2)
                .collect();
            (append, _) = append.append(&tip).await.unwrap();

            // Fault page 0 in, evicting whatever sync left resident, so the straddle
            // prefix page (page 2) is guaranteed not cached.
            let _ = append.read_at(0, item_size).await.unwrap();

            let straddle_off = synced.len() as u64 - (item_size as u64 / 2);
            let tip_off = synced.len() as u64 + item_size as u64;
            let offsets = [straddle_off, tip_off];
            let mut buf = vec![0u8; offsets.len() * item_size];
            let hits = append
                .read_many_into(&mut buf, &offsets, NZUsize!(item_size))
                .await
                .unwrap();

            // The tip-only item is a hit; the straddle item required a blob read.
            assert_eq!(hits, 1);
            let read: Vec<u8> = synced.iter().chain(tip.iter()).copied().collect();
            for (i, &off) in offsets.iter().enumerate() {
                assert_eq!(
                    &buf[i * item_size..(i + 1) * item_size],
                    &read[off as usize..off as usize + item_size],
                );
            }
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_crc_empty() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            // Open a new blob.
            let (blob, blob_size) = context.open("test_partition", b"test_blob").await.unwrap();
            assert_eq!(blob_size, 0);

            // Create a page cache reference.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));

            // Create a Writer.
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Verify initial size is 0.
            assert_eq!(append.size(), 0);

            // Close & re-open.
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context.open("test_partition", b"test_blob").await.unwrap();
            assert_eq!(blob_size, 0); // There was no need to write a crc since there was no data.

            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            assert_eq!(append.size(), 0);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_crc_basic() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            // Open a new blob.
            let (blob, blob_size) = context.open("test_partition", b"test_blob").await.unwrap();
            assert_eq!(blob_size, 0);

            // Create a page cache reference.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));

            // Create a Writer.
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Verify initial size is 0.
            assert_eq!(append.size(), 0);

            // Append some bytes.
            let data = vec![1, 2, 3, 4, 5];
            (append, _) = append.append(&data).await.unwrap();

            // Verify size reflects appended data.
            assert_eq!(append.size(), 5);

            // Append more bytes.
            let more_data = vec![6, 7, 8, 9, 10];
            (append, _) = append.append(&more_data).await.unwrap();

            // Verify size is cumulative.
            assert_eq!(append.size(), 10);

            // Read back the first chunk and verify.
            let read_buf = append.read_at(0, 5).await.unwrap().coalesce();
            assert_eq!(read_buf, &data[..]);

            // Read back the second chunk and verify.
            let read_buf = append.read_at(5, 5).await.unwrap().coalesce();
            assert_eq!(read_buf, &more_data[..]);

            // Read all data at once and verify.
            let read_buf = append.read_at(0, 10).await.unwrap().coalesce();
            assert_eq!(read_buf, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

            // Close and reopen the blob and make sure the data is still there and the trailing
            // checksum is written & stripped as expected.
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context.open("test_partition", b"test_blob").await.unwrap();
            // Physical page = 103 logical + 12 Checksum = 115 bytes (padded partial page)
            assert_eq!(blob_size, 115);
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 10); // CRC should be stripped after verification

            // Append data that spans a page boundary.
            // PAGE_SIZE=103 is the logical page size. We have 10 bytes, so writing
            // 100 more bytes (total 110) will cross the page boundary at byte 103.
            let spanning_data: Vec<u8> = (11..=110).collect();
            (append, _) = append.append(&spanning_data).await.unwrap();
            assert_eq!(append.size(), 110);

            // Read back data that spans the page boundary.
            let read_buf = append.read_at(10, 100).await.unwrap().coalesce();
            assert_eq!(read_buf, &spanning_data[..]);

            // Read all 110 bytes at once.
            let read_buf = append.read_at(0, 110).await.unwrap().coalesce();
            let expected: Vec<u8> = (1..=110).collect();
            assert_eq!(read_buf, &expected[..]);

            // Drop and re-open and make sure bytes are still there.
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context.open("test_partition", b"test_blob").await.unwrap();
            // 2 physical pages: 2 * 115 = 230 bytes
            assert_eq!(blob_size, 230);
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 110);

            // Append data to reach exactly a page boundary.
            // Logical page size is 103. We have 110 bytes, next boundary is 206 (103 * 2).
            // So we need 96 more bytes.
            let boundary_data: Vec<u8> = (111..=206).collect();
            assert_eq!(boundary_data.len(), 96);
            (append, _) = append.append(&boundary_data).await.unwrap();
            assert_eq!(append.size(), 206);

            // Verify we can read it back.
            let read_buf = append.read_at(0, 206).await.unwrap().coalesce();
            let expected: Vec<u8> = (1..=206).collect();
            assert_eq!(read_buf, &expected[..]);

            // Drop and re-open at the page boundary.
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context.open("test_partition", b"test_blob").await.unwrap();
            // Physical size should be exactly 2 pages: 115 * 2 = 230 bytes
            assert_eq!(blob_size, 230);
            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 206);

            // Verify data is still readable after reopen.
            let read_buf = append.read_at(0, 206).await.unwrap().coalesce();
            assert_eq!(read_buf, &expected[..]);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_owned_bypass_from_empty_tip() {
        // A large owned append from an empty, page-aligned tip writes whole pages directly to the
        // blob and leaves the partial-page suffix buffered.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"owned_empty")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // 500 bytes = 4 full pages (412 bytes) + 88-byte remainder.
            let data: Vec<u8> = (0..500).map(|i| (i % 251) as u8).collect();
            let src = IoBuf::from(data.clone());
            let src_start = src.as_ptr() as usize;
            let src_range = src_start..src_start + src.len();
            (append, _) = append.append_owned(src.clone()).await.unwrap();
            assert_eq!(append.size(), 500);

            // The buffered suffix is a copy, not a view that would pin the input allocation.
            let tip_ptr = append.buffer.parts().1.as_ptr() as usize;
            assert!(!src_range.contains(&tip_ptr));

            // The directly written pages populate the page cache, exactly as a buffered flush
            // would.
            let mut probe = vec![0u8; PAGE_SIZE.get() as usize];
            assert_eq!(
                append
                    .lease
                    .read_cached(bytes::buf::UninitSlice::new(&mut probe), 0),
                PAGE_SIZE.get() as usize
            );
            assert_eq!(probe, &data[..PAGE_SIZE.get() as usize]);

            // All bytes are readable before any sync (bulk from the cache, suffix from tip).
            let read_buf = append.read_at(0, 500).await.unwrap().coalesce();
            assert_eq!(read_buf, &data[..]);

            // Everything becomes durable with a single sync.
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context
                .open("test_partition", b"owned_empty")
                .await
                .unwrap();
            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 500);
            let read_buf = append.read_at(0, 500).await.unwrap().coalesce();
            assert_eq!(read_buf, &data[..]);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_owned_bypass_with_synced_partial_page() {
        // A large owned append on top of a synced partial page must rewrite the first page in
        // full (preserving the old CRC slot) before writing the bulk directly. Pin the reopen that
        // discards unsynced writes, so it shows only what was synced.
        let executor =
            deterministic::Runner::new(deterministic::Config::default().with_storage_fault_config(
                deterministic::FaultConfig::default().reopen_flush(probability!(0.0)),
            ));
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"owned_partial")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Durably write a 50-byte partial page.
            let all: Vec<u8> = (0..500).map(|i| (i % 247) as u8).collect();
            (append, _) = append.append(&all[..50]).await.unwrap();
            append = append.sync().await.unwrap();

            // 450 more bytes: 53 fill the first page (rewritten in full), 3 whole pages (309 bytes)
            // bypass the buffer, 88 remain in the tip.
            (append, _) = append
                .append_owned(IoBuf::from(all[50..].to_vec()))
                .await
                .unwrap();
            assert_eq!(append.size(), 500);
            let read_buf = append.read_at(0, 500).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..]);

            // The direct write is not durable until sync: dropping without one preserves only the
            // synced 50-byte prefix.
            drop(append);
            let (blob, blob_size) = context
                .open("test_partition", b"owned_partial")
                .await
                .unwrap();
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 50);
            let read_buf = append.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..50]);

            // Repeating the owned append after recovery and syncing makes everything durable,
            // exercising the full rewrite of the recovered partial page.
            (append, _) = append
                .append_owned(IoBuf::from(all[50..].to_vec()))
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context
                .open("test_partition", b"owned_partial")
                .await
                .unwrap();
            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 500);
            let read_buf = append.read_at(0, 500).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..]);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_owned_bypass_with_buffered_tip() {
        // A large owned append merges with unsynced buffered bytes: the fill completes the
        // current page, the bulk bypasses the buffer, and everything is readable.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"owned_buffered")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            let all: Vec<u8> = (0..430).map(|i| (i % 239) as u8).collect();
            (append, _) = append.append(&all[..30]).await.unwrap();
            (append, _) = append
                .append_owned(IoBuf::from(all[30..].to_vec()))
                .await
                .unwrap();
            assert_eq!(append.size(), 430);
            let read_buf = append.read_at(0, 430).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..]);

            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context
                .open("test_partition", b"owned_buffered")
                .await
                .unwrap();
            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 430);
            let read_buf = append.read_at(0, 430).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..]);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_owned_exact_page_multiple_and_small() {
        // An owned append of an exact page multiple leaves an empty tip that later buffered and
        // small owned appends continue from; small owned appends use the buffered path.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"owned_exact")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Exactly 4 pages: no remainder.
            let bulk: Vec<u8> = (0..412).map(|i| (i % 233) as u8).collect();
            (append, _) = append
                .append_owned(IoBuf::from(bulk.clone()))
                .await
                .unwrap();
            assert_eq!(append.size(), 412);

            // A small owned append takes the buffered path.
            let small: Vec<u8> = (0..10).map(|i| (i % 229) as u8).collect();
            (append, _) = append
                .append_owned(IoBuf::from(small.clone()))
                .await
                .unwrap();
            assert_eq!(append.size(), 422);

            let read_buf = append.read_at(0, 422).await.unwrap().coalesce();
            assert_eq!(&read_buf.as_ref()[..412], &bulk[..]);
            assert_eq!(&read_buf.as_ref()[412..], &small[..]);

            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context
                .open("test_partition", b"owned_exact")
                .await
                .unwrap();
            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 422);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_owned_physical_bytes_match_buffered() {
        // The direct path must produce byte-identical physical output (page layout, CRC slot
        // placement, zero padding) to the buffered path for the same logical content.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let data: Vec<u8> = (0..500).map(|i| (i % 251) as u8).collect();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));

            let (blob, size) = context
                .open("test_partition", b"phys_direct")
                .await
                .unwrap();
            let mut direct = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (direct, _) = direct
                .append_owned(IoBuf::from(data.clone()))
                .await
                .unwrap();
            direct = direct.sync().await.unwrap();
            drop(direct);

            // Small appends always stay on the buffered path and force intermediate flushes.
            let (blob, size) = context
                .open("test_partition", b"phys_buffered")
                .await
                .unwrap();
            let mut buffered = Writer::new(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            for chunk in data.chunks(10) {
                (buffered, _) = buffered.append(chunk).await.unwrap();
            }
            buffered = buffered.sync().await.unwrap();
            drop(buffered);

            let (blob_a, size_a) = context
                .open("test_partition", b"phys_direct")
                .await
                .unwrap();
            let (blob_b, size_b) = context
                .open("test_partition", b"phys_buffered")
                .await
                .unwrap();
            assert_eq!(size_a, size_b);
            let bytes_a = blob_a
                .read_at(0, size_a as usize, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let bytes_b = blob_b
                .read_at(0, size_b as usize, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(bytes_a.as_ref(), bytes_b.as_ref());
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_borrowed_large_takes_direct_path() {
        // A plain `append` larger than the write buffer is routed through the direct path, so the
        // write buffer holds only the partial-page suffix afterwards instead of the whole input.
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"borrowed_large")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Start misaligned with a small buffered prefix.
            let all: Vec<u8> = (0..530).map(|i| (i % 241) as u8).collect();
            (append, _) = append.append(&all[..30]).await.unwrap();

            // 500 more bytes exceed the 206-byte write buffer and take the direct path.
            (append, _) = append.append(&all[30..]).await.unwrap();
            assert_eq!(append.size(), 530);

            // Only the partial-page suffix remains buffered (530 = 5 full pages + 15 bytes).
            assert_eq!(append.buffer.len(), 15);

            let read_buf = append.read_at(0, 530).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..]);

            append = append.sync().await.unwrap();
            drop(append);

            let (blob, blob_size) = context
                .open("test_partition", b"borrowed_large")
                .await
                .unwrap();
            let append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 530);
            let read_buf = append.read_at(0, 530).await.unwrap().coalesce();
            assert_eq!(read_buf, &all[..]);
        });
    }

    #[test]
    fn test_sync_preserves_partial_tip_allocation() {
        const PAGE_SIZE: NonZeroU16 = NZU16!(4096);
        const BUFFER_SIZE: usize = 8192;
        deterministic::Runner::default().start(|context| async move {
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(1));
            let (blob, size) = context
                .open("test_partition", b"partial_seal")
                .await
                .unwrap();
            let mut writer = Writer::new(blob, size, BUFFER_SIZE, cache).await.unwrap();
            (writer, _) = writer.append(&[7; 16]).await.unwrap();
            let ptr = writer.buffer.parts().1.as_ptr();

            // Active partial-page syncs preserve the reusable write allocation.
            writer = writer.sync().await.unwrap();
            assert_eq!(writer.buffer.parts().1.as_ptr(), ptr);
            (writer, _) = writer.append(&[7; 16]).await.unwrap();
            assert_eq!(writer.buffer.parts().1.as_ptr(), ptr);

            let (sealed, sync) = writer.seal().await.unwrap();
            assert_eq!(
                sealed.read_at(0, 32).await.unwrap().coalesce().as_ref(),
                &[7; 32]
            );
            sync.await.unwrap();
        });
    }

    #[test]
    fn test_recovery_sync_preserves_truncate_and_append() {
        deterministic::Runner::default().start(|context| async move {
            let page_size = NZU16!(64);
            let cache = CacheRef::new(page_size, NZUsize!(4));
            let (blob, size) = context
                .open("test_partition", b"compact_recovery")
                .await
                .unwrap();
            let mut recovery = Recovery::open(blob, size, 256, cache.clone())
                .await
                .unwrap();
            let mut expected: Vec<u8> = (0..129).collect();
            (recovery, _) = recovery.append(&expected).await.unwrap();
            recovery = recovery.sync().await.unwrap();
            assert_eq!(recovery.buffer.len(), 1);
            assert_eq!(recovery.buffer.capacity, 256);

            // The earlier partial page is larger than the compacted tail.
            recovery = recovery.truncate(95).await.unwrap();
            expected.truncate(95);
            let suffix = [7; 80];
            (recovery, _) = recovery.append(&suffix).await.unwrap();
            expected.extend_from_slice(&suffix);
            recovery = recovery.sync().await.unwrap();
            assert_eq!(recovery.buffer.capacity, 256);
            drop(recovery);

            let (blob, size) = context
                .open("test_partition", b"compact_recovery")
                .await
                .unwrap();
            let writer = Writer::new(blob, size, 256, cache).await.unwrap();
            assert_eq!(writer.size(), expected.len() as u64);
            assert_eq!(
                writer
                    .read_at(0, expected.len())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                expected
            );
        });
    }

    #[test_traced("DEBUG")]
    fn test_sync_uses_range_sync_for_single_flush() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // A newly wrapped blob preserves one full barrier before range sync is used.
            append = append.sync().await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);

            // A single buffered write with no remaining dirty state can be made durable directly.
            let data = b"hello world";
            (append, _) = append.append(data).await.unwrap();
            append = append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);

            // With no new writes and no pending full-sync barrier, sync has no work left.
            append.sync().await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Writer::new(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let read = reopened.read_at(0, data.len()).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), data);
        });
    }

    /// Observing a completed started sync lets the next write use range sync.
    #[test_traced("DEBUG")]
    fn test_start_sync_persists_and_marks_clean() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Complete the fresh writer's full sync with no buffered bytes to write.
            let (mut writer, handle) = writer.start_sync().await.unwrap();
            handle.await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);

            // The next mutation observes the completed sync and can sync just its new range.
            let data = b"hello world";
            (writer, _) = writer.append(data).await.unwrap();
            writer = writer.sync().await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);

            // Nothing left to sync, so start_sync does nothing.
            let (_, handle) = writer.start_sync().await.unwrap();
            handle.await.unwrap();
            let (_, _, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);

            // Durable and readable after reopening.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Writer::new(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let read = reopened.read_at(0, data.len()).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), data);
        });
    }

    /// A failed flush inside `start_sync` returns an error.
    #[test_traced("DEBUG")]
    fn test_start_sync_flush_failure_returns_err() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let faults = WriteFaults::default();
            let context = WriteFaultContext {
                inner: context,
                faults: faults.clone(),
            };
            let (blob, size) = context
                .open("test_partition", b"start_sync_flush_failure")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Make a partial page durable, then extend it so the next flush rewrites the page.
            (writer, _) = writer.append(&[1u8; 24]).await.unwrap();
            writer = writer.sync().await.unwrap();
            (writer, _) = writer.append(&[2u8; 8]).await.unwrap();

            // The rewrite inside start_sync fails.
            faults.arm();
            assert!(writer.start_sync().await.is_err());
        });
    }

    /// `needs_sync` reports whether `sync` has work: buffered pages, unsynced mutations, or a
    /// started sync that the writer has not observed.
    #[test_traced("DEBUG")]
    fn test_needs_sync_tracks_sync_work() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, size) = context.open("test_partition", b"needs_sync").await.unwrap();
            let (blob, pending) = DelayedSyncBlob::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // A fresh writer starts dirty. Its tail page must be durable before appends, but
            // earlier full pages may still hold unsynced writes, so the first sync is a full-blob
            // barrier.
            assert!(writer.needs_sync());
            let mut writer = writer.sync().await.unwrap();
            assert!(!writer.needs_sync());

            // A buffered partial page is flush work even though the blob is clean.
            (writer, _) = writer.append(&[1u8; 20]).await.unwrap();
            assert!(writer.needs_sync());
            writer = writer.sync().await.unwrap();
            assert!(!writer.needs_sync());

            // A started sync needs observation while it is in flight and after it completes.
            (writer, _) = writer.append(&[2u8; 4]).await.unwrap();
            let (writer, handle) = writer.start_sync().await.unwrap();
            assert!(writer.needs_sync());
            next_pending_sync(&pending).release.send(Ok(())).unwrap();
            handle.await.unwrap();
            assert!(writer.needs_sync());
            let mut writer = writer.wait_for_sync().await.unwrap();
            assert!(!writer.needs_sync());

            // A failed started sync keeps the writer in need of a sync. The handle reports the
            // failure, and so does the next sync.
            (writer, _) = writer.append(&[3u8; 8]).await.unwrap();
            let (writer, handle) = writer.start_sync().await.unwrap();
            next_pending_sync(&pending)
                .release
                .send(Err(Error::Closed))
                .unwrap();
            assert!(handle.await.is_err());
            assert!(writer.needs_sync());
            assert!(writer.sync().await.is_err());
        });
    }

    /// Verifies sync waits for a pending start_sync with no new writes.
    #[test_traced("DEBUG")]
    fn test_sync_waits_for_outstanding_start_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            let (writer, handle) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);

            // Try to sync while the started sync is still blocked.
            let mut sync = Box::pin(writer.sync());
            assert!(
                sync.as_mut().now_or_never().is_none(),
                "sync must wait for the outstanding start_sync handle"
            );
            let (_, _, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Release the started sync and finish the same sync.
            deferred.release.send(Ok(())).unwrap();
            sync.await.unwrap();
            handle.await.unwrap();
            let (_, _, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);
        });
    }

    /// Verifies a small buffered write cannot range-sync before pending start_sync finishes.
    #[test_traced("DEBUG")]
    fn test_sync_after_start_sync_and_small_write_waits_before_range_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            let (writer, handle) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);
            let (writer, _) = writer.append(b"hello world").await.unwrap();

            // Sync must wait before flushing the buffered write.
            let mut sync = Box::pin(writer.sync());
            assert!(
                sync.as_mut().now_or_never().is_none(),
                "sync must join the outstanding barrier before flushing the small write"
            );
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Release the started sync, then let the same sync flush the buffered write.
            deferred.release.send(Ok(())).unwrap();
            sync.await.unwrap();
            handle.await.unwrap();
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);
        });
    }

    /// Verifies a large append cannot flush before pending start_sync finishes.
    #[test_traced("DEBUG")]
    fn test_write_flush_waits_for_outstanding_start_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            let (mut writer, handle) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);

            let data = vec![7; BUFFER_SIZE + PAGE_SIZE.get() as usize];
            let append = context.child("append").spawn(move |_| async move {
                (writer, _) = writer.append(&data).await.unwrap();
                writer
            });

            // The append has reached the pending sync wait.
            deferred
                .blocked
                .await
                .expect("append never waited on start_sync");
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Release the started sync so the append can flush.
            deferred.release.send(Ok(())).unwrap();
            let writer = append.await.unwrap();
            handle.await.unwrap();
            writer.sync().await.unwrap();
            let (_, writes, full_syncs, _) = inner.snapshot();
            assert!(writes > 0);
            assert!(full_syncs > 0);
        });
    }

    /// Verifies seal cannot flush buffered bytes before pending start_sync finishes.
    #[test_traced("DEBUG")]
    fn test_seal_waits_for_outstanding_start_sync_before_flushing() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            let (mut writer, prior) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);
            (writer, _) = writer.append(b"hello world").await.unwrap();

            let seal = context
                .child("seal")
                .spawn(move |_| async move { writer.seal().await });

            // The seal has reached the pending sync wait.
            deferred
                .blocked
                .await
                .expect("seal never waited on start_sync");
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Release the started sync so seal can flush.
            deferred.release.send(Ok(())).unwrap();
            let (sealed, sync) = seal.await.unwrap().unwrap();
            prior.await.unwrap();

            // Release the sync started by seal itself.
            let deferred = next_pending_sync(&pending);
            deferred.release.send(Ok(())).unwrap();
            sync.await.unwrap();
            let read = sealed
                .read_at(0, b"hello world".len())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), b"hello world");
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 0);
        });
    }

    /// Verifies snapshot cannot flush buffered bytes before pending start_sync finishes.
    #[test_traced("DEBUG")]
    fn test_snapshot_waits_for_outstanding_start_sync_before_flushing() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            // Start a sync, then buffer a full page and a partial page not covered by it.
            let data = [7u8; PAGE_SIZE.get() as usize + 47];
            let (mut writer, prior) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);
            (writer, _) = writer.append(&data).await.unwrap();

            let snapshot = context.child("snapshot").spawn(move |_| async move {
                let (writer, snapshot) = writer.snapshot().await.unwrap();
                let read = snapshot.read_at(0, data.len()).await.unwrap().coalesce();
                assert_eq!(read.as_ref(), data.as_slice());
                writer
            });

            // Snapshot must wait before flushing the full page.
            deferred
                .blocked
                .await
                .expect("snapshot never waited on start_sync");
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Releasing the sync lets snapshot flush the full page and read the buffered bytes.
            deferred.release.send(Ok(())).unwrap();
            let _writer = snapshot.await.unwrap();
            prior.await.unwrap();
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);
        });
    }

    /// The written view covers only bytes written to the blob, and later appends and syncs
    /// leave it unchanged.
    #[test_traced("DEBUG")]
    fn test_written_excludes_buffer() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = Arc::new(SyncTrackingBlob::new());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Nothing is written while bytes fit in the buffer.
            let page = PAGE_SIZE.get() as usize;
            let data: Vec<u8> = (0..page * 5 / 2).map(|i| i as u8).collect();
            let (writer, _) = writer.append(&data[..page / 2]).await.unwrap();
            assert_eq!(writer.written().size(), 0);
            let (writer, _) = writer.append(&data[page / 2..]).await.unwrap();

            // A sync writes the full pages and keeps the partial page buffered.
            let writer = writer.sync().await.unwrap();
            let written = writer.written();
            assert_eq!(written.size(), 2 * page as u64);
            let read = written.read_at(0, 2 * page).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..2 * page]);

            // Later appends and syncs leave the view unchanged.
            let (writer, _) = writer.append(&data).await.unwrap();
            let _writer = writer.sync().await.unwrap();
            assert_eq!(written.size(), 2 * page as u64);
            let read = written.read_at(page as u64, page).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[page..2 * page]);
        });
    }

    /// A snapshot copies the partial page instead of writing it, and later appends and syncs
    /// leave its view unchanged.
    #[test_traced("DEBUG")]
    fn test_snapshot_copies_partial_page_without_writing() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = Arc::new(SyncTrackingBlob::new());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Snapshot a partial page without writing it.
            let (writer, _) = writer.append(b"hello").await.unwrap();
            let (writer, snapshot) = writer.snapshot().await.unwrap();
            let (_, writes, _, _) = blob.snapshot();
            assert_eq!(writes, 0);

            // Appending and syncing later bytes writes the page without changing the view.
            let (writer, _) = writer.append(b" world").await.unwrap();
            let _writer = writer.sync().await.unwrap();
            let (_, writes, _, _) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(snapshot.size(), 5);
            let read = snapshot.read_at(0, 5).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), b"hello");
        });
    }

    /// A view without I/O is available only while every full page is already written.
    #[test_traced]
    fn test_try_snapshot_requires_written_full_pages() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = Arc::new(SyncTrackingBlob::new());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // A partial page alone is copied into the view without a write.
            let (writer, _) = writer.append(b"hello").await.unwrap();
            let view = writer.try_snapshot().expect("partial page needs no write");
            assert_eq!(view.size(), 5);
            let read = view.read_at(0, 5).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), b"hello");
            let (_, writes, _, _) = blob.snapshot();
            assert_eq!(writes, 0);

            // A buffered full page must be written before a view can be taken.
            let page = vec![b'x'; PAGE_SIZE.get() as usize];
            let (writer, _) = writer.append(&page).await.unwrap();
            assert!(writer.try_snapshot().is_none());

            // Once written, the view covers every byte and replays the full page from the blob.
            let (writer, snapshot) = writer.snapshot().await.unwrap();
            let (_, writes, _, _) = blob.snapshot();
            assert_eq!(writes, 1);
            let view = writer.try_snapshot().expect("full pages are written");
            assert_eq!(view.size(), snapshot.size());
            let mut replay = view
                .replay(NZUsize!(BUFFER_SIZE), ReadOptions::default())
                .unwrap();
            let total = 5 + page.len();
            assert!(replay.ensure(total).await.unwrap());
            let bytes = replay.copy_to_bytes(total);
            assert_eq!(&bytes[..5], b"hello");
            assert!(bytes[5..].iter().all(|byte| *byte == b'x'));
            assert!(!replay.ensure(1).await.unwrap());
        });
    }

    /// Verifies replay cannot flush buffered bytes before pending start_sync finishes.
    #[test_traced("DEBUG")]
    fn test_replay_waits_for_outstanding_start_sync_before_flushing() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            // Start a sync, then buffer newer bytes not covered by it.
            let (mut writer, prior) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);
            (writer, _) = writer.append(b"hello world").await.unwrap();

            let replay = context.child("replay").spawn(move |_| async move {
                let (writer, mut replay) = writer
                    .replay(NZUsize!(BUFFER_SIZE), ReadOptions::default())
                    .await
                    .unwrap();
                assert!(replay.ensure(1).await.unwrap());
                assert_eq!(replay.chunk()[0], b'h');
                writer
            });

            // Replay must wait before flushing buffered bytes.
            deferred
                .blocked
                .await
                .expect("replay never waited on start_sync");
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Releasing the sync lets replay flush and read the buffered bytes.
            deferred.release.send(Ok(())).unwrap();
            let _writer = replay.await.unwrap();
            prior.await.unwrap();
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);
        });
    }

    #[test_traced("DEBUG")]
    fn test_append_waits_for_outstanding_start_sync_before_writing() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let writer = Writer::new(blob, 0, BUFFER_SIZE, cache_ref).await.unwrap();

            // Start a sync before growing into the direct-write path.
            let (mut writer, prior) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);

            let target_size = (BUFFER_SIZE + PAGE_SIZE.get() as usize) as u64;
            let append = context.child("append").spawn(move |_| async move {
                (writer, _) = writer.append(&vec![0; target_size as usize]).await.unwrap();
                writer
            });

            // Growth must wait before writing zero-filled pages.
            deferred
                .blocked
                .await
                .expect("append never waited on start_sync");
            let (_, writes, full_syncs, range_syncs) = inner.snapshot();
            assert_eq!(writes, 0);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // Releasing the sync lets the append complete.
            deferred.release.send(Ok(())).unwrap();
            let writer = append.await.unwrap();
            prior.await.unwrap();
            assert_eq!(writer.size(), target_size);
            writer.sync().await.unwrap();
            let (_, writes, full_syncs, _) = inner.snapshot();
            assert!(writes > 0);
            assert!(full_syncs > 0);
        });
    }

    // Recovery cannot resize the blob before a pending start_sync finishes.
    #[test_traced("DEBUG")]
    fn test_recovery_truncate_shrink_waits_for_outstanding_start_sync_before_resizing() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let inner = SyncTrackingBlob::new();
            let inner = Arc::new(inner);
            let (blob, pending) = DelayedSyncBlob::new(inner.clone());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Recovery::open(blob, 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Build durable pages, then start a sync for a newer partial page.
            let data = vec![3; PAGE_SIZE.get() as usize * 2];
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();
            (writer, _) = writer.append(b"x").await.unwrap();
            let (mut writer, prior) = writer.start_sync().await.unwrap();
            let deferred = next_pending_sync(&pending);
            let physical_size = inner.size();

            let resize = context.child("resize_shrink").spawn(move |_| async move {
                writer = writer.truncate(PAGE_SIZE.get() as u64).await.unwrap();
                writer
            });

            // Shrink must wait before truncating the physical blob.
            deferred
                .blocked
                .await
                .expect("resize shrink never waited on start_sync");
            assert_eq!(
                inner.size(),
                physical_size,
                "resize must not shrink the blob before the pending sync finishes"
            );

            // Releasing the sync lets the shrink truncate the blob.
            deferred.release.send(Ok(())).unwrap();
            let writer = resize.await.unwrap();
            prior.await.unwrap();
            assert_eq!(writer.size(), PAGE_SIZE.get() as u64);
            assert!(inner.size() < physical_size);
        });
    }

    #[test_traced("DEBUG")]
    fn test_sync_uses_full_sync_after_prior_plain_flush() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // This append overflows the buffer, so a plain flush happens before sync writes the
            // remaining tip.
            let data = vec![7u8; BUFFER_SIZE + 1];
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 2);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);

            // With no new work, sync should not issue another durability operation.
            append = append.sync().await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 2);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);

            // With the earlier flush already durable, extending the partial page is one
            // full-page rewrite fused with a range sync.
            (append, _) = append.append(b"tip").await.unwrap();
            append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 3);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Writer::new(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let mut expected = data;
            expected.extend_from_slice(b"tip");
            let read = reopened
                .read_at(0, expected.len())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), expected.as_slice());
        });
    }

    #[test_traced("DEBUG")]
    fn test_sync_uses_full_sync_after_replay_plain_flush() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Keep data buffered so replay has to flush it without syncing.
            (append, _) = append.append(b"replayed").await.unwrap();

            // Replay flushes buffered data for reading, but does not make that write durable.
            let (append, mut replay) = append
                .replay(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();
            assert!(replay.ensure(b"replayed".len()).await.unwrap());
            assert_eq!(replay.remaining(), b"replayed".len());
            assert_eq!(replay.chunk(), b"replayed");

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            // A later sync must use a full barrier for the plain replay flush.
            append.sync().await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);
        });
    }

    #[test_traced("DEBUG")]
    fn test_replay_uses_read_options_for_refills_and_seek() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, size) = context
                .open("test_partition", b"replay_read_options")
                .await
                .unwrap();
            let blob = PartialWriteBlob::new(blob, usize::MAX, 0);
            let read_options = blob.read_options();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let page_size = PAGE_SIZE.get() as usize;
            let data = vec![3; page_size * 2];
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();
            read_options.lock().clear();

            let physical_page_size = page_size + CHECKSUM_SIZE as usize;
            let (_, mut replay) = writer
                .replay(NZUsize!(physical_page_size), ReadOptions::DONT_CACHE)
                .await
                .unwrap();

            // The first fill reads page 0 and starts page 1 in flight, both with the replay's
            // read options, so crossing the page boundary needs no further read.
            assert!(replay.ensure(1).await.unwrap());
            replay.advance(page_size);
            assert!(replay.ensure(1).await.unwrap());
            assert_eq!(*read_options.lock(), vec![ReadOptions::DONT_CACHE; 2]);

            // Seeking discards the buffered pages and reads both again with the same options.
            replay.seek_to(0).unwrap();
            assert!(replay.ensure(1).await.unwrap());
            assert_eq!(*read_options.lock(), vec![ReadOptions::DONT_CACHE; 4]);
        });
    }

    #[test_traced("DEBUG")]
    fn test_recreated_sync_preserves_replay_plain_flush_barrier() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            (append, _) = append.append(b"replayed").await.unwrap();
            let (append, mut replay) = append
                .replay(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();
            assert!(replay.ensure(b"replayed".len()).await.unwrap());
            assert_eq!(replay.remaining(), b"replayed".len());
            assert_eq!(replay.chunk(), b"replayed");
            drop(replay);
            drop(append);

            let (durable, writes, full_syncs, range_syncs) = blob.snapshot();
            assert!(durable.is_empty());
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 0);
            assert_eq!(range_syncs, 0);

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Recovery::open(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(reopened.size(), b"replayed".len() as u64);
            reopened.sync().await.unwrap();

            let (durable, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(durable.len(), blob.size() as usize);
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 0);
        });
    }

    #[test_traced("DEBUG")]
    fn test_recreated_sync_skips_barrier_after_invalid_truncation() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            (append, _) = append.append(b"valid").await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            blob.write_at(blob.size(), b"junk", WriteOptions::default())
                .await
                .unwrap();

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Writer::new(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(reopened.size(), b"valid".len() as u64);

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 2);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 1);

            reopened.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 2);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 1);
        });
    }

    #[test_traced("DEBUG")]
    fn test_sync_fuses_partial_page_rewrite() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Writer::new(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            append = append.sync().await.unwrap();

            // Establish a persisted partial page with the authoritative CRC in slot 0.
            (append, _) = append.append(b"abc").await.unwrap();
            append = append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 1);

            let slot0_offset = PAGE_SIZE.get() as u64;
            let slot1_offset = slot0_offset + CHECKSUM_SLOT_SIZE as u64;
            let slot0_before: Vec<u8> = blob
                .read_at(slot0_offset, CHECKSUM_SLOT_SIZE, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();

            // Extending that partial page rewrites the whole physical page in one write fused
            // with a range sync, resubmitting the protected slot 0 byte-identically and placing
            // the new CRC in slot 1.
            (append, _) = append.append(b"de").await.unwrap();
            append = append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 2);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 2);

            let slot0_after: Vec<u8> = blob
                .read_at(slot0_offset, CHECKSUM_SLOT_SIZE, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(
                slot0_before, slot0_after,
                "protected slot must be resubmitted byte-identically"
            );
            let slot1_between: Vec<u8> = blob
                .read_at(slot1_offset, CHECKSUM_SLOT_SIZE, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();

            // The next extension protects slot 1 and rewrites slot 0, again as one fused write.
            (append, _) = append.append(b"fg").await.unwrap();
            append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 3);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 3);

            let slot1_after: Vec<u8> = blob
                .read_at(slot1_offset, CHECKSUM_SLOT_SIZE, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(
                slot1_between, slot1_after,
                "protected slot must be resubmitted byte-identically"
            );

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Writer::new(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            let read = reopened.read_at(0, 7).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), b"abcdefg");
        });
    }

    #[test_traced("DEBUG")]
    fn test_read_up_to_zero_len_truncates_buffer() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            // Open a new blob.
            let (blob, blob_size) = context
                .open("test_partition", b"read_up_to_zero_len")
                .await
                .unwrap();
            assert_eq!(blob_size, 0);

            // Create a page cache reference.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));

            // Create a Writer and write some data.
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            (append, _) = append.append(&[1, 2, 3, 4]).await.unwrap();

            // Request a zero-length read with a reused, non-empty buffer.
            let stale = vec![9u8, 8, 7, 6];
            let (buf, read) = append.read_up_to(0, 0, stale).await.unwrap();

            assert_eq!(read, 0);
            assert_eq!(buf.len(), 0, "read_up_to must truncate returned buffer");
            assert_eq!(buf.freeze().as_ref(), b"");
        });
    }

    /// `read_up_to` and `read_at` return only written bytes, from pages read back from the blob
    /// and from a tail buffered in several chunks.
    #[test_traced]
    fn test_reads_write_every_returned_byte() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
            let (blob, size) = context.open("filled", b"writer").await.unwrap();
            let page = PAGE_SIZE.get() as usize;
            let mut writer = Writer::new(blob, size, page * 8, cache_ref.clone())
                .await
                .unwrap();

            // Persist three pages and part of a fourth, then buffer the rest in small chunks.
            let data: Vec<u8> = (0..page * 5 + 13).map(|i| (i % 199) as u8).collect();
            let persisted = page * 3 + 17;
            (writer, _) = writer.append(&data[..persisted]).await.unwrap();
            writer = writer.sync().await.unwrap();
            for chunk in data[persisted..].chunks(97) {
                (writer, _) = writer.append(chunk).await.unwrap();
            }

            // Read each range with a cold cache, into a buffer whose stale bytes would show
            // through anything the read skipped.
            let ranges = [
                (0, data.len()),
                (persisted - 5, 300),
                (page * 4, page),
                (data.len() - 13, 64),
            ];
            for (offset, len) in ranges {
                let expected = &data[offset..data.len().min(offset + len)];
                let mut stale = IoBufMut::from(vec![0xEE; len]);
                stale.clear();
                cache_ref.clear();
                let (buf, read) = writer.read_up_to(offset as u64, len, stale).await.unwrap();
                assert_eq!(read, expected.len());
                assert_eq!(buf.as_ref(), expected);
                cache_ref.clear();
                let got = writer.read_at(offset as u64, expected.len()).await.unwrap();
                assert_eq!(got.coalesce().as_ref(), expected);
            }
        });
    }

    /// Helper to read the CRC record from raw blob bytes at the end of a physical page.
    fn read_crc_record_from_page(page_bytes: &[u8]) -> Checksum {
        let crc_start = page_bytes.len() - CHECKSUM_SIZE as usize;
        Checksum::read(&mut Copying(&page_bytes[crc_start..])).unwrap()
    }

    /// Blob wrapper that makes only some bytes of one write durable and then fails that write.
    struct PartialWriteBlob<B: Blob> {
        inner: B,
        writes: Arc<AtomicUsize>,
        read_options: Arc<Mutex<Vec<ReadOptions>>>,
        failed_write_len: Arc<AtomicUsize>,
        fail_on: usize,
        kept: [Range<usize>; 2],
    }

    impl<B: Blob> PartialWriteBlob<B> {
        /// Wraps `inner` to fail write `fail_on` after its first `partial_len` bytes are durable.
        fn new(inner: B, fail_on: usize, partial_len: usize) -> Self {
            Self::keeping(inner, fail_on, 0..partial_len)
        }

        /// Wraps `inner` to fail write `fail_on` after only its `kept` bytes are durable.
        fn keeping(inner: B, fail_on: usize, kept: Range<usize>) -> Self {
            Self::torn(inner, fail_on, [kept, 0..0])
        }

        /// Wraps `inner` to fail write `fail_on` after its `kept` byte ranges are durable.
        fn torn(inner: B, fail_on: usize, kept: [Range<usize>; 2]) -> Self {
            Self {
                inner,
                writes: Arc::new(AtomicUsize::new(0)),
                read_options: Arc::new(Mutex::new(Vec::new())),
                failed_write_len: Arc::new(AtomicUsize::new(0)),
                fail_on,
                kept,
            }
        }

        fn failed_write_len(&self) -> Arc<AtomicUsize> {
            self.failed_write_len.clone()
        }

        fn write_count(&self) -> Arc<AtomicUsize> {
            self.writes.clone()
        }

        fn read_options(&self) -> Arc<Mutex<Vec<ReadOptions>>> {
            self.read_options.clone()
        }
    }

    impl<B: Blob> crate::Blob for PartialWriteBlob<B> {
        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.read_options.lock().push(options);
            self.inner.read_at(offset, len, options).await
        }

        async fn read_at_buf(
            &self,
            offset: u64,
            len: usize,
            bufs: impl Into<IoBufsMut> + Send,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.read_options.lock().push(options);
            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn write_at(
            &self,
            offset: u64,
            bufs: impl Into<IoBufs> + Send,
            options: WriteOptions,
        ) -> Result<(), Error> {
            let bufs = bufs.into();
            let write = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            if write == self.fail_on {
                let bytes = bufs.coalesce();
                self.failed_write_len.store(bytes.len(), Ordering::SeqCst);

                // Only the kept ranges reach the blob, clamped to this write, and they are durable
                // before the write fails.
                for kept in &self.kept {
                    let kept = kept.start.min(bytes.len())..kept.end.min(bytes.len());
                    if kept.is_empty() {
                        continue;
                    }
                    self.inner
                        .write_at(
                            offset + Widen::<u64>::widen(kept.start),
                            bytes.slice(kept),
                            options,
                        )
                        .await?;
                }
                if !options.contains(WriteOptions::SYNC) {
                    self.inner.sync().await?;
                }
                return Err(Error::Io(
                    std::io::Error::other("injected partial write").into(),
                ));
            }

            self.inner.write_at(offset, bufs, options).await
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await
        }

        async fn sync(&self) -> Result<(), Error> {
            self.inner.sync().await
        }

        async fn start_sync(&self) -> Handle<()> {
            self.inner.start_sync().await
        }
    }

    /// Blob wrapper that durably writes a torn extension and its complete incoming footer.
    struct TornExtensionBlob<B: Blob> {
        inner: B,
        writes: Arc<AtomicUsize>,
        fail_on: usize,
        durable_payload_len: usize,
    }

    impl<B: Blob> crate::Blob for TornExtensionBlob<B> {
        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.inner.read_at(offset, len, options).await
        }

        async fn read_at_buf(
            &self,
            offset: u64,
            len: usize,
            bufs: impl Into<IoBufsMut> + Send,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn write_at(
            &self,
            offset: u64,
            bufs: impl Into<IoBufs> + Send,
            options: WriteOptions,
        ) -> Result<(), Error> {
            let write = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            if write != self.fail_on {
                return self.inner.write_at(offset, bufs, options).await;
            }

            let bytes = bufs.into().coalesce();
            let footer_start = bytes
                .len()
                .checked_sub(CHECKSUM_SIZE as usize)
                .expect("physical page must contain a checksum footer");
            assert!(self.durable_payload_len <= footer_start);
            let footer_offset = offset
                .checked_add(footer_start as u64)
                .ok_or(Error::OffsetOverflow)?;
            let write_options = options.without(WriteOptions::SYNC);

            self.inner
                .write_at(
                    offset,
                    bytes.slice(..self.durable_payload_len),
                    write_options,
                )
                .await?;
            self.inner
                .write_at(footer_offset, bytes.slice(footer_start..), write_options)
                .await?;
            self.inner.sync().await?;

            Err(Error::Io(
                std::io::Error::other("injected torn extension").into(),
            ))
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await
        }

        async fn sync(&self) -> Result<(), Error> {
            self.inner.sync().await
        }

        async fn start_sync(&self) -> Handle<()> {
            self.inner.start_sync().await
        }
    }

    #[test_traced("DEBUG")]
    fn test_torn_extension_with_new_footer_recovers_previous_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"torn_extension_footer")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let write_count = Arc::new(AtomicUsize::new(0));
            let faulty_blob = TornExtensionBlob {
                inner: blob.clone(),
                writes: write_count.clone(),
                fail_on: 2,
                durable_payload_len: 4,
            };
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(faulty_blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            (writer, _) = writer.append(b"abc").await.unwrap();
            writer = writer.sync().await.unwrap();
            assert_eq!(write_count.load(Ordering::SeqCst), 1);

            (writer, _) = writer.append(b"def").await.unwrap();
            assert!(writer.sync().await.is_err(), "extension write should fail");
            assert_eq!(write_count.load(Ordering::SeqCst), 2);

            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(&page.as_ref()[..6], b"abcd\0\0");
            let checksum = read_crc_record_from_page(page.as_ref());
            assert_eq!(checksum.len1, 3);
            assert_eq!(checksum.len2, 6);

            drop(blob);
            let (blob, blob_size) = context
                .open("test_partition", b"torn_extension_footer")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let recovered = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(recovered.size(), 3);

            // The protected slot proves exactly the previously committed boundary: the torn
            // extension cannot make any later byte part of the recoverable prefix.
            assert_eq!(
                recovered
                    .recoverable_prefix_len(0, NZUsize!(BUFFER_SIZE), ReadOptions::default())
                    .await
                    .unwrap(),
                3
            );
            let data = recovered.read_at(0, 3).await.unwrap().coalesce();
            assert_eq!(data.as_ref(), b"abc");
        });
    }

    /// Blob wrapper that delays one selected read after capturing its current bytes.
    struct DelayedReadBlob<B: Blob> {
        inner: B,
        offset: u64,
        len: usize,
        reads: AtomicUsize,
        started: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<Option<oneshot::Receiver<()>>>,
    }

    impl<B: Blob> DelayedReadBlob<B> {
        const fn new(
            inner: B,
            offset: u64,
            len: usize,
            started: oneshot::Sender<()>,
            release: oneshot::Receiver<()>,
        ) -> Self {
            Self {
                inner,
                offset,
                len,
                reads: AtomicUsize::new(0),
                started: Mutex::new(Some(started)),
                release: Mutex::new(Some(release)),
            }
        }
    }

    impl<B: Blob> crate::Blob for DelayedReadBlob<B> {
        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            if offset == self.offset
                && len == self.len
                && self.reads.fetch_add(1, Ordering::SeqCst) == 0
            {
                let bytes = self.inner.read_at(offset, len, options).await?;

                let sender = self
                    .started
                    .lock()
                    .take()
                    .expect("delayed read start signal consumed more than once");
                let _ = sender.send(());

                let release = self
                    .release
                    .lock()
                    .take()
                    .expect("delayed read release receiver consumed more than once");
                release.await.expect("release signal dropped");

                return Ok(bytes);
            }

            self.inner.read_at(offset, len, options).await
        }

        async fn read_at_buf(
            &self,
            offset: u64,
            len: usize,
            bufs: impl Into<IoBufsMut> + Send,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            if offset == self.offset
                && len == self.len
                && self.reads.fetch_add(1, Ordering::SeqCst) == 0
            {
                let bytes = self.inner.read_at_buf(offset, len, bufs, options).await?;

                let sender = self
                    .started
                    .lock()
                    .take()
                    .expect("delayed read start signal consumed more than once");
                let _ = sender.send(());

                let release = self
                    .release
                    .lock()
                    .take()
                    .expect("delayed read release receiver consumed more than once");
                release.await.expect("release signal dropped");

                return Ok(bytes);
            }

            self.inner.read_at_buf(offset, len, bufs, options).await
        }

        async fn write_at(
            &self,
            offset: u64,
            bufs: impl Into<IoBufs> + Send,
            options: WriteOptions,
        ) -> Result<(), Error> {
            self.inner.write_at(offset, bufs, options).await
        }

        async fn resize(&self, len: u64) -> Result<(), Error> {
            self.inner.resize(len).await
        }

        async fn sync(&self) -> Result<(), Error> {
            self.inner.sync().await
        }

        async fn start_sync(&self) -> Handle<()> {
            self.inner.start_sync().await
        }
    }

    /// Dummy marker bytes with len=0 so the mangled slot is never authoritative.
    /// Format: [len_hi=0, len_lo=0, 0xDE, 0xAD, 0xBE, 0xEF]
    const DUMMY_MARKER: [u8; 6] = [0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];

    /// Physical encoding retains full-page owners and preserves the first page's durable checksum.
    #[rstest::rstest]
    #[case(103)]
    #[case(4084)]
    #[case(4096)]
    fn test_to_physical_pages_preserves_chunk_owners(#[case] page_size: u16) {
        deterministic::Runner::default().start(|context| async move {
            let page_size = NonZeroU16::new(page_size).unwrap();
            let cache = CacheRef::new(page_size, NZUsize!(4));
            let (blob, size) = context
                .open("test_partition", b"physical_chunks")
                .await
                .unwrap();
            let page_size = usize::from(page_size.get());
            let capacity = page_size * 32;
            let writer = Writer::new(blob, size, capacity, cache).await.unwrap();

            // Span several allocations with 17 full pages and a partial tail without flushing.
            let data: Vec<_> = (0..page_size * 17 + 17).map(|i| (i % 251) as u8).collect();
            let mut buffer = Buffer::from(0, &[], capacity, NZUsize!(page_size));
            for chunk in data.chunks(page_size) {
                assert!(!buffer.append(chunk));
            }
            assert!(buffer.parts().0.chunk_count() >= 4);

            // Record full-page addresses before draining so a payload copy cannot pass unnoticed.
            let (prefix, tail) = buffer.parts();
            let pointers: Vec<_> = prefix
                .iter()
                .map(AsRef::as_ref)
                .chain(std::iter::once(tail))
                .flat_map(|chunk| chunk.chunks_exact(page_size))
                .map(|page| page.as_ptr())
                .collect();

            // The flushed prefix and the new tail have the same length on different pages.
            // Only the first page can reuse the prefix and must preserve the durable slot.
            let full_pages = buffer.drain_full_pages();
            let durable = ActiveChecksum::new(Slot::Second, 7, Crc32::checksum(&data[..7]));
            let flushed = ActiveChecksum::new(Slot::First, 17, Crc32::checksum(&data[..17]));
            let (physical, partial) = writer.to_physical_pages(
                &full_pages,
                buffer.parts().1,
                true,
                Some(&flushed),
                Some(&durable),
            );
            assert_eq!(physical.chunk_count(), 17 * 2 + 1);
            assert_eq!(partial.unwrap().len, 17);
            for (page, ptr) in pointers.into_iter().enumerate() {
                assert_eq!(physical.chunk_at(page * 2).unwrap().as_ptr(), ptr);
            }

            // After the ownership checks, coalesce to validate payload bytes, padding, and CRCs.
            // The protected checksum belongs only to the first page.
            let physical = physical.coalesce();
            let physical_size = page_size + CHECKSUM_SIZE as usize;
            for (idx, page) in physical.as_ref().chunks_exact(physical_size).enumerate() {
                let logical = &data[idx * page_size..data.len().min((idx + 1) * page_size)];
                assert_eq!(&page[..logical.len()], logical);
                assert!(page[logical.len()..page_size].iter().all(|byte| *byte == 0));
                assert_eq!(
                    Checksum::validate_page(page).unwrap().len as usize,
                    logical.len()
                );
                let record = read_crc_record_from_page(page);
                if idx == 0 {
                    assert_eq!(record.get_slot(Slot::Second), (durable.len, durable.crc));
                } else {
                    assert_eq!(record.get_slot(Slot::Second), (0, 0));
                }
            }
        });
    }

    /// Test that slot 1's durable bytes are unchanged when it's the protected slot.
    ///
    /// Strategy: After extending twice (so slot 1 becomes authoritative with larger len),
    /// mangle the non-authoritative slot 0. Then extend again. Slot 0 should be overwritten
    /// with the new CRC, while slot 1 (protected) is resubmitted byte-identically.
    #[test_traced("DEBUG")]
    fn test_crc_slot1_protected() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;
            let slot0_offset = PAGE_SIZE.get() as u64;
            let slot1_offset = PAGE_SIZE.get() as u64 + 6;

            // Write 10 bytes: slot 0 authoritative (len=10).
            let (blob, _) = context.open("test_partition", b"slot1_prot").await.unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&(1..=10).collect::<Vec<u8>>()).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Extend to 30 bytes: slot 1 authoritative (len=30).
            let (blob, size) = context.open("test_partition", b"slot1_prot").await.unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(11..=30).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify slot 1 is now authoritative
            let (blob, size) = context.open("test_partition", b"slot1_prot").await.unwrap();
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert!(
                crc.len2 > crc.len1,
                "Slot 1 should be authoritative (len2={} > len1={})",
                crc.len2,
                crc.len1
            );

            // Capture slot 1 bytes before mangling slot 0
            let slot1_before: Vec<u8> = blob
                .read_at(slot1_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();

            // Mangle slot 0 (non-authoritative).
            blob.write_at(slot0_offset, DUMMY_MARKER.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Verify mangle worked
            let slot0_mangled: Vec<u8> = blob
                .read_at(slot0_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(slot0_mangled, DUMMY_MARKER, "Mangle failed");

            // Extend to 50 bytes: new CRC goes to slot 0, slot 1 protected.
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(31..=50).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify slot 0 was overwritten, slot 1 unchanged.
            let (blob, _) = context.open("test_partition", b"slot1_prot").await.unwrap();

            // Slot 0 should have new CRC (not our dummy marker)
            let slot0_after: Vec<u8> = blob
                .read_at(slot0_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_ne!(
                slot0_after, DUMMY_MARKER,
                "Slot 0 should have been overwritten with new CRC"
            );

            // Slot 1 should be UNCHANGED (protected)
            let slot1_after: Vec<u8> = blob
                .read_at(slot1_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(
                slot1_before, slot1_after,
                "Slot 1 was modified! Protected region violated."
            );

            // Verify the new CRC in slot 0 has len=50
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert_eq!(crc.len1, 50, "Slot 0 should have len=50");
        });
    }

    /// Test that slot 0's durable bytes are unchanged when it's the protected slot.
    ///
    /// Strategy: After extending three times (slot 0 becomes authoritative again with largest len),
    /// mangle the non-authoritative slot 1. Then extend again. Slot 1 should be overwritten with
    /// the new CRC, while slot 0 (protected) is resubmitted byte-identically.
    #[test_traced("DEBUG")]
    fn test_crc_slot0_protected() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;
            let slot0_offset = PAGE_SIZE.get() as u64;
            let slot1_offset = PAGE_SIZE.get() as u64 + 6;

            // Write 10 bytes: slot 0 authoritative (len=10).
            let (blob, _) = context.open("test_partition", b"slot0_prot").await.unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&(1..=10).collect::<Vec<u8>>()).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Extend to 30 bytes: slot 1 authoritative (len=30).
            let (blob, size) = context.open("test_partition", b"slot0_prot").await.unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(11..=30).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Extend to 50 bytes: slot 0 authoritative (len=50).
            let (blob, size) = context.open("test_partition", b"slot0_prot").await.unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(31..=50).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify slot 0 is now authoritative
            let (blob, size) = context.open("test_partition", b"slot0_prot").await.unwrap();
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert!(
                crc.len1 > crc.len2,
                "Slot 0 should be authoritative (len1={} > len2={})",
                crc.len1,
                crc.len2
            );

            // Capture slot 0 bytes before mangling slot 1
            let slot0_before: Vec<u8> = blob
                .read_at(slot0_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();

            // Mangle slot 1 (non-authoritative).
            blob.write_at(slot1_offset, DUMMY_MARKER.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Verify mangle worked
            let slot1_mangled: Vec<u8> = blob
                .read_at(slot1_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(slot1_mangled, DUMMY_MARKER, "Mangle failed");

            // Extend to 70 bytes: new CRC goes to slot 1, slot 0 protected.
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(51..=70).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify slot 1 was overwritten, slot 0 unchanged.
            let (blob, _) = context.open("test_partition", b"slot0_prot").await.unwrap();

            // Slot 1 should have new CRC (not our dummy marker)
            let slot1_after: Vec<u8> = blob
                .read_at(slot1_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_ne!(
                slot1_after, DUMMY_MARKER,
                "Slot 1 should have been overwritten with new CRC"
            );

            // Slot 0 should be UNCHANGED (protected)
            let slot0_after: Vec<u8> = blob
                .read_at(slot0_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(
                slot0_before, slot0_after,
                "Slot 0 was modified! Protected region violated."
            );

            // Verify the new CRC in slot 1 has len=70
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert_eq!(crc.len2, 70, "Slot 1 should have len=70");
        });
    }

    /// Test that the data prefix content is preserved when extending a partial page: the
    /// rewrite resubmits the committed prefix byte-identically.
    ///
    /// Strategy: Write data, then mangle the padding area (between data end and CRC start).
    /// After extending, the original data should be unchanged but the mangled padding
    /// should be overwritten with new data.
    #[test_traced("DEBUG")]
    fn test_data_prefix_preserved_when_extending() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;

            // Write 20 bytes.
            let (blob, _) = context
                .open("test_partition", b"prefix_test")
                .await
                .unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            let data1: Vec<u8> = (1..=20).collect();
            (append, _) = append.append(&data1).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Capture the first 20 bytes and mangle bytes 25-30 (in padding area).
            let (blob, size) = context
                .open("test_partition", b"prefix_test")
                .await
                .unwrap();
            assert_eq!(size, physical_page_size as u64);

            let prefix_before: Vec<u8> = blob
                .read_at(0, 20, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();

            // Mangle bytes 25-30 (safely in the padding area, after our 20 bytes of data)
            blob.write_at(25, DUMMY_MARKER.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Extend to 40 bytes.
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(21..=40).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify prefix unchanged, mangled area overwritten.
            let (blob, _) = context
                .open("test_partition", b"prefix_test")
                .await
                .unwrap();

            // Original 20 bytes should be unchanged
            let prefix_after: Vec<u8> = blob
                .read_at(0, 20, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(prefix_before, prefix_after, "Data prefix was modified!");

            // Bytes at offset 25-30: data (21..=40) starts at offset 20, so offset 25 has value 26
            let overwritten: Vec<u8> = blob
                .read_at(25, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(
                overwritten,
                vec![26, 27, 28, 29, 30, 31],
                "New data should overwrite padding area"
            );
        });
    }

    /// Test CRC slot protection when extending past a page boundary.
    ///
    /// Strategy: Write partial page, mangle slot 0 (non-authoritative after we do first extend),
    /// then extend past page boundary. Verify slot 0 gets new full-page CRC while
    /// the mangled marker is overwritten, and second page is written correctly.
    #[test_traced("DEBUG")]
    fn test_crc_slot_protection_across_page_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;
            let slot0_offset = PAGE_SIZE.get() as u64;
            let slot1_offset = PAGE_SIZE.get() as u64 + 6;

            // Write 50 bytes: slot 0 authoritative.
            let (blob, _) = context.open("test_partition", b"boundary").await.unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&(1..=50).collect::<Vec<u8>>()).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Extend to 80 bytes: slot 1 authoritative.
            let (blob, size) = context.open("test_partition", b"boundary").await.unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(51..=80).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify slot 1 is authoritative
            let (blob, size) = context.open("test_partition", b"boundary").await.unwrap();
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert!(crc.len2 > crc.len1, "Slot 1 should be authoritative");

            // Capture slot 1 before extending past page boundary
            let slot1_before: Vec<u8> = blob
                .read_at(slot1_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();

            // Mangle slot 0 (non-authoritative)
            blob.write_at(slot0_offset, DUMMY_MARKER.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Extend past page boundary (80 + 40 = 120, PAGE_SIZE=103).
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(81..=120).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify results.
            let (blob, size) = context.open("test_partition", b"boundary").await.unwrap();
            assert_eq!(size, (physical_page_size * 2) as u64, "Should have 2 pages");

            // Slot 0 should have been overwritten with full-page CRC (not dummy marker)
            let slot0_after: Vec<u8> = blob
                .read_at(slot0_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_ne!(
                slot0_after, DUMMY_MARKER,
                "Slot 0 should have full-page CRC"
            );

            // Slot 1 should be UNCHANGED (protected during boundary crossing)
            let slot1_after: Vec<u8> = blob
                .read_at(slot1_offset, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .freeze()
                .into();
            assert_eq!(
                slot1_before, slot1_after,
                "Slot 1 was modified during page boundary crossing!"
            );

            // Verify page 0 has correct CRC structure
            let page0 = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc0 = read_crc_record_from_page(page0.as_ref());
            assert_eq!(
                crc0.len1,
                PAGE_SIZE.get(),
                "Slot 0 should have full page length"
            );

            // Verify data integrity
            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 120);
            let all_data: Vec<u8> = append.read_at(0, 120).await.unwrap().coalesce().into();
            let expected: Vec<u8> = (1..=120).collect();
            assert_eq!(all_data, expected);
        });
    }

    /// Test that corrupting the primary CRC (but not its length) causes fallback to the previous
    /// partial page contents.
    ///
    /// Strategy:
    /// 1. Write 10 bytes: slot 0 authoritative (len=10, valid crc)
    /// 2. Extend to 30 bytes: slot 1 authoritative (len=30, valid crc)
    /// 3. Corrupt ONLY the crc2 value in slot 1 (not the length)
    /// 4. Re-open and verify we fall back to slot 0's 10 bytes
    #[test_traced("DEBUG")]
    fn test_crc_fallback_on_corrupted_primary() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;

            // crc2 is at offset: PAGE_SIZE + 6 (for len2) + 2 (skip len2 bytes) = PAGE_SIZE + 8
            let crc2_offset = PAGE_SIZE.get() as u64 + 8;

            // Write 10 bytes: slot 0 authoritative (len=10).
            let (blob, _) = context
                .open("test_partition", b"crc_fallback")
                .await
                .unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            let data1: Vec<u8> = (1..=10).collect();
            (append, _) = append.append(&data1).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Extend to 30 bytes: slot 1 authoritative (len=30).
            let (blob, size) = context
                .open("test_partition", b"crc_fallback")
                .await
                .unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append
                .append(&(11..=30).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify slot 1 is now authoritative and data reads correctly
            let (blob, size) = context
                .open("test_partition", b"crc_fallback")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            assert_eq!(size, physical_page_size as u64);

            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert!(
                crc.len2 > crc.len1,
                "Slot 1 should be authoritative (len2={} > len1={})",
                crc.len2,
                crc.len1
            );
            assert_eq!(crc.len2, 30, "Slot 1 should have len=30");
            assert_eq!(crc.len1, 10, "Slot 0 should have len=10");

            // Verify we can read all 30 bytes before corruption
            let append = Writer::new(blob.clone(), size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 30);
            let all_data: Vec<u8> = append.read_at(0, 30).await.unwrap().coalesce().into();
            let expected: Vec<u8> = (1..=30).collect();
            assert_eq!(all_data, expected);
            drop(append);

            // Corrupt ONLY crc2 (not len2).
            // crc2 is 4 bytes at offset PAGE_SIZE + 8
            blob.write_at(
                crc2_offset,
                vec![0xDE, 0xAD, 0xBE, 0xEF],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            // Verify corruption: len2 should still be 30, but crc2 is now garbage
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert_eq!(crc.len2, 30, "len2 should still be 30 after corruption");
            assert_eq!(crc.crc2, 0xDEADBEEF, "crc2 should be our corrupted value");

            // Re-open and verify fallback to slot 0's 10 bytes.
            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Should fall back to 10 bytes (slot 0's length)
            assert_eq!(
                append.size(),
                10,
                "Should fall back to slot 0's 10 bytes after primary CRC corruption"
            );

            // Verify the data is the original 10 bytes
            let fallback_data: Vec<u8> = append.read_at(0, 10).await.unwrap().coalesce().into();
            assert_eq!(
                fallback_data, data1,
                "Fallback data should match original 10 bytes"
            );

            // Reading beyond 10 bytes should fail
            let result = append.read_at(0, 11).await;
            assert!(result.is_err(), "Reading beyond fallback size should fail");
        });
    }

    /// Test that corrupting a non-last page's primary CRC fails even if fallback is valid.
    ///
    /// Non-last pages must always be full. If the primary CRC is corrupted and the fallback
    /// indicates a partial page, validation should fail entirely (not fall back to partial).
    ///
    /// Strategy:
    /// 1. Write 10 bytes: slot 0 has len=10 (partial)
    /// 2. Extend to full page (103 bytes): slot 1 has len=103 (full, authoritative)
    /// 3. Extend past page boundary (e.g., 110 bytes): page 0 is now non-last
    /// 4. Corrupt the primary CRC of page 0 (slot 1's crc, which has len=103)
    /// 5. Re-open and verify that reading from page 0 fails (fallback has len=10, not full)
    #[test_traced("DEBUG")]
    fn test_non_last_page_rejects_partial_fallback() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;

            // crc2 for page 0 is at offset: PAGE_SIZE + 8
            let page0_crc2_offset = PAGE_SIZE.get() as u64 + 8;

            // Write 10 bytes: slot 0 has len=10.
            let (blob, _) = context
                .open("test_partition", b"non_last_page")
                .await
                .unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&(1..=10).collect::<Vec<u8>>()).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Extend to exactly full page (103 bytes): slot 1 has len=103.
            let (blob, size) = context
                .open("test_partition", b"non_last_page")
                .await
                .unwrap();
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            // Add bytes 11 through 103 (93 more bytes)
            (append, _) = append
                .append(&(11..=PAGE_SIZE.get() as u8).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify page 0 slot 1 is authoritative with len=103 (full page)
            let (blob, size) = context
                .open("test_partition", b"non_last_page")
                .await
                .unwrap();
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert_eq!(crc.len1, 10, "Slot 0 should have len=10");
            assert_eq!(
                crc.len2,
                PAGE_SIZE.get(),
                "Slot 1 should have len=103 (full page)"
            );
            assert!(crc.len2 > crc.len1, "Slot 1 should be authoritative");

            // Extend past page boundary (add 10 more bytes for total of 113).
            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            // Add bytes 104 through 113 (10 more bytes, now on page 1)
            (append, _) = append
                .append(&(104..=113).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Verify we now have 2 pages
            let (blob, size) = context
                .open("test_partition", b"non_last_page")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            assert_eq!(
                size,
                (physical_page_size * 2) as u64,
                "Should have 2 physical pages"
            );

            // Verify data is readable before corruption
            let append = Writer::new(blob.clone(), size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 113);
            let all_data: Vec<u8> = append.read_at(0, 113).await.unwrap().coalesce().into();
            let expected: Vec<u8> = (1..=113).collect();
            assert_eq!(all_data, expected);
            drop(append);

            // Corrupt page 0's primary CRC (slot 1's crc2).
            blob.write_at(
                page0_crc2_offset,
                vec![0xDE, 0xAD, 0xBE, 0xEF],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            // Verify corruption: page 0's slot 1 still has len=103 but bad CRC
            let page = blob
                .read_at(0, physical_page_size, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert_eq!(crc.len2, PAGE_SIZE.get(), "len2 should still be 103");
            assert_eq!(crc.crc2, 0xDEADBEEF, "crc2 should be corrupted");
            // Slot 0 fallback has len=10 (partial), which is invalid for non-last page
            assert_eq!(crc.len1, 10, "Fallback slot 0 has partial length");

            // Re-open and try to read from page 0.
            // The first page's primary CRC is bad, and fallback indicates partial (len=10).
            // Since page 0 is not the last page, a partial fallback is invalid.
            // Reading from page 0 should fail because the fallback CRC indicates a partial
            // page, which is not allowed for non-last pages.
            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // The blob still reports 113 bytes because init only validates the last page.
            // But reading from page 0 should fail because the CRC fallback is partial.
            assert_eq!(append.size(), 113);

            // Reading from page 0 should fail with InvalidChecksum because the fallback CRC has
            // len=10 (partial), which is invalid for a non-last page.
            let result = append.read_at(0, 10).await;
            assert!(
                result.is_err(),
                "Reading from corrupted non-last page via Append should fail, but got: {:?}",
                result
            );
            drop(append);

            // Also verify that reading via Replay fails the same way.
            let (blob, size) = context
                .open("test_partition", b"non_last_page")
                .await
                .unwrap();
            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            let (_, mut replay) = append
                .replay(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();

            // Filling pages should fail on CRC validation.
            let result = replay.ensure(1).await;
            assert!(
                result.is_err(),
                "Reading from corrupted non-last page via Replay should fail, but got: {:?}",
                result
            );
        });
    }

    /// A crash can cut a flush so that the pages after a filled page persist while that page
    /// keeps only its earlier, shorter checksum slot. A replay fails the fill that reaches that
    /// page with [Error::InvalidChecksum], and so does a fill after seeking into it. While the
    /// full-page slot persisted, the replay yields every byte.
    #[test]
    fn test_replay_rejects_short_interior_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size: u64 = PAGE_SIZE.widen();

            // Page 0 keeps a 10-byte slot from its partial era and a full-page slot once it
            // fills. Page 1 holds the final 10 bytes, so page 0 is an interior page.
            let (blob, _) = context
                .open("test_partition", b"short_bound")
                .await
                .unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&(1..=10).collect::<Vec<u8>>()).await.unwrap();
            append = append.sync().await.unwrap();
            (append, _) = append
                .append(&(11..=113).collect::<Vec<u8>>())
                .await
                .unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            let (blob, size) = context
                .open("test_partition", b"short_bound")
                .await
                .unwrap();
            let blob = Arc::new(blob);

            // While the full-page slot persisted, the replay yields every byte.
            let append = Writer::new(blob.clone(), size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            let (_, mut replay) = append
                .replay(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();
            assert!(replay.ensure(113).await.unwrap());
            assert_eq!(replay.remaining(), 113);
            assert_eq!(
                replay.copy_to_bytes(113).as_ref(),
                (1..=113).collect::<Vec<u8>>()
            );
            drop(replay);

            // Model the crash cut that persisted page 1 but not page 0's full-page slot: overwrite
            // that slot's CRC so page 0 validates only through its 10-byte slot.
            let page = blob
                .read_at(
                    0,
                    usize::from(PAGE_SIZE.get()) + CHECKSUM_SIZE as usize,
                    ReadOptions::default(),
                )
                .await
                .unwrap()
                .coalesce();
            let crc = read_crc_record_from_page(page.as_ref());
            assert_eq!((crc.len1, crc.len2), (10, PAGE_SIZE.get()));
            blob.write_at(
                page_size + 8,
                vec![0xDE, 0xAD, 0xBE, 0xEF],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            // Page 0 is an interior page that validates only 10 of its bytes.
            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 113);
            let (_, mut replay) = append
                .replay(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();
            assert_eq!(replay.blob_size(), 113);
            assert!(
                matches!(replay.ensure(50).await, Err(Error::InvalidChecksum)),
                "an interior page covering fewer bytes than a page must fail validation"
            );

            // A fill after seeking past the surviving slot's bytes fails the same way.
            replay.seek_to(40).unwrap();
            assert!(matches!(
                replay.ensure(1).await,
                Err(Error::InvalidChecksum)
            ));
            assert!(replay.chunk().is_empty());
            assert_eq!(replay.remaining(), 0);
        });
    }

    /// A recoverable replay ends before a page whose checksum fails, whether the page starts a
    /// read batch or sits inside one, and reports the length it reached without yielding the
    /// frozen partial page. Without a malformed page it yields every byte. A strict replay of the
    /// same blob fails at the page.
    #[test]
    fn test_replay_recoverable_ends_before_corrupt_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size: u64 = PAGE_SIZE.widen();
            let physical_page_size = usize::from(PAGE_SIZE.get()) + CHECKSUM_SIZE as usize;

            // Eight pages of replay buffer make two-page batches: pages 0-1, 2-3, 4-5, and 6,
            // then the frozen partial page 7.
            let replay_buffer = NZUsize!(8 * physical_page_size);
            let data: Vec<u8> = (0..7 * page_size + 20).map(|i| i as u8).collect();
            for (case, corrupt) in [None, Some(3u64), Some(4)].into_iter().enumerate() {
                let name = format!("recoverable_{case}");
                let (blob, _) = context
                    .open("test_partition", name.as_bytes())
                    .await
                    .unwrap();
                let (append, _) = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                    .await
                    .unwrap()
                    .append(&data)
                    .await
                    .unwrap();
                append.sync().await.unwrap();
                if let Some(page) = corrupt {
                    super::super::corrupt_page(
                        &context,
                        "test_partition",
                        name.as_bytes(),
                        page,
                        page_size,
                    )
                    .await;
                }

                let (blob, size) = context
                    .open("test_partition", name.as_bytes())
                    .await
                    .unwrap();
                let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                    .await
                    .unwrap();
                let (append, mut replay) = append
                    .replay_recoverable(replay_buffer, ReadOptions::default())
                    .await
                    .unwrap();
                let valid = corrupt.map_or(data.len(), |page| (page * page_size) as usize);
                assert!(!replay.ensure(valid + 1).await.unwrap());
                assert_eq!(replay.remaining(), valid);
                assert_eq!(replay.copy_to_bytes(valid).as_ref(), &data[..valid]);
                assert_eq!(replay.malformed_at(), corrupt.map(|page| page * page_size));
                assert_eq!(replay.blob_size(), valid as u64);
                drop(replay);

                let (_, mut replay) = append
                    .replay(replay_buffer, ReadOptions::default())
                    .await
                    .unwrap();
                let strict = replay.ensure(data.len()).await;
                if corrupt.is_some() {
                    assert!(matches!(strict, Err(Error::InvalidChecksum)));
                } else {
                    assert!(strict.unwrap());
                }
            }
        });
    }

    /// A recoverable replay ends after the valid bytes of an interior page that validates fewer
    /// bytes than a page, and a seek past them fails. A seek past them made before the replay
    /// reaches the page leaves nothing to read.
    #[test]
    fn test_replay_recoverable_ends_after_short_interior_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size: u64 = PAGE_SIZE.widen();

            // As in the strict test above, page 0 keeps a 10-byte slot from its partial era and a
            // full-page slot, and page 1 holds the final 10 bytes.
            let (blob, _) = context
                .open("test_partition", b"recoverable_short")
                .await
                .unwrap();
            let mut append = Writer::new(blob, 0, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&(1..=10).collect::<Vec<u8>>()).await.unwrap();
            append = append.sync().await.unwrap();
            (append, _) = append
                .append(&(11..=113).collect::<Vec<u8>>())
                .await
                .unwrap();
            append.sync().await.unwrap();

            // Leave page 0 validating only its 10-byte slot.
            let (blob, size) = context
                .open("test_partition", b"recoverable_short")
                .await
                .unwrap();
            blob.write_at(
                page_size + 8,
                vec![0xDE, 0xAD, 0xBE, 0xEF],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            let append = Writer::new(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 113);
            let (append, mut replay) = append
                .replay_recoverable(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();
            assert!(!replay.ensure(11).await.unwrap());
            assert_eq!(replay.remaining(), 10);
            assert_eq!(
                replay.copy_to_bytes(10).as_ref(),
                (1..=10).collect::<Vec<u8>>()
            );
            assert_eq!(replay.malformed_at(), Some(10));
            assert_eq!(replay.blob_size(), 10);
            assert!(matches!(
                replay.seek_to(40),
                Err(Error::BlobInsufficientLength)
            ));

            // A range can end before the short page's last valid byte.
            replay.seek_to_range(3..7).unwrap();
            assert!(!replay.ensure(5).await.unwrap());
            assert_eq!(replay.copy_to_bytes(4).as_ref(), &[4, 5, 6, 7]);

            // A new replay has not read the page yet, so a seek past its valid bytes succeeds.
            let (_, mut replay) = append
                .replay_recoverable(NZUsize!(1024), ReadOptions::default())
                .await
                .unwrap();
            replay.seek_to(20).unwrap();
            assert!(!replay.ensure(1).await.unwrap());
            assert_eq!(replay.remaining(), 0);
            assert!(replay.chunk().is_empty());
            assert_eq!(replay.malformed_at(), Some(10));
            assert_eq!(replay.blob_size(), 10);
        });
    }

    #[test]
    fn test_recovery_truncate_partial_shrink_uses_uncached_read_hint() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (blob, size) = context
                .open("test_partition", b"resize_read_options")
                .await
                .unwrap();
            let blob = PartialWriteBlob::new(blob, usize::MAX, 0);
            let read_options = blob.read_options();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data = vec![7; PAGE_SIZE.get() as usize];
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();

            // The shrink retains the prefix in the in-memory tip, so its backing read requests
            // DONT_CACHE.
            writer.truncate(50).await.unwrap();

            assert_eq!(*read_options.lock(), vec![ReadOptions::DONT_CACHE]);
        });
    }

    #[test]
    fn test_recovery_truncate_shrink_validates_crc() {
        // Verify that shrinking a blob to a partial page validates the CRC, rather than
        // blindly reading raw bytes which could silently load corrupted data.
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;

            let (blob, size) = context
                .open("test_partition", b"resize_crc_test")
                .await
                .unwrap();

            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Write two full pages and one partial page.
            // PAGE_SIZE = 103, so 250 bytes = 103 + 103 + 44.
            let data: Vec<u8> = (0..=249).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();
            assert_eq!(append.size(), 250);
            drop(append);

            // Corrupt the CRC record of page 1 (middle page).
            let (blob, size) = context
                .open("test_partition", b"resize_crc_test")
                .await
                .unwrap();
            assert_eq!(size as usize, physical_page_size * 3);

            // Page 1 CRC record is at the end of the second physical page.
            let page1_crc_offset = (physical_page_size * 2 - CHECKSUM_SIZE as usize) as u64;
            blob.write_at(
                page1_crc_offset,
                vec![0xFF; CHECKSUM_SIZE as usize],
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            // Recovery validates only the terminal page. Truncation discovers page 1 corruption.
            let append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 250);

            // Try to shrink to 150 bytes, which ends in page 1 (the corrupted page).
            // 150 bytes = page 0 (103 full) + page 1 (47 partial).
            // This should fail because page 1's CRC is corrupted.
            let result = append.truncate(150).await.err();
            assert!(
                matches!(result, Some(crate::Error::InvalidChecksum)),
                "Expected InvalidChecksum when shrinking to corrupted page, got: {:?}",
                result
            );
        });
    }

    #[test]
    fn test_recovery_preserves_cached_prefix_on_publication() {
        // Exercise publication with an unchanged tail and with two shorter retained prefixes.
        let page = PAGE_SIZE.get() as u64;
        for end in [None, Some(page * 2 + 10), Some(page + 10)] {
            deterministic::Runner::default().start(|context| async move {
                // Persist several pages and prime the first page in the recovery cache.
                let cache = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
                let (blob, size) = context.open("recovery-cache", b"blob").await.unwrap();
                let mut recovery = Recovery::open(blob, size, BUFFER_SIZE, cache)
                    .await
                    .unwrap();
                let page = PAGE_SIZE.get() as usize;
                (recovery, _) = recovery.append(&vec![0xA5; page * 2 + 20]).await.unwrap();
                recovery = recovery.sync().await.unwrap();
                recovery.read_at(0, page).await.unwrap();

                // Shortening the tail must leave the retained first page cached.
                if let Some(end) = end {
                    recovery = recovery.truncate(end).await.unwrap();
                }

                // Publishing the append owner keeps the retained cache available.
                let writer: Writer<_> = recovery.into();
                let mut cached = vec![0; page];
                assert!(writer.try_read_sync_into(&mut cached, 0));
                assert_eq!(cached, vec![0xA5; page]);
            });
        }
    }

    #[test]
    fn test_recovery_truncate_direct_append_replaces_cached_pages() {
        deterministic::Runner::default().start(|context| async move {
            // Persist a prefix and cache pages that the replacement will overlap.
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(2));
            let (blob, size) = context.open("recovery-cache", b"direct").await.unwrap();
            let mut recovery = Recovery::open(blob, size, BUFFER_SIZE, cache.clone())
                .await
                .unwrap();
            let page = PAGE_SIZE.get() as usize;
            let mut model: Vec<u8> = (0..5 * page + 20).map(|i| (i % 251) as u8).collect();
            (recovery, _) = recovery.append(&model).await.unwrap();
            recovery = recovery.sync().await.unwrap();
            cache.clear();
            recovery.read_at(page as u64, page).await.unwrap();
            recovery.read_at((2 * page) as u64, page).await.unwrap();

            // Shorten into a cached page, then bypass the buffer with a multi-page replacement.
            recovery = recovery.truncate((page + 10) as u64).await.unwrap();
            model.truncate(page + 10);
            let replacement = vec![0xCC; 3 * page + 7];
            (recovery, _) = recovery
                .append_owned(replacement.clone().into())
                .await
                .unwrap();
            model.extend_from_slice(&replacement);

            // Reads must use replacement bytes rather than the discarded cached suffix.
            assert_eq!(
                recovery
                    .read_at((2 * page) as u64, page)
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                &model[2 * page..3 * page]
            );
            assert_eq!(
                recovery
                    .read_at(0, model.len())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                model
            );
            recovery = recovery.sync().await.unwrap();

            // A published snapshot retains its prefix while later appends extend the live writer.
            let writer: Writer<_> = recovery.into();
            let (mut writer, snapshot) = writer.snapshot().await.unwrap();
            (writer, _) = writer.append(&vec![0xDD; page - 17]).await.unwrap();
            writer = writer.sync().await.unwrap();
            assert_eq!(
                snapshot
                    .read_at(0, model.len())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                model
            );
            model.extend_from_slice(&vec![0xDD; page - 17]);
            assert_eq!(
                writer
                    .read_at(0, model.len())
                    .await
                    .unwrap()
                    .coalesce()
                    .as_ref(),
                model
            );
        });
    }

    #[test]
    fn test_cancelled_recovery_read_cannot_repopulate_after_truncate() {
        let cfg =
            deterministic::Config::default().with_timeout(Some(std::time::Duration::from_secs(5)));
        deterministic::Runner::new(cfg).start(|context| async move {
            // Park a read of the second page after it has captured the persisted bytes.
            let page = PAGE_SIZE.get() as usize;
            let physical = page + CHECKSUM_SIZE as usize;
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(1));
            let (inner, size) = context.open("recovery-cache", b"cancelled").await.unwrap();
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let blob =
                DelayedReadBlob::new(inner, physical as u64, physical, started_tx, release_rx);
            let mut recovery = Recovery::open(blob, size, BUFFER_SIZE, cache.clone())
                .await
                .unwrap();
            (recovery, _) = recovery.append(&vec![0xAA; 3 * page + 20]).await.unwrap();
            recovery = recovery.sync().await.unwrap();
            cache.clear();

            // Drop the parked read before replacing its source page, cancelling its cache
            // publication.
            {
                let mut read = Box::pin(recovery.read_at(page as u64, page));
                commonware_macros::select! {
                    _ = started_rx => {},
                    _ = read.as_mut() => panic!("read completed before release"),
                }
            }

            // Replace the discarded suffix and evict its page from the single-page cache.
            recovery = recovery.truncate((page + 10) as u64).await.unwrap();
            (recovery, _) = recovery.append(&vec![0xBB; page - 10]).await.unwrap();
            recovery = recovery.sync().await.unwrap();
            recovery.read_at(0, page).await.unwrap();

            // Releasing the abandoned read must not restore old bytes to the cache.
            let _ = release_tx.send(());
            let actual = recovery
                .read_at(page as u64, page)
                .await
                .unwrap()
                .coalesce();
            assert_eq!(&actual.as_ref()[..10], &[0xAA; 10]);
            assert_eq!(&actual.as_ref()[10..], vec![0xBB; page - 10]);
        });
    }

    #[test]
    fn test_recovery_truncate_replaces_cached_tail() {
        deterministic::Runner::default().start(|context| async move {
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let (blob, size) = context.open("recovery-cache", b"truncate").await.unwrap();
            let mut recovery = Recovery::open(blob, size, BUFFER_SIZE, cache)
                .await
                .unwrap();
            let page = PAGE_SIZE.get() as usize;
            (recovery, _) = recovery.append(&vec![0xAA; page * 2 + 16]).await.unwrap();
            recovery = recovery.sync().await.unwrap();
            recovery.read_at(0, page * 2).await.unwrap();
            let mut cached = vec![0; page * 2];
            assert!(recovery.try_read_sync_into(&mut cached, 0));
            assert_eq!(cached, vec![0xAA; page * 2]);

            recovery = recovery.truncate((page + 16) as u64).await.unwrap();
            recovery.read_at(0, page).await.unwrap();
            recovery = recovery.truncate((page + 8) as u64).await.unwrap();
            assert!(recovery.try_read_sync_into(&mut cached[..page], 0));

            (recovery, _) = recovery.append(&vec![0xBB; page - 8]).await.unwrap();
            recovery = recovery.sync().await.unwrap();

            // Page 1 is now full, so this read exercises cached bytes rather than the tip.
            let mut rewritten = vec![0; page];
            assert!(recovery.try_read_sync_into(&mut rewritten, page as u64));
            assert_eq!(&rewritten[..8], &[0xAA; 8]);
            assert_eq!(&rewritten[8..], vec![0xBB; page - 8]);
        });
    }

    #[test]
    fn test_snapshot_fetch_populates_shared_cache_across_append() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            // Delay a snapshot read of the second persisted page until after a later append.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size = PAGE_SIZE.get() as usize;
            let physical_page_size = page_size + CHECKSUM_SIZE as usize;
            let (inner, blob_size) = context
                .open("test_partition", b"snapshot_resize_cache")
                .await
                .unwrap();
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let blob = DelayedReadBlob::new(
                inner,
                physical_page_size as u64,
                physical_page_size,
                started_tx,
                release_rx,
            );
            let mut writer = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Create two immutable pages that both the writer and snapshot can cache.
            let old_page0 = vec![0x11u8; page_size];
            let old_page1 = vec![0x22u8; page_size];
            (writer, _) = writer.append(&old_page0).await.unwrap();
            (writer, _) = writer.append(&old_page1).await.unwrap();
            writer = writer.sync().await.unwrap();

            writer.lease.cache_ref().clear();

            // Start a cache miss through the snapshot and park the captured read.
            let (mut writer, snapshot) = writer.snapshot().await.unwrap();
            let snapshot_task = context
                .child("snapshot")
                .spawn(move |_| async move { snapshot.read_at(page_size as u64, page_size).await });
            started_rx.await.expect("snapshot read never started");

            // Append another page while the snapshot still owns its earlier view.
            let new_page1 = vec![0x33u8; page_size];
            (writer, _) = writer.append(&new_page1).await.unwrap();
            writer = writer.sync().await.unwrap();

            // Finish the snapshot read and verify it fills the cache shared with the writer.
            let _ = release_tx.send(());
            let stale = snapshot_task
                .await
                .expect("snapshot task failed")
                .expect("snapshot read failed")
                .coalesce();
            assert_eq!(stale.as_ref(), old_page1.as_slice());

            let mut probe = vec![0u8; page_size];
            assert!(writer.try_read_sync_into(&mut probe, page_size as u64));
            assert_eq!(probe, old_page1);
        });
    }

    #[test]
    fn test_append_preserves_snapshot_partial_page() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let (blob, blob_size) = context
                .open("test_partition", b"snapshot_blocks_shrink")
                .await
                .unwrap();
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let page_size = PAGE_SIZE.get() as usize;
            let data: Vec<u8> = (0u8..=255).cycle().take(page_size * 2 + 7).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            let tail_ptr = append.buffer.parts().1.as_ptr();
            let (mut append, snapshot) = append.snapshot().await.unwrap();
            let snapshot_clone = snapshot.clone();
            let snapshot_size = snapshot.size();

            let read = snapshot.read_at(0, data.len()).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), data.as_slice());

            // The snapshot owns a copied partial page, so appends can reuse the writer's unique
            // tail while the snapshot continues serving its original bytes.
            (append, _) = append.append(&[0; 3]).await.unwrap();
            assert_eq!(append.size(), snapshot_size + 3);
            assert_eq!(append.buffer.parts().1.as_ptr(), tail_ptr);

            let original = snapshot_clone
                .read_at(0, data.len())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(original.as_ref(), data.as_slice());
            assert_eq!(snapshot_clone.size(), snapshot_size);
        });
    }

    #[test]
    fn test_snapshot_read_many_into_matches_read_at() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let (blob, blob_size) = context
                .open("test_partition", b"snapshot_read_many")
                .await
                .unwrap();
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let item_size = 4;
            let page_size = PAGE_SIZE.get() as usize;
            let total = page_size * 3 + 13;
            let data: Vec<u8> = (0u8..=255).cycle().take(total).collect();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            let (_, snapshot) = append.snapshot().await.unwrap();

            // Batch reads cover page starts, page ends, page interiors, and the frozen tail.
            let offsets = [
                0,
                (page_size - item_size) as u64,
                (page_size + 5) as u64,
                (page_size * 3 + 2) as u64,
            ];
            let mut batch = vec![0u8; offsets.len() * item_size];
            snapshot
                .read_many_into(&mut batch, &offsets, NZUsize!(item_size))
                .await
                .unwrap();

            for (item, offset) in batch.chunks_exact(item_size).zip(offsets) {
                let single = snapshot
                    .read_at(offset, item_size)
                    .await
                    .unwrap()
                    .coalesce();
                assert_eq!(item, single.as_ref());
                assert_eq!(item, &data[offset as usize..offset as usize + item_size]);
            }
        });
    }

    #[test]
    fn test_snapshot_try_read_sync_prefers_snapshot_tail() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let (blob, blob_size) = context
                .open("test_partition", b"snapshot_try_read_tail")
                .await
                .unwrap();
            let mut append = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let page_size = PAGE_SIZE.get() as usize;
            (append, _) = append.append(&vec![0xAA; page_size]).await.unwrap();
            append = append.sync().await.unwrap();

            let tail = b"oldtail";
            (append, _) = append.append(tail).await.unwrap();
            let (append, snapshot) = append.snapshot().await.unwrap();

            // Stale cached bytes must not replace the snapshot's owned partial tail.
            let poison = vec![0xBB; page_size];
            assert_eq!(append.lease.cache(&poison, Widen::widen(page_size)), 0);

            let mut read = vec![0; tail.len()];
            assert!(snapshot.try_read_sync_into(&mut read, page_size as u64));
            assert_eq!(read.as_slice(), tail);
        });
    }

    #[test]
    fn test_recovery_truncate_same_size_preserves_contents() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let (blob, blob_size) = context
                .open("test_partition", b"resize_same_size")
                .await
                .unwrap();
            let mut append = Recovery::open(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            (append, _) = append.append(b"hello world").await.unwrap();
            assert_eq!(append.size(), 11);

            // Truncating at the existing end preserves the contents.
            append = append.truncate(11).await.unwrap();
            assert_eq!(append.size(), 11);

            // Verify content is still readable and intact.
            let read = append.read_at(0, 11).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), b"hello world");
        });
    }

    #[test]
    fn test_recovery_truncate_same_page_shrink_reopens_at_shorter_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let data: Vec<u8> = (0..50).collect();

            let (blob, size) = context
                .open("test_partition", b"same_page_shrink")
                .await
                .unwrap();
            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Create a partial page whose authoritative checksum is in the first slot.
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            // Durably shorten within the page and release the writer before recovery.
            append = append.truncate(45).await.unwrap();
            drop(append);

            // A fresh recovery must select the shorter checksum and return its exact prefix.
            let (blob, size) = context
                .open("test_partition", b"same_page_shrink")
                .await
                .unwrap();
            let append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 45);
            let read = append.read_at(0, 45).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..45]);
        });
    }

    /// A torn tail-page rewrite after a durable shrink must not resurrect the retired slot:
    /// the shrink zeroes the whole slot, so stale length bytes alone cannot reassemble a valid
    /// checksum over the pre-shrink bytes still on the page.
    #[test_traced("DEBUG")]
    fn test_shrink_then_torn_rewrite_does_not_resurrect() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context
                .open("test_partition", b"shrink_torn")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Recovery::open(blob.clone(), blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            // Commit 80 bytes into the first slot, then durably shrink the tail page to 50.
            let data: Vec<u8> = (1u8..=80).collect();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();
            writer = writer.truncate(50).await.unwrap();
            drop(writer);

            // Model a rewrite of the tail page back to 80 bytes torn down to only the retired
            // slot's length bytes: the pre-shrink data still on the page must not revalidate.
            let page_size = u64::from(PAGE_SIZE.get());
            blob.write_at(
                page_size,
                80u16.to_be_bytes().to_vec(),
                WriteOptions::default(),
            )
            .await
            .unwrap();
            blob.sync().await.unwrap();

            drop(blob);
            let (blob, blob_size) = context
                .open("test_partition", b"shrink_torn")
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let recovered = Recovery::open(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(recovered.size(), 50);
            let read = recovered.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..50]);
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5667.
    ///
    /// A shrink torn while it retires the old checksum slot can leave that slot's CRC on the
    /// page. Recovery zeroes the slot, so a torn rewrite that lands only a length there cannot
    /// revalidate the bytes the shrink removed.
    #[test_traced("DEBUG")]
    fn issue_5667_regression_torn_shrink() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let first_slot: usize = PAGE_SIZE.widen();
            let physical_page_size = first_slot + Checksum::SIZE;
            let first_slot_len = first_slot..first_slot + CHECKSUM_SLOT_LEN_SIZE;
            let data: Vec<u8> = (1u8..=80).collect();

            // Commit 80 bytes, placing their checksum in the first slot.
            let (blob, size) = context
                .open("test_partition", b"torn_shrink")
                .await
                .unwrap();
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();
            drop(writer);

            // Shrink to 50 bytes, tearing the write that retires the first slot after its
            // length field.
            let (blob, size) = context
                .open("test_partition", b"torn_shrink")
                .await
                .unwrap();
            let blob = PartialWriteBlob::new(blob, 3, CHECKSUM_SLOT_LEN_SIZE);
            let failed_write_len = blob.failed_write_len();
            let writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert!(
                writer.truncate(50).await.is_err(),
                "the torn retirement must fail"
            );
            assert_eq!(failed_write_len.load(Ordering::SeqCst), CHECKSUM_SLOT_SIZE);

            // Recovery selects the shorter checksum.
            let (blob, size) = context
                .open("test_partition", b"torn_shrink")
                .await
                .unwrap();
            let writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(writer.size(), 50);
            drop(writer);

            // Grow the page back to 80 bytes with different contents. The new checksum goes to the
            // first slot, and the rewrite is torn down to that slot's length field.
            let (blob, size) = context
                .open("test_partition", b"torn_shrink")
                .await
                .unwrap();
            let blob = PartialWriteBlob::keeping(blob, 1, first_slot_len);
            let failed_write_len = blob.failed_write_len();
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (writer, _) = writer.append(&[0xAA; 30]).await.unwrap();
            assert!(writer.sync().await.is_err(), "the torn rewrite must fail");
            assert_eq!(failed_write_len.load(Ordering::SeqCst), physical_page_size);

            // The bytes the shrink removed stay removed.
            let (blob, size) = context
                .open("test_partition", b"torn_shrink")
                .await
                .unwrap();
            let writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(writer.size(), 50);
            let read = writer.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..50]);
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/5667.
    ///
    /// A torn append can leave its bytes and CRC on the page without their length. Recovery
    /// zeroes the slot, so a torn rewrite that lands only a length there cannot revalidate the
    /// bytes recovery discarded.
    #[test_traced("DEBUG")]
    fn issue_5667_regression_torn_append() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let first_slot: usize = PAGE_SIZE.widen();
            let physical_page_size = first_slot + Checksum::SIZE;
            let second_slot = first_slot + CHECKSUM_SLOT_SIZE;
            let second_slot_len = second_slot..second_slot + CHECKSUM_SLOT_LEN_SIZE;
            let data: Vec<u8> = (1u8..=50).collect();

            // Commit 50 bytes, placing their checksum in the first slot.
            let (blob, size) = context
                .open("test_partition", b"torn_append")
                .await
                .unwrap();
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();
            drop(writer);

            // Append 60 bytes to fill the page and start the next one. The first page's new
            // checksum goes to the second slot. The write is torn so that the first page lands
            // without that slot's length field, followed by a fragment of the next page.
            let (blob, size) = context
                .open("test_partition", b"torn_append")
                .await
                .unwrap();
            let kept = [
                0..second_slot_len.start,
                second_slot_len.end..physical_page_size + 4,
            ];
            let blob = PartialWriteBlob::torn(blob, 1, kept);
            let failed_write_len = blob.failed_write_len();
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (writer, _) = writer.append(&[0x11; 60]).await.unwrap();
            assert!(writer.sync().await.is_err(), "the torn append must fail");
            assert_eq!(
                failed_write_len.load(Ordering::SeqCst),
                2 * physical_page_size
            );

            // Recovery trims the fragment and discards the append.
            let (blob, size) = context
                .open("test_partition", b"torn_append")
                .await
                .unwrap();
            assert_eq!(size, Widen::<u64>::widen(physical_page_size + 4));
            let writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(writer.size(), 50);
            drop(writer);

            // Append 60 different bytes, tearing the write down to that length field.
            let (blob, size) = context
                .open("test_partition", b"torn_append")
                .await
                .unwrap();
            let blob = PartialWriteBlob::keeping(blob, 1, second_slot_len);
            let failed_write_len = blob.failed_write_len();
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (writer, _) = writer.append(&[0xAA; 60]).await.unwrap();
            assert!(writer.sync().await.is_err(), "the torn append must fail");
            assert_eq!(
                failed_write_len.load(Ordering::SeqCst),
                2 * physical_page_size
            );

            // The discarded append stays discarded.
            let (blob, size) = context
                .open("test_partition", b"torn_append")
                .await
                .unwrap();
            let writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(writer.size(), 50);
            let read = writer.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), data.as_slice());
        });
    }

    /// Recovery writes nothing when the other slot holds the checksum of a shorter prefix of the
    /// page.
    #[test_traced("DEBUG")]
    fn test_recovery_open_keeps_prefix_checksum() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let data: Vec<u8> = (1u8..=80).collect();

            // Commit 50 bytes, then 30 more, leaving the 50-byte checksum beside the 80-byte one.
            let (blob, size) = context
                .open("test_partition", b"prefix_checksum")
                .await
                .unwrap();
            let mut writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (writer, _) = writer.append(&data[..50]).await.unwrap();
            writer = writer.sync().await.unwrap();
            (writer, _) = writer.append(&data[50..]).await.unwrap();
            writer = writer.sync().await.unwrap();
            drop(writer);

            // Reopening leaves the page untouched.
            let (blob, size) = context
                .open("test_partition", b"prefix_checksum")
                .await
                .unwrap();
            let blob = PartialWriteBlob::new(blob, usize::MAX, 0);
            let writes = blob.write_count();
            let writer = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(writer.size(), 80);
            assert_eq!(writes.load(Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn test_recovery_truncate_same_page_shrink_survives_interrupted_crc_stage() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Put the durable 50-byte prefix in the second checksum slot.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let data: Vec<u8> = (0..50).collect();

            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_interrupted")
                .await
                .unwrap();
            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data[..40]).await.unwrap();
            append = append.sync().await.unwrap();
            (append, _) = append.append(&data[40..]).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Tear the staged shorter checksum before its length can be published.
            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_interrupted")
                .await
                .unwrap();
            let faulty_blob = PartialWriteBlob::new(blob, 1, 3);
            let write_count = faulty_blob.write_count();
            let failed_write_len = faulty_blob.failed_write_len();
            let append = Recovery::open(faulty_blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            assert!(
                append.truncate(45).await.is_err(),
                "phase-1 partial write should fail"
            );
            assert_eq!(write_count.load(Ordering::SeqCst), 1);
            assert_eq!(failed_write_len.load(Ordering::SeqCst), CHECKSUM_SLOT_SIZE);

            // The untouched authoritative slot must recover all 50 durable bytes.
            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_interrupted")
                .await
                .unwrap();
            let append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 50);
            let read = append.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data);
        });
    }

    #[test]
    fn test_recovery_truncate_same_page_shrink_survives_interrupted_len_stage() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Use a length above 255 so a one-byte tear changes the decoded length.
            const LARGE_PAGE_SIZE: NonZeroU16 = NZU16!(600);
            const LARGE_BUFFER_SIZE: usize = 1_200;

            let cache_ref = CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(LARGE_BUFFER_SIZE));
            let data: Vec<u8> = (0..300).map(|i| (i % 251) as u8).collect();

            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_len_stage")
                .await
                .unwrap();
            let mut append = Recovery::open(blob, size, LARGE_BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data[..255]).await.unwrap();
            append = append.sync().await.unwrap();
            (append, _) = append.append(&data[255..]).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Tear the shorter slot's published length after its checksum is staged.
            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_len_stage")
                .await
                .unwrap();
            let faulty_blob = PartialWriteBlob::new(blob, 2, 1);
            let write_count = faulty_blob.write_count();
            let failed_write_len = faulty_blob.failed_write_len();
            let append = Recovery::open(faulty_blob, size, LARGE_BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            assert!(
                append.truncate(257).await.is_err(),
                "length-stage partial write should fail"
            );
            assert_eq!(write_count.load(Ordering::SeqCst), 2);
            assert_eq!(failed_write_len.load(Ordering::SeqCst), 2);

            // The torn new length must leave the original 300-byte slot authoritative.
            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_len_stage")
                .await
                .unwrap();
            let append = Recovery::open(blob, size, LARGE_BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 300);
            let read = append.read_at(0, 300).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data);
        });
    }

    #[test]
    fn test_recovery_truncate_same_page_shrink_preserves_validated_fallback_slot() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Prepare two durable checksum slots and tear the next checksum write.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let data: Vec<u8> = (0..52).collect();

            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_fallback_slot")
                .await
                .unwrap();
            let blob = Arc::new(blob);
            let faulty_blob = PartialWriteBlob::new(blob.clone(), 4, 3);
            let write_count = faulty_blob.write_count();
            let failed_write_len = faulty_blob.failed_write_len();
            let mut append = Recovery::open(faulty_blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data[..48]).await.unwrap();
            append = append.sync().await.unwrap();
            assert_eq!(write_count.load(Ordering::SeqCst), 1);

            (append, _) = append.append(&data[48..50]).await.unwrap();
            append = append.sync().await.unwrap();
            assert_eq!(write_count.load(Ordering::SeqCst), 2);

            (append, _) = append.append(&data[50..]).await.unwrap();
            append = append.sync().await.unwrap();
            assert_eq!(write_count.load(Ordering::SeqCst), 3);

            // Corrupt the newer authoritative slot. The older slot still covers the shrink target.
            // The cached footer no longer matches storage. A torn phase-1 shrink write must
            // preserve the fallback slot validated from storage.
            let slot0_offset = PAGE_SIZE.get() as u64;
            blob.write_at(slot0_offset, DUMMY_MARKER.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            assert!(
                append.truncate(45).await.is_err(),
                "phase-1 partial write should fail"
            );
            assert_eq!(write_count.load(Ordering::SeqCst), 4);
            assert_eq!(failed_write_len.load(Ordering::SeqCst), CHECKSUM_SLOT_SIZE);

            // Recovery must use the older validated slot after the failed shrink.
            drop(blob);
            let (blob, size) = context
                .open("test_partition", b"same_page_shrink_fallback_slot")
                .await
                .unwrap();
            let append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 50);
            let read = append.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..50]);
        });
    }

    #[test]
    fn test_recovery_truncate_full_page_to_partial_reopens_at_shorter_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Start with two full pages and choose a shorter tip inside the second page.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size = PAGE_SIZE.get() as u64;
            let target = page_size + 45;
            let data: Vec<u8> = (0..page_size * 2).map(|i| (i % 251) as u8).collect();

            let (blob, size) = context
                .open("test_partition", b"full_page_to_partial")
                .await
                .unwrap();
            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            // Persist the shorter checksum before releasing the recovery owner.
            append = append.truncate(target).await.unwrap();
            drop(append);

            // A fresh recovery must expose exactly the selected prefix.
            let (blob, size) = context
                .open("test_partition", b"full_page_to_partial")
                .await
                .unwrap();
            let append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), target);
            let read = append.read_at(0, target as usize).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..target as usize]);
        });
    }

    #[test]
    fn test_recovery_truncate_full_page_to_partial_survives_interrupted_crc_stage() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Persist three full pages so truncation first removes the physical suffix.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let page_size = PAGE_SIZE.get() as u64;
            let target = page_size + 45;
            let data: Vec<u8> = (0..page_size * 3).map(|i| (i % 251) as u8).collect();

            let (blob, size) = context
                .open("test_partition", b"full_page_to_partial_interrupted")
                .await
                .unwrap();
            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Tear the shorter checksum after the physical resize has completed.
            let (blob, size) = context
                .open("test_partition", b"full_page_to_partial_interrupted")
                .await
                .unwrap();
            let faulty_blob = PartialWriteBlob::new(blob, 1, 3);
            let write_count = faulty_blob.write_count();
            let failed_write_len = faulty_blob.failed_write_len();
            let append = Recovery::open(faulty_blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            assert!(
                append.truncate(target).await.is_err(),
                "phase-1 partial write should fail"
            );
            assert_eq!(write_count.load(Ordering::SeqCst), 1);
            assert_eq!(failed_write_len.load(Ordering::SeqCst), CHECKSUM_SLOT_SIZE);

            // Recovery must retain the two full pages left by the completed resize.
            let (blob, size) = context
                .open("test_partition", b"full_page_to_partial_interrupted")
                .await
                .unwrap();
            let append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), page_size * 2);
            let read = append
                .read_at(0, (page_size * 2) as usize)
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), &data[..(page_size * 2) as usize]);
        });
    }

    #[test]
    fn test_recovery_truncate_same_page_shrink_survives_interrupted_length_invalidation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Use lengths above 255 to expose a one-byte tear in old-slot invalidation.
            const LARGE_PAGE_SIZE: NonZeroU16 = NZU16!(600);
            const LARGE_BUFFER_SIZE: usize = 1_200;

            let cache_ref = CacheRef::new(LARGE_PAGE_SIZE, NZUsize!(LARGE_BUFFER_SIZE));
            let data: Vec<u8> = (0..300).map(|i| (i % 251) as u8).collect();

            let (blob, size) = context
                .open(
                    "test_partition",
                    b"same_page_shrink_interrupted_len_invalidation",
                )
                .await
                .unwrap();
            let mut append = Recovery::open(blob, size, LARGE_BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Put the old authoritative CRC in slot 1, so the shorter CRC will be staged in slot 0.
            (append, _) = append.append(&data[..255]).await.unwrap();
            append = append.sync().await.unwrap();
            (append, _) = append.append(&data[255..]).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Tear invalidation of the old slot after the shorter slot is durable.
            let (blob, size) = context
                .open(
                    "test_partition",
                    b"same_page_shrink_interrupted_len_invalidation",
                )
                .await
                .unwrap();
            let faulty_blob = PartialWriteBlob::new(blob, 3, 1);
            let write_count = faulty_blob.write_count();
            let failed_write_len = faulty_blob.failed_write_len();
            let append = Recovery::open(faulty_blob, size, LARGE_BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            assert!(
                append.truncate(40).await.is_err(),
                "old-slot length invalidation should fail"
            );
            assert_eq!(write_count.load(Ordering::SeqCst), 3);
            assert_eq!(failed_write_len.load(Ordering::SeqCst), CHECKSUM_SLOT_SIZE);

            // Recovery must select the durable shorter slot despite the torn invalidation.
            let (blob, size) = context
                .open(
                    "test_partition",
                    b"same_page_shrink_interrupted_len_invalidation",
                )
                .await
                .unwrap();
            let append = Recovery::open(blob, size, LARGE_BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(append.size(), 40);
            let read = append.read_at(0, 40).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..40]);
        });
    }

    #[test_traced("DEBUG")]
    fn test_recovery_truncate_partial_shrink_without_physical_resize_uses_range_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Recovery::open(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            append = append.sync().await.unwrap();

            let data = vec![5u8; PAGE_SIZE.get() as usize];
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            // Shrinking within the same physical page only rewrites CRC metadata.
            append = append.truncate(50).await.unwrap();
            append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 4);
            assert_eq!(full_syncs, 1);
            assert_eq!(range_syncs, 4);
        });
    }

    #[test_traced("DEBUG")]
    fn test_recovery_truncate_partial_shrink_with_physical_resize_clears_full_sync_requirement() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Recovery::open(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            append = append.sync().await.unwrap();

            let data = vec![9u8; PAGE_SIZE.get() as usize * 2];
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            // Shrinking from two physical pages to one partial page must also make the resize
            // durable.
            append = append.truncate(50).await.unwrap();
            append = append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 4);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 3);

            // Once the resize barrier is cleared, the next single flush can use range sync again.
            (append, _) = append.append(b"x").await.unwrap();
            append = append.sync().await.unwrap();

            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 5);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 4);

            let mut expected = data[..50].to_vec();
            expected.push(b'x');
            let read = append.read_at(0, expected.len()).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), expected.as_slice());
        });
    }

    #[test_traced("DEBUG")]
    fn test_recovery_truncate_page_boundary_shrink_uses_full_sync() {
        let executor = deterministic::Runner::default();
        executor.start(|_: deterministic::Context| async move {
            let blob = SyncTrackingBlob::new();
            let blob = Arc::new(blob);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut append = Recovery::open(blob.clone(), 0, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            append = append.sync().await.unwrap();

            // Start with two durable full pages. After clearing the wrapper barrier, the data sync
            // can persist them with one range-sync write.
            let page_size = PAGE_SIZE.get() as usize;
            let data = vec![11u8; page_size * 2];
            (append, _) = append.append(&data).await.unwrap();
            append = append.sync().await.unwrap();

            // Shrinking to a page boundary resizes the blob but does not rewrite CRC metadata.
            // Only the resize needs a full sync, which the truncation issues itself.
            append = append.truncate(PAGE_SIZE.get() as u64).await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 1);

            // Nothing is left pending, so a later sync adds no barrier.
            append.sync().await.unwrap();
            let (_, writes, full_syncs, range_syncs) = blob.snapshot();
            assert_eq!(writes, 1);
            assert_eq!(full_syncs, 2);
            assert_eq!(range_syncs, 1);

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let reopened = Recovery::open(blob.clone(), blob.size(), BUFFER_SIZE, cache_ref)
                .await
                .unwrap();
            assert_eq!(reopened.size(), PAGE_SIZE.get() as u64);
            let read = reopened.read_at(0, page_size).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), &data[..page_size]);
        });
    }

    #[test]
    fn test_recovery_partial_tail_append_and_truncate() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const PAGE_SIZE: NonZeroU16 = NZU16!(64);
            const BUFFER_SIZE: usize = 256;

            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));

            let (blob, size) = context
                .open("test_partition", b"partial_tail_test")
                .await
                .unwrap();

            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            // Write some initial data.
            (append, _) = append.append(&[1, 2, 3, 4, 5]).await.unwrap();
            append = append.sync().await.unwrap();
            assert_eq!(append.size(), 5);
            drop(append);

            let (blob, size) = context
                .open("test_partition", b"partial_tail_test")
                .await
                .unwrap();

            let mut append = Recovery::open(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();
            assert_eq!(append.size(), 5);

            (append, _) = append.append(&[6, 7, 8]).await.unwrap();
            append = append.truncate(6).await.unwrap();
            append = append.sync().await.unwrap();

            let data: Vec<u8> = append.read_at(0, 6).await.unwrap().coalesce().into();
            assert_eq!(data, vec![1, 2, 3, 4, 5, 6]);
        });
    }

    #[test]
    fn test_corrupted_crc_len_too_large() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let physical_page_size = PAGE_SIZE.get() as usize + CHECKSUM_SIZE as usize;

            // Step 1: Create blob with valid data
            let (blob, size) = context
                .open("test_partition", b"crc_len_test")
                .await
                .unwrap();

            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            (append, _) = append.append(&[0x42; 50]).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Step 2: Corrupt the CRC record to have len > page_size
            let (blob, size) = context
                .open("test_partition", b"crc_len_test")
                .await
                .unwrap();
            assert_eq!(size as usize, physical_page_size);

            // CRC record is at the end of the physical page
            let crc_offset = PAGE_SIZE.get() as u64;

            // Create a CRC record with len1 = 0xFFFF (65535), which is >> page_size (103)
            // Format: [len1_hi, len1_lo, crc1 (4 bytes), len2_hi, len2_lo, crc2 (4 bytes)]
            let bad_crc_record: [u8; 12] = [
                0xFF, 0xFF, // len1 = 65535 (way too large)
                0xDE, 0xAD, 0xBE, 0xEF, // crc1 (garbage)
                0x00, 0x00, // len2 = 0
                0x00, 0x00, 0x00, 0x00, // crc2 = 0
            ];
            blob.write_at(crc_offset, bad_crc_record.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Step 3: Opening the blob should NOT panic
            let result = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone()).await;

            // Either returns InvalidChecksum error OR truncates the corrupted data
            // (both are acceptable behaviors, but panicking is NOT acceptable)
            match result {
                Ok(append) => {
                    // If it opens successfully, the corrupted page should have been truncated
                    let recovered_size = append.size();
                    assert_eq!(
                        recovered_size, 0,
                        "Corrupted page should be truncated, size should be 0"
                    );
                }
                Err(e) => {
                    // Error is also acceptable
                    assert!(
                        matches!(e, crate::Error::InvalidChecksum),
                        "Expected InvalidChecksum error, got: {:?}",
                        e
                    );
                }
            }
        });
    }

    #[test]
    fn test_corrupted_crc_both_slots_len_too_large() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));

            // Step 1: Create blob with valid data
            let (blob, size) = context
                .open("test_partition", b"crc_both_bad")
                .await
                .unwrap();

            let mut append = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone())
                .await
                .unwrap();

            (append, _) = append.append(&[0x42; 50]).await.unwrap();
            append = append.sync().await.unwrap();
            drop(append);

            // Step 2: Corrupt BOTH CRC slots to have len > page_size
            let (blob, size) = context
                .open("test_partition", b"crc_both_bad")
                .await
                .unwrap();

            let crc_offset = PAGE_SIZE.get() as u64;

            // Both slots have len > page_size
            let bad_crc_record: [u8; 12] = [
                0x01, 0x00, // len1 = 256 (> 103)
                0xDE, 0xAD, 0xBE, 0xEF, // crc1 (garbage)
                0x02, 0x00, // len2 = 512 (> 103)
                0xCA, 0xFE, 0xBA, 0xBE, // crc2 (garbage)
            ];
            blob.write_at(crc_offset, bad_crc_record.to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();

            // Step 3: Opening should NOT panic
            let result = Writer::new(blob, size, BUFFER_SIZE, cache_ref.clone()).await;

            match result {
                Ok(append) => {
                    // Corrupted page truncated
                    assert_eq!(append.size(), 0);
                }
                Err(e) => {
                    assert!(
                        matches!(e, crate::Error::InvalidChecksum),
                        "Expected InvalidChecksum, got: {:?}",
                        e
                    );
                }
            }
        });
    }

    /// Readers observe buffered (not yet flushed) bytes through both async and sync read paths.
    #[test_traced("DEBUG")]
    fn test_reader_sees_buffered_bytes() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rdr_buf").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Writer::new(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let data: Vec<u8> = (0u8..50).collect();
            (writer, _) = writer.append(&data).await.unwrap();

            // No flush or sync has happened; reads must still see the buffered bytes.
            assert_eq!(writer.size(), 50);
            let read = writer.read_at(0, 50).await.unwrap().coalesce();
            assert_eq!(read.as_ref(), data.as_slice());

            let mut buf = vec![0u8; 10];
            assert!(writer.try_read_sync_into(&mut buf, 20));
            assert_eq!(buf, data[20..30]);
        });
    }

    /// Recovery rejects reads past the selected end and preserves the retained bytes.
    #[test_traced("DEBUG")]
    fn test_recovery_read_past_truncated_end_errors_cleanly() {
        let executor = deterministic::Runner::default();
        executor.start(|context: deterministic::Context| async move {
            let (blob, blob_size) = context.open("test_partition", b"rdr_rsz").await.unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(BUFFER_SIZE));
            let mut writer = Recovery::open(blob, blob_size, BUFFER_SIZE, cache_ref)
                .await
                .unwrap();

            let page_size = PAGE_SIZE.get() as usize;
            let data: Vec<u8> = (0u8..=255).cycle().take(page_size * 2).collect();
            (writer, _) = writer.append(&data).await.unwrap();
            writer = writer.sync().await.unwrap();
            assert_eq!(writer.size(), (page_size * 2) as u64);

            // Shrink below the last observed size.
            let new_size = (page_size / 2) as u64;
            writer = writer.truncate(new_size).await.unwrap();

            // Reads past the new size fail cleanly.
            let err = writer
                .read_at(new_size, page_size)
                .await
                .expect_err("read past truncated end must fail");
            assert!(matches!(err, Error::BlobInsufficientLength));

            // Reads within the new size return the retained prefix, not stale cached bytes.
            let read = writer
                .read_at(0, new_size as usize)
                .await
                .unwrap()
                .coalesce();
            assert_eq!(read.as_ref(), &data[..new_size as usize]);
        });
    }
}
