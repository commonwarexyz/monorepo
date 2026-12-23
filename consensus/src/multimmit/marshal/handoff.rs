//! Durable boundary between two native Marshal segments.
//!
//! A [Handoff] persists the verified decision and writes any selected payment
//! tail to disk, in bounded memory, before offering any part of it. The original
//! signatures stay in an immutable record. A fixed-width blob holds one
//! checksummed digest per global tail position, and progress is committed only
//! after the complete tail is synced. An empty tail still has one application
//! boundary.

use super::{
    OutputIndex,
    store::{self, record::DurableRecord},
};
use crate::{
    Epochable as _,
    multimmit::{
        config::Protocol,
        epoch::{Candidate, Error, Selected, TailRange},
        types::{BlockRef, CertificateId, TransactionBlockHeader},
    },
    types::{Epoch, Height},
};
use bytes::{BufMut, Bytes};
use commonware_codec::{
    Buf, Copying, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt, Write,
};
use commonware_cryptography::{Digest, Hasher};
use commonware_cryptography_crc::{self as crc32, Crc32};
use commonware_runtime::{Blob as _, ReadOptions, WriteOptions};
use commonware_storage::Context;
use core::{future::Future, marker::PhantomData};

/// Version byte leading every persisted progress record.
const PROGRESS_VERSION: u8 = 1;

/// Version byte leading every persisted tail blob header and slot checksum.
const TAIL_BLOB_VERSION: u8 = 1;

/// Blob name storing fixed-width payment tail digests for one epoch.
///
/// ```text
/// header:  version | candidate ID | tail length | crc32
/// slot i:  digest | crc32(version, candidate ID, i, digest)
/// ```
const TAIL_BLOB_NAME: &[u8] = b"tail";

/// Maximum slots buffered in memory during a reverse parent walk (about 9 KiB for 32-byte
/// digests).
const CHUNK_SLOTS: usize = 256;

/// Bytes reserved below the runtime blob offset limit (`i64::MAX`) for runtime headers.
const BLOB_HEADER_MARGIN: u64 = 4096;

/// The next obligation across a change of committee. Acknowledge after
/// durably applying the block or recording the boundary in application state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery<D: Digest> {
    /// Fetch this exact block from the transferred boundary data. The old
    /// Marshal can also serve it if it acquired this unplaced block.
    Payment {
        /// Next global block position.
        index: OutputIndex,
        /// Old chain, height and digest.
        block: BlockRef<D>,
    },
    /// Marks completion of the old stream, including an empty payment suffix.
    End {
        /// Epoch whose input ended.
        epoch: Epoch,
        /// Last global block position.
        through: OutputIndex,
        /// Selected closing proof.
        proof: CertificateId<D>,
    },
}

/// The application attempted to cross an inconsistent boundary or storage failed.
#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    /// The last delivered prefix or the selected proof disagrees.
    #[error(transparent)]
    Transition(#[from] Error),
    /// Boundary storage failed.
    #[error("handoff storage failed")]
    Storage(#[source] super::types::Failure),
}

impl From<store::Error> for HandoffError {
    fn from(error: store::Error) -> Self {
        Self::Storage(super::types::Failure::from(super::types::Cause::Storage(
            error,
        )))
    }
}

/// Persisted handoff progress record, written only once the full tail blob is durable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Progress<D: Digest> {
    candidate_id: D,
    tail_len: u64,
    acknowledged: u64,
}

impl<D: Digest> Write for Progress<D> {
    fn write(&self, buf: &mut impl BufMut) {
        PROGRESS_VERSION.write(buf);
        self.candidate_id.write(buf);
        self.tail_len.write(buf);
        self.acknowledged.write(buf);
    }
}

impl<D: Digest> Read for Progress<D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let version = u8::read(buf)?;
        if version != PROGRESS_VERSION {
            return Err(CodecError::InvalidEnum(version));
        }
        let candidate_id = D::read(buf)?;
        let tail_len = u64::read(buf)?;
        let acknowledged = u64::read(buf)?;
        let max_ack = tail_len.checked_add(1).ok_or(CodecError::Invalid(
            "consensus::multimmit::marshal::handoff::Progress",
            "tail length overflow",
        ))?;
        if acknowledged > max_ack {
            return Err(CodecError::Invalid(
                "consensus::multimmit::marshal::handoff::Progress",
                "acknowledged exceeds tail bounds",
            ));
        }
        Ok(Self {
            candidate_id,
            tail_len,
            acknowledged,
        })
    }
}

impl<D: Digest> FixedSize for Progress<D> {
    const SIZE: usize = u8::SIZE + D::SIZE + u64::SIZE + u64::SIZE;
}

const fn tail_header_size<D: Digest>() -> usize {
    u8::SIZE + D::SIZE + u64::SIZE + crc32::Digest::SIZE
}

const fn tail_slot_size<D: Digest>() -> usize {
    D::SIZE + crc32::Digest::SIZE
}

fn slot_offset<D: Digest>(pos: u64) -> Result<u64, Error> {
    let slot_bytes = pos
        .checked_mul(tail_slot_size::<D>() as u64)
        .ok_or(Error::Overflow)?;
    let offset = (tail_header_size::<D>() as u64)
        .checked_add(slot_bytes)
        .ok_or(Error::Overflow)?;
    if offset > (i64::MAX as u64) - BLOB_HEADER_MARGIN {
        return Err(Error::Overflow);
    }
    Ok(offset)
}

fn encode_header<D: Digest>(candidate_id: D, tail_len: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(tail_header_size::<D>());
    TAIL_BLOB_VERSION.write(&mut buf);
    candidate_id.write(&mut buf);
    tail_len.write(&mut buf);
    Crc32::checksum(&buf).write(&mut buf);
    buf
}

fn verify_header<D: Digest>(
    bytes: &[u8],
    candidate_id: D,
    tail_len: u64,
) -> Result<(), store::Error> {
    if bytes.len() != tail_header_size::<D>() {
        return Err(store::Error::Inconsistent("handoff tail header truncated"));
    }
    let expected_crc = Crc32::checksum(&bytes[..bytes.len() - crc32::Digest::SIZE]);
    let mut reader = Copying(bytes);
    let version = u8::read(&mut reader)?;
    let stored_id = D::read(&mut reader)?;
    let stored_len = u64::read(&mut reader)?;
    let stored_crc = u32::read(&mut reader)?;
    if version != TAIL_BLOB_VERSION
        || stored_crc != expected_crc
        || stored_id != candidate_id
        || stored_len != tail_len
    {
        return Err(store::Error::Inconsistent(
            "handoff tail header is corrupt or mismatched",
        ));
    }
    Ok(())
}

fn slot_crc<D: Digest>(candidate_id: D, pos: u64, digest: D) -> u32 {
    let pos_bytes = pos.to_be_bytes();
    Crc32::hash(&[
        &[TAIL_BLOB_VERSION],
        candidate_id.as_ref(),
        &pos_bytes,
        digest.as_ref(),
    ])
    .as_u32()
}

fn decode_slot<D: Digest>(bytes: &[u8], candidate_id: D, pos: u64) -> Result<D, store::Error> {
    if bytes.len() != tail_slot_size::<D>() {
        return Err(store::Error::Inconsistent("handoff tail slot truncated"));
    }
    let mut reader = Copying(bytes);
    let digest = D::read(&mut reader)?;
    let stored_crc = u32::read(&mut reader)?;
    if stored_crc != slot_crc(candidate_id, pos, digest) {
        return Err(store::Error::Inconsistent(
            "handoff tail slot checksum mismatch",
        ));
    }
    Ok(digest)
}

/// Contiguous slice of global tail positions belonging to one payment chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TailSegment<D: Digest> {
    start_pos: u64,
    end_pos: u64,
    range: TailRange<D>,
}

fn build_segments<D: Digest>(candidate: &Candidate<D>) -> Result<Vec<TailSegment<D>>, Error> {
    let mut segments = Vec::new();
    let mut cursor = 0u64;
    for range in candidate.tail_ranges() {
        let end_pos = cursor.checked_add(range.blocks()).ok_or(Error::Overflow)?;
        segments.push(TailSegment {
            start_pos: cursor,
            end_pos,
            range,
        });
        cursor = end_pos;
    }
    if cursor != candidate.tail_len() {
        return Err(Error::Proof);
    }
    Ok(segments)
}

/// Collects up to [CHUNK_SLOTS] contiguous tail slots in descending position
/// order, filling from the back, and writes them to the tail blob as one chunk.
struct ChunkBuffer<D: Digest> {
    bytes: Vec<u8>,
    cap_slots: usize,
    start_slot: usize,
    first_pos: u64,
    _digest: PhantomData<D>,
}

impl<D: Digest> ChunkBuffer<D> {
    fn new(tail_len: u64) -> Self {
        let cap_slots = usize::try_from(tail_len.min(CHUNK_SLOTS as u64)).unwrap_or(CHUNK_SLOTS);
        Self {
            bytes: vec![0u8; cap_slots * tail_slot_size::<D>()],
            cap_slots,
            start_slot: cap_slots,
            first_pos: 0,
            _digest: PhantomData,
        }
    }

    const fn is_empty(&self) -> bool {
        self.start_slot == self.cap_slots
    }

    const fn is_full(&self) -> bool {
        self.start_slot == 0
    }

    fn push_reverse(&mut self, candidate_id: D, pos: u64, digest: D) {
        debug_assert!(!self.is_full());
        self.start_slot -= 1;
        self.first_pos = pos;
        let slot_size = tail_slot_size::<D>();
        let dst = &mut self.bytes[self.start_slot * slot_size..(self.start_slot + 1) * slot_size];
        dst[..D::SIZE].copy_from_slice(digest.as_ref());
        dst[D::SIZE..].copy_from_slice(&slot_crc(candidate_id, pos, digest).to_be_bytes());
    }

    async fn flush<B: commonware_runtime::Blob>(&mut self, blob: &B) -> Result<(), HandoffError> {
        if self.is_empty() {
            return Ok(());
        }
        let offset = slot_offset::<D>(self.first_pos)?;
        let data = self.bytes[self.start_slot * tail_slot_size::<D>()..].to_vec();
        blob.write_at(offset, data, WriteOptions::default())
            .await
            .map_err(store::Error::Runtime)?;
        self.start_slot = self.cap_slots;
        Ok(())
    }
}

/// Walk the selected payment ranges from the last tip down, so global positions
/// descend contiguously from `tail_len - 1` to `0`. Writes bounded chunks, then
/// the header, and syncs before the caller commits progress.
async fn write_tail<H, B, F, Fut>(
    blob: &B,
    candidate: &Candidate<H::Digest>,
    segments: &[TailSegment<H::Digest>],
    mut fetch: F,
) -> Result<(), HandoffError>
where
    H: Hasher,
    B: commonware_runtime::Blob,
    F: FnMut(BlockRef<H::Digest>) -> Fut,
    Fut: Future<Output = Result<TransactionBlockHeader<H::Digest>, Error>>,
{
    let tail_len = candidate.tail_len();
    let candidate_id = candidate.id().get();
    let mut chunk = ChunkBuffer::<H::Digest>::new(tail_len);
    let mut pos = tail_len;

    for seg in segments.iter().rev() {
        let mut current = seg.range.tip();
        let floor = seg.range.floor();
        while current.height() > floor.height() {
            pos = pos.checked_sub(1).ok_or(Error::Proof)?;
            let parent = match candidate.embedded_parent(&current) {
                Some(parent) => parent,
                None => {
                    let header = fetch(current).await?;
                    if header.block_ref::<H>() != current
                        || header.epoch() != candidate.epoch()
                        || header.context().origin().is_some()
                        || header.context().reference().is_none()
                    {
                        return Err(Error::Proof.into());
                    }
                    header.parent_ref()
                }
            };
            if parent.chain() != current.chain()
                || parent.height().get().checked_add(1) != Some(current.height().get())
                || (parent.height() == floor.height() && parent != floor)
            {
                return Err(Error::Proof.into());
            }
            chunk.push_reverse(candidate_id, pos, current.digest());
            if chunk.is_full() {
                chunk.flush(blob).await?;
            }
            current = parent;
        }
        if current != floor {
            return Err(Error::Proof.into());
        }
    }

    if pos != 0 {
        return Err(
            store::Error::Inconsistent("handoff tail walk did not cover expected length").into(),
        );
    }
    chunk.flush(blob).await?;
    blob.write_at(
        0,
        encode_header(candidate_id, tail_len),
        WriteOptions::default(),
    )
    .await
    .map_err(store::Error::Runtime)?;
    blob.sync().await.map_err(store::Error::Runtime)?;
    Ok(())
}

/// Read the immutable link without reopening the mutable delivery state.
pub(super) async fn read_link<E: Context>(
    context: E,
    prefix: &str,
    old: Epoch,
    max_bytes: usize,
) -> Result<Option<(Bytes, Bytes)>, HandoffError> {
    if max_bytes == 0 {
        return Err(Error::Configuration.into());
    }
    let bound = RangeCfg::from(1..=max_bytes);
    let link = DurableRecord::<_, (Bytes, Bytes)>::init(
        context,
        format!("{prefix}_link_{}", old.get()),
        (bound, bound),
        None,
    )
    .await?;
    Ok(link.get()?.cloned())
}

/// Delivery state for one verified transition. Only one owner may open a
/// deployment's boundary partition at once, like the underlying Marshal stores.
pub struct Handoff<E: Context, D: Digest> {
    selected: Selected<D>,
    progress: DurableRecord<E, Progress<D>>,
    blob: Option<E::Blob>,
    segments: Vec<TailSegment<D>>,
    frozen_through: OutputIndex,
    tail_len: u64,
    acknowledged: u64,
    next: Option<Delivery<D>>,
}

impl<E: Context, D: Digest> Handoff<E, D> {
    /// Commit a verified decision once the complete frozen prefix is durable.
    /// A successor that did not run the old marshal must have acquired the
    /// prefix and its replay data before opening. Use one stable prefix for all epochs.
    ///
    /// Supply any missing payment tail ancestor headers via `fetch`. Headers
    /// embedded in the closing proof are used automatically, and reopening a
    /// committed handoff never calls `fetch`.
    pub async fn open<H, F, Fut>(
        context: E,
        prefix: &str,
        selected: Selected<D>,
        frozen_through: OutputIndex,
        fetch: F,
    ) -> Result<Self, HandoffError>
    where
        H: Hasher<Digest = D>,
        F: FnMut(BlockRef<D>) -> Fut,
        Fut: Future<Output = Result<TransactionBlockHeader<D>, Error>>,
    {
        let candidate = selected.candidate();
        let tail_len = candidate.tail_len();
        if frozen_through.get().checked_add(tail_len) != Some(candidate.through()) {
            return Err(Error::Missing.into());
        }
        let max_ack = tail_len.checked_add(1).ok_or(Error::Overflow)?;
        let expected_len = if tail_len > 0 {
            slot_offset::<D>(tail_len)?
        } else {
            0
        };
        let segments = build_segments(candidate)?;
        let epoch = candidate.epoch().get();
        let mut link = DurableRecord::<_, (Bytes, Bytes)>::init(
            context.child("decision"),
            format!("{prefix}_link_{epoch}"),
            (
                RangeCfg::from(1..=candidate.proof_limit),
                RangeCfg::from(1..=selected.witness_limit),
            ),
            None,
        )
        .await?;
        match link.get()? {
            Some((old, _)) if old != candidate.proof() => return Err(Error::Conflict.into()),
            Some(_) => {}
            None => {
                link.put_sync((candidate.proof().clone(), selected.witness().clone()))
                    .await?
            }
        }
        drop(link);

        let mut progress = DurableRecord::<_, Progress<D>>::init(
            context.child("progress"),
            format!("{prefix}_progress_{epoch}"),
            (),
            None,
        )
        .await?;
        let candidate_id = candidate.id().get();
        let tail_partition = format!("{prefix}_tail_{epoch}");
        let (blob, acknowledged) = match progress.get()? {
            Some(saved) => {
                if saved.candidate_id != candidate_id
                    || saved.tail_len != tail_len
                    || saved.acknowledged > max_ack
                {
                    return Err(Error::Conflict.into());
                }
                let blob = if tail_len > 0 {
                    let (blob, size) = context
                        .open(&tail_partition, TAIL_BLOB_NAME)
                        .await
                        .map_err(store::Error::Runtime)?;
                    if size != expected_len {
                        return Err(
                            store::Error::Inconsistent("handoff tail blob size mismatch").into(),
                        );
                    }
                    let header = blob
                        .read_at(0, tail_header_size::<D>(), ReadOptions::default())
                        .await
                        .map_err(store::Error::Runtime)?
                        .coalesce();
                    verify_header(header.as_ref(), candidate_id, tail_len)?;
                    Some(blob)
                } else {
                    None
                };
                (blob, saved.acknowledged)
            }
            None => {
                let blob = if tail_len > 0 {
                    let (blob, existing_len) = context
                        .open(&tail_partition, TAIL_BLOB_NAME)
                        .await
                        .map_err(store::Error::Runtime)?;
                    if existing_len != 0 {
                        blob.resize(0).await.map_err(store::Error::Runtime)?;
                    }
                    write_tail::<H, _, _, _>(&blob, candidate, &segments, fetch).await?;
                    Some(blob)
                } else {
                    None
                };
                progress
                    .put_sync(Progress {
                        candidate_id,
                        tail_len,
                        acknowledged: 0,
                    })
                    .await?;
                (blob, 0)
            }
        };

        let mut handoff = Self {
            selected,
            progress,
            blob,
            segments,
            frozen_through,
            tail_len,
            acknowledged,
            next: None,
        };
        handoff.next = handoff.load_pending().await?;
        Ok(handoff)
    }

    /// Read both original native proofs after restart. Authenticate the first
    /// with [super::epochs::Epochs::close] and the second with
    /// [super::epochs::Epochs::select] before opening the boundary.
    pub async fn proofs(
        context: E,
        prefix: &str,
        old: Epoch,
        max_bytes: usize,
    ) -> Result<Option<(Bytes, Bytes)>, HandoffError> {
        read_link(context, prefix, old, max_bytes).await
    }

    /// Returns the verified selection supplied to [Self::open]. A different
    /// witness can select the same candidate. Read the original with [Self::proofs].
    pub const fn selected(&self) -> &Selected<D> {
        &self.selected
    }

    /// Return the first unacknowledged item, including after a crash.
    pub const fn pending(&self) -> Option<Delivery<D>> {
        self.next
    }

    /// Record the application's acknowledgement of [Self::pending] before
    /// advancing. Fails if `item` is not the pending item.
    pub async fn acknowledge(mut self, item: Delivery<D>) -> Result<Self, HandoffError> {
        if self.next != Some(item) {
            return Err(Error::Conflict.into());
        }
        self.acknowledged = self.acknowledged.checked_add(1).ok_or(Error::Overflow)?;
        self.progress
            .put_sync(Progress {
                candidate_id: self.selected.candidate().id().get(),
                tail_len: self.tail_len,
                acknowledged: self.acknowledged,
            })
            .await?;
        self.next = self.load_pending().await?;
        Ok(self)
    }

    /// Construct the active protocol. Fails with [Error::Missing] until every
    /// boundary item is acknowledged.
    pub fn activate(&self, opening: Protocol<D>) -> Result<Protocol<D>, Error> {
        if self.pending().is_some() {
            return Err(Error::Missing);
        }
        opening.adopt(&self.selected)
    }

    async fn load_pending(&self) -> Result<Option<Delivery<D>>, HandoffError> {
        let c = self.selected.candidate();
        if self.acknowledged < self.tail_len {
            let blob = self
                .blob
                .as_ref()
                .ok_or(store::Error::Inconsistent("missing handoff tail blob"))?;
            let raw = blob
                .read_at(
                    slot_offset::<D>(self.acknowledged)?,
                    tail_slot_size::<D>(),
                    ReadOptions::default(),
                )
                .await
                .map_err(store::Error::Runtime)?
                .coalesce();
            let digest = decode_slot::<D>(raw.as_ref(), c.id().get(), self.acknowledged)?;
            let idx = self
                .segments
                .partition_point(|seg| seg.end_pos <= self.acknowledged);
            let seg = *self.segments.get(idx).ok_or(store::Error::Inconsistent(
                "handoff tail segment out of range",
            ))?;
            if self.acknowledged + 1 == seg.end_pos && digest != seg.range.tip().digest() {
                return Err(store::Error::Inconsistent("handoff tail tip digest mismatch").into());
            }
            let offset_in_seg = self.acknowledged - seg.start_pos;
            let height = seg
                .range
                .floor()
                .height()
                .get()
                .checked_add(1)
                .and_then(|h| h.checked_add(offset_in_seg))
                .ok_or(Error::Overflow)?;
            let index = self
                .frozen_through
                .get()
                .checked_add(1)
                .and_then(|i| i.checked_add(self.acknowledged))
                .ok_or(Error::Overflow)?;
            return Ok(Some(Delivery::Payment {
                index: OutputIndex::new(index),
                block: BlockRef::new(seg.range.chain(), Height::new(height), digest),
            }));
        }
        if self.acknowledged == self.tail_len {
            return Ok(Some(Delivery::End {
                epoch: c.epoch(),
                through: OutputIndex::new(c.through()),
                proof: c.id(),
            }));
        }
        Ok(None)
    }
}

#[cfg(test)]
pub(super) mod tests;
