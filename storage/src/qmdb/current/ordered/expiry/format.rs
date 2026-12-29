//! Private checkpoint and write-ahead formats. Journal frames already have a checksum.

use super::{Batch, Db, Error, Header, Operation, Policy, Snapshot, auth::Summary};
use crate::{mmb, qmdb::current::grafting};
use bytes::{Buf as _, Bytes};
use commonware_codec::{Buf, Copying, FixedSize, ReadExt as _, Write as _, varint::UInt};
use commonware_cryptography::sha256::Digest;
use commonware_utils::bitmap::Prunable;
use std::collections::VecDeque;

#[derive(Clone, Copy)]
pub(super) struct Checkpoint {
    pub header: Header,
    pub slot: u8,
    pub digest: Digest,
}

#[derive(Clone, Copy)]
pub(super) struct Manifest {
    pub tip: Header,
    pub checkpoint: Checkpoint,
    pub start: u64,
}

fn write_tip(header: Header, dst: &mut Vec<u8>) {
    header.root.write(dst);
    header.size.write(dst);
    header.live_boundary.write(dst);
    header.height.write(dst);
}

fn read_tip(buf: &mut impl Buf, header: Header) -> Result<Header, Error> {
    let tip = Header {
        root: Digest::read(buf)?,
        size: u64::read(buf)?,
        live_boundary: u64::read(buf)?,
        height: u64::read(buf)?,
        ..header
    };
    if !mmb::Location::new(tip.size).is_valid()
        || tip.size == 0
        || tip.live_boundary > tip.size
        || tip.activation_floor >= tip.activation_size
        || tip.activation_size > tip.size
        || tip.height > tip.size - tip.activation_size
    {
        return Err(Error::Snapshot);
    }
    Ok(tip)
}

impl Manifest {
    pub fn encode<const N: usize>(&self) -> Bytes {
        let mut out = Vec::new();
        (N as u64).write(&mut out);
        self.tip.policy.renewal.write(&mut out);
        self.tip.policy.lifetime.write(&mut out);
        self.tip.activation_floor.write(&mut out);
        self.tip.activation_size.write(&mut out);
        self.start.write(&mut out);
        write_tip(self.tip, &mut out);
        write_tip(self.checkpoint.header, &mut out);
        self.checkpoint.slot.write(&mut out);
        self.checkpoint.digest.write(&mut out);
        out.into()
    }

    pub fn decode<const N: usize>(mut buf: Bytes) -> Result<Self, Error> {
        if u64::read(&mut buf)? != N as u64 {
            return Err(Error::Storage("chunk width mismatch"));
        }
        let policy = Policy {
            renewal: u64::read(&mut buf)?,
            lifetime: u64::read(&mut buf)?,
        };
        policy.validate()?;
        let base = Header {
            policy,
            activation_floor: u64::read(&mut buf)?,
            activation_size: u64::read(&mut buf)?,
            live_boundary: 0,
            root: Digest([0; 32]),
            height: 0,
            size: 0,
        };
        let start = u64::read(&mut buf)?;
        let tip = read_tip(&mut buf, base)?;
        let header = read_tip(&mut buf, base)?;
        let slot = u8::read(&mut buf)?;
        let digest = Digest::read(&mut buf)?;
        if slot > 1
            || header.height > tip.height
            || header.size > tip.size
            || start > tip.live_boundary
            || !start.is_multiple_of(Summary::<N>::WIDTH)
            || start > root_end::<N>(header.size)
            || buf.has_remaining()
        {
            return Err(Error::Snapshot);
        }
        Ok(Self {
            tip,
            checkpoint: Checkpoint {
                header,
                slot,
                digest,
            },
            start,
        })
    }
}

pub(super) fn root_end<const N: usize>(size: u64) -> u64 {
    grafting::graftable_chunks::<mmb::Family>(size, grafting::height::<N>()) * Summary::<N>::WIDTH
}

// Encode increasing offsets as gaps. Zero represents the immediately following bit.
fn gaps(indices: impl IntoIterator<Item = u64>, out: &mut Vec<u8>) {
    let mut next = 0;
    for loc in indices {
        UInt(loc - next).write(out);
        next = loc + 1;
    }
}

fn next_bit(buf: &mut impl Buf, next: &mut u64, limit: u64) -> Result<u64, Error> {
    let gap = UInt::<u64>::read(buf)?.0;
    let loc = next
        .checked_add(gap)
        .filter(|&loc| loc < limit)
        .ok_or(Error::Snapshot)?;
    *next = loc + 1;
    Ok(loc)
}

impl<const N: usize> Batch<N> {
    /// Bytes journaled per block before framing, including its recovery tip.
    pub fn diff(&self) -> Bytes {
        let mut out = Vec::new();
        write_tip(self.header, &mut out);
        gaps(self.clears.iter().copied(), &mut out);
        out.into()
    }
}

pub(super) fn diff_header(buf: &mut Bytes, parent: Header) -> Result<Header, Error> {
    let tip = read_tip(buf, parent)?;
    if tip.height != parent.height + 1
        || tip.size <= parent.size
        || tip.live_boundary < parent.live_boundary
    {
        return Err(Error::Snapshot);
    }
    Ok(tip)
}

pub(super) fn roll_forward<const N: usize>(
    bits: &mut Prunable<N>,
    mut buf: Bytes,
    parent: Header,
    start: u64,
    log: &VecDeque<Operation>,
) -> Result<Header, Error> {
    let tip = diff_header(&mut buf, parent)?;
    let mut next = 0;
    while buf.has_remaining() {
        let loc = next_bit(&mut buf, &mut next, parent.size)?;
        if !bits.get_bit(loc) {
            return Err(Error::Snapshot);
        }
        bits.set_bit(loc, false);
    }
    // The previous commit is always the last clear.
    if next != parent.size {
        return Err(Error::Snapshot);
    }
    for loc in parent.size..tip.size {
        let offset = usize::try_from(loc.checked_sub(start).ok_or(Error::Snapshot)?)
            .map_err(|_| Error::Size)?;
        let op = log.get(offset).ok_or(Error::Snapshot)?;
        if matches!(op, Operation::Commit(..)) != (loc + 1 == tip.size) {
            return Err(Error::Snapshot);
        }
        bits.push(!matches!(op, Operation::Delete(_)));
    }
    Ok(tip)
}

// Each chunk has a varint byte length. Exactly N denotes dense data. Shorter
// lengths denote a stream of gap-coded set bits, including zero bytes for an empty chunk.
pub(super) fn pack<const N: usize>(chunk: &[u8; N], out: &mut Vec<u8>) {
    let mut sparse = Vec::new();
    gaps(
        chunk.iter().enumerate().flat_map(|(i, &byte)| {
            let mut bits = byte;
            std::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let bit = i as u64 * 8 + u64::from(bits.trailing_zeros());
                bits &= bits - 1;
                Some(bit)
            })
        }),
        &mut sparse,
    );
    let data = if sparse.len() < N {
        sparse.as_slice()
    } else {
        chunk.as_slice()
    };
    UInt(data.len() as u64).write(out);
    out.extend_from_slice(data);
}

fn encode_summary<const N: usize>(roots: &[Digest], bits: &Prunable<N>) -> Vec<u8> {
    let mut out = Vec::new();
    for root in roots {
        root.write(&mut out);
    }
    for i in 0..bits.chunks_len() {
        pack(bits.get_chunk(i), &mut out);
    }
    out
}

impl<const N: usize> Snapshot<N> {
    /// Encode the immutable roots of omitted chunks followed by the complete
    /// activity bitmap. Each chunk uses the shorter of dense and gap coding.
    pub fn summary_bytes(&self) -> Bytes {
        encode_summary(&self.roots, &self.bits).into()
    }
}

impl<const N: usize> Db<N> {
    pub(super) fn checkpoint_bytes(&self) -> Vec<u8> {
        encode_summary(&self.summary.roots, &self.summary.bits)
    }

    /// Sync from a packed summary and the matching log suffix. The header
    /// must be authenticated separately before calling this method.
    pub fn sync_packed(
        header: Header,
        data: &[u8],
        log: VecDeque<Operation>,
    ) -> Result<Self, Error> {
        let start = header
            .size
            .checked_sub(log.len() as u64)
            .ok_or(Error::Snapshot)?;
        if !mmb::Location::new(header.size).is_valid()
            || start > header.live_boundary
            || !start.is_multiple_of(Summary::<N>::WIDTH)
            || start > root_end::<N>(header.size)
        {
            return Err(Error::Snapshot);
        }
        let (bits, roots) = unpack(data, header.size, start, start)?;
        Self::sync(header, Snapshot { bits, roots, log })
    }
}

pub(super) fn unpack<const N: usize>(
    data: &[u8],
    size: u64,
    root_limit: u64,
    start: u64,
) -> Result<(Prunable<N>, Vec<Digest>), Error> {
    let mut buf = Copying(data);
    let width = Summary::<N>::WIDTH;
    let roots = root_limit / width;
    let chunks = size.div_ceil(width);
    if roots > (data.len() / Digest::SIZE) as u64 || chunks > data.len() as u64 {
        return Err(Error::Snapshot);
    }
    let mut prefix = Vec::new();
    for i in 0..roots {
        let root = Digest::read(&mut buf)?;
        if i < start / width {
            prefix.push(root);
        }
    }
    let mut bits = Prunable::new();
    for i in 0..chunks {
        let len = usize::try_from(UInt::<u64>::read(&mut buf)?.0).map_err(|_| Error::Size)?;
        if len > N || len > buf.remaining() {
            return Err(Error::Snapshot);
        }
        let (bytes, rest) = buf.0.split_at(len);
        buf = Copying(rest);
        let mut chunk = [0; N];
        if len == N {
            chunk.copy_from_slice(bytes);
        } else {
            let mut gaps = Copying(bytes);
            let mut next = 0;
            while gaps.has_remaining() {
                let bit = next_bit(&mut gaps, &mut next, width)? as usize;
                chunk[bit / 8] |= 1 << (bit % 8);
            }
        }
        bits.push_chunk(&chunk);
        if i + 1 == chunks {
            if (size..bits.len()).any(|loc| bits.get_bit(loc)) {
                return Err(Error::Snapshot);
            }
            bits.truncate(size);
        }
    }
    if buf.has_remaining() {
        return Err(Error::Snapshot);
    }
    Ok((bits, prefix))
}
