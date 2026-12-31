//! Private checkpoint, manifest and bitmap diff formats.

use super::{Batch, Db, Error, Header, Operation, Policy, Snapshot, auth::Summary};
use crate::{merkle::Family as _, mmb, qmdb::current::grafting};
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

pub(super) struct Manifest {
    pub tip: Header,
    pub checkpoint: Checkpoint,
    pub start: u64,
    pub pinned_nodes: Vec<Digest>,
}

// A validated start fixes both the positions and the number of digests.
fn read_pins(buf: &mut impl Buf, start: u64) -> Result<Vec<Digest>, Error> {
    mmb::Family::nodes_to_pin(mmb::Location::new(start))
        .map(|_| Ok(Digest::read(buf)?))
        .collect()
}

fn write_tip(header: Header, dst: &mut Vec<u8>) {
    header.root.write(dst);
    header.size.write(dst);
    header.live_boundary.write(dst);
    header.height.write(dst);
}

pub(super) fn read_tip(buf: &mut impl Buf, header: Header) -> Result<Header, Error> {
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
        // Version 2 fixes the physical journal layout and records the proof policy.
        2u8.write(&mut out);
        (N as u64).write(&mut out);
        self.tip.policy.renewal.write(&mut out);
        self.tip.policy.lifetime.write(&mut out);
        self.tip.policy.max_witness_bytes.write(&mut out);
        self.tip.policy.short_witnesses_from.write(&mut out);
        self.tip.activation_floor.write(&mut out);
        self.tip.activation_size.write(&mut out);
        self.start.write(&mut out);
        write_tip(self.tip, &mut out);
        write_tip(self.checkpoint.header, &mut out);
        self.checkpoint.slot.write(&mut out);
        self.checkpoint.digest.write(&mut out);
        for pin in &self.pinned_nodes {
            pin.write(&mut out);
        }
        out.into()
    }

    pub fn decode<const N: usize>(mut buf: Bytes) -> Result<Self, Error> {
        if u8::read(&mut buf)? != 2 {
            return Err(Error::Storage("unsupported expiry format"));
        }
        if u64::read(&mut buf)? != N as u64 {
            return Err(Error::Storage("chunk width mismatch"));
        }
        let policy = Policy {
            renewal: u64::read(&mut buf)?,
            lifetime: u64::read(&mut buf)?,
            max_witness_bytes: u32::read(&mut buf)?,
            short_witnesses_from: Option::<u64>::read(&mut buf)?,
        };
        policy.validate::<N>()?;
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
            || start > header.live_boundary
            || header.live_boundary > tip.live_boundary
            || !start.is_multiple_of(Summary::<N>::WIDTH)
            || start > root_end::<N>(header.size)
        {
            return Err(Error::Snapshot);
        }
        let pinned_nodes = read_pins(&mut buf, start)?;
        if buf.has_remaining() {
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
            pinned_nodes,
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
        // Prior clears end with the old commit. New deletes are the only
        // operations born inactive, and follow that commit in location order.
        let deletes = (self.parent.size..)
            .zip(&self.items)
            .filter_map(|(loc, op)| matches!(op, Operation::Delete(_)).then_some(loc));
        gaps(self.clears.iter().copied().chain(deletes), &mut out);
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

/// Merge a complete diff without reading operation bytes. The target bounds
/// expansion even if a corrupted frame advertises an impossible jump.
pub(super) fn roll_forward<const N: usize>(
    bits: &mut Prunable<N>,
    mut buf: Bytes,
    parent: Header,
    target: Header,
) -> Result<Header, Error> {
    let tip = diff_header(&mut buf, parent)?;
    if bits.len() != parent.size || tip.size > target.size || tip.height > target.height {
        return Err(Error::Snapshot);
    }
    let mut next = 0;
    // Old locations end at the previous commit, which must be cleared.
    while next < parent.size {
        let loc = next_bit(&mut buf, &mut next, parent.size)?;
        if loc < bits.pruned_bits() || !bits.get_bit(loc) {
            return Err(Error::Snapshot);
        }
        bits.set_bit(loc, false);
    }
    // Every remaining gap names a delete. The new commit is always set.
    while buf.has_remaining() {
        let delete = next_bit(&mut buf, &mut next, tip.size - 1)?;
        while bits.len() < delete {
            bits.push(true);
        }
        bits.push(false);
    }
    while bits.len() < tip.size {
        bits.push(true);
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

pub(super) struct Image<const N: usize> {
    pub bits: Prunable<N>,
    pub roots: Vec<Digest>,
    pub grafted_pins: Vec<Digest>,
}

pub(super) fn encode_summary<'a, const N: usize>(
    grafted_pins: &[Digest],
    roots: impl IntoIterator<Item = &'a Digest>,
    bits: &Prunable<N>,
    out: &mut Vec<u8>,
) {
    UInt(bits.pruned_chunks() as u64).write(out);
    for pin in grafted_pins {
        pin.write(out);
    }
    for root in roots {
        root.write(out);
    }
    for i in bits.pruned_chunks()..bits.chunks_len() {
        pack(bits.get_chunk(i), out);
    }
}

impl<const N: usize> Snapshot<N> {
    /// Encode both sets of pins, proof roots of omitted chunks and the activity
    /// bitmap. Each chunk uses the shorter of dense and gap coding.
    pub fn summary_bytes(&self) -> Bytes {
        let mut out = Vec::new();
        for pin in &self.pinned_nodes {
            pin.write(&mut out);
        }
        encode_summary(&self.grafted_pins, &self.roots, &self.bits, &mut out);
        out.into()
    }
}

impl<const N: usize> Db<N> {
    pub(super) fn checkpoint_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let roots = &self.summary.roots;
        encode_summary(
            &self.summary.grafted_pins,
            roots.range(roots.start..roots.end()),
            &self.summary.bits,
            &mut out,
        );
        out
    }

    /// Sync from a packed summary and the matching log suffix. The header
    /// must be authenticated separately before calling this method.
    pub fn sync_packed(
        header: Header,
        data: &[u8],
        log: VecDeque<Operation>,
    ) -> Result<Self, Error> {
        header.policy.validate::<N>()?;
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
        let mut buf = Copying(data);
        let pinned_nodes = read_pins(&mut buf, start)?;
        let Image {
            bits,
            roots,
            grafted_pins,
        } = unpack(buf.0, header, start, start)?;
        Self::sync(
            header,
            Snapshot {
                bits,
                roots,
                pinned_nodes,
                grafted_pins,
                log,
            },
        )
    }
}

pub(super) fn unpack<const N: usize>(
    data: &[u8],
    header: Header,
    root_limit: u64,
    start: u64,
) -> Result<Image<N>, Error> {
    let mut buf = Copying(data);
    let width = Summary::<N>::WIDTH;
    let size = header.size;
    let base = UInt::<u64>::read(&mut buf)?.0;
    if base > start / width || base > header.activation_floor / width || start > root_limit {
        return Err(Error::Snapshot);
    }
    let grafted_pins = read_pins(&mut buf, base)?;
    let omitted = header.policy.root_count(base);
    let roots = header.policy.root_count(root_limit / width) - omitted;
    let keep = header.policy.root_count(start / width) - omitted;
    let chunks = size.div_ceil(width);
    if roots > (data.len() / Digest::SIZE) as u64 || chunks - base > data.len() as u64 {
        return Err(Error::Snapshot);
    }
    let mut prefix = Vec::new();
    for i in 0..roots {
        let root = Digest::read(&mut buf)?;
        if i < keep {
            prefix.push(root);
        }
    }
    let mut bits =
        Prunable::new_with_pruned_chunks(usize::try_from(base).map_err(|_| Error::Size)?)
            .map_err(|_| Error::Snapshot)?;
    for i in base..chunks {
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
    Ok(Image {
        bits,
        roots: prefix,
        grafted_pins,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmdb::current::ordered::expiry::{Action, Transaction};

    #[test]
    fn manifest_requires_a_self_consistent_recovery_range() {
        let genesis = Db::<1>::new(Policy::default()).unwrap().header();
        let header = |height, size, live_boundary| Header {
            height,
            size,
            live_boundary,
            ..genesis
        };
        let tip = header(4, 40, 24);
        let old = header(2, 24, 16);
        let encode = |tip, header: Header, start, slot| {
            Manifest {
                tip,
                checkpoint: Checkpoint {
                    header,
                    slot,
                    digest: header.root,
                },
                start,
                pinned_nodes: mmb::Family::nodes_to_pin(mmb::Location::new(start))
                    .map(|_| header.root)
                    .collect(),
            }
            .encode::<1>()
        };
        let good = encode(tip, old, 16, 0);
        assert_eq!(Manifest::decode::<1>(good.clone()).unwrap().tip, tip);
        assert!(Manifest::decode::<32>(good.clone()).is_err());
        let mut wrong_version = good.to_vec();
        wrong_version[0] = 0;
        assert!(Manifest::decode::<1>(wrong_version.into()).is_err());
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert!(Manifest::decode::<1>(trailing.into()).is_err());
        for invalid in [
            encode(tip, old, 0, 2),                // nonexistent checkpoint slot
            encode(tip, header(5, 24, 16), 0, 0),  // future checkpoint
            encode(tip, header(2, 41, 16), 0, 0),  // log past the tip
            encode(tip, old, 24, 0),               // pruned live records
            encode(tip, header(2, 32, 25), 0, 0),  // receding live boundary
            encode(tip, old, 9, 0),                // partial chunk
            encode(tip, header(2, 16, 16), 16, 0), // pending chunk
        ] {
            assert!(matches!(
                Manifest::decode::<1>(invalid),
                Err(Error::Snapshot)
            ));
        }
    }

    #[test]
    fn diffs_must_advance_one_block_and_clear_only_current_records() {
        let base = Db::<1>::new(Policy::default()).unwrap().header();
        let parent = Header {
            size: 12,
            height: 2,
            live_boundary: 8,
            ..base
        };
        let tip = Header {
            size: 15,
            height: 3,
            ..parent
        };
        let mut bits = Prunable::<1>::new_with_pruned_chunks(1).unwrap();
        for bit in [true, false, true, true] {
            bits.push(bit);
        }
        let apply = |header, clears: &[u64]| {
            let mut buf = Vec::new();
            write_tip(header, &mut buf);
            gaps(clears.iter().copied(), &mut buf);
            let mut copy = bits.clone();
            roll_forward(&mut copy, buf.into(), parent, tip)?;
            Ok::<_, Error>(copy)
        };
        // The new block contains an update, a delete, then its commit.
        let next = apply(tip, &[8, 11, 13]).unwrap();
        assert!(next.get_bit(12) && !next.get_bit(13) && next.get_bit(14));
        for loc in [7, 9] {
            assert!(apply(tip, &[loc, 11]).is_err());
        }
        for invalid in [
            Header {
                size: u64::MAX,
                ..tip
            },
            Header { size: 0, ..tip },
            Header {
                live_boundary: 16,
                ..tip
            },
            Header { height: 15, ..tip },
            Header { height: 4, ..tip },
            Header { size: 12, ..tip },
            Header {
                live_boundary: 7,
                ..tip
            },
        ] {
            assert!(matches!(apply(invalid, &[11]), Err(Error::Snapshot)));
        }
    }

    #[test]
    fn diffs_rebuild_activity_without_operations() {
        let mut db = Db::<1>::new(Policy::default()).unwrap();
        let mut bits = db.snapshot().bits;
        let key = |n| Digest([n; 32]);
        let put = |n| Action::Put(key(n), Bytes::new());
        for actions in [
            (1..=16).map(put).collect(),
            vec![Action::Delete(key(2)), Action::Delete(key(3)), put(9)],
            vec![],
            vec![Action::Delete(key(12)), put(2)],
        ] {
            let tx = Transaction {
                actions,
                revert: false,
            };
            let parent = db.header();
            let batch = db.prepare(&[tx], &[]).unwrap();
            let tip = batch.header();
            let diff = batch.diff();
            // A missing old tip or a cleared new tip is never a complete diff.
            let mut invalid = Vec::new();
            write_tip(tip, &mut invalid);
            assert!(roll_forward(&mut bits.clone(), invalid.clone().into(), parent, tip).is_err());
            gaps([parent.size - 1, tip.size - 1], &mut invalid);
            assert!(roll_forward(&mut bits.clone(), invalid.into(), parent, tip).is_err());
            assert!(roll_forward(&mut bits.clone(), diff.clone(), parent, parent).is_err());
            db.apply(batch).unwrap();
            assert_eq!(roll_forward(&mut bits, diff, parent, tip).unwrap(), tip);
            let actual = db.snapshot().bits;
            assert_eq!(bits.len(), actual.len());
            assert!((0..tip.size).all(|loc| bits.get_bit(loc) == actual.get_bit(loc)));
        }
    }
}
