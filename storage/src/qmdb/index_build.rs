//! Rebuild key indexes and activity bitmaps from the operations log.
//!
//! A build has two phases. It first replays the log, writing a small record for every keyed
//! operation into the bucket that owns the key's partition. It then sorts each bucket by key
//! and loads the newest operation for each key unless it is a delete. A build holds the record
//! of every keyed operation above the floor in memory until its bucket is sorted.
//!
//! The tasks that replay the log can also hash its operations for the journal's Merkle structure,
//! so that initialization reads the log once.

use super::Error;
use crate::{
    index::{
        Unordered as Index,
        partitioned::{PartitionRange, Partitioned},
    },
    journal::{
        Error as JournalError,
        authenticated::{Chunk, ChunkHasher, LeafSink},
        contiguous::Contiguous,
    },
    merkle::{self, Family, Location, hasher::Hasher as MerkleHasher},
    qmdb::operation::{Operation, ReadKey},
};
use commonware_codec::{Encode, Read, Viewing};
use commonware_runtime::{Error as RuntimeError, Handle, ReadOptions, Spawner, reschedule};
use commonware_utils::{
    bitmap::{Atomic, BitMap},
    sync::Mutex,
};
use core::{
    num::NonZeroUsize,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};
use futures::{StreamExt as _, pin_mut, stream::FuturesUnordered};
use std::{collections::BTreeMap, sync::Arc};

/// Operations per chunk of the log that a build task replays at a time, unless the journal
/// chooses the chunks (see [Scan]). Small in tests so ordinary logs span several chunks.
#[cfg(not(test))]
const DECODE_CHUNK: u64 = 1 << 17;
#[cfg(test)]
const DECODE_CHUNK: u64 = 64;

/// Target bytes of records per bucket in a build. A partitioned index splits into buckets of
/// about this size, whereas an unpartitioned index sorts all records in one bucket. Small in
/// tests so ordinary logs fill several buckets.
#[cfg(not(test))]
const BUCKET_BYTES: u64 = 128 << 20;
#[cfg(test)]
const BUCKET_BYTES: u64 = 4096;

/// Bytes of records below which a build does not shrink its buckets to give every task
/// one. Small in tests so ordinary logs sort on several tasks.
#[cfg(not(test))]
const MIN_BUCKET_BYTES: u64 = 1 << 20;
#[cfg(test)]
const MIN_BUCKET_BYTES: u64 = 512;

/// Bytes of records a decoder stages for one bucket before moving them into it, which keeps the
/// bucket's lock off the path of most operations. Small in tests so ordinary logs move several
/// times.
#[cfg(not(test))]
const STAGE_BYTES: usize = 8 * 1024;
#[cfg(test)]
const STAGE_BYTES: usize = 64;

/// Bytes of a block a bucket adds once its first block, sized for its expected share of the
/// records, is full. A bucket grows a block at a time, so it never copies the records it holds.
/// Small in tests so ordinary logs fill several.
#[cfg(not(test))]
const BLOCK_BYTES: usize = 1 << 20;
#[cfg(test)]
const BLOCK_BYTES: usize = 256;

/// Bytes of records sorted at a time. A bucket's records are first split by key into groups of
/// about this size, so that sorting a group stays within a processor's cache. Small in tests so
/// ordinary buckets split into several groups.
#[cfg(not(test))]
const GROUP_BYTES: usize = 256 << 10;
#[cfg(test)]
const GROUP_BYTES: usize = 256;

/// Most groups a bucket is split into, a power of two. It bounds the buffers that splitting a
/// bucket takes (see [CHUNK_BYTES]). Small in tests so that ordinary buckets reach it.
#[cfg(not(test))]
const MAX_GROUPS: usize = 1024;
#[cfg(test)]
const MAX_GROUPS: usize = 8;

/// Bytes of records gathered for one group before they are written back into the block they came
/// from, as one piece (see [Sorter::distribute]). Small in tests so that records longer than it
/// occur.
#[cfg(not(test))]
const CHUNK_BYTES: usize = 4 << 10;
#[cfg(test)]
const CHUNK_BYTES: usize = 64;

/// Where an operation sits in the replayed log and whether it deletes its key: the operation's
/// offset from the floor shifted left by one, with the low bit set for a delete. The tagged
/// locations of one key order as its operations do, oldest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Tagged(u64);

impl Tagged {
    /// The tagged location of an operation `offset` locations above the floor.
    const fn new(offset: u64, is_delete: bool) -> Self {
        Self((offset << 1) | is_delete as u64)
    }

    /// The operation's offset from the floor.
    const fn offset(self) -> u64 {
        self.0 >> 1
    }

    /// Whether the operation deletes its key.
    const fn is_delete(self) -> bool {
        self.0 & 1 != 0
    }
}

/// How a build assigns operations to buckets and encodes their records.
///
/// The index uses the bytes from [Key](crate::qmdb::operation::Key)'s `as_ref()`. Their
/// length can differ from the journal encoding's length, even for a fixed-size key.
///
/// ```text
/// key length < 255     [len: u8]             [tagged location] [key bytes]
/// key length >= 255    [255] [len: usize LE] [tagged location] [key bytes]
/// ```
///
/// The [Tagged] location occupies `loc_bytes` little-endian bytes.
#[derive(Clone, Copy)]
struct Layout {
    /// Maps a key to its index partition.
    partition_of: fn(&[u8]) -> usize,
    /// Partitions per bucket: bucket = `partition_of(key) / per_bucket`.
    per_bucket: usize,
    /// The first replayed location.
    floor: u64,
    /// Bytes of a record's tagged location.
    loc_bytes: usize,
    /// Expected bytes per record, which sizes buffers.
    record_bytes: usize,
}

impl Layout {
    /// The tagged location of the operation at `loc`.
    const fn tag(&self, loc: u64, is_delete: bool) -> Tagged {
        Tagged::new(loc - self.floor, is_delete)
    }

    fn encode_key_len(buf: &mut Vec<u8>, len: usize) {
        match u8::try_from(len) {
            Ok(len) if len < u8::MAX => buf.push(len),
            _ => {
                buf.push(u8::MAX);
                buf.extend_from_slice(&len.to_le_bytes());
            }
        }
    }

    /// Append the record of an operation on `key` to `buf`.
    fn encode(&self, buf: &mut Vec<u8>, key: &[u8], tagged: Tagged) {
        Self::encode_key_len(buf, key.len());
        buf.extend_from_slice(&tagged.0.to_le_bytes()[..self.loc_bytes]);
        buf.extend_from_slice(key);
    }

    /// Read the key length of the record at `at` in `data`. Returns the length and where the
    /// record's tagged location starts.
    fn key_len(data: &[u8], at: usize) -> (usize, usize) {
        match data[at] {
            u8::MAX => {
                let bytes = data[at + 1..].first_chunk().expect("missing key length");
                (usize::from_le_bytes(*bytes), at + 1 + bytes.len())
            }
            len => (usize::from(len), at + 1),
        }
    }

    /// Read the record at `at` in `data`. Returns its tagged location, where its key starts and
    /// the key's length. The next record follows the key.
    fn decode(&self, data: &[u8], at: usize) -> (Tagged, usize, usize) {
        let (len, at) = Self::key_len(data, at);
        let mut tagged = [0u8; 8];
        tagged[..self.loc_bytes].copy_from_slice(&data[at..at + self.loc_bytes]);
        (Tagged(u64::from_le_bytes(tagged)), at + self.loc_bytes, len)
    }

    /// Where the key of the record at `at` in `data` starts and ends. The next record follows
    /// the key.
    fn key_span(&self, data: &[u8], at: usize) -> Range<usize> {
        let (len, at) = Self::key_len(data, at);
        let key = at + self.loc_bytes;
        key..key + len
    }

    /// The key of the record at `at` in `data`.
    fn key<'a>(&self, data: &'a [u8], at: usize) -> &'a [u8] {
        &data[self.key_span(data, at)]
    }

    /// The bytes of the leading records of `data`, whole records, that fit in `room` bytes.
    fn fitting(&self, data: &[u8], room: usize) -> usize {
        if data.len() <= room {
            return data.len();
        }
        let mut at = 0;
        loop {
            let end = self.key_span(data, at).end;
            if end > room {
                return at;
            }
            at = end;
        }
    }
}

/// The first eight bytes of `key` as an integer that orders as they do, padded with zeros.
fn key_prefix(key: &[u8]) -> u64 {
    if let Some(first) = key.first_chunk() {
        return u64::from_be_bytes(*first);
    }
    let mut prefix = [0u8; 8];
    prefix[..key.len()].copy_from_slice(key);
    u64::from_be_bytes(prefix)
}

/// A record of a bucket being sorted in memory.
#[derive(Clone, Copy)]
struct Record {
    /// The key's first eight bytes, which decide most comparisons.
    prefix: u64,
    /// The operation's tagged location, which orders a key's operations oldest first.
    tagged: Tagged,
    /// Where the record starts in the bucket.
    at: Address,
}

/// A piece holds at most [CHUNK_BYTES] bytes or a single larger record at offset zero.
/// Only the offset within the piece needs to fit alongside its index.
///
/// ```text
/// | piece index (52 bits) | byte offset in piece (12 bits) |
/// ```
#[derive(Clone, Copy)]
struct Address(u64);

impl Address {
    const OFFSET_BITS: u32 = 12;

    fn new(piece: usize, offset: usize) -> Self {
        const { assert!(CHUNK_BYTES <= 1 << Self::OFFSET_BITS) };
        let (piece, offset) = (piece as u64, offset as u64);
        assert!(
            piece >> (u64::BITS - Self::OFFSET_BITS) == 0 && offset >> Self::OFFSET_BITS == 0,
            "bucket too large to sort"
        );
        Self((piece << Self::OFFSET_BITS) | offset)
    }

    /// Recover the block and its full-width byte offset.
    const fn resolve(self, pieces: &[Piece]) -> (usize, usize) {
        let piece = &pieces[(self.0 >> Self::OFFSET_BITS) as usize];
        let offset = (self.0 & ((1 << Self::OFFSET_BITS) - 1)) as usize;
        (piece.block, piece.start + offset)
    }
}

/// A run of whole records of one group in a block of a bucket being sorted.
#[derive(Clone, Copy)]
struct Piece {
    group: usize,
    block: usize,
    start: usize,
    end: usize,
    count: usize,
}

/// Visit each key's newest operation in ascending key order.
fn sort_group(
    blocks: &[Vec<u8>],
    pieces: &[Piece],
    group: Range<usize>,
    layout: Layout,
    records: &mut Vec<Record>,
    mut visit: impl FnMut(Record),
) {
    // A partition can span groups, so pending addresses use bucket-wide piece indices.
    records.clear();
    let count: usize = pieces[group.clone()].iter().map(|piece| piece.count).sum();
    records.reserve(count);
    for i in group {
        let piece = &pieces[i];
        let data = &blocks[piece.block][piece.start..piece.end];
        let mut at = 0;
        while at < data.len() {
            let (tagged, key_at, key_len) = layout.decode(data, at);
            records.push(Record {
                prefix: key_prefix(&data[key_at..key_at + key_len]),
                tagged,
                at: Address::new(i, at),
            });
            at = key_at + key_len;
        }
    }

    // Sort by the cached prefix. Only ties need the full keys.
    records.sort_unstable_by_key(|record| record.prefix);
    let key = |record: &Record| {
        let (block, offset) = record.at.resolve(pieces);
        layout.key(&blocks[block], offset)
    };
    let newest = |writes: &[Record]| *writes.iter().max_by_key(|record| record.tagged).unwrap();
    for tied in records.chunk_by_mut(|a, b| a.prefix == b.prefix) {
        if tied.len() == 1 {
            visit(tied[0]);
            continue;
        }

        // Repeated writes to one key need no further sorting.
        let first = key(&tied[0]);
        if tied[1..].iter().all(|record| key(record) == first) {
            visit(newest(tied));
            continue;
        }

        // Full keys distinguish shared prefixes and short keys padded with zeros.
        tied.sort_unstable_by_key(key);
        for writes in tied.chunk_by(|a, b| key(a) == key(b)) {
            visit(newest(writes));
        }
    }
}

/// How a bucket's records are split into groups by key. A key belongs to the group at its prefix
/// (see [key_prefix]) less `base`, shifted right by `shift`, the first group if its prefix is
/// below `base`, and the last group if the result is past it.
#[derive(Clone, Copy)]
struct Groups {
    base: u64,
    shift: u32,
    last: usize,
}

impl Groups {
    /// The groups of `bytes` of records whose key prefixes span from `min` to `max`. There are
    /// at most [MAX_GROUPS].
    fn new(bytes: usize, (min, max): (u64, u64)) -> Self {
        const { assert!(MAX_GROUPS.is_power_of_two() && MAX_GROUPS >= 2) };

        // Groups cover equal ranges of prefixes, a power of two wide, so keys that crowd into
        // part of the span leave groups larger than intended. Those still sort correctly.
        let span = max.saturating_sub(min);
        let bits = u64::BITS - span.leading_zeros();
        let wanted = bytes
            .div_ceil(GROUP_BYTES)
            .clamp(1, MAX_GROUPS)
            .next_power_of_two()
            .trailing_zeros();
        let shift = bits.saturating_sub(wanted).min(u64::BITS - 1);
        Self {
            base: min,
            shift,
            last: (span >> shift) as usize,
        }
    }

    /// The group of a key whose prefix is `prefix`.
    fn of(&self, prefix: u64) -> usize {
        // A prefix outside the span joins the nearest group, which keeps the groups in key
        // order. The group is bounded before it is narrowed, because a prefix far above the
        // span would otherwise wrap where addresses are narrower than a prefix.
        (prefix.saturating_sub(self.base) >> self.shift).min(self.last as u64) as usize
    }
}

/// The memory a task sorts buckets in, kept from one bucket to the next.
///
/// A bucket's records are distributed by key into groups (see [GROUP_BYTES]) before any are
/// sorted. Every key of a group sorts before every key of the next, so sorting the groups in turn
/// visits the keys in ascending order. Distributing rewrites the bucket's blocks in place, so a
/// bucket's records are never held twice.
#[derive(Default)]
struct Sorter {
    /// One buffer of [CHUNK_BYTES] per group, back to back, in which a group's records gather
    /// before they are written back.
    chunks: Vec<u8>,
    /// Bytes gathered in each group's buffer.
    fill: Vec<usize>,
    /// Records gathered in each group's buffer.
    counts: Vec<usize>,
    /// The pieces of the bucket being sorted.
    pieces: Vec<Piece>,
    /// Scratch space for the records of one group.
    records: Vec<Record>,
    /// Addresses of the surviving records waiting to be loaded into one partition.
    pending: Vec<Address>,
}

impl Sorter {
    /// Rewrite each of `blocks`, which hold whole records, in place as pieces of records of one
    /// group each, and keep the pieces.
    fn distribute(&mut self, blocks: &mut [Vec<u8>], groups: Groups, layout: Layout) {
        let count = groups.last + 1;
        if self.chunks.len() < count * CHUNK_BYTES {
            self.chunks.resize(count * CHUNK_BYTES, 0);
        }
        self.fill.clear();
        self.fill.resize(count, 0);
        self.counts.clear();
        self.counts.resize(count, 0);
        self.pieces.clear();
        for (index, block) in blocks.iter_mut().enumerate() {
            // Records are read at `read` and written back at `write`. The bytes between them were
            // read and wait in the group buffers, so `write` plus the bytes those buffers hold is
            // `read`, and writing back never reaches a record that has not been read.
            let (mut write, mut read) = (0, 0);
            while read < block.len() {
                let key = layout.key_span(block, read);
                let len = key.end - read;
                let group = groups.of(key_prefix(&block[key]));
                if len > CHUNK_BYTES {
                    // A record larger than a group's buffer moves to `write` as a piece of its
                    // own.
                    block.copy_within(read..read + len, write);
                    self.pieces.push(Piece {
                        group,
                        block: index,
                        start: write,
                        end: write + len,
                        count: 1,
                    });
                    write += len;
                } else {
                    if self.fill[group] + len > CHUNK_BYTES {
                        write = self.flush(block, index, group, write);
                    }
                    let fill = self.fill[group];
                    self.chunks[group * CHUNK_BYTES + fill..][..len]
                        .copy_from_slice(&block[read..read + len]);
                    self.fill[group] = fill + len;
                    self.counts[group] += 1;
                }
                read += len;
            }
            for group in 0..count {
                if self.fill[group] > 0 {
                    write = self.flush(block, index, group, write);
                }
            }
            assert_eq!(write, block.len());
        }
    }

    /// Write the records gathered for `group` back into `block`, the bucket's `index`th, at
    /// `write`, as a piece. Returns where the next piece starts.
    fn flush(&mut self, block: &mut [u8], index: usize, group: usize, write: usize) -> usize {
        let fill = core::mem::take(&mut self.fill[group]);
        let count = core::mem::take(&mut self.counts[group]);
        block[write..write + fill].copy_from_slice(&self.chunks[group * CHUNK_BYTES..][..fill]);
        self.pieces.push(Piece {
            group,
            block: index,
            start: write,
            end: write + fill,
            count,
        });
        write + fill
    }

    /// Sort `records`, one bucket's, and insert the keys that survive into `index` in ascending
    /// key order. A key survives if its newest operation is not a delete. Calls `activate` with
    /// each survivor's offset from the floor and returns their number.
    fn sort_bucket<F, R>(
        &mut self,
        index: &mut R,
        records: Records,
        layout: Layout,
        mut activate: impl FnMut(u64),
    ) -> usize
    where
        F: Family,
        R: PartitionRange<Value = Location<F>>,
    {
        let Records {
            mut blocks,
            prefixes,
        } = records;
        let bytes = blocks.iter().map(Vec::len).sum();
        self.distribute(&mut blocks, Groups::new(bytes, prefixes), layout);
        self.pieces.sort_unstable_by_key(|piece| piece.group);

        let Self {
            pieces,
            records,
            pending,
            ..
        } = self;
        let mut partition = None;
        let mut survivors = 0;
        let mut start = 0;
        for group in pieces.chunk_by(|a, b| a.group == b.group) {
            let end = start + group.len();
            sort_group(&blocks, pieces, start..end, layout, records, |record| {
                if record.tagged.is_delete() {
                    return;
                }

                // Survivors are distinct keys in ascending order, and a partition's keys are
                // contiguous in that order but can span groups, so a partition is loaded once a
                // key of the next one arrives. A key's partition depends only on its first eight
                // bytes, which the prefix holds, followed by zeros when the key is shorter.
                let of = (layout.partition_of)(&record.prefix.to_be_bytes());
                if partition != Some(of) {
                    load_pending::<F, _>(index, &blocks, pieces, pending, layout);
                    partition = Some(of);
                }
                activate(record.tagged.offset());
                pending.push(record.at);
                survivors += 1;
            });
            start = end;
        }
        load_pending::<F, _>(index, &blocks, pieces, pending, layout);

        // A bucket larger than planned can leave these larger than the next bucket needs.
        records.clear();
        records.shrink_to(4 * GROUP_BYTES / layout.record_bytes);
        pieces.clear();
        pieces.shrink_to(4 * BUCKET_BYTES as usize / CHUNK_BYTES);
        pending.shrink_to(GROUP_BYTES / size_of::<Address>());
        survivors
    }
}

/// Load the survivors that `pending` addresses in `blocks`, which share a partition, into
/// `index`, and clear them.
fn load_pending<F, R>(
    index: &mut R,
    blocks: &[Vec<u8>],
    pieces: &[Piece],
    pending: &mut Vec<Address>,
    layout: Layout,
) where
    F: Family,
    R: PartitionRange<Value = Location<F>>,
{
    if pending.is_empty() {
        return;
    }
    index.load(pending.iter().map(|&at| {
        let (block, offset) = at.resolve(pieces);
        let block = &blocks[block];
        let (tagged, key_at, key_len) = layout.decode(block, offset);
        (
            &block[key_at..key_at + key_len],
            Location::new(layout.floor + tagged.offset()),
        )
    }));
    pending.clear();
}

/// The records of a bucket.
struct Records {
    /// The records, in the order decoders moved them in: a first block sized for the bucket's
    /// expected share, then blocks of at least [BLOCK_BYTES] if it outgrows that. Each block
    /// holds whole records.
    blocks: Vec<Vec<u8>>,
    /// The smallest and largest key prefix (see [key_prefix]) among the records, or
    /// `(u64::MAX, 0)` if there are none.
    prefixes: (u64, u64),
}

impl Default for Records {
    fn default() -> Self {
        Self {
            blocks: Vec::new(),
            prefixes: (u64::MAX, 0),
        }
    }
}

/// One bucket of a build: the records of the operations whose keys fall in a contiguous
/// range of partitions, and those partitions.
struct Bucket<R> {
    /// The bucket's records, taken by the task that sorts them.
    records: Records,
    /// The bucket's partitions, taken by the task that fills them.
    range: Option<R>,
}

/// The records a decoder gathers for one bucket before moving them into it.
struct Stage {
    records: Vec<u8>,
    /// The smallest and largest key prefix (see [key_prefix]) among `records`, or
    /// `(u64::MAX, 0)` if there are none.
    prefixes: (u64, u64),
}

impl Stage {
    /// An empty stage.
    fn new() -> Self {
        Self {
            records: Vec::with_capacity(STAGE_BYTES),
            prefixes: (u64::MAX, 0),
        }
    }

    /// Add the record of an operation on `key` with tagged location `tagged`.
    fn push(&mut self, layout: Layout, key: &[u8], tagged: Tagged) {
        layout.encode(&mut self.records, key, tagged);
        let prefix = key_prefix(key);
        self.prefixes = (self.prefixes.0.min(prefix), self.prefixes.1.max(prefix));
    }
}

/// The buckets of a build, shared by its tasks.
struct Buckets<R> {
    layout: Layout,
    buckets: Vec<Mutex<Bucket<R>>>,
    /// Sets of empty stages, one stage per bucket, that decoders pass between them.
    spare: Mutex<Vec<Vec<Stage>>>,
}

impl<R> Buckets<R> {
    /// Take a set of empty stages, one per bucket.
    fn stage(&self) -> Vec<Stage> {
        let spare = self.spare.lock().pop();
        spare.unwrap_or_else(|| (0..self.buckets.len()).map(|_| Stage::new()).collect())
    }

    /// Add the record of an operation on `key` with tagged location `tagged` to the stage of the
    /// bucket that owns `key`, moving the stage into the bucket once it fills.
    fn push(&self, staged: &mut [Stage], key: &[u8], tagged: Tagged) {
        let bucket = (self.layout.partition_of)(key) / self.layout.per_bucket;
        let stage = &mut staged[bucket];
        stage.push(self.layout, key, tagged);
        if stage.records.len() >= STAGE_BYTES {
            self.append(bucket, stage);
        }
    }

    /// Move the records left in a set of stages into their buckets, and return the stages, now
    /// empty, for another decoder to take.
    fn unstage(&self, mut staged: Vec<Stage>) {
        for (bucket, stage) in staged.iter_mut().enumerate() {
            if !stage.records.is_empty() {
                self.append(bucket, stage);
            }
        }
        self.spare.lock().push(staged);
    }

    /// Move the records in `stage`, whole records, into `bucket`, leaving `stage` empty. As many
    /// leading records as fit whole fill the room left in the bucket's last block, and the rest
    /// start a new block.
    fn append(&self, bucket: usize, stage: &mut Stage) {
        let (min, max) = core::mem::replace(&mut stage.prefixes, (u64::MAX, 0));
        let mut bucket = self.buckets[bucket].lock();
        let records = &mut bucket.records;
        records.prefixes = (records.prefixes.0.min(min), records.prefixes.1.max(max));
        let mut rest = stage.records.as_slice();
        if let Some(block) = records.blocks.last_mut() {
            let (fits, more) =
                rest.split_at(self.layout.fitting(rest, block.capacity() - block.len()));
            block.extend_from_slice(fits);
            rest = more;
        }
        if !rest.is_empty() {
            let mut block = Vec::with_capacity(BLOCK_BYTES.max(rest.len()));
            block.extend_from_slice(rest);
            records.blocks.push(block);
        }
        stage.records.clear();
    }

    /// Take `bucket`'s partitions and its records. A bucket can be taken once.
    fn take(&self, bucket: usize) -> (R, Records) {
        let mut bucket = self.buckets[bucket].lock();
        (
            bucket.range.take().expect("bucket taken twice"),
            core::mem::take(&mut bucket.records),
        )
    }
}

/// What a build's decoder does with each operation of its chunk besides routing it.
trait ChunkVisitor<F: Family, Item>: Send + 'static {
    /// The chunk's result, passed on in position order once the chunk is routed.
    type Output: Send + 'static;

    /// See the chunk's next operation, in position order.
    fn visit(&mut self, item: &Item);

    /// See the chunk's next operation as its encoding, in position order.
    fn visit_encoded(&mut self, encoded: &[u8]);

    /// The chunk's result, once every operation in it has been visited.
    fn finish(self) -> Result<Self::Output, merkle::Error<F>>;
}

impl<F: Family, Item> ChunkVisitor<F, Item> for () {
    type Output = ();

    fn visit(&mut self, _: &Item) {}

    fn visit_encoded(&mut self, _: &[u8]) {}

    fn finish(self) -> Result<(), merkle::Error<F>> {
        Ok(())
    }
}

impl<F: Family, H: MerkleHasher<F> + 'static, Item: Encode> ChunkVisitor<F, Item>
    for ChunkHasher<F, H>
{
    type Output = Chunk<F, H::Digest>;

    fn visit(&mut self, item: &Item) {
        Self::push(self, item);
    }

    fn visit_encoded(&mut self, encoded: &[u8]) {
        Self::push_encoded(self, encoded);
    }

    fn finish(self) -> Result<Self::Output, merkle::Error<F>> {
        Self::finish(self)
    }
}

/// The operations a build decodes, and what its decoders do with them besides routing those at
/// or after the floor. They do nothing more, or hash them for the journal's Merkle structure.
trait Scan<F: Family, Item>: Send + Sync {
    type Visitor: ChunkVisitor<F, Item>;

    /// The chunks to decode, in position order, for a build from `floor` to `end` on `tasks`
    /// tasks.
    fn chunks(
        &self,
        floor: u64,
        end: u64,
        tasks: usize,
    ) -> impl Iterator<Item = Range<u64>> + Send + 'static;

    /// The visitor of `chunk`, one of [Self::chunks], that its decoder calls.
    fn visitor(&self, chunk: Range<u64>) -> Self::Visitor;

    /// Pass a routed chunk's result on. Chunks are passed on in position order. Returns false to
    /// stop the build.
    fn send(
        &self,
        output: <Self::Visitor as ChunkVisitor<F, Item>>::Output,
    ) -> impl Future<Output = bool> + Send;

    /// Replay `chunk` of `log` into `buckets`, showing `visitor` every operation (see [route]).
    ///
    /// The default implementation decodes every operation.
    fn route<C, R>(
        log: &C,
        chunk: Range<u64>,
        init_buffer: NonZeroUsize,
        buckets: &Buckets<R>,
        visitor: &mut Self::Visitor,
    ) -> impl Future<Output = Result<(), Error<F>>> + Send
    where
        C: Contiguous<Item = Item>,
        Item: Operation<F>,
        R: Send,
    {
        route(log, chunk, init_buffer, buckets, visitor)
    }
}

/// A build that only routes, decoding from the floor.
struct IndexOnly;

impl<F: Family, Item> Scan<F, Item> for IndexOnly {
    type Visitor = ();

    // Chunks exist to spread the replay over tasks. A replay reads ahead of the operations it
    // yields, so a build on one task replays the range as one chunk and reads none of it twice.
    fn chunks(
        &self,
        floor: u64,
        end: u64,
        tasks: usize,
    ) -> impl Iterator<Item = Range<u64>> + Send + 'static {
        let width = if tasks == 1 { u64::MAX } else { DECODE_CHUNK };
        let mut next = floor;
        core::iter::from_fn(move || {
            (next < end).then(|| {
                let chunk = next..next.saturating_add(width).min(end);
                next = chunk.end;
                chunk
            })
        })
    }

    fn visitor(&self, _: Range<u64>) {}

    async fn send(&self, _: ()) -> bool {
        true
    }
}

/// A build that also hashes every operation from the journal's boundary, in the journal's chunks.
/// It replays encodings where the journal shares its codec configuration, so that it hashes the
/// bytes it reads and decodes only the keys.
impl<F: Family, H: MerkleHasher<F> + 'static, Item: ReadKey<F> + Encode> Scan<F, Item>
    for LeafSink<F, H>
{
    type Visitor = ChunkHasher<F, H>;

    // Starts at the journal's pruning boundary, which initialization keeps at or before the floor.
    fn chunks(
        &self,
        _: u64,
        _: u64,
        _: usize,
    ) -> impl Iterator<Item = Range<u64>> + Send + 'static {
        Self::chunks(self)
    }

    fn visitor(&self, chunk: Range<u64>) -> ChunkHasher<F, H> {
        self.chunk_hasher(chunk)
    }

    async fn send(&self, chunk: Chunk<F, H::Digest>) -> bool {
        Self::send(self, chunk).await
    }

    async fn route<C, R>(
        log: &C,
        chunk: Range<u64>,
        init_buffer: NonZeroUsize,
        buckets: &Buckets<R>,
        visitor: &mut ChunkHasher<F, H>,
    ) -> Result<(), Error<F>>
    where
        C: Contiguous<Item = Item>,
        R: Send,
    {
        match log.codec_config() {
            Some(cfg) => route_encoded(log, cfg, chunk, init_buffer, buckets, visitor).await,
            None => route(log, chunk, init_buffer, buckets, visitor).await,
        }
    }
}

/// Replay `chunk` of the log, appending the record of every keyed operation at or after the floor
/// to the bucket that owns its key. `visitor` sees every replayed operation, including those
/// before the floor.
async fn route<F, C, R, V>(
    log: &C,
    chunk: Range<u64>,
    init_buffer: NonZeroUsize,
    buckets: &Buckets<R>,
    visitor: &mut V,
) -> Result<(), Error<F>>
where
    F: Family,
    C: Contiguous<Item: Operation<F>>,
    R: Send,
    V: ChunkVisitor<F, C::Item>,
{
    let layout = buckets.layout;
    let mut staged = buckets.stage();

    // Init reads every operation once, so the replayed pages are not kept in the OS page cache.
    let stream = log
        .replay(chunk, init_buffer, ReadOptions::DONT_CACHE)
        .await?;
    pin_mut!(stream);
    while let Some(batch) = stream.next().await {
        let batch = batch?;

        // Borrow each operation where the decoder wrote it, rather than moving it out of the batch.
        for (loc, op) in (batch.start..).zip(&batch.items) {
            visitor.visit(op);
            if loc < layout.floor {
                continue;
            }
            let Some(key) = op.key() else { continue };
            debug_assert_eq!(op.is_update(), !op.is_delete());

            // The bytes a lookup probes the index with.
            let key: &[u8] = key.as_ref();
            buckets.push(&mut staged, key, layout.tag(loc, op.is_delete()));
        }
    }
    buckets.unstage(staged);
    Ok(())
}

/// Like [route], but replays each operation's encoding (see [Contiguous::replay_raw]), which
/// `visitor` sees, and reads only its key with `cfg` (see [ReadKey]).
async fn route_encoded<F, C, R, V>(
    log: &C,
    cfg: &<C::Item as Read>::Cfg,
    chunk: Range<u64>,
    init_buffer: NonZeroUsize,
    buckets: &Buckets<R>,
    visitor: &mut V,
) -> Result<(), Error<F>>
where
    F: Family,
    C: Contiguous<Item: ReadKey<F> + Encode>,
    R: Send,
    V: ChunkVisitor<F, C::Item>,
{
    let layout = buckets.layout;
    let mut staged = buckets.stage();

    // Init reads every operation once, so the replayed pages are not kept in the OS page cache.
    let stream = log
        .replay_raw(chunk, init_buffer, ReadOptions::DONT_CACHE)
        .await?;
    pin_mut!(stream);
    while let Some(batch) = stream.next().await {
        let batch = batch?;
        for (loc, encoded) in (batch.start..).zip(&batch.items) {
            visitor.visit_encoded(encoded);
            if loc < layout.floor {
                continue;
            }
            let Some((key, is_delete)) =
                C::Item::read_key(&mut Viewing::new(encoded), cfg).map_err(JournalError::Codec)?
            else {
                continue;
            };

            // The bytes a lookup probes the index with.
            let key: &[u8] = key.as_ref();
            buckets.push(&mut staged, key, layout.tag(loc, is_delete));
        }
    }
    buckets.unstage(staged);
    Ok(())
}

/// The tasks of a build that are still running. Dropping them aborts each one.
struct Tasks<T: Send + 'static>(FuturesUnordered<Handle<T>>);

impl<T: Send + 'static> Tasks<T> {
    /// Abort every task still running.
    fn abort(&self) {
        for task in &self.0 {
            task.abort();
        }
    }

    /// Abort every task still running and wait for each to end.
    async fn stop(&mut self) {
        self.abort();
        while self.0.next().await.is_some() {}
    }

    /// Wait for the tasks and return what they produced, in the order they finished. The first
    /// to fail aborts those still running. Every task has ended when this returns.
    async fn join(mut self) -> Result<Vec<T>, RuntimeError> {
        let mut outputs = Vec::with_capacity(self.0.len());
        let joined = async {
            while let Some(output) = self.0.next().await {
                outputs.push(output?);
            }
            Ok(())
        }
        .await;
        self.stop().await;
        joined.map(|()| outputs)
    }
}

impl<T: Send + 'static> Drop for Tasks<T> {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Replay the chunks of `scan` into `buckets` (see [route]), on up to `tasks` tasks at a time,
/// and pass each chunk's result on in position order. Returns false if `scan` stopped the build.
///
/// Every task has ended when this returns, whatever it returns. A failure, or a scan that stops
/// the build, aborts the tasks still replaying.
#[allow(clippy::too_many_arguments)]
async fn route_chunks<F, E, C, R, S>(
    context: &E,
    log: &Arc<C>,
    scan: &S,
    floor: u64,
    end: u64,
    tasks: usize,
    init_buffer: NonZeroUsize,
    buckets: &Arc<Buckets<R>>,
) -> Result<bool, Error<F>>
where
    F: Family,
    E: Spawner + crate::Context,
    C: Contiguous<Item: Operation<F>> + 'static,
    R: Send + 'static,
    S: Scan<F, C::Item>,
{
    // A decoder beyond the number of chunks would have nothing to replay.
    let chunks: Vec<_> = scan.chunks(floor, end, tasks).collect();
    let decoders = tasks.min(chunks.len());
    if decoders <= 1 {
        for chunk in chunks {
            let mut visitor = scan.visitor(chunk.clone());
            S::route(&**log, chunk, init_buffer, buckets, &mut visitor).await?;
            if !scan.send(visitor.finish()?).await {
                return Ok(false);
            }
        }
        return Ok(true);
    }

    // Buckets are sorted later, so chunks are routed in whatever order their decoders finish.
    // Their results are still passed on in order, so one that finishes early waits for those
    // before it. A chunk starts only within `window` of the next to pass on, which bounds how
    // many wait without idling a decoder behind a slow chunk.
    let window = 2 * decoders;
    let mut chunks = chunks.into_iter().enumerate();
    let mut running = Tasks(FuturesUnordered::new());
    let mut waiting = BTreeMap::new();
    let (mut started, mut passed) = (0, 0);
    let routed = async {
        loop {
            while running.0.len() < decoders && started - passed < window {
                let Some((index, chunk)) = chunks.next() else {
                    break;
                };
                let mut visitor = scan.visitor(chunk.clone());
                let (log, buckets) = (log.clone(), buckets.clone());
                let decoder =
                    context
                        .child("index_decoder")
                        .dedicated()
                        .spawn(move |_| async move {
                            S::route(&*log, chunk, init_buffer, &buckets, &mut visitor).await?;
                            Ok::<_, Error<F>>((index, visitor.finish()?))
                        });
                running.0.push(decoder);
                started += 1;
            }
            let Some(output) = running.0.next().await else {
                return Ok(true);
            };
            let (index, output) = output??;
            waiting.insert(index, output);
            while let Some(output) = waiting.remove(&passed) {
                if !scan.send(output).await {
                    return Ok(false);
                }
                passed += 1;
            }
        }
    }
    .await;

    // Decoders are still running if one failed or the scan stopped the build. Abort them, and
    // wait for each to end so that none outlives the build.
    running.stop().await;
    routed
}

/// The first block's capacity is the bucket's share of `bytes`, capped at [BUCKET_BYTES],
/// plus a sixteenth for uneven shares. This bounds speculative reservations on commit-heavy
/// or single-bucket builds. Later blocks can exceed [BLOCK_BYTES] to fit whole records.
fn first_block_bytes(bytes: u64, count: usize, partitions: usize) -> usize {
    let share = u128::from(bytes) * count as u128 / partitions as u128;
    let cap = u128::from(BUCKET_BYTES) + u128::from(BUCKET_BYTES) / 16;
    (share + share / 16).min(cap) as usize
}

/// Sort buckets claimed from `next` and insert their surviving keys, until no bucket is left.
/// Sets the activity bit of every survivor in `active`, which is indexed from the floor. Yields
/// between buckets so an abort stops the sorter before it claims another one. Returns the filled
/// partitions and the number of keys in them.
async fn sort_and_load<F, R>(
    buckets: &Buckets<R>,
    next: &AtomicUsize,
    active: &Atomic,
) -> (Vec<R>, usize)
where
    F: Family,
    R: PartitionRange<Value = Location<F>>,
{
    let layout = buckets.layout;
    let mut sorter = Sorter::default();
    let mut filled = Vec::new();
    let mut active_keys = 0;
    loop {
        let bucket = next.fetch_add(1, Ordering::Relaxed);
        if bucket >= buckets.buckets.len() {
            return (filled, active_keys);
        }

        // Adjacent keys can be far apart in the log. Give each bitmap word time
        // to reach the cache while the sorter visits the next keys.
        let (mut range, records) = buckets.take(bucket);
        let mut pending = [None; 16];
        let mut slot = 0;
        active_keys += sorter.sort_bucket::<F, _>(&mut range, records, layout, |offset| {
            active.prefetch(offset);
            if let Some(bit) = pending[slot].replace(offset) {
                active.set(bit);
            }
            slot = (slot + 1) % pending.len();
        });

        // Set the last bits before yielding, even for a short bucket.
        for bit in pending.into_iter().flatten() {
            active.set(bit);
        }
        filled.push(range);
        if bucket + 1 >= buckets.buckets.len() {
            return (filled, active_keys);
        }
        reschedule().await;
    }
}

/// Build `index` from `log` in two phases, each on up to `init_concurrency` tasks.
///
/// First, tasks replay the log in chunks and append the record of every keyed operation to the
/// bucket that owns its key's partition. Then tasks sort each bucket by key and location, let
/// the newest operation of each key decide whether the key survives, and load the survivors in
/// key order. One task sorts a bucket, so an index with a single partition is sorted by one
/// task. The order operations arrive in does not matter, because a key's operations are
/// compared directly.
///
/// Every record stays in memory until its bucket is sorted, so a build holds about one record
/// (see [Layout]) per keyed operation above the floor. A task sorts a bucket's records where they
/// are (see [Sorter]), and releases them once the bucket's keys are loaded. Returns the number of
/// active keys and the activity bitmap (see [Rebuild::build_index]).
///
/// `scan` chooses the chunks of the first phase and sees each one's operations (see [Scan]). If
/// it stops the build, nothing is sorted and the result is unspecified.
#[allow(clippy::too_many_arguments)]
async fn build<F, E, C, I, S>(
    index: &mut I,
    context: E,
    inactivity_floor_loc: Location<F>,
    log: &Arc<C>,
    init_concurrency: NonZeroUsize,
    init_buffer: NonZeroUsize,
    scan: S,
) -> Result<(usize, BitMap), Error<F>>
where
    F: Family,
    E: Spawner + crate::Context,
    C: Contiguous<Item: Operation<F>> + 'static,
    I: Partitioned + Index<Value = Location<F>>,
    S: Scan<F, C::Item>,
{
    let floor = *inactivity_floor_loc;
    let end = log.bounds().end;
    let ops = end - floor;
    let tasks = init_concurrency.get();

    // A tagged location holds an offset below `ops` and the delete bit.
    assert!(ops < 1 << 63, "too many operations to replay");
    let loc_bytes = (u64::BITS - ops.leading_zeros() + 1).div_ceil(8) as usize;

    // Size buckets from the key type. The index bytes may be longer or shorter.
    let record_bytes = 1 + loc_bytes + core::mem::size_of::<<C::Item as Operation<F>>::Key>();
    let bytes = ops.saturating_mul(record_bytes as u64);

    // Split the partitions into buckets of whole partitions, enough of them to bound each
    // bucket's records and to occupy every task when there are records to go around.
    let partitions = index.partition_count();
    let bucket_bytes = (bytes / tasks as u64).clamp(MIN_BUCKET_BYTES, BUCKET_BYTES);
    let buckets = usize::try_from(bytes.div_ceil(bucket_bytes))
        .unwrap_or(usize::MAX)
        .clamp(1, partitions);
    let per_bucket = partitions.div_ceil(buckets);
    let buckets = partitions.div_ceil(per_bucket);

    let shared = Arc::new(Buckets {
        layout: Layout {
            partition_of: I::partition_of,
            per_bucket,
            floor,
            loc_bytes,
            record_bytes,
        },
        buckets: (0..buckets)
            .map(|bucket| {
                let lo = bucket * per_bucket;
                let count = per_bucket.min(partitions - lo);
                Mutex::new(Bucket {
                    records: Records {
                        blocks: vec![Vec::with_capacity(first_block_bytes(
                            bytes, count, partitions,
                        ))],
                        ..Records::default()
                    },
                    range: Some(index.new_range(lo, count)),
                })
            })
            .collect(),
        spare: Mutex::new(Vec::new()),
    });

    // Fill the buckets. The scan has seen every chunk once this returns, so it is released before
    // the buckets are sorted.
    let routed = route_chunks(
        &context,
        log,
        &scan,
        floor,
        end,
        tasks,
        init_buffer,
        &shared,
    )
    .await?;
    drop(scan);
    if !routed {
        // The scan reports why it stopped the build, and its caller discards the result.
        return Ok((0, BitMap::new()));
    }

    // Every decoder has ended, so their staging buffers are empty and are released before the
    // buckets are sorted.
    shared.spare.lock().clear();

    // All sorters share one atomic bitmap to track the activity bits. Keys are partitioned
    // across buckets, so every bit has a single writer.
    let active = Arc::new(Atomic::zeroes(ops));
    let sorters = tasks.min(buckets);
    let next = Arc::new(AtomicUsize::new(0));
    let filled = if tasks <= 1 {
        vec![sort_and_load::<F, _>(&shared, &next, &active).await]
    } else {
        // A sorter fills the partitions of the buckets it claims, so the order the sorters
        // finish in does not matter. Even a single bucket runs on a dedicated task when
        // concurrency is above 1 so sorting does not block the caller's executor worker.
        let running = Tasks(FuturesUnordered::new());
        for sorter in 0..sorters {
            let next = next.clone();
            let shared = shared.clone();
            let active = active.clone();
            let handle = context
                .child("index_sorter")
                .with_attribute("sorter", sorter)
                .dedicated()
                .spawn(
                    move |_| async move { sort_and_load::<F, _>(&shared, &next, &active).await },
                );
            running.0.push(handle);
        }
        running.join().await?
    };
    let mut active = Arc::into_inner(active)
        .expect("tasks were joined")
        .into_bitmap();

    // Install each bucket's partitions into the index and fold its active-key count in.
    let mut active_keys = 0;
    for (ranges, keys) in filled {
        for range in ranges {
            index.install_range(range);
        }
        active_keys += keys;
    }

    // The last operation is the final commit (a log always ends with one), which stays active.
    // An empty log has none.
    if let Some(last_commit) = end.checked_sub(1)
        && last_commit >= floor
    {
        active.set(last_commit - floor, true);
    }

    Ok((active_keys, active))
}

/// Configures index rebuilding during QMDB initialization.
///
/// In addition to the retained key records, a partitioned build allocates a
/// second set of partition headers, even with one task. An ordered index with
/// a three-byte prefix has 2^24 headers of 48 bytes each on a 64-bit host,
/// adding 768 MiB until the build installs its ranges.
///
/// This trait is sealed to the index types provided by this crate.
#[expect(
    private_bounds,
    reason = "the Rebuild supertrait is private so only QMDB can call build_index"
)]
pub trait IndexBuild<F: Family>: Rebuild<F> + 'static {}

/// Replays the log into an index owned by initialization. Implementations must drop all log
/// clones before returning, including on error.
pub(super) trait Rebuild<F: Family>: Partitioned<Value = Location<F>> + Sized {
    /// Replay `log` from `inactivity_floor_loc` on `init_concurrency` tasks, populating `self`,
    /// which must be empty. Returns the number of active keys and the activity status of every
    /// replayed location, in location order: a location's bit is set iff it holds the current
    /// operation of an active key or is the last commit.
    ///
    /// `init_buffer` sizes the replay read buffer (in bytes).
    #[allow(clippy::too_many_arguments)]
    fn build_index<E, C>(
        &mut self,
        context: E,
        inactivity_floor_loc: Location<F>,
        log: &Arc<C>,
        init_concurrency: NonZeroUsize,
        init_buffer: NonZeroUsize,
    ) -> impl Future<Output = Result<(usize, BitMap), Error<F>>> + Send
    where
        E: Spawner + crate::Context,
        C: Contiguous<Item: Operation<F>> + 'static,
    {
        build(
            self,
            context,
            inactivity_floor_loc,
            log,
            init_concurrency,
            init_buffer,
            IndexOnly,
        )
    }

    /// Like [Self::build_index], but the tasks that replay the log also hash every chunk of
    /// `leaves` and send them to it in order. If `leaves` stops accepting chunks, the journal
    /// reports why and the result is unspecified.
    #[allow(clippy::too_many_arguments)]
    fn build_index_hashing<E, C, H>(
        &mut self,
        context: E,
        inactivity_floor_loc: Location<F>,
        log: &Arc<C>,
        init_concurrency: NonZeroUsize,
        init_buffer: NonZeroUsize,
        leaves: LeafSink<F, H>,
    ) -> impl Future<Output = Result<(usize, BitMap), Error<F>>> + Send
    where
        E: Spawner + crate::Context,
        C: Contiguous<Item: ReadKey<F> + Encode> + 'static,
        H: MerkleHasher<F> + 'static,
    {
        build(
            self,
            context,
            inactivity_floor_loc,
            log,
            init_concurrency,
            init_buffer,
            leaves,
        )
    }
}

impl<F: Family, I: Partitioned<Value = Location<F>>> Rebuild<F> for I {}

impl<F: Family, I: Rebuild<F> + 'static> IndexBuild<F> for I {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        index::{Factory, ordered, partitioned, unordered},
        journal::{
            Error as JournalError,
            contiguous::{Batch, variable},
        },
        merkle::mmr,
        qmdb::{
            any::operation::{Unordered as AnyUnordered, update},
            operation::{Committable, Key},
            value::VariableEncoding,
        },
        translator::{EightCap, OneCap},
    };
    use commonware_codec::{Buf, FixedSize, RangeCfg, Read, Write, util::ensure_zeros};
    use commonware_runtime::{
        Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, TestRng, sequence::FixedBytes, test_rng};
    use core::{borrow::Borrow, ops::Range, time::Duration};
    use futures::{
        Stream,
        future::{pending, ready},
        stream,
    };
    use rand::RngExt as _;
    use std::collections::HashMap;

    /// An operation of a log held in memory.
    #[derive(Clone)]
    enum TestOp<K = Vec<u8>> {
        Update(K),
        Delete(K),
        Commit,
    }

    impl<K> Committable<mmr::Family> for TestOp<K> {
        fn inactivity_floor(&self) -> Option<Location<mmr::Family>> {
            matches!(self, Self::Commit).then(|| Location::new(0))
        }

        fn initial_commit() -> Self {
            Self::Commit
        }
    }

    impl<K: Key> Operation<mmr::Family> for TestOp<K> {
        type Key = K;

        fn key(&self) -> Option<&K> {
            match self {
                Self::Update(key) | Self::Delete(key) => Some(key),
                Self::Commit => None,
            }
        }

        fn into_key(self) -> Option<K> {
            match self {
                Self::Update(key) | Self::Delete(key) => Some(key),
                Self::Commit => None,
            }
        }

        fn is_update(&self) -> bool {
            matches!(self, Self::Update(_))
        }

        fn is_delete(&self) -> bool {
            matches!(self, Self::Delete(_))
        }
    }

    /// How the replays of a [MemoryLog] end.
    #[derive(Clone, Copy)]
    enum Ending {
        /// Each yields its operations.
        Complete,
        /// One from the start of the log yields its operations, and every other never finishes.
        StuckPastStart,
        /// One from the start of the log fails, and every other never finishes.
        FailedAtStart,
    }

    /// A log held in memory, replayed a few operations at a time, that records the range of each
    /// replay.
    struct MemoryLog<K = Vec<u8>> {
        ops: Vec<TestOp<K>>,
        ending: Ending,
        replayed: Mutex<Vec<Range<u64>>>,
    }

    impl<K> MemoryLog<K> {
        fn new(ops: Vec<TestOp<K>>, ending: Ending) -> Self {
            Self {
                ops,
                ending,
                replayed: Mutex::new(Vec::new()),
            }
        }
    }

    impl<K: Key> Contiguous for MemoryLog<K> {
        type Item = TestOp<K>;

        fn bounds(&self) -> Range<u64> {
            0..self.ops.len() as u64
        }

        fn read(
            &self,
            position: u64,
        ) -> impl Future<Output = Result<Self::Item, JournalError>> + Send {
            ready(Ok(self.ops[position as usize].clone()))
        }

        fn read_many(
            &self,
            positions: &[impl Borrow<u64> + Sync],
        ) -> impl Future<Output = Result<Vec<Self::Item>, JournalError>> + Send {
            ready(Ok(positions
                .iter()
                .map(|position| self.ops[*position.borrow() as usize].clone())
                .collect()))
        }

        fn try_read_sync(&self, position: u64) -> Option<Self::Item> {
            self.ops.get(position as usize).cloned()
        }

        fn try_read_many_sync(
            &self,
            positions: &[impl Borrow<u64> + Sync],
        ) -> Vec<Option<Self::Item>> {
            positions
                .iter()
                .map(|position| self.try_read_sync(*position.borrow()))
                .collect()
        }

        async fn replay(
            &self,
            range: Range<u64>,
            _buffer: NonZeroUsize,
            _read_options: ReadOptions,
        ) -> Result<impl Stream<Item = Result<Batch<Self::Item>, JournalError>> + Send, JournalError>
        {
            self.replayed.lock().push(range.clone());
            if !matches!(self.ending, Ending::Complete) {
                if range.start > 0 {
                    pending::<()>().await;
                }

                // The other replays get a turn first, so that they are under way by the time this
                // one returns.
                reschedule().await;
                if matches!(self.ending, Ending::FailedAtStart) {
                    return Err(JournalError::Runtime(RuntimeError::ReadFailed));
                }
            }
            let batches: Vec<_> = range
                .clone()
                .step_by(5)
                .map(|start| {
                    let stop = (start + 5).min(range.end);
                    Ok(Batch {
                        start,
                        items: self.ops[start as usize..stop as usize].to_vec(),
                    })
                })
                .collect();
            Ok(stream::iter(batches))
        }
    }

    /// A log of `ops` operations over the keys `key` draws, ending in a commit. A fifth of the
    /// operations delete their key, and a commit follows every hundredth.
    fn test_log(ops: usize, mut key: impl FnMut(&mut TestRng) -> Vec<u8>) -> Vec<TestOp> {
        let mut rng = test_rng();
        let mut log = Vec::with_capacity(ops + ops / 100 + 1);
        for i in 0..ops {
            let key = key(&mut rng);
            log.push(if rng.random_range(0..5) == 0 {
                TestOp::Delete(key)
            } else {
                TestOp::Update(key)
            });
            if i % 100 == 99 {
                log.push(TestOp::Commit);
            }
        }
        log.push(TestOp::Commit);
        log
    }

    /// The chunks a scan passed on, each with the number of operations its visitor saw.
    type Passed = Arc<Mutex<Vec<(Range<u64>, u64)>>>;

    /// Counts the operations of a chunk.
    struct Counter(Range<u64>, u64);

    impl<K> ChunkVisitor<mmr::Family, TestOp<K>> for Counter {
        type Output = (Range<u64>, u64);

        fn visit(&mut self, _: &TestOp<K>) {
            self.1 += 1;
        }

        fn visit_encoded(&mut self, _: &[u8]) {
            self.1 += 1;
        }

        fn finish(self) -> Result<Self::Output, merkle::Error<mmr::Family>> {
            Ok((self.0, self.1))
        }
    }

    /// A scan of the whole log in chunks of uneven sizes, as a journal that hashes them chooses
    /// its own. Records each chunk passed on and stops the build at the `limit`th.
    struct Recorder {
        end: u64,
        passed: Passed,
        limit: usize,
    }

    impl<K: Key> Scan<mmr::Family, TestOp<K>> for Recorder {
        type Visitor = Counter;

        fn chunks(
            &self,
            _: u64,
            _: u64,
            _: usize,
        ) -> impl Iterator<Item = Range<u64>> + Send + 'static {
            let (end, mut next) = (self.end, 0);
            [7, 64, 1, 120, 33]
                .into_iter()
                .cycle()
                .map_while(move |width: u64| {
                    (next < end).then(|| {
                        let chunk = next..(next + width).min(end);
                        next = chunk.end;
                        chunk
                    })
                })
        }

        fn visitor(&self, chunk: Range<u64>) -> Counter {
            Counter(chunk, 0)
        }

        async fn send(&self, output: (Range<u64>, u64)) -> bool {
            let mut passed = self.passed.lock();
            passed.push(output);
            passed.len() < self.limit
        }
    }

    /// The operations a [check_build] replays.
    #[derive(Clone, Copy)]
    enum Replay {
        /// Those from the floor, as a build that only routes.
        Floor,
        /// The whole log, as a build that also hashes it.
        Log,
    }

    /// Build an index from `log`, starting at `floor`, on `tasks` tasks, and check the index, the
    /// active-key count and the activity bitmap against the operations applied in order. A build
    /// that replays the whole log must also pass every chunk on once, in order.
    async fn check_build<I, K: Key>(
        context: deterministic::Context,
        translator: I::Translator,
        log: &Arc<MemoryLog<K>>,
        floor: u64,
        tasks: usize,
        replay: Replay,
    ) where
        I: Partitioned + Factory<Value = Location<mmr::Family>>,
    {
        let mut index = I::new(context.child("index"), translator.clone());
        let mut reference = I::new(context.child("reference"), translator);
        let mut expected = HashMap::new();
        for (loc, op) in log.ops.iter().enumerate().skip(floor as usize) {
            match op {
                TestOp::Update(key) => {
                    expected.insert(key.clone(), loc as u64);
                }
                TestOp::Delete(key) => {
                    expected.remove(key);
                }
                TestOp::Commit => {}
            }
        }
        let end = log.ops.len() as u64;
        let passed = Passed::default();
        let (start, tasks) = (Location::new(floor), NonZeroUsize::new(tasks).unwrap());
        let (build_context, buffer) = (context.child("build"), NZUsize!(1024));
        let (active_keys, active) = match replay {
            Replay::Floor => {
                let scan = IndexOnly;
                build(&mut index, build_context, start, log, tasks, buffer, scan).await
            }
            Replay::Log => {
                let scan = Recorder {
                    end,
                    passed: passed.clone(),
                    limit: usize::MAX,
                };
                build(&mut index, build_context, start, log, tasks, buffer, scan).await
            }
        }
        .unwrap();
        if matches!(replay, Replay::Log) {
            let mut next = 0;
            for (chunk, seen) in passed.lock().iter() {
                assert_eq!(chunk.start, next);
                assert_eq!(*seen, chunk.end - chunk.start);
                next = chunk.end;
            }
            assert_eq!(next, end);
        }
        assert_eq!(Arc::strong_count(log), 1);
        assert_eq!(active_keys, expected.len());
        assert_eq!(index.items(), expected.len());
        for (key, loc) in &expected {
            reference.insert(key.as_ref(), Location::new(*loc));
            assert!(index.get(key.as_ref()).any(|found| **found == *loc));
        }
        assert_eq!(index.keys(), reference.keys());

        // The current operation of every active key is active, and so is the last commit.
        let mut ones: Vec<u64> = expected.values().map(|loc| loc - floor).collect();
        if let Some(last) = end.checked_sub(1)
            && last >= floor
        {
            ones.push(last - floor);
        }
        ones.sort_unstable();
        assert_eq!(active.len(), end - floor);
        assert_eq!(
            (0..active.len())
                .filter(|&bit| active.get(bit))
                .collect::<Vec<_>>(),
            ones
        );
    }

    /// Run [check_build] on `log` for every index type, with translators that do and do
    /// not make keys collide, from the start of the log and from part way in, inline and on
    /// several tasks, replaying from the floor and from the start of the log.
    fn check_builds<K: Key>(log: Vec<TestOp<K>>) {
        deterministic::Runner::default().start(|context| async move {
            let mut case = 0;
            let floors = [0, log.len() as u64 / 3];
            let log = Arc::new(MemoryLog::new(log, Ending::Complete));
            let replays = [Replay::Floor, Replay::Log];
            for (floor, replay) in floors.into_iter().flat_map(|f| replays.map(|r| (f, r))) {
                for tasks in [1, 3] {
                    let context = context.child("run").with_attribute("case", case);
                    case += 1;
                    check_build::<partitioned::unordered::Index<_, _, 1>, _>(
                        context.child("unordered_one"),
                        OneCap,
                        &log,
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build::<partitioned::unordered::Index<_, _, 1>, _>(
                        context.child("unordered_eight"),
                        EightCap,
                        &log,
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build::<partitioned::ordered::Index<_, _, 1>, _>(
                        context.child("ordered_one"),
                        OneCap,
                        &log,
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build::<partitioned::ordered::Index<_, _, 2>, _>(
                        context.child("ordered_eight"),
                        EightCap,
                        &log,
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build::<unordered::Index<_, _>, _>(
                        context.child("flat_unordered"),
                        EightCap,
                        &log,
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build::<ordered::Index<_, _>, _>(
                        context.child("flat_ordered"),
                        OneCap,
                        &log,
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                }
            }
        });
    }

    /// A log of 32-byte keys spread over every partition, each written a few times.
    fn spread_log() -> Vec<TestOp> {
        test_log(4000, |rng| {
            let mut key = vec![0u8; 32];
            key[..2].copy_from_slice(&rng.random_range(0u16..1500).to_be_bytes());
            key[0] = key[0].wrapping_mul(97).wrapping_add(key[1]);
            key
        })
    }

    /// A log of 32-byte keys that share their first three bytes, so one bucket receives all of
    /// the records.
    fn crowded_log() -> Vec<TestOp> {
        test_log(4000, |rng| {
            let mut key = vec![7u8; 32];
            key[3..5].copy_from_slice(&rng.random_range(0u16..1500).to_be_bytes());
            key
        })
    }

    #[test]
    fn test_build_spread_keys() {
        check_builds(spread_log());
    }

    #[test]
    fn test_build_crowded_keys() {
        check_builds(crowded_log());
    }

    /// The journal pads each key to four bytes. Only three identify the key in the index.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    struct PaddedKey([u8; 3]);

    impl AsRef<[u8]> for PaddedKey {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl FixedSize for PaddedKey {
        const SIZE: usize = 4;
    }

    impl Write for PaddedKey {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            self.0.write(buf);
            buf.put_u8(0);
        }
    }

    impl Read for PaddedKey {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
            let key = <[u8; 3]>::read_cfg(buf, &())?;
            ensure_zeros(buf, 1)?;
            Ok(Self(key))
        }
    }

    #[test]
    fn test_build_padded_keys() {
        check_builds(vec![
            TestOp::Update(PaddedKey([1, 2, 3])),
            TestOp::Update(PaddedKey([1, 2, 4])),
            TestOp::Delete(PaddedKey([1, 2, 3])),
            TestOp::Commit,
        ]);
    }

    #[test]
    fn test_build_fixed_size_keys() {
        for log in [spread_log(), crowded_log()] {
            let log: Vec<TestOp<FixedBytes<32>>> = log
                .into_iter()
                .map(|op| match op {
                    TestOp::Update(key) => TestOp::Update(FixedBytes::new(key.try_into().unwrap())),
                    TestOp::Delete(key) => TestOp::Delete(FixedBytes::new(key.try_into().unwrap())),
                    TestOp::Commit => TestOp::Commit,
                })
                .collect();
            check_builds(log);
        }
    }

    #[test]
    fn test_build_rewritten_keys() {
        // A handful of keys take every operation.
        check_builds(test_log(4000, |rng| vec![rng.random_range(0u8..5); 20]));
    }

    /// Round-trip the length prefix without allocating the key it describes.
    #[rstest::rstest]
    // The largest length that fits before the escape byte.
    #[case::short(254, 1)]
    // The escape byte itself needs a full-width length.
    #[case::extended(255, 1 + size_of::<usize>())]
    // A key's byte view can span the largest addressable slice.
    #[case::largest(isize::MAX as usize, 1 + size_of::<usize>())]
    fn test_extended_key_length(#[case] len: usize, #[case] bytes: usize) {
        let mut header = Vec::new();
        Layout::encode_key_len(&mut header, len);
        assert_eq!(header.len(), bytes);
        assert_eq!(Layout::key_len(&header, 0), (len, bytes));
    }

    #[test]
    fn test_build_key_lengths() {
        // Keys from empty to longer than a one-byte length holds, many of them prefixes of
        // others. Half crowd into a few partitions, which one bucket holds. The rest are short and
        // spread over every partition.
        check_builds(test_log(3000, |rng| {
            if rng.random_range(0..2) == 0 {
                return vec![rng.random(); rng.random_range(0..10)];
            }
            let len = match rng.random_range(0..3) {
                0 => rng.random_range(0..4),
                1 => rng.random_range(250..260),
                _ => rng.random_range(0..600),
            };
            vec![rng.random_range(0u8..3); len]
        }));
    }

    #[test]
    fn test_key_prefix_pads_short_keys() {
        // Keys of eight bytes or more and shorter keys padded with zeros give the same prefix as
        // their first eight bytes would, so prefixes order as keys do.
        let bytes: Vec<u8> = (1..=12).collect();
        for len in 0..=bytes.len() {
            let mut padded = [0u8; 8];
            let shared = len.min(8);
            padded[..shared].copy_from_slice(&bytes[..shared]);
            assert_eq!(key_prefix(&bytes[..len]), u64::from_be_bytes(padded));
        }
    }

    #[test]
    fn test_bucket_blocks_hold_whole_records() {
        // Appends fill the room left in a bucket's last block with as many leading records as fit
        // whole and start another block with the rest, and a batch larger than a block starts one
        // of its own size. The blocks give back every record in the order it was appended, each
        // within one block, and the bucket keeps the smallest and largest key prefix.
        let layout = Layout {
            partition_of: |_| 0,
            per_bucket: 1,
            floor: 0,
            loc_bytes: 1,
            record_bytes: 2,
        };
        let buckets = Buckets {
            layout,
            buckets: vec![Mutex::new(Bucket {
                records: Records::default(),
                range: Some(()),
            })],
            spare: Mutex::new(Vec::new()),
        };
        let mut rng = test_rng();
        let (mut appended, mut prefixes) = (Vec::new(), (u64::MAX, 0));
        for records in [20, 30, 10, BLOCK_BYTES, 3, 1] {
            let mut stage = Stage::new();
            for _ in 0..records {
                let key = vec![rng.random(); rng.random_range(0..12)];
                stage.push(layout, &key, Tagged(rng.random_range(0..256)));
                let prefix = key_prefix(&key);
                prefixes = (prefixes.0.min(prefix), prefixes.1.max(prefix));
            }
            appended.extend_from_slice(&stage.records);
            buckets.append(0, &mut stage);
            assert!(stage.records.is_empty());
            assert_eq!(stage.prefixes, (u64::MAX, 0));
        }
        let ((), records) = buckets.take(0);
        assert!(records.blocks.len() > 2);
        for block in &records.blocks {
            let mut at = 0;
            while at < block.len() {
                at = layout.key_span(block, at).end;
            }
            assert_eq!(at, block.len());
        }

        // A block was given up only when the next record did not fit in the room it had left.
        for pair in records.blocks.windows(2) {
            let first = layout.key_span(&pair[1], 0).end;
            assert!(pair[0].capacity() - pair[0].len() < first);
        }
        assert_eq!(records.blocks.concat(), appended);
        assert_eq!(records.prefixes, prefixes);
    }

    /// Records the encoding of each operation it sees.
    struct Seen(Vec<Vec<u8>>);

    impl<Item: Encode> ChunkVisitor<mmr::Family, Item> for Seen {
        type Output = Vec<Vec<u8>>;

        fn visit(&mut self, item: &Item) {
            self.0.push(item.encode().to_vec());
        }

        fn visit_encoded(&mut self, encoded: &[u8]) {
            self.0.push(encoded.to_vec());
        }

        fn finish(self) -> Result<Self::Output, merkle::Error<mmr::Family>> {
            Ok(self.0)
        }
    }

    #[test]
    fn test_route_encoded_matches_route() {
        // Routing a journal's encodings and reading only their keys stages the records that
        // decoding every operation does, and shows the visitor the same bytes, across blobs, many
        // batches, and a floor inside the chunk.
        type Op = AnyUnordered<mmr::Family, Vec<u8>, VariableEncoding<Vec<u8>>>;
        deterministic::Runner::default().start(|context| async move {
            let cfg = variable::Config {
                partition: "route-encoded".into(),
                items_per_section: NZU64!(7),
                compression: None,
                codec_config: ((RangeCfg::from(..), ()), (RangeCfg::from(..), ())),
                page_cache: CacheRef::new(NZU16!(64), NZUsize!(8)),
                write_buffer: NZUsize!(256),
                replay_buffer: NZUsize!(256),
            };
            let mut journal = variable::Journal::<_, Op>::init(context.child("journal"), cfg)
                .await
                .unwrap();
            let mut rng = test_rng();
            for i in 0..300u64 {
                let key = vec![rng.random_range(0..40u8); rng.random_range(1..20)];
                let op = match i % 10 {
                    9 => Op::Commit(None, Location::new(0)),
                    7 => Op::Delete(key),
                    _ => Op::Update(update::Unordered(key, vec![0xAB; rng.random_range(0..50)])),
                };
                (journal, _) = journal.append(&op).await.unwrap();
            }
            let end = journal.bounds().end;
            let codec_config = journal
                .codec_config()
                .expect("journal shares its configuration");

            let layout = Layout {
                partition_of: |_| 0,
                per_bucket: 1,
                floor: 20,
                loc_bytes: 2,
                record_bytes: 24,
            };
            let new_buckets = || Buckets {
                layout,
                buckets: vec![Mutex::new(Bucket {
                    records: Records::default(),
                    range: Some(()),
                })],
                spare: Mutex::new(Vec::new()),
            };
            let (decoded, encoded) = (new_buckets(), new_buckets());
            let mut seen_decoded = Seen(Vec::new());
            let mut seen_encoded = Seen(Vec::new());
            route(&journal, 0..end, NZUsize!(64), &decoded, &mut seen_decoded)
                .await
                .unwrap();
            route_encoded(
                &journal,
                codec_config,
                0..end,
                NZUsize!(64),
                &encoded,
                &mut seen_encoded,
            )
            .await
            .unwrap();

            assert_eq!(seen_decoded.0.len(), 300);
            assert_eq!(seen_encoded.0, seen_decoded.0);
            let ((), decoded) = decoded.take(0);
            let ((), encoded) = encoded.take(0);
            assert!(!decoded.blocks.concat().is_empty());
            assert_eq!(encoded.blocks.concat(), decoded.blocks.concat());
            assert_eq!(encoded.prefixes, decoded.prefixes);

            // A key longer than the configuration allows fails the route rather than leaving the
            // index, though the operation's encoding is intact.
            let short_keys = ((RangeCfg::from(..=10), ()), (RangeCfg::from(..), ()));
            let result = route_encoded(
                &journal,
                &short_keys,
                0..end,
                NZUsize!(64),
                &new_buckets(),
                &mut Seen(Vec::new()),
            )
            .await;
            assert!(matches!(
                result,
                Err(Error::Journal(JournalError::Codec(_)))
            ));

            journal.destroy().await.unwrap();
        });
    }

    #[test]
    fn test_build_stops_with_its_scan() {
        // A scan that stops accepting chunks ends the build without an error of its own, since
        // the scan reports why. Every task must have ended.
        deterministic::Runner::default().start(|context| async move {
            let ops = test_log(4000, |rng| vec![rng.random(); 32]);
            for tasks in [1, 3] {
                let context = context.child("case").with_attribute("tasks", tasks);
                let log = Arc::new(MemoryLog::new(ops.clone(), Ending::Complete));
                let passed = Passed::default();
                let scan = Recorder {
                    end: ops.len() as u64,
                    passed: passed.clone(),
                    limit: 5,
                };
                let mut index =
                    partitioned::unordered::Index::<_, _, 1>::new(context.child("index"), EightCap);
                build(
                    &mut index,
                    context.child("build"),
                    Location::<mmr::Family>::new(0),
                    &log,
                    NZUsize!(tasks),
                    NZUsize!(1024),
                    scan,
                )
                .await
                .unwrap();
                assert_eq!(passed.lock().len(), 5);
                assert_eq!(Arc::strong_count(&log), 1);
            }
        });
    }

    #[test]
    fn test_build_aborts_decoders() {
        // A decoder whose read never returns must not hold up a build that has failed, or one
        // that its scan has stopped. Every task must still have ended when the build returns.
        deterministic::Runner::default().start(|context| async move {
            let ops = test_log(4000, |rng| vec![rng.random(); 32]);
            for ending in [Ending::FailedAtStart, Ending::StuckPastStart] {
                let fail = matches!(ending, Ending::FailedAtStart);
                let context = context.child("case").with_attribute("fail", fail);
                let log = Arc::new(MemoryLog::new(ops.clone(), ending));
                let passed = Passed::default();
                let scan = Recorder {
                    end: ops.len() as u64,
                    passed: passed.clone(),
                    limit: 1,
                };
                let building = {
                    let (context, log) = (context.child("build"), log.clone());
                    async move {
                        let mut index = unordered::Index::new(context.child("index"), EightCap);
                        build(
                            &mut index,
                            context,
                            Location::<mmr::Family>::new(0),
                            &log,
                            NZUsize!(3),
                            NZUsize!(1024),
                            scan,
                        )
                        .await
                        .map(|_| ())
                    }
                };
                let result = context
                    .timeout(Duration::from_secs(1), building)
                    .await
                    .expect("build waited on a decoder");
                if fail {
                    assert!(matches!(
                        result,
                        Err(Error::Journal(JournalError::Runtime(
                            RuntimeError::ReadFailed
                        )))
                    ));
                    assert!(passed.lock().is_empty());
                } else {
                    result.unwrap();
                    assert_eq!(passed.lock().len(), 1);
                }
                assert_eq!(Arc::strong_count(&log), 1);
            }
        });
    }

    #[test]
    fn test_build_on_one_task_replays_once() {
        // A replay reads ahead of the operations it yields. A build on one task that replayed the
        // log in pieces would read part of it again at the start of every piece, so it must
        // replay everything from the floor in one stream. A build on several tasks replays the
        // same operations in pieces.
        deterministic::Runner::default().start(|context| async move {
            let ops = test_log(4000, |rng| vec![rng.random(); 32]);
            let (floor, end) = (ops.len() as u64 / 3, ops.len() as u64);
            for tasks in [1, 3] {
                let context = context.child("case").with_attribute("tasks", tasks);
                let log = Arc::new(MemoryLog::new(ops.clone(), Ending::Complete));
                let mut index = unordered::Index::new(context.child("index"), EightCap);
                build(
                    &mut index,
                    context.child("build"),
                    Location::<mmr::Family>::new(floor),
                    &log,
                    NZUsize!(tasks),
                    NZUsize!(1024),
                    IndexOnly,
                )
                .await
                .unwrap();
                let mut replayed = log.replayed.lock().clone();
                if tasks == 1 {
                    assert_eq!(replayed.len(), 1);
                    assert_eq!(replayed[0], floor..end);
                    continue;
                }
                replayed.sort_unstable_by_key(|range| range.start);
                assert!(replayed.len() > 1);
                let mut next = floor;
                for range in replayed {
                    assert_eq!(range.start, next);
                    next = range.end;
                }
                assert_eq!(next, end);
            }
        });
    }

    #[test]
    fn test_tasks_join() {
        let config = deterministic::Config::default().with_catch_panics(true);
        deterministic::Runner::new(config).start(|context| async move {
            // Every task's output is returned.
            let tasks = Tasks(FuturesUnordered::new());
            for output in 0..3 {
                let task = context.child("task").with_attribute("output", output);
                tasks.0.push(task.spawn(move |_| async move {
                    for _ in output..3 {
                        reschedule().await;
                    }
                    output
                }));
            }
            let mut outputs = tasks.join().await.unwrap();
            outputs.sort_unstable();
            assert_eq!(outputs, [0, 1, 2]);

            // A task that fails ends the join, even while one spawned before it never finishes
            // on its own. That task has ended by the time the join returns.
            let held = Arc::new(());
            let tasks = Tasks(FuturesUnordered::new());
            let stuck = held.clone();
            tasks
                .0
                .push(context.child("stuck").spawn(move |_| async move {
                    let _stuck = stuck;
                    pending::<()>().await;
                }));
            tasks.0.push(context.child("failed").spawn(|_| async move {
                reschedule().await;
                panic!("task failed");
            }));
            let result = context
                .timeout(Duration::from_secs(1), tasks.join())
                .await
                .expect("join waited on a task");
            assert!(matches!(result, Err(RuntimeError::Exited)));
            assert_eq!(Arc::strong_count(&held), 1);
        });
    }

    #[test]
    fn test_build_without_keys() {
        check_builds::<Vec<u8>>(vec![]);
        check_builds::<Vec<u8>>(vec![TestOp::Commit]);
        check_builds::<Vec<u8>>(vec![TestOp::Commit; 300]);

        // Task budgets at the top of their range must not overflow.
        deterministic::Runner::default().start(|context| async move {
            for ops in [0, 1] {
                let log = Arc::new(MemoryLog::<Vec<u8>>::new(
                    vec![TestOp::Commit; ops],
                    Ending::Complete,
                ));
                for tasks in [usize::MAX / 2, usize::MAX] {
                    let context = context
                        .child("case")
                        .with_attribute("ops", ops)
                        .with_attribute("tasks", tasks);
                    check_build::<partitioned::unordered::Index<_, _, 1>, _>(
                        context,
                        OneCap,
                        &log,
                        0,
                        tasks,
                        Replay::Floor,
                    )
                    .await;
                }
            }
        });
    }

    #[test]
    fn test_build_all_deleted_keys() {
        // Multi-block keyed log where every key's newest operation is a delete.
        let mut log = Vec::new();
        for i in 0u16..600 {
            let mut key = vec![0u8; 24];
            key[..2].copy_from_slice(&i.to_be_bytes());
            log.push(TestOp::Update(key.clone()));
            log.push(TestOp::Delete(key));
        }
        log.push(TestOp::Commit);
        check_builds(log);
    }

    /// The layout the sorter tests encode records with: three bytes of tagged location, one
    /// partition.
    const SORTER_LAYOUT: Layout = Layout {
        partition_of: |_| 0,
        per_bucket: 1,
        floor: 0,
        loc_bytes: 3,
        record_bytes: 12,
    };

    /// The blocks of a bucket holding the records of `ops`, each a key and a tagged location,
    /// `per_block` records to a block.
    fn blocks_of(ops: &[(Vec<u8>, u64)], per_block: usize, layout: Layout) -> Vec<Vec<u8>> {
        ops.chunks(per_block)
            .map(|chunk| {
                let mut block = Vec::new();
                for (key, tagged) in chunk {
                    layout.encode(&mut block, key, Tagged(*tagged));
                }
                block
            })
            .collect()
    }

    /// Sort the records of `ops`, each a key and a tagged location, as one bucket whose key
    /// prefixes are said to span `prefixes`, `per_block` records to a block, through `sorter`.
    /// Check that the one partition is loaded once with the newest operation of every key whose
    /// newest operation is not a delete, in ascending key order.
    fn check_sorter(
        sorter: &mut Sorter,
        ops: &[(Vec<u8>, u64)],
        prefixes: (u64, u64),
        per_block: usize,
    ) {
        let blocks = blocks_of(ops, per_block, SORTER_LAYOUT);
        let mut loads = Loads::default();
        let mut activated = Vec::new();
        let survivors = sorter.sort_bucket::<mmr::Family, _>(
            &mut loads,
            Records { blocks, prefixes },
            SORTER_LAYOUT,
            |offset| activated.push(offset),
        );

        let mut newest = BTreeMap::new();
        for (key, tagged) in ops {
            let entry = newest.entry(key.clone()).or_insert(*tagged);
            *entry = (*entry).max(*tagged);
        }
        let expected: Vec<_> = newest
            .into_iter()
            .filter(|(_, tagged)| !Tagged(*tagged).is_delete())
            .map(|(key, tagged)| (key, Tagged(tagged).offset()))
            .collect();
        assert_eq!(survivors, expected.len());
        assert!(loads.0.len() <= 1);
        assert_eq!(loads.0.concat(), expected);
        let mut offsets: Vec<_> = expected.iter().map(|(_, offset)| *offset).collect();
        offsets.sort_unstable();
        activated.sort_unstable();
        assert_eq!(activated, offsets);
    }

    /// The smallest and largest key prefix among `ops`.
    fn prefixes_of(ops: &[(Vec<u8>, u64)]) -> (u64, u64) {
        ops.iter().fold((u64::MAX, 0), |(min, max), (key, _)| {
            let prefix = key_prefix(key);
            (min.min(prefix), max.max(prefix))
        })
    }

    /// A record after an oversized piece can start near the end of an addressable block.
    #[test]
    fn test_record_after_oversized_piece() {
        // Model the final chunk without allocating the preceding key.
        let start = isize::MAX as usize - CHUNK_BYTES;
        let piece = Piece {
            group: 0,
            block: 3,
            start,
            end: start + CHUNK_BYTES,
            count: 2,
        };

        // The packed offset only counts bytes from the start of this piece.
        let at = Address::new(0, 17);
        assert_eq!(at.resolve(&[piece]), (3, start + 17));
    }

    #[test]
    fn test_distribute_in_place() {
        // Keys of every length around the prefix's eight bytes and a one-byte length's limit,
        // records exactly a chunk long and longer than one, over a span that fills every group.
        let mut rng = test_rng();
        let chunk_key = CHUNK_BYTES - 1 - SORTER_LAYOUT.loc_bytes;
        let lengths = [0, 1, 7, 8, 9, 20, chunk_key, chunk_key + 1, 254, 255, 600];
        let mut ops = Vec::new();
        for tagged in 0..1500u64 {
            let len = lengths[rng.random_range(0..lengths.len())];
            let mut key = vec![0u8; len];
            rng.fill(&mut key[..]);
            ops.push((key, tagged));
        }
        for per_block in [1, 13, 1500] {
            let mut blocks = blocks_of(&ops, per_block, SORTER_LAYOUT);
            let bytes = blocks.iter().map(Vec::len).sum();
            let groups = Groups::new(bytes, prefixes_of(&ops));
            assert_eq!(groups.last + 1, MAX_GROUPS);
            let mut sorter = Sorter::default();
            sorter.distribute(&mut blocks, groups, SORTER_LAYOUT);

            // The pieces of each block cover it, one after another.
            let mut pieces = sorter.pieces.clone();
            pieces.sort_unstable_by_key(|piece| (piece.block, piece.start));
            for (index, block) in blocks.iter().enumerate() {
                let mut at = 0;
                for piece in pieces.iter().filter(|piece| piece.block == index) {
                    assert_eq!(piece.start, at);
                    at = piece.end;
                }
                assert_eq!(at, block.len());
            }

            // Each piece holds whole records of its group, its recorded count matches them,
            // and together they hold every record.
            let mut found = Vec::new();
            for piece in &pieces {
                let block = &blocks[piece.block];
                let mut at = piece.start;
                let mut count = 0;
                while at < piece.end {
                    let (tagged, key_at, key_len) = SORTER_LAYOUT.decode(block, at);
                    let key = &block[key_at..key_at + key_len];
                    assert_eq!(groups.of(key_prefix(key)), piece.group);
                    found.push((key.to_vec(), tagged.0));
                    at = key_at + key_len;
                    count += 1;
                }
                assert_eq!(at, piece.end);
                assert_eq!(count, piece.count);
            }
            found.sort_unstable();
            let mut expected = ops.clone();
            expected.sort_unstable();
            assert_eq!(found, expected);
        }
    }

    #[test]
    fn test_sorter_orders_groups() {
        let mut rng = test_rng();
        let mut sorter = Sorter::default();

        // Keys of a narrow span, of every length up to and beyond the prefix.
        let mut narrow = Vec::new();
        for tagged in 0..1500u64 {
            let len = rng.random_range(0..12usize);
            let mut key = vec![7u8; len];
            if let Some(last) = key.last_mut() {
                *last = rng.random();
            }
            narrow.push((key, tagged));
        }
        check_sorter(&mut sorter, &narrow, prefixes_of(&narrow), 100);

        // Keys spread over every prefix, most written more than once, in more records than the
        // sorter held before. The sorter keeps its memory from one bucket to the next, so the
        // later buckets and the bucket with nothing to sort reuse memory that held others.
        let mut spread = Vec::new();
        for tagged in 0..2000u64 {
            let mut key = vec![0u8; 9];
            key[0] = rng.random();
            key[8] = rng.random::<u8>() % 3;
            spread.push((key, tagged));
        }
        for per_block in [1, 7, 2000] {
            check_sorter(&mut sorter, &spread, prefixes_of(&spread), per_block);
        }
        check_sorter(&mut sorter, &narrow, prefixes_of(&narrow), 3);
        check_sorter(&mut sorter, &[], (u64::MAX, 0), 1);

        // Two keys at either end of the widest span, too few bytes for more than one group, so
        // the groups are as wide as a shift allows.
        let ends = [(vec![0u8; 8], 0), (vec![0xFFu8; 8], 2)];
        assert_eq!(prefixes_of(&ends), (0, u64::MAX));
        check_sorter(&mut sorter, &ends, (0, u64::MAX), 1);
    }

    #[test]
    fn test_sorter_orders_crowded_groups() {
        let mut rng = test_rng();

        // Every key shares its prefix, so they all crowd into one group.
        let mut crowded = Vec::new();
        for tagged in 0..1500u64 {
            let mut key = vec![9u8; 10];
            key[8] = rng.random();
            key[9] = rng.random::<u8>() % 4;
            crowded.push((key, tagged));
        }
        check_sorter(&mut Sorter::default(), &crowded, prefixes_of(&crowded), 64);

        // Most keys crowd at one end of a span that the rest stretch to its widest.
        let mut lopsided = crowded.clone();
        lopsided.push((vec![0u8; 8], 5000));
        lopsided.push((vec![0xFFu8; 8], 5002));
        check_sorter(
            &mut Sorter::default(),
            &lopsided,
            prefixes_of(&lopsided),
            64,
        );
        assert_eq!(prefixes_of(&lopsided), (0, u64::MAX));
    }

    #[test]
    fn test_sorter_breaks_padded_ties() {
        // The padded prefix is zero for every key. The full lengths distinguish them.
        let ops = [
            (vec![0; 17], 10),
            (vec![0; 8], 9),
            (vec![], 2),
            (vec![0; 16], 4),
            (vec![0; 8], 6),
            (vec![0; 17], 1),
        ];
        check_sorter(&mut Sorter::default(), &ops, prefixes_of(&ops), 3);
    }

    #[test]
    fn test_sorter_orders_keys_outside_its_span() {
        let mut rng = test_rng();
        let mut ops = Vec::new();
        for tagged in 0..1000u64 {
            ops.push((rng.random::<[u8; 8]>().to_vec(), tagged));
        }

        // A span that covers none, some or all of the keys changes only how they are grouped.
        let (min, max) = prefixes_of(&ops);
        let middle = min / 2 + max / 2;
        for prefixes in [
            (u64::MAX, 0),
            (middle, middle),
            (middle, max),
            (min, middle),
            (0, u64::MAX),
        ] {
            check_sorter(&mut Sorter::default(), &ops, prefixes, 50);
        }
    }

    #[test]
    fn test_groups_stay_bounded_and_ordered() {
        // However many bytes a bucket holds, it splits into at most MAX_GROUPS groups, and a
        // larger prefix never falls in an earlier group.
        let groups = Groups::new(usize::MAX / 2, (0, u64::MAX));
        assert_eq!(groups.last + 1, MAX_GROUPS);
        let mut last = 0;
        for step in 0..=1024u64 {
            let group = groups.of(step.wrapping_mul(u64::MAX / 1024));
            assert!(group >= last);
            last = group;
        }
        assert_eq!(last, groups.last);
    }

    #[test]
    fn test_sorter_memory_is_bounded() {
        // A pending address and a sort record each have a fixed memory budget.
        assert_eq!(size_of::<Address>(), 8);
        assert_eq!(size_of::<Record>(), 24);

        // A bucket far larger than planned, every key crowded into one group, leaves the sorter
        // no larger than its bounds once it is sorted.
        let mut rng = test_rng();
        let mut crowded = Vec::new();
        for tagged in 0..8000u64 {
            let mut key = vec![5u8; 12];
            key[10] = rng.random();
            key[11] = rng.random();
            crowded.push((key, tagged * 2));
        }
        let mut sorter = Sorter::default();
        check_sorter(&mut sorter, &crowded, prefixes_of(&crowded), 50);
        assert!(sorter.chunks.len() <= MAX_GROUPS * CHUNK_BYTES);
        assert!(sorter.records.capacity() <= 4 * GROUP_BYTES / SORTER_LAYOUT.record_bytes);
        assert!(sorter.pieces.capacity() <= 4 * BUCKET_BYTES as usize / CHUNK_BYTES);
        assert!(sorter.pending.capacity() <= GROUP_BYTES / size_of::<Address>());
    }

    /// The loads a test makes into a range of partitions, each with its entries.
    #[derive(Default)]
    struct Loads(Vec<Vec<(Vec<u8>, u64)>>);

    impl PartitionRange for Loads {
        type Value = Location<mmr::Family>;

        fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], Self::Value)>) {
            let len = entries.len();
            let entries: Vec<_> = entries.map(|(key, loc)| (key.to_vec(), *loc)).collect();
            assert_eq!(entries.len(), len);
            self.0.push(entries);
        }
    }

    /// The partition of a key in [test_sort_bucket_loads_each_partition_once]: its first two
    /// bytes, as if zero bytes followed a shorter key, divided by 300.
    fn partition_by_300(key: &[u8]) -> usize {
        let mut first = [0u8; 2];
        let shared = key.len().min(2);
        first[..shared].copy_from_slice(&key[..shared]);
        usize::from(u16::from_be_bytes(first)) / 300
    }

    #[test]
    fn test_sort_bucket_loads_each_partition_once() {
        // Partition boundaries fall inside groups, and a partition holds far more records than a
        // group does, so groups hold keys of two partitions and partitions span groups and blocks.
        // Each partition is still loaded in one call, with its surviving keys in ascending order.
        let layout = Layout {
            partition_of: partition_by_300,
            per_bucket: 4,
            floor: 10,
            loc_bytes: 2,
            record_bytes: 5,
        };
        let mut rng = test_rng();
        let mut ops = Vec::new();
        let mut newest = BTreeMap::new();
        for offset in 0..3000u64 {
            let key = vec![rng.random_range(0u8..4), rng.random()];
            let tagged = Tagged::new(offset, rng.random_range(0..4) == 0);
            newest.insert(key.clone(), tagged);
            ops.push((key, tagged.0));
        }
        let blocks = blocks_of(&ops, 97, layout);
        let bytes = blocks.iter().map(Vec::len).sum();
        let prefixes = prefixes_of(&ops);
        let groups = Groups::new(bytes, prefixes);
        assert!(ops.iter().any(|(key, _)| ops.iter().any(|(other, _)| {
            groups.of(key_prefix(key)) == groups.of(key_prefix(other))
                && partition_by_300(key) != partition_by_300(other)
        })));

        let mut loads = Loads::default();
        let mut activated = Vec::new();
        let survivors = Sorter::default().sort_bucket::<mmr::Family, _>(
            &mut loads,
            Records { blocks, prefixes },
            layout,
            |offset| activated.push(offset),
        );
        let expected: Vec<_> = newest
            .into_iter()
            .filter(|(_, tagged)| !tagged.is_delete())
            .map(|(key, tagged)| (key, layout.floor + tagged.offset()))
            .collect();
        assert_eq!(survivors, expected.len());
        let partitions: Vec<_> = loads
            .0
            .iter()
            .map(|entries| partition_by_300(&entries[0].0))
            .collect();
        assert_eq!(partitions, [0, 1, 2, 3]);
        for entries in &loads.0 {
            let partition = partition_by_300(&entries[0].0);
            assert!(
                entries
                    .iter()
                    .all(|(key, _)| partition_by_300(key) == partition)
            );
        }
        assert_eq!(loads.0.concat(), expected);
        let mut offsets: Vec<_> = expected.iter().map(|(_, loc)| loc - layout.floor).collect();
        offsets.sort_unstable();
        activated.sort_unstable();
        assert_eq!(activated, offsets);
    }

    #[test]
    fn test_first_block_bytes_is_capped() {
        let cap = (BUCKET_BYTES + BUCKET_BYTES / 16) as usize;

        // Small shares stay below the cap and keep the sixteenth slack.
        assert_eq!(first_block_bytes(1024, 1, 4), 256 + 16);

        // A commit-heavy or single-bucket estimate is capped instead of overflowing or
        // requesting gigabytes up front.
        assert_eq!(first_block_bytes(2_097_152 * 1027, 1, 1), cap);
        assert_eq!(first_block_bytes(u64::MAX, 1, 1), cap);
        assert_eq!(first_block_bytes(u64::MAX, 16, 256), cap);
    }

    #[test]
    fn test_sort_group_reserves_exact_record_count() {
        // Long variable keys sharing an 8-byte prefix land in one group. Reserving from piece
        // counts allocates for the actual records rather than dividing total bytes by the small
        // record-size estimate.
        let mut ops = Vec::new();
        for i in 0u64..16 {
            let mut key = vec![0xAAu8; 4096];
            key[4095] = i as u8;
            ops.push((key, i * 2));
        }
        let mut blocks = blocks_of(&ops, 4, SORTER_LAYOUT);
        let bytes = blocks.iter().map(Vec::len).sum();
        let groups = Groups::new(bytes, prefixes_of(&ops));
        let mut sorter = Sorter::default();
        sorter.distribute(&mut blocks, groups, SORTER_LAYOUT);
        sorter.pieces.sort_unstable_by_key(|piece| piece.group);

        // The last byte orders the keys. Each must reach the visitor exactly once.
        let mut visited = 0;
        let mut records = Vec::new();
        sort_group(
            &blocks,
            &sorter.pieces,
            0..sorter.pieces.len(),
            SORTER_LAYOUT,
            &mut records,
            |record| {
                assert_eq!(record.tagged.0, ops[visited].1);
                visited += 1;
            },
        );
        assert_eq!(visited, ops.len());
        assert_eq!(records.len(), ops.len());
        assert!(
            records.capacity() <= ops.len() * 2,
            "unexpected over-reservation: capacity={} for {} records",
            records.capacity(),
            ops.len()
        );
    }

    #[test]
    fn test_sort_and_load_yields_between_buckets() {
        // Each poll claims and sorts one bucket and yields before claiming the next, so an
        // aborted or dropped sorter leaves the remaining buckets untouched.
        deterministic::Runner::default().start(|_| async move {
            let buckets = Buckets {
                layout: SORTER_LAYOUT,
                buckets: (0..4)
                    .map(|_| {
                        Mutex::new(Bucket {
                            records: Records::default(),
                            range: Some(Loads::default()),
                        })
                    })
                    .collect(),
                spare: Mutex::new(Vec::new()),
            };
            let next = AtomicUsize::new(0);
            let active = Atomic::zeroes(1);

            {
                let fut = sort_and_load::<mmr::Family, _>(&buckets, &next, &active);
                pin_mut!(fut);
                assert!(futures::poll!(&mut fut).is_pending());
                assert_eq!(next.load(Ordering::Relaxed), 1);
            }

            // Dropping the future at the yield leaves the remaining buckets unclaimed.
            assert_eq!(next.load(Ordering::Relaxed), 1);
            assert!(buckets.buckets[0].lock().range.is_none());
            for bucket in &buckets.buckets[1..] {
                assert!(bucket.lock().range.is_some());
            }
        });
    }
}
