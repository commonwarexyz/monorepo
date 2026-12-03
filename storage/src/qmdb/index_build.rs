//! Rebuild key indexes and activity bitmaps from the operations log.
//!
//! A build has two phases. It first replays the log, writing a small record for every keyed
//! operation into the bucket that owns the key's partition. It then sorts each bucket by key and
//! location, which puts the operations of one key side by side with the newest last, and loads
//! the keys whose newest operation is not a delete. A build holds the record of every keyed
//! operation above the floor in memory until its bucket is sorted.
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
        authenticated::{Chunk, ChunkHasher, LeafSink},
        contiguous::Contiguous,
    },
    merkle::{self, Family, Location, hasher::Hasher as MerkleHasher},
    qmdb::operation::Operation,
    translator::Translator,
};
use commonware_codec::Encode;
use commonware_runtime::{Handle, ReadOptions, Spawner};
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

/// Bytes of records per bucket in a build. A bucket is sorted in memory, so this bounds
/// the working set of the task sorting it. Small in tests so ordinary logs fill several buckets.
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
/// A record is the key's length, the operation's [Tagged] location in `loc_bytes` little-endian
/// bytes, then the key's bytes, which identify it (see [Key](crate::qmdb::operation::Key)). A
/// length below 255 takes one byte, and a longer key writes 255 followed by its length in four
/// little-endian bytes.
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

    /// Append the record of an operation on `key` to `buf`.
    fn encode(&self, buf: &mut Vec<u8>, key: &[u8], tagged: Tagged) {
        match u8::try_from(key.len()) {
            Ok(len) if len < u8::MAX => buf.push(len),
            _ => {
                let len = u32::try_from(key.len()).expect("key too long");
                buf.push(u8::MAX);
                buf.extend_from_slice(&len.to_le_bytes());
            }
        }
        buf.extend_from_slice(&tagged.0.to_le_bytes()[..self.loc_bytes]);
        buf.extend_from_slice(key);
    }

    /// Read the key length of the record at `at` in `data`. Returns the length and where the
    /// record's tagged location starts.
    fn key_len(data: &[u8], at: usize) -> (usize, usize) {
        match data[at] {
            u8::MAX => {
                let len = u32::from_le_bytes(data[at + 1..at + 5].try_into().expect("4 bytes"));
                (len as usize, at + 5)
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

    /// The key of the record at `at` in `data`.
    fn key<'a>(&self, data: &'a [u8], at: usize) -> &'a [u8] {
        let (len, at) = Self::key_len(data, at);
        &data[at + self.loc_bytes..][..len]
    }
}

/// The first eight bytes of `key` as an integer that orders as they do, padded with zeros.
fn key_prefix(key: &[u8]) -> u64 {
    let mut prefix = [0u8; 8];
    let shared = key.len().min(prefix.len());
    prefix[..shared].copy_from_slice(&key[..shared]);
    u64::from_be_bytes(prefix)
}

/// A record of a bucket being sorted in memory.
#[derive(Clone, Copy)]
struct Record {
    /// The key's first eight bytes, which decide most comparisons.
    prefix: u64,
    /// The operation's tagged location, which orders a key's operations oldest first.
    tagged: Tagged,
    /// Where the record starts in the bucket's records. The key and its length are read from
    /// there, so a bucket of any size can be sorted at once.
    at: usize,
}

impl Record {
    /// The record's key in `data`, the records it was parsed from.
    fn key<'a>(&self, data: &'a [u8], layout: Layout) -> &'a [u8] {
        layout.key(data, self.at)
    }
}

/// Return the newest record of each key in `data`, records in any order, in ascending key order.
fn sort_records(data: &[u8], layout: Layout) -> Vec<Record> {
    let mut records = Vec::with_capacity(data.len() / layout.record_bytes + 1);
    let mut at = 0;
    while at < data.len() {
        let (tagged, key_at, key_len) = layout.decode(data, at);
        records.push(Record {
            prefix: key_prefix(&data[key_at..key_at + key_len]),
            tagged,
            at,
        });
        at = key_at + key_len;
    }

    // Operations of one key end up adjacent, oldest first. Keys are compared in full, so keys
    // that share a translated key stay apart.
    records.sort_unstable_by(|a, b| {
        a.prefix
            .cmp(&b.prefix)
            .then_with(|| a.key(data, layout).cmp(b.key(data, layout)))
            .then_with(|| a.tagged.cmp(&b.tagged))
    });
    let mut kept = 0;
    for i in 0..records.len() {
        let record = records[i];
        let newest = records.get(i + 1).is_none_or(|next| {
            next.prefix != record.prefix || next.key(data, layout) != record.key(data, layout)
        });
        if newest {
            records[kept] = record;
            kept += 1;
        }
    }
    records.truncate(kept);
    records
}

/// Insert the keys that survive `data`, one bucket's records, into `index` in ascending key order.
/// A key survives if its newest operation is not a delete. Calls `activate` with each survivor's
/// offset from the floor and returns their number.
fn load_bucket<F, R>(
    index: &mut R,
    data: &[u8],
    layout: Layout,
    mut activate: impl FnMut(u64),
) -> usize
where
    F: Family,
    R: PartitionRange<Value = Location<F>>,
{
    let mut records = sort_records(data, layout);
    records.retain(|record| {
        let survives = !record.tagged.is_delete();
        if survives {
            activate(record.tagged.offset());
        }
        survives
    });

    // Survivors are distinct keys in ascending order, and a partition's keys are contiguous in
    // that order, so each partition is loaded at once. A key's partition depends only on its
    // first eight bytes, which the prefix holds, followed by zeros when the key is shorter.
    let partition = |record: &Record| (layout.partition_of)(&record.prefix.to_be_bytes());
    let mut rest = records.as_slice();
    while let Some(first) = rest.first() {
        let first = partition(first);
        let (run, tail) = rest.split_at(rest.partition_point(|record| partition(record) == first));
        index.load(run.iter().map(|record| {
            (
                record.key(data, layout),
                Location::new(layout.floor + record.tagged.offset()),
            )
        }));
        rest = tail;
    }
    records.len()
}

/// One bucket of a build: the records of the operations whose keys fall in a contiguous
/// range of partitions, and those partitions.
struct Bucket<R> {
    /// The bucket's records, in the order decoders moved them in: a first block sized for the
    /// bucket's expected share, then blocks of at least [BLOCK_BYTES] if it outgrows that. A record
    /// can continue from one block into the next.
    blocks: Vec<Vec<u8>>,
    /// The bucket's partitions, taken by the task that fills them.
    range: Option<R>,
}

/// The buckets of a build, shared by its tasks.
struct Buckets<R> {
    layout: Layout,
    buckets: Vec<Mutex<Bucket<R>>>,
    /// Sets of empty staging buffers, one buffer per bucket, that decoders pass between them.
    spare: Mutex<Vec<Vec<Vec<u8>>>>,
}

impl<R> Buckets<R> {
    /// Take a set of empty staging buffers, one per bucket.
    fn stage(&self) -> Vec<Vec<u8>> {
        let spare = self.spare.lock().pop();
        spare.unwrap_or_else(|| {
            (0..self.buckets.len())
                .map(|_| Vec::with_capacity(STAGE_BYTES))
                .collect()
        })
    }

    /// Return a set of staging buffers, now empty, for another decoder to take.
    fn unstage(&self, staged: Vec<Vec<u8>>) {
        self.spare.lock().push(staged);
    }

    /// Move the records in `staged` into `bucket`, leaving `staged` empty. They fill the room left
    /// in the bucket's last block and start a new block with the rest.
    fn append(&self, bucket: usize, staged: &mut Vec<u8>) {
        let mut bucket = self.buckets[bucket].lock();
        let mut rest = staged.as_slice();
        if let Some(block) = bucket.blocks.last_mut() {
            let (fits, more) = rest.split_at(rest.len().min(block.capacity() - block.len()));
            block.extend_from_slice(fits);
            rest = more;
        }
        if !rest.is_empty() {
            let mut block = Vec::with_capacity(BLOCK_BYTES.max(rest.len()));
            block.extend_from_slice(rest);
            bucket.blocks.push(block);
        }
        staged.clear();
    }

    /// Take `bucket`'s partitions and the blocks of its records. A bucket can be taken once.
    fn take(&self, bucket: usize) -> (R, Vec<Vec<u8>>) {
        let mut bucket = self.buckets[bucket].lock();
        (
            bucket.range.take().expect("bucket taken twice"),
            core::mem::take(&mut bucket.blocks),
        )
    }
}

/// The records of `blocks`, back to back. Each block is released once it is copied, so the records
/// are never held twice.
fn join(mut blocks: Vec<Vec<u8>>) -> Vec<u8> {
    if blocks.len() <= 1 {
        return blocks.pop().unwrap_or_default();
    }
    let mut records = Vec::with_capacity(blocks.iter().map(Vec::len).sum());
    for block in blocks {
        records.extend_from_slice(&block);
    }
    records
}

/// What a build's decoder does with each operation of its chunk besides routing it.
trait ChunkVisitor<F: Family, Item>: Send + 'static {
    /// The chunk's result, passed on in position order once the chunk is routed.
    type Output: Send + 'static;

    /// See the chunk's next operation, in position order.
    fn visit(&mut self, item: &Item);

    /// The chunk's result, once every operation in it has been visited.
    fn finish(self) -> Result<Self::Output, merkle::Error<F>>;
}

impl<F: Family, Item> ChunkVisitor<F, Item> for () {
    type Output = ();

    fn visit(&mut self, _: &Item) {}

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
impl<F: Family, H: MerkleHasher<F> + 'static, Item: Encode> Scan<F, Item> for LeafSink<F, H> {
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

            // The bytes a lookup probes the index with.
            let key: &[u8] = key.as_ref();
            let bucket = (layout.partition_of)(key) / layout.per_bucket;
            let staged = &mut staged[bucket];
            layout.encode(staged, key, layout.tag(loc, op.is_delete()));
            if staged.len() >= STAGE_BYTES {
                buckets.append(bucket, staged);
            }
        }
    }
    for (bucket, staged) in staged.iter_mut().enumerate() {
        if !staged.is_empty() {
            buckets.append(bucket, staged);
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
}

impl<T: Send + 'static, F: Family> Tasks<Result<T, Error<F>>> {
    /// Wait for the tasks and return what they produced, in the order they finished. The first
    /// to fail aborts those still running. Every task has ended when this returns.
    async fn join(mut self) -> Result<Vec<T>, Error<F>> {
        let mut outputs = Vec::with_capacity(self.0.len());
        let joined = async {
            while let Some(output) = self.0.next().await {
                outputs.push(output??);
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
            route(&**log, chunk, init_buffer, buckets, &mut visitor).await?;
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
                            route(&*log, chunk, init_buffer, &buckets, &mut visitor).await?;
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

/// Sort buckets claimed from `next` and insert their surviving keys, until no bucket is left.
/// Sets the activity bit of every survivor in `active`, which is indexed from the floor. Returns
/// the filled partitions and the number of keys in them.
fn sort_and_load<F, R>(buckets: &Buckets<R>, next: &AtomicUsize, active: &Atomic) -> (Vec<R>, usize)
where
    F: Family,
    R: PartitionRange<Value = Location<F>>,
{
    let mut filled = Vec::new();
    let mut active_keys = 0;
    loop {
        let bucket = next.fetch_add(1, Ordering::Relaxed);
        if bucket >= buckets.buckets.len() {
            return (filled, active_keys);
        }

        // The bucket's records are joined to be sorted, and released once its keys are loaded.
        let (mut range, blocks) = buckets.take(bucket);
        let records = join(blocks);
        active_keys += load_bucket::<F, _>(&mut range, &records, buckets.layout, |offset| {
            active.set(offset)
        });
        filled.push(range);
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
/// (see [Layout]) per keyed operation above the floor. Returns the number of active keys and the
/// activity bitmap (see [Rebuild::build_index]).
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

    // The bytes of records to expect, taking a key to be as large as its type. Keys of variable
    // length can be larger, which makes buckets larger than planned.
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

    // A bucket's first block is sized for its share of the records, plus a sixteenth for shares
    // that vary a little. Room a block never fills is never touched.
    let first_block = |count: usize| {
        let share = u128::from(bytes) * count as u128 / partitions as u128;
        (share + share / 16) as usize
    };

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
                    blocks: vec![Vec::with_capacity(first_block(count))],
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
    let filled = if sorters <= 1 {
        vec![sort_and_load::<F, _>(&shared, &next, &active)]
    } else {
        // A sorter fills the partitions of the buckets it claims, so the order the sorters
        // finish in does not matter.
        let running = Tasks(FuturesUnordered::new());
        for sorter in 0..sorters {
            let next = next.clone();
            let shared = shared.clone();
            let active = active.clone();
            let handle = context
                .child("index_sorter")
                .with_attribute("sorter", sorter)
                .dedicated()
                .spawn(move |_| async move {
                    Ok::<_, Error<F>>(sort_and_load::<F, _>(&shared, &next, &active))
                });
            running.0.push(handle);
        }
        running.join().await?
    };
    let mut active = Arc::into_inner(active)
        .expect("tasks were joined")
        .into_bitmap();

    // Install each bucket's partitions into the index and fold its active-key count in.
    let mut total_items = 0;
    for (ranges, keys) in filled {
        for range in ranges {
            index.install_range(range);
        }
        total_items += keys;
    }

    // The last operation is the final commit (a log always ends with one), which stays active.
    // An empty log has none.
    if let Some(last_commit) = end.checked_sub(1)
        && last_commit >= floor
    {
        active.set(last_commit - floor, true);
    }

    Ok((total_items, active))
}

/// Configures index rebuilding during QMDB initialization.
///
/// This trait is sealed to the index types provided by this crate.
#[expect(
    private_bounds,
    reason = "the Rebuild supertrait is private so only QMDB can call build_index"
)]
pub trait IndexBuild<F: Family>: Index<Value = Location<F>> + Rebuild<F> + Sized + 'static {}

/// Replays the log into an index owned by initialization. Implementations must drop all log
/// clones before returning, including on error.
pub(super) trait Rebuild<F: Family>: Index<Value = Location<F>> + Sized {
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
        C: Contiguous<Item: Operation<F>> + 'static;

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
        C: Contiguous<Item: Operation<F> + Encode> + 'static,
        H: MerkleHasher<F> + 'static;
}

impl<F: Family, T: Translator> IndexBuild<F> for crate::index::unordered::Index<T, Location<F>> {}
impl<F: Family, T: Translator> IndexBuild<F> for crate::index::ordered::Index<T, Location<F>> {}
impl<F: Family, T: Translator, const P: usize> IndexBuild<F>
    for crate::index::partitioned::unordered::Index<T, Location<F>, P>
{
}
impl<F: Family, T: Translator, const P: usize> IndexBuild<F>
    for crate::index::partitioned::ordered::Index<T, Location<F>, P>
{
}

impl<F: Family, I: Partitioned<Value = Location<F>>> Rebuild<F> for I {
    async fn build_index<E, C>(
        &mut self,
        context: E,
        inactivity_floor_loc: Location<F>,
        log: &Arc<C>,
        init_concurrency: NonZeroUsize,
        init_buffer: NonZeroUsize,
    ) -> Result<(usize, BitMap), Error<F>>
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
        .await
    }

    async fn build_index_hashing<E, C, H>(
        &mut self,
        context: E,
        inactivity_floor_loc: Location<F>,
        log: &Arc<C>,
        init_concurrency: NonZeroUsize,
        init_buffer: NonZeroUsize,
        leaves: LeafSink<F, H>,
    ) -> Result<(usize, BitMap), Error<F>>
    where
        E: Spawner + crate::Context,
        C: Contiguous<Item: Operation<F> + Encode> + 'static,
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
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        index::{ordered, partitioned, unordered},
        journal::{Error as JournalError, contiguous::Batch},
        merkle::mmr,
        qmdb::operation::Committable,
        translator::{EightCap, OneCap},
    };
    use commonware_runtime::{
        Clock as _, Error as RuntimeError, Runner as _, Supervisor as _, deterministic, reschedule,
    };
    use commonware_utils::{NZUsize, TestRng, test_rng};
    use core::{ops::Range, time::Duration};
    use futures::{
        Stream,
        future::{pending, ready},
        stream,
    };
    use rand::RngExt as _;
    use std::collections::HashMap;

    /// An operation of a log held in memory.
    #[derive(Clone)]
    enum TestOp {
        Update(Vec<u8>),
        Delete(Vec<u8>),
        Commit,
    }

    impl Committable<mmr::Family> for TestOp {
        fn inactivity_floor(&self) -> Option<Location<mmr::Family>> {
            matches!(self, Self::Commit).then(|| Location::new(0))
        }

        fn initial_commit() -> Self {
            Self::Commit
        }
    }

    impl Operation<mmr::Family> for TestOp {
        type Key = Vec<u8>;

        fn key(&self) -> Option<&Vec<u8>> {
            match self {
                Self::Update(key) | Self::Delete(key) => Some(key),
                Self::Commit => None,
            }
        }

        fn into_key(self) -> Option<Vec<u8>> {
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

    /// A log held in memory, replayed a few operations at a time.
    struct MemoryLog(Vec<TestOp>);

    impl Contiguous for MemoryLog {
        type Item = TestOp;

        fn bounds(&self) -> Range<u64> {
            0..self.0.len() as u64
        }

        fn read(
            &self,
            position: u64,
        ) -> impl Future<Output = Result<Self::Item, JournalError>> + Send {
            ready(Ok(self.0[position as usize].clone()))
        }

        fn read_many(
            &self,
            positions: &[u64],
        ) -> impl Future<Output = Result<Vec<Self::Item>, JournalError>> + Send {
            ready(Ok(positions
                .iter()
                .map(|&position| self.0[position as usize].clone())
                .collect()))
        }

        fn try_read_sync(&self, position: u64) -> Option<Self::Item> {
            self.0.get(position as usize).cloned()
        }

        fn try_read_many_sync(&self, positions: &[u64]) -> Vec<Option<Self::Item>> {
            positions
                .iter()
                .map(|&position| self.try_read_sync(position))
                .collect()
        }

        fn replay(
            &self,
            range: Range<u64>,
            _buffer: NonZeroUsize,
            _read_options: ReadOptions,
        ) -> impl Future<
            Output = Result<
                impl Stream<Item = Result<Batch<Self::Item>, JournalError>> + Send,
                JournalError,
            >,
        > + Send {
            let batches: Vec<_> = range
                .clone()
                .step_by(5)
                .map(|start| {
                    let stop = (start + 5).min(range.end);
                    Ok(Batch {
                        start,
                        items: self.0[start as usize..stop as usize].to_vec(),
                    })
                })
                .collect();
            ready(Ok(stream::iter(batches)))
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

    impl ChunkVisitor<mmr::Family, TestOp> for Counter {
        type Output = (Range<u64>, u64);

        fn visit(&mut self, _: &TestOp) {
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

    impl Scan<mmr::Family, TestOp> for Recorder {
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

    /// Build `index` from `log`, starting at `floor`, on `tasks` tasks, and check the index, the
    /// active-key count and the activity bitmap against the operations applied in order. A build
    /// that replays the whole log must also pass every chunk on once, in order.
    async fn check_build<I>(
        context: deterministic::Context,
        mut index: I,
        log: Vec<TestOp>,
        floor: u64,
        tasks: usize,
        replay: Replay,
    ) where
        I: Partitioned + Index<Value = Location<mmr::Family>>,
    {
        let mut expected = HashMap::new();
        for (loc, op) in log.iter().enumerate().skip(floor as usize) {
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
        let end = log.len() as u64;
        let log = Arc::new(MemoryLog(log));
        let passed = Passed::default();
        let (start, tasks) = (Location::new(floor), NonZeroUsize::new(tasks).unwrap());
        let (build_context, buffer) = (context.child("build"), NZUsize!(1024));
        let (active_keys, active) = match replay {
            Replay::Floor => {
                let scan = IndexOnly;
                build(&mut index, build_context, start, &log, tasks, buffer, scan).await
            }
            Replay::Log => {
                let scan = Recorder {
                    end,
                    passed: passed.clone(),
                    limit: usize::MAX,
                };
                build(&mut index, build_context, start, &log, tasks, buffer, scan).await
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
        assert_eq!(Arc::strong_count(&log), 1);
        assert_eq!(active_keys, expected.len());
        assert_eq!(index.items(), expected.len());
        for (key, loc) in &expected {
            assert!(index.get(key).any(|found| **found == *loc));
        }

        // The current operation of every active key is active, and so is the last commit.
        let mut ones: Vec<u64> = expected.values().map(|loc| loc - floor).collect();
        ones.push(end - 1 - floor);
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
    fn check_builds(log: Vec<TestOp>) {
        deterministic::Runner::default().start(|context| async move {
            let mut case = 0;
            let floors = [0, log.len() as u64 / 3];
            let replays = [Replay::Floor, Replay::Log];
            for (floor, replay) in floors.into_iter().flat_map(|f| replays.map(|r| (f, r))) {
                for tasks in [1, 3] {
                    let context = context.child("run").with_attribute("case", case);
                    case += 1;
                    check_build(
                        context.child("unordered_one"),
                        partitioned::unordered::Index::<_, _, 1>::new(context.child("a"), OneCap),
                        log.clone(),
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build(
                        context.child("unordered_eight"),
                        partitioned::unordered::Index::<_, _, 1>::new(context.child("b"), EightCap),
                        log.clone(),
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build(
                        context.child("ordered_one"),
                        partitioned::ordered::Index::<_, _, 1>::new(context.child("c"), OneCap),
                        log.clone(),
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build(
                        context.child("ordered_eight"),
                        partitioned::ordered::Index::<_, _, 2>::new(context.child("d"), EightCap),
                        log.clone(),
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build(
                        context.child("flat_unordered"),
                        unordered::Index::new(context.child("e"), EightCap),
                        log.clone(),
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                    check_build(
                        context.child("flat_ordered"),
                        ordered::Index::new(context.child("f"), OneCap),
                        log.clone(),
                        floor,
                        tasks,
                        replay,
                    )
                    .await;
                }
            }
        });
    }

    #[test]
    fn test_build_spread_keys() {
        // Keys spread over every partition, each written a few times.
        check_builds(test_log(4000, |rng| {
            let mut key = vec![0u8; 32];
            key[..2].copy_from_slice(&rng.random_range(0u16..1500).to_be_bytes());
            key[0] = key[0].wrapping_mul(97).wrapping_add(key[1]);
            key
        }));
    }

    #[test]
    fn test_build_crowded_keys() {
        // Every key shares its first three bytes, so one bucket receives all of the records and
        // is sorted at once.
        check_builds(test_log(4000, |rng| {
            let mut key = vec![7u8; 32];
            key[3..5].copy_from_slice(&rng.random_range(0u16..1500).to_be_bytes());
            key
        }));
    }

    #[test]
    fn test_build_rewritten_keys() {
        // A handful of keys take every operation.
        check_builds(test_log(4000, |rng| vec![rng.random_range(0u8..5); 20]));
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
    fn test_bucket_blocks_keep_records_in_order() {
        // Appends fill the room left in a bucket's last block before starting another, and a batch
        // larger than a block starts one of its own size. Joining the blocks gives back every byte
        // in the order it was appended.
        let buckets = Buckets {
            layout: Layout {
                partition_of: |_| 0,
                per_bucket: 1,
                floor: 0,
                loc_bytes: 1,
                record_bytes: 2,
            },
            buckets: vec![Mutex::new(Bucket {
                blocks: Vec::new(),
                range: Some(()),
            })],
            spare: Mutex::new(Vec::new()),
        };
        let mut appended = Vec::new();
        for (fill, len) in (0u8..).zip([100, 100, 100, 3 * BLOCK_BYTES, 7, 1]) {
            let mut staged = vec![fill; len];
            appended.extend_from_slice(&staged);
            buckets.append(0, &mut staged);
            assert!(staged.is_empty());
        }
        {
            let bucket = buckets.buckets[0].lock();
            assert!(bucket.blocks.len() > 2);
            let (last, full) = bucket.blocks.split_last().unwrap();
            assert!(full.iter().all(|block| block.len() == block.capacity()));
            assert!(!last.is_empty());
        }
        let ((), blocks) = buckets.take(0);
        assert_eq!(join(blocks), appended);
        assert!(join(Vec::new()).is_empty());
    }

    #[test]
    fn test_build_stops_with_its_scan() {
        // A scan that stops accepting chunks ends the build without an error of its own, since
        // the scan reports why. Every task must have ended.
        deterministic::Runner::default().start(|context| async move {
            let ops = test_log(4000, |rng| vec![rng.random(); 32]);
            for tasks in [1, 3] {
                let context = context.child("case").with_attribute("tasks", tasks);
                let log = Arc::new(MemoryLog(ops.clone()));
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

    /// A log whose first chunk fails to replay, or replays as [MemoryLog]'s does, and whose other
    /// chunks never finish replaying.
    struct StuckLog {
        log: MemoryLog,
        fail: bool,
    }

    impl Contiguous for StuckLog {
        type Item = TestOp;

        fn bounds(&self) -> Range<u64> {
            self.log.bounds()
        }

        fn read(
            &self,
            position: u64,
        ) -> impl Future<Output = Result<Self::Item, JournalError>> + Send {
            self.log.read(position)
        }

        fn read_many(
            &self,
            positions: &[u64],
        ) -> impl Future<Output = Result<Vec<Self::Item>, JournalError>> + Send {
            self.log.read_many(positions)
        }

        fn try_read_sync(&self, position: u64) -> Option<Self::Item> {
            self.log.try_read_sync(position)
        }

        fn try_read_many_sync(&self, positions: &[u64]) -> Vec<Option<Self::Item>> {
            self.log.try_read_many_sync(positions)
        }

        async fn replay(
            &self,
            range: Range<u64>,
            buffer: NonZeroUsize,
            read_options: ReadOptions,
        ) -> Result<impl Stream<Item = Result<Batch<Self::Item>, JournalError>> + Send, JournalError>
        {
            if range.start > 0 {
                pending::<()>().await;
            }

            // The decoders of the other chunks get a turn first, so that they are replaying by
            // the time this chunk's replay returns.
            reschedule().await;
            if self.fail {
                return Err(JournalError::Runtime(RuntimeError::ReadFailed));
            }
            self.log.replay(range, buffer, read_options).await
        }
    }

    #[test]
    fn test_build_aborts_decoders() {
        // A decoder whose read never returns must not hold up a build that has failed, or one
        // that its scan has stopped. Every task must still have ended when the build returns.
        deterministic::Runner::default().start(|context| async move {
            let ops = test_log(4000, |rng| vec![rng.random(); 32]);
            for fail in [true, false] {
                let context = context.child("case").with_attribute("fail", fail);
                let log = Arc::new(StuckLog {
                    log: MemoryLog(ops.clone()),
                    fail,
                });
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

    /// A log that records the range of each replay.
    struct ReplayedLog {
        log: MemoryLog,
        replayed: Mutex<Vec<Range<u64>>>,
    }

    impl Contiguous for ReplayedLog {
        type Item = TestOp;

        fn bounds(&self) -> Range<u64> {
            self.log.bounds()
        }

        fn read(
            &self,
            position: u64,
        ) -> impl Future<Output = Result<Self::Item, JournalError>> + Send {
            self.log.read(position)
        }

        fn read_many(
            &self,
            positions: &[u64],
        ) -> impl Future<Output = Result<Vec<Self::Item>, JournalError>> + Send {
            self.log.read_many(positions)
        }

        fn try_read_sync(&self, position: u64) -> Option<Self::Item> {
            self.log.try_read_sync(position)
        }

        fn try_read_many_sync(&self, positions: &[u64]) -> Vec<Option<Self::Item>> {
            self.log.try_read_many_sync(positions)
        }

        fn replay(
            &self,
            range: Range<u64>,
            buffer: NonZeroUsize,
            read_options: ReadOptions,
        ) -> impl Future<
            Output = Result<
                impl Stream<Item = Result<Batch<Self::Item>, JournalError>> + Send,
                JournalError,
            >,
        > + Send {
            self.replayed.lock().push(range.clone());
            self.log.replay(range, buffer, read_options)
        }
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
                let log = Arc::new(ReplayedLog {
                    log: MemoryLog(ops.clone()),
                    replayed: Mutex::new(Vec::new()),
                });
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
        deterministic::Runner::default().start(|context| async move {
            // Every task's output is returned.
            let tasks = Tasks(FuturesUnordered::new());
            for output in 0..3 {
                let task = context.child("task").with_attribute("output", output);
                tasks.0.push(task.spawn(move |_| async move {
                    for _ in output..3 {
                        reschedule().await;
                    }
                    Ok::<_, Error<mmr::Family>>(output)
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
                    Ok::<_, Error<mmr::Family>>(())
                }));
            tasks.0.push(context.child("failed").spawn(|_| async move {
                reschedule().await;
                Err(Error::Runtime(RuntimeError::ReadFailed))
            }));
            let result = context
                .timeout(Duration::from_secs(1), tasks.join())
                .await
                .expect("join waited on a task");
            assert!(matches!(
                result,
                Err(Error::Runtime(RuntimeError::ReadFailed))
            ));
            assert_eq!(Arc::strong_count(&held), 1);
        });
    }

    #[test]
    fn test_build_without_keys() {
        check_builds(vec![TestOp::Commit]);
        check_builds(vec![TestOp::Commit; 300]);
    }
}
