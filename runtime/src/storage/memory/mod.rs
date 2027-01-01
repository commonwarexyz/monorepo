use super::{Header, Layout};
use crate::{
    BlobVersion, Buf, DEFAULT_BLOB_LAYOUT, Handle, IoBufMut, IoBufs, IoBufsMut, ReadOptions,
    WriteOptions, deterministic::AuditHasher,
};
use commonware_formatting::hex;
use commonware_utils::{
    Widen,
    sync::{Mutex, RwLock},
};
use std::{
    collections::BTreeMap,
    ops::{Range, RangeInclusive},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub mod open;

/// Resolves a blob's header from its full contents (see [super::header::resolve]).
fn resolve_header(
    content: &[u8],
    versions: &RangeInclusive<BlobVersion>,
    partition: &str,
    name: &[u8],
) -> Result<Option<(u64, BlobVersion, u64)>, crate::Error> {
    let raw = &content[..Header::resolve_len(content.len() as u64)];
    super::header::resolve(
        raw,
        content.len() as u64,
        &Layout::ALL,
        versions,
        partition,
        name,
    )
}

/// Convert a physical extent to the length of a byte vector, which holds at most `isize::MAX`
/// bytes. On 32-bit targets this is below the largest file offset.
fn memory_len(end: u64) -> Result<usize, crate::Error> {
    bounded_len(end, isize::MAX as usize)
}

/// Convert `end` to a length of at most `max` bytes.
fn bounded_len(end: u64, max: usize) -> Result<usize, crate::Error> {
    usize::try_from(end)
        .ok()
        .filter(|len| *len <= max)
        .ok_or(crate::Error::OffsetOverflow)
}

/// Resize a byte vector to a validated length, avoiding a capacity doubling past `isize::MAX`.
fn resize_vec(content: &mut Vec<u8>, len: usize) {
    if len > content.capacity() && content.capacity() > isize::MAX as usize / 2 {
        content.reserve_exact(len - content.len());
    }
    content.resize(len, 0);
}

type BlobKey = (String, Vec<u8>);
type Partition = BTreeMap<Vec<u8>, Vec<u8>>;

/// Durable contents detached from all live storage and blob handles.
#[cfg_attr(any(test, feature = "test-utils"), derive(Clone))]
pub(crate) struct Snapshot(BTreeMap<String, Partition>);

impl Snapshot {
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn logical_blob(&self, partition: &str, name: &[u8]) -> Option<Vec<u8>> {
        logical_blob(&self.0, partition, name)
    }

    /// Compute a CRC32C digest of all blob contents in this snapshot.
    pub(crate) fn audit(&self) -> [u8; 4] {
        audit_partitions(&self.0)
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn logical_blob(
    partitions: &BTreeMap<String, Partition>,
    partition: &str,
    name: &[u8],
) -> Option<Vec<u8>> {
    // Inspection never recreates a torn header. Only an open should emit a
    // recovery warning, whose subscriber might inspect this same store.
    let content = partitions.get(partition)?.get(name)?;
    let raw_len = content.len() as u64;
    if Header::missing(raw_len) {
        return None;
    }

    // All stored versions are visible to the inspector.
    let versions = BlobVersion::new(0)..=BlobVersion::new(u16::MAX);
    let (_, _, data_offset) = Header::parse(content, raw_len, &Layout::ALL, &versions).ok()?;
    Some(content[data_offset as usize..].to_vec())
}

fn audit_partitions(partitions: &BTreeMap<String, Partition>) -> [u8; 4] {
    let mut hasher = AuditHasher::default();
    hasher.update(b"commonware-runtime-storage-audit-v1");

    for (partition_name, blobs) in partitions.iter() {
        for (blob_name, content) in blobs.iter() {
            hasher.update(b"partition");
            hasher.update(partition_name.as_bytes());
            hasher.update(b"blob");
            hasher.update(blob_name);
            hasher.update(b"content");
            hasher.update(content);
        }
    }

    hasher.finalize()
}

/// The live contents of one open, shared with its handle.
#[derive(Clone)]
struct Live {
    /// Namespace generation the open belongs to.
    generation: u64,
    /// Contents the open's handle reads and writes.
    content: Arc<RwLock<Vec<u8>>>,
}

/// The live contents of recent opens, kept after their handles drop so that the next open of a
/// blob can decide whether the previous open's unsynced mutations become durable.
#[derive(Default)]
struct Retained {
    /// The most recently opened blob, consumed when admitted as the exclusive open.
    last_opened: Option<(BlobKey, Live)>,
    /// The latest admitted open of each blob whose live contents may still differ from durable.
    admitted: BTreeMap<BlobKey, Live>,
}

impl Retained {
    /// Forget every open of `name` in `partition`, or of every blob in `partition`.
    fn forget(&mut self, partition: &str, name: Option<&[u8]>) {
        match name {
            Some(name) => {
                let key = (partition.to_owned(), name.to_vec());
                if self
                    .last_opened
                    .as_ref()
                    .is_some_and(|(stored, _)| *stored == key)
                {
                    self.last_opened = None;
                }
                self.admitted.remove(&key);
            }
            None => {
                if self
                    .last_opened
                    .as_ref()
                    .is_some_and(|((stored_partition, _), _)| stored_partition == partition)
                {
                    self.last_opened = None;
                }
                self.admitted
                    .retain(|(stored_partition, _), _| stored_partition != partition);
            }
        }
    }
}

#[derive(Default)]
struct Generations {
    next: u64,
    current: BTreeMap<BlobKey, u64>,
}

impl Generations {
    fn get_or_insert(&mut self, key: &BlobKey) -> u64 {
        if let Some(generation) = self.current.get(key) {
            return *generation;
        }
        self.rotate(key)
    }

    fn rotate(&mut self, key: &BlobKey) -> u64 {
        let generation = self.next;
        self.next = self.next.checked_add(1).expect("blob generation overflow");
        self.current.insert(key.clone(), generation);
        generation
    }

    fn remove_partition(&mut self, partition: &str) {
        self.current
            .retain(|(current_partition, _), _| current_partition != partition);
    }
}

/// In-memory storage implementation for the commonware runtime.
///
/// Each open copies the blob's durable contents. Writes remain local to that copy until
/// synchronized. Removing or replacing a blob retires its previous incarnation, preventing old
/// handles from publishing into the new one.
#[derive(Clone, Default)]
pub(crate) struct Storage {
    partitions: Arc<Mutex<BTreeMap<String, Partition>>>,
    generations: Arc<Mutex<Generations>>,
    retained: Arc<Mutex<Retained>>,
}

impl Storage {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_partitions(partitions: BTreeMap<String, Partition>) -> Self {
        Self {
            partitions: Arc::new(Mutex::new(partitions)),
            generations: Arc::new(Mutex::new(Generations::default())),
            retained: Arc::new(Mutex::new(Retained::default())),
        }
    }

    /// Transfer durable contents and retire every live blob generation.
    pub(crate) fn take_snapshot(&self) -> Snapshot {
        let mut generations = self.generations.lock();
        generations.current.clear();
        let mut partitions = self.partitions.lock();
        *self.retained.lock() = Retained::default();
        Snapshot(std::mem::take(&mut *partitions))
    }

    /// Rebuild storage from detached durable contents.
    pub(crate) fn from_snapshot(snapshot: Snapshot) -> Self {
        Self::with_partitions(snapshot.0)
    }

    /// Compute a CRC32C digest of all blob contents.
    pub fn audit(&self) -> [u8; 4] {
        let partitions = self.partitions.lock();
        audit_partitions(&partitions)
    }

    fn open_inner(
        &self,
        partition: &str,
        name: &[u8],
        layout: Layout,
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Blob, u64, BlobVersion), crate::Error> {
        super::validate_names(partition, Some(name))?;

        let key = (partition.to_string(), name.to_vec());
        let mut generations = self.generations.lock();
        let mut partitions = self.partitions.lock();
        let partition_entry = partitions.entry(partition.into()).or_default();
        let content = partition_entry.entry(name.into()).or_default();

        // Handle header: existing blobs have their header read; new blobs and blobs left torn
        // by an interrupted creation get a fresh header written.
        let existing = resolve_header(content, &versions, partition, name)?;
        let (logical_size, blob_version, data_offset, generation) = match existing {
            Some((logical_size, blob_version, data_offset)) => (
                logical_size,
                blob_version,
                data_offset,
                generations.get_or_insert(&key),
            ),
            None => {
                let (region, blob_version) = Header::create(&(layout..=layout), &versions);
                let data_offset = region.len() as u64;
                content.clear();
                content.extend_from_slice(&region);
                (0, blob_version, data_offset, generations.rotate(&key))
            }
        };

        let live = Live {
            generation,
            content: Arc::new(RwLock::new(content.clone())),
        };
        self.retained.lock().last_opened = Some((key.clone(), live.clone()));
        Ok((
            Blob::new(
                self.partitions.clone(),
                self.generations.clone(),
                self.retained.clone(),
                key,
                live.content,
                data_offset,
                generation,
            ),
            logical_size,
            blob_version,
        ))
    }

    /// Record the latest open of a blob as admitted, once no earlier open of it is alive.
    pub(crate) fn admit_open(&self, partition: &str, name: &[u8]) {
        let key = (partition.to_owned(), name.to_vec());
        let mut retained = self.retained.lock();
        if let Some((opened_key, live)) = retained.last_opened.take()
            && opened_key == key
        {
            retained.admitted.insert(key, live);
        }
    }

    /// Make the unsynced contents of the blob's latest admitted open durable if `flush` returns
    /// true, as a backend that flushes a dropped open on its next open does. `flush` runs only if
    /// that open left unsynced contents or pending crash evidence (`has_evidence`) in the blob's
    /// current incarnation. Returns whether the contents became durable.
    pub(crate) fn flush_previous_open(
        &self,
        partition: &str,
        name: &[u8],
        has_evidence: bool,
        flush: impl FnOnce() -> bool,
    ) -> bool {
        let key = (partition.to_owned(), name.to_vec());
        let live = self.retained.lock().admitted.get(&key).cloned();
        let Some(live) = live else {
            // A dropped open whose live contents matched durable released its copy on drop, but
            // pending crash evidence can still be retired on a flushing reopen.
            if !has_evidence {
                return false;
            }
            let partitions = self.partitions.lock();
            let exists = partitions
                .get(partition)
                .is_some_and(|blobs| blobs.contains_key(name));
            return exists && flush();
        };

        // Hold the live read guard across namespace locks (matching sync_inner's lock order) so
        // contents compare in place and clone only when flushing.
        let live_content = live.content.read();
        let generations = self.generations.lock();
        if generations.current.get(&key) != Some(&live.generation) {
            let mut retained = self.retained.lock();
            if retained
                .admitted
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.content, &live.content))
            {
                retained.admitted.remove(&key);
            }
            return false;
        }
        let mut partitions = self.partitions.lock();
        let Some(durable) = partitions
            .get_mut(partition)
            .and_then(|blobs| blobs.get_mut(name))
        else {
            return false;
        };
        let dirty = *durable != *live_content;
        if !dirty && !has_evidence {
            let mut retained = self.retained.lock();
            if retained
                .admitted
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.content, &live.content))
            {
                retained.admitted.remove(&key);
            }
            return false;
        }
        if !flush() {
            return false;
        }
        if dirty {
            durable.clone_from(&live_content);
        }
        let mut retained = self.retained.lock();
        if retained
            .admitted
            .get(&key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.content, &live.content))
        {
            retained.admitted.remove(&key);
        }
        true
    }

    /// Return a copy of a blob's durable raw contents without interpreting its container header.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn raw_blob(&self, partition: &str, name: &[u8]) -> Option<Vec<u8>> {
        self.partitions.lock().get(partition)?.get(name).cloned()
    }

    /// Return a copy of a blob's durable logical contents, or `None` when the blob is missing or
    /// its container header does not resolve.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn logical_blob(&self, partition: &str, name: &[u8]) -> Option<Vec<u8>> {
        logical_blob(&self.partitions.lock(), partition, name)
    }

    /// Install durable raw contents without validating the blob's container header.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_raw_blob(&self, partition: &str, name: &[u8], content: Vec<u8>) {
        let key = (partition.to_string(), name.to_vec());
        self.retained.lock().forget(partition, Some(name));
        let mut generations = self.generations.lock();
        let mut partitions = self.partitions.lock();
        generations.current.remove(&key);
        partitions
            .entry(partition.into())
            .or_default()
            .insert(name.into(), content);
    }
}

impl crate::Storage for Storage {
    type Blob = Blob;

    async fn open_with_mode(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
        mode: crate::BlobMode,
    ) -> Result<(Self::Blob, u64, BlobVersion), crate::Error> {
        let (mut blob, len, version) =
            self.open_inner(partition, name, DEFAULT_BLOB_LAYOUT, versions)?;
        blob.mode = mode;
        Ok((blob, len, version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), crate::Error> {
        super::validate_names(partition, name)?;

        let mut generations = self.generations.lock();
        let mut partitions = self.partitions.lock();
        match name {
            Some(name) => {
                partitions
                    .get_mut(partition)
                    .and_then(|blobs| blobs.remove(name))
                    .ok_or(crate::Error::BlobMissing(partition.into(), hex(name)))?;
                generations
                    .current
                    .remove(&(partition.to_string(), name.to_vec()));
            }
            None => {
                partitions
                    .remove(partition)
                    .ok_or(crate::Error::PartitionMissing(partition.into()))?;
                generations.remove_partition(partition);
            }
        }
        self.retained.lock().forget(partition, name);
        Ok(())
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, crate::Error> {
        super::validate_names(partition, None)?;

        let partitions = self.partitions.lock();
        let partition = partitions
            .get(partition)
            .ok_or(crate::Error::PartitionMissing(partition.into()))?;
        let mut results = Vec::with_capacity(partition.len());
        for name in partition.keys() {
            results.push(name.clone());
        }
        results.sort(); // Ensure deterministic output
        Ok(results)
    }
}

pub struct Blob {
    partitions: Arc<Mutex<BTreeMap<String, Partition>>>,
    generations: Arc<Mutex<Generations>>,
    retained: Arc<Mutex<Retained>>,
    partition: String,
    name: Vec<u8>,
    /// Live contents, shared with the storage so that the next open can flush them.
    content: Arc<RwLock<Vec<u8>>>,
    /// Physical offset where logical offset 0 begins (the size of the header region).
    data_offset: u64,
    /// Namespace generation captured when this handle was opened.
    generation: u64,
    /// Whether unsynced mutations may have diverged live contents from durable storage.
    dirty: AtomicBool,
    /// Which writes this open accepts.
    mode: crate::BlobMode,
}

impl Drop for Blob {
    fn drop(&mut self) {
        if Arc::strong_count(&self.content) <= 1 {
            return;
        }
        let dirty = self.dirty.load(Ordering::Acquire);
        let live = dirty.then(|| self.content.read());
        let generations = self.generations.lock();
        let partitions = self.partitions.lock();
        let mut retained = self.retained.lock();
        if retained
            .last_opened
            .as_ref()
            .is_some_and(|(_, entry)| Arc::ptr_eq(&entry.content, &self.content))
        {
            retained.last_opened = None;
        }
        let key = (self.partition.clone(), self.name.clone());
        let is_admitted = retained
            .admitted
            .get(&key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.content, &self.content));
        if !is_admitted {
            return;
        }
        let clean_or_stale = !dirty
            || generations.current.get(&key) != Some(&self.generation)
            || partitions
                .get(&self.partition)
                .and_then(|blobs| blobs.get(&self.name))
                .is_none_or(|durable| *durable == **live.as_ref().unwrap());
        if clean_or_stale {
            retained.admitted.remove(&key);
        }
    }
}

impl Blob {
    fn new(
        partitions: Arc<Mutex<BTreeMap<String, Partition>>>,
        generations: Arc<Mutex<Generations>>,
        retained: Arc<Mutex<Retained>>,
        (partition, name): BlobKey,
        content: Arc<RwLock<Vec<u8>>>,
        data_offset: u64,
        generation: u64,
    ) -> Self {
        Self {
            partitions,
            generations,
            retained,
            partition,
            name,
            content,
            data_offset,
            generation,
            dirty: AtomicBool::new(false),
            mode: crate::BlobMode::Buffered,
        }
    }

    fn read_offset(&self, offset: u64, len: usize) -> Result<u64, crate::Error> {
        super::read_offset(self.data_offset, offset, len).ok_or(crate::Error::OffsetOverflow)
    }

    /// Resolve a write range in the backing vector. An empty write checks its start only.
    fn write_range(&self, offset: u64, len: u64) -> Result<Option<Range<usize>>, crate::Error> {
        // Reject a start a file cannot represent, even for an empty write.
        let start = offset
            .checked_add(self.data_offset)
            .filter(|start| *start <= i64::MAX as u64)
            .ok_or(crate::Error::OffsetOverflow)?;
        if len == 0 {
            return Ok(None);
        }

        // Reject extents a file cannot represent or a vector cannot hold.
        let end = start
            .checked_add(len)
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or(crate::Error::OffsetOverflow)
            .and_then(memory_len)?;
        Ok(Some(start as usize..end))
    }

    /// Resolve a resize length in the backing vector.
    fn resize_len(&self, len: u64) -> Result<usize, crate::Error> {
        len.checked_add(self.data_offset)
            .filter(|len| *len <= i64::MAX as u64)
            .ok_or(crate::Error::OffsetOverflow)
            .and_then(memory_len)
    }

    fn ensure_current(&self, generations: &Generations) -> Result<(), crate::Error> {
        let key = (self.partition.clone(), self.name.clone());
        if generations.current.get(&key) == Some(&self.generation) {
            return Ok(());
        }
        Err(crate::Error::BlobMissing(
            self.partition.clone(),
            hex(&self.name),
        ))
    }

    fn sync_inner(
        &self,
        #[cfg(test)] before_publication: impl FnOnce(),
    ) -> Result<(), crate::Error> {
        // Hold the live contents until the snapshot is published so a concurrent sync cannot
        // publish a newer image that this snapshot then overwrites.
        let live = self.content.read();
        let new_content = live.clone();

        // Let tests pause between snapshot capture and publication to control competing syncs.
        #[cfg(test)]
        before_publication();

        // Update partition content
        let generations = self.generations.lock();
        self.ensure_current(&generations)?;
        let mut partitions = self.partitions.lock();
        let partition = partitions
            .get_mut(&self.partition)
            .ok_or(crate::Error::PartitionMissing(self.partition.clone()))?;
        let content = partition
            .get_mut(&self.name)
            .ok_or(crate::Error::BlobMissing(
                self.partition.clone(),
                hex(&self.name),
            ))?;
        *content = new_content;
        self.dirty.store(false, Ordering::Release);
        Ok(())
    }

    fn write_inner(
        &self,
        offset: u64,
        bufs: IoBufs,
        options: WriteOptions,
        #[cfg(test)] before_publication: impl FnOnce(),
    ) -> Result<(), crate::Error> {
        let Some(range) = self.write_range(offset, Widen::widen(bufs.len()))? else {
            return Ok(());
        };
        let options = self.mode.write(offset, bufs.len(), options)?;
        let buf = bufs.coalesce();

        // Hold the live contents through publication so overlapping durable writes publish in
        // the order they updated the live contents.
        let mut content = self.content.write();
        if range.end > content.len() {
            resize_vec(&mut content, range.end);
        }
        content[range.clone()].copy_from_slice(buf.as_ref());
        if options.contains(WriteOptions::SYNC) {
            #[cfg(test)]
            before_publication();

            self.sync_range_inner(range, buf.as_ref())
        } else {
            self.dirty.store(true, Ordering::Release);
            Ok(())
        }
    }

    fn sync_range_inner(&self, range: Range<usize>, buf: &[u8]) -> Result<(), crate::Error> {
        let generations = self.generations.lock();
        self.ensure_current(&generations)?;
        let mut partitions = self.partitions.lock();
        let content = partitions
            .get_mut(&self.partition)
            .and_then(|partition| partition.get_mut(&self.name))
            .expect("a current blob generation has durable content");
        if range.end > content.len() {
            resize_vec(content, range.end);
        }
        content[range].copy_from_slice(buf);
        Ok(())
    }

    /// Read a validated range of `content`, a view of this blob's physical contents.
    fn read_from<T>(
        &self,
        content: &[u8],
        offset: u64,
        len: usize,
        copy: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, crate::Error> {
        let start = self.read_offset(offset, len)?;
        if len == 0 {
            return Ok(copy(&[]));
        }

        // A valid file range can exceed the address space of an in-memory blob.
        let start = usize::try_from(start).map_err(|_| crate::Error::BlobInsufficientLength)?;
        let end = start
            .checked_add(len)
            .ok_or(crate::Error::BlobInsufficientLength)?;
        let bytes = content
            .get(start..end)
            .ok_or(crate::Error::BlobInsufficientLength)?;
        Ok(copy(bytes))
    }

    /// Read a validated range of `content` into `bufs`, preserving their chunk layout.
    fn read_into(
        &self,
        content: &[u8],
        offset: u64,
        len: usize,
        bufs: &mut IoBufsMut,
    ) -> Result<(), crate::Error> {
        // SAFETY: `len` bytes are filled via copy_from_slice below.
        unsafe { bufs.set_len(len) };
        self.read_from(content, offset, len, |bytes| {
            bufs.copy_from_slice(bytes);
        })
    }

    /// Merge selected bytes into durable storage without changing this handle's live contents.
    pub(crate) fn retain_crash_write(
        &self,
        offset: u64,
        bufs: &IoBufs,
        mut keep: impl FnMut() -> bool,
    ) -> Result<(), crate::Error> {
        // Borrow every chunk through the namespace transaction. Dropping an owner
        // can release another blob and reenter the same locks.
        let len = bufs.remaining();
        let end = offset
            .checked_add(self.data_offset)
            .and_then(|offset| offset.checked_add(Widen::widen(len)))
            .ok_or(crate::Error::OffsetOverflow)
            .and_then(memory_len)?;
        let offset = end - len;

        let generations = self.generations.lock();
        if self.ensure_current(&generations).is_err() {
            return Ok(());
        }
        let mut partitions = self.partitions.lock();
        let content = partitions
            .get_mut(&self.partition)
            .and_then(|partition| partition.get_mut(&self.name))
            .expect("a current blob generation has durable content");

        // Merge contiguous runs so each retained range needs only one copy.
        let mut position = 0usize;
        for chunk in bufs.iter() {
            let chunk = chunk.as_ref();
            let chunk_len = chunk.len();
            let mut run_start = None;

            let mut retain_run = |run_start: usize, run_end: usize| {
                let physical_start = offset + position + run_start;
                let physical_end = offset + position + run_end;
                if physical_end > content.len() {
                    resize_vec(content, physical_end);
                }
                content[physical_start..physical_end].copy_from_slice(&chunk[run_start..run_end]);
            };

            for index in 0..chunk_len {
                if keep() {
                    if run_start.is_none() {
                        run_start = Some(index);
                    }
                } else if let Some(start) = run_start.take() {
                    retain_run(start, index);
                }
            }
            if let Some(start) = run_start {
                retain_run(start, chunk_len);
            }

            position += chunk_len;
        }
        Ok(())
    }

    /// Apply a retained resize to durable storage without changing this handle's live contents.
    pub(crate) fn retain_crash_resize(&self, len: u64) -> Result<(), crate::Error> {
        let len = self.resize_len(len)?;

        let generations = self.generations.lock();
        if self.ensure_current(&generations).is_err() {
            return Ok(());
        }
        let mut partitions = self.partitions.lock();
        let content = partitions
            .get_mut(&self.partition)
            .and_then(|partition| partition.get_mut(&self.name))
            .expect("a current blob generation has durable content");
        resize_vec(content, len);
        Ok(())
    }
}

impl super::faulty::Faultable for Blob {
    const COMPLETES_IN_ONE_POLL: bool = true;

    fn check_read(&self, offset: u64, len: usize) -> Result<(), crate::Error> {
        self.read_offset(offset, len).map(drop)
    }

    fn check_write(&self, offset: u64, len: u64) -> Result<(), crate::Error> {
        self.write_range(offset, len).map(drop)
    }

    fn check_resize(&self, len: u64) -> Result<(), crate::Error> {
        self.resize_len(len).map(drop)
    }
}

impl crate::Blob for Blob {
    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, crate::Error> {
        // Reject a range no buffer or file can hold before allocating.
        self.read_offset(offset, len)?;
        self.read_at_buf(offset, len, IoBufMut::with_capacity(len), options)
            .await
    }

    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        _options: ReadOptions,
    ) -> Result<IoBufsMut, crate::Error> {
        let mut bufs = bufs.into();
        let content = self.content.read();
        let result = self.read_into(&content, offset, len, &mut bufs);
        drop(content);
        result.map(|()| bufs)
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), crate::Error> {
        self.write_inner(
            offset,
            bufs.into(),
            options,
            #[cfg(test)]
            || {},
        )
    }

    async fn resize(&self, len: u64) -> Result<(), crate::Error> {
        let len = self.resize_len(len)?;
        let mut content = self.content.write();
        resize_vec(&mut content, len);
        self.dirty.store(true, Ordering::Release);
        Ok(())
    }

    async fn sync(&self) -> Result<(), crate::Error> {
        self.sync_inner(
            #[cfg(test)]
            || {},
        )
    }

    async fn start_sync(&self) -> Handle<()> {
        Handle::ready(self.sync().await)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::{Header, *};
    use crate::{
        Blob, Runner, Spawner, Storage as _,
        deterministic::BoxDynRng,
        storage::{
            Layout,
            faulty::{
                Config as FaultConfig, PartialWriteMode, Storage as FaultyStorage, WriteConfig,
            },
            tests::{is_invalid_name, run_storage_tests},
        },
    };
    use commonware_utils::{ScriptedRng, probability};
    use futures::executor::block_on;
    use rstest::rstest;
    use std::sync::Barrier;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[rstest]
    #[case::range_then_range(true, true)]
    #[case::range_then_full(true, false)]
    #[case::full_then_range(false, true)]
    #[case::full_then_full(false, false)]
    fn test_sync_publications_follow_live_write_order(
        #[case] first_range: bool,
        #[case] second_range: bool,
    ) {
        let storage = Storage::new();
        let (blob, _) = block_on(storage.open("partition", b"blob")).unwrap();
        let publish_new = || {
            let options = if second_range {
                WriteOptions::SYNC
            } else {
                WriteOptions::default()
            };
            block_on(blob.write_at(0, b"new!", options)).unwrap();
            if !second_range {
                block_on(blob.sync()).unwrap();
            }
        };

        let mut published_new = false;
        let before_publication = || {
            // If the content guard was released early, publish the newer write in that gap.
            // The probe guard drops before the nested write takes the lock again.
            if blob.content.try_write().is_some() {
                publish_new();
                published_new = true;
            }
        };
        if first_range {
            blob.write_inner(0, b"old".into(), WriteOptions::SYNC, before_publication)
                .unwrap();
        } else {
            block_on(blob.write_at(0, b"old", WriteOptions::default())).unwrap();
            blob.sync_inner(before_publication).unwrap();
        }
        if !published_new {
            publish_new();
        }

        assert_eq!(
            block_on(blob.read_at(0, 4, ReadOptions::default()))
                .unwrap()
                .coalesce(),
            b"new!"
        );
        drop(blob);
        let (reopened, size) = block_on(storage.open("partition", b"blob")).unwrap();
        assert_eq!(size, 4);
        assert_eq!(
            block_on(reopened.read_at(0, 4, ReadOptions::default()))
                .unwrap()
                .coalesce(),
            b"new!"
        );
    }

    #[test]
    fn test_overlapping_sync_writes_agree_after_reopen() {
        const WRITERS: u8 = 4;
        const LEN: usize = 64;
        let storage = Storage::new();
        for round in 0..8u32 {
            let name = round.to_be_bytes();
            let (blob, _) = block_on(storage.open("partition", &name)).unwrap();
            let barrier = Barrier::new(WRITERS as usize);
            std::thread::scope(|scope| {
                for fill in 1..=WRITERS {
                    let (blob, barrier) = (&blob, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        block_on(blob.write_at(0, vec![fill; LEN], WriteOptions::SYNC)).unwrap();
                    });
                }
            });

            // Once every write has returned, a reopen observes the bytes the live handle reads.
            let live = block_on(blob.read_at(0, LEN, ReadOptions::default()))
                .unwrap()
                .coalesce();
            drop(blob);
            let (reopened, size) = block_on(storage.open("partition", &name)).unwrap();
            assert_eq!(size, LEN as u64);
            let durable = block_on(reopened.read_at(0, LEN, ReadOptions::default()))
                .unwrap()
                .coalesce();
            assert_eq!(live.as_ref(), durable.as_ref(), "round {round}");
        }
    }

    async fn assert_logical_open_contract<S: crate::Storage>(storage: S, shared: S) {
        for name in [Some(b"blob".as_slice()), None] {
            // Storage clones and forwarding wrappers share the same logical open.
            let (first, _) = storage.open("partition", b"blob").await.unwrap();
            let first = Arc::new(first);
            first
                .write_at(0, b"saved", WriteOptions::SYNC)
                .await
                .unwrap();
            let retained = Arc::clone(&first);
            assert!(matches!(
                shared.open("partition", b"blob").await,
                Err(crate::Error::BlobAlreadyOpen(p, n)) if p == "partition" && n == "626c6f62"
            ));
            drop(first);
            assert!(matches!(
                shared
                    .open_versioned(
                        "partition",
                        b"blob",
                        crate::DEFAULT_BLOB_VERSION..=crate::DEFAULT_BLOB_VERSION,
                    )
                    .await,
                Err(crate::Error::BlobAlreadyOpen(p, n)) if p == "partition" && n == "626c6f62"
            ));
            drop(retained);
            let (old, len) = shared.open("partition", b"blob").await.unwrap();
            assert_eq!(len, 5);

            // Removal permits a replacement while the old incarnation remains readable.
            storage.remove("partition", name).await.unwrap();
            let (current, len) = shared.open("partition", b"blob").await.unwrap();
            assert_eq!(len, 0);
            assert_eq!(
                old.read_at(0, 5, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"saved"
            );
            drop(old);
            assert!(matches!(
                storage.open("partition", b"blob").await,
                Err(crate::Error::BlobAlreadyOpen(p, n)) if p == "partition" && n == "626c6f62"
            ));
            current
                .write_at(0, b"fresh", WriteOptions::SYNC)
                .await
                .unwrap();
            drop(current);
            let (reopened, len) = storage.open("partition", b"blob").await.unwrap();
            assert_eq!(len, 5);
            assert_eq!(
                reopened
                    .read_at(0, 5, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce(),
                b"fresh"
            );
            drop(reopened);
            shared.remove("partition", None).await.unwrap();
        }
    }

    #[rstest]
    #[case::direct(false)]
    #[case::recording(true)]
    fn test_public_memory_logical_open(#[case] recording: bool) {
        crate::deterministic::Runner::default().start(|_| async move {
            let storage = crate::mocks::Storage::new();
            if recording {
                let (first, _) = crate::mocks::RecordingContext::new(storage.clone());
                let (second, _) = crate::mocks::RecordingContext::new(storage);
                assert_logical_open_contract(first, second).await;
            } else {
                assert_logical_open_contract(storage.clone(), storage).await;
            }
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_memory_storage<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            let storage = crate::mocks::Storage::new();
            run_storage_tests(context, storage).await;
        });
    }

    #[test]
    fn test_vec_extent_boundaries() {
        // The bound of this target.
        let limit = isize::MAX as u64;
        assert_eq!(memory_len(limit).unwrap(), isize::MAX as usize);
        assert!(matches!(
            memory_len(limit + 1),
            Err(crate::Error::OffsetOverflow)
        ));

        // The bound of a 32-bit target, where a vector cannot reach the largest file offset.
        let max = i32::MAX as usize;
        assert_eq!(bounded_len(i32::MAX as u64, max).unwrap(), max);
        for end in [i32::MAX as u64 + 1, u32::MAX as u64, i64::MAX as u64] {
            assert!(matches!(
                bounded_len(end, max),
                Err(crate::Error::OffsetOverflow)
            ));
        }
    }

    #[tokio::test]
    async fn test_resize_rejects_unrepresentable_lengths() {
        let storage = Storage::new();
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        // The header makes the first length unrepresentable only as a physical length.
        for len in [i64::MAX as u64, u64::MAX] {
            assert!(matches!(
                blob.resize(len).await,
                Err(crate::Error::OffsetOverflow)
            ));
        }
    }

    #[tokio::test]
    async fn test_portable_name_limits() {
        let storage = Storage::new();
        let partition = "p".repeat(256);
        let name = [0xab; 128];

        // Names beyond the portable limits are rejected by every namespace operation.
        assert!(is_invalid_name(&storage.open(&partition, b"blob").await));
        assert!(is_invalid_name(&storage.remove(&partition, None).await));
        assert!(is_invalid_name(
            &storage.remove(&partition, Some(b"blob")).await
        ));
        assert!(is_invalid_name(&storage.scan(&partition).await));
        assert!(is_invalid_name(&storage.open("partition", &name).await));
        assert!(is_invalid_name(
            &storage.remove("partition", Some(&name)).await
        ));

        // Rejected operations leave no partition behind.
        assert!(storage.partitions.lock().is_empty());
        assert!(storage.generations.lock().current.is_empty());

        // Names at the portable limits are accepted.
        let (partition, name) = (&partition[..255], &name[..127]);
        let (blob, _) = storage.open(partition, name).await.unwrap();
        drop(blob);
        assert_eq!(storage.scan(partition).await.unwrap(), [name]);
        storage.remove(partition, Some(name)).await.unwrap();
        storage.remove(partition, None).await.unwrap();
    }

    #[test]
    fn test_logical_blob_inspection_does_not_trace_under_lock() {
        struct Inspect(Storage);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Inspect {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                assert!(self.0.partitions.try_lock().is_some());
            }
        }

        // A crash can persist the file length before writing the header.
        let storage = Storage::new();
        let size = Layout::V1.data_offset() as usize;
        storage.set_raw_blob("p", b"torn", vec![0; size]);
        storage.set_raw_blob("p", b"short", vec![0; Header::PRELUDE_SIZE - 1]);
        let intact = crate::storage::header::tests::v1_blob_bytes(0, b"data");
        storage.set_raw_blob("p", b"intact", intact);

        // A tracing subscriber may inspect the same durable storage.
        let subscriber = tracing_subscriber::registry().with(Inspect(storage.clone()));
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(storage.logical_blob("p", b"torn"), None);
            assert_eq!(storage.logical_blob("p", b"short"), None);
            assert_eq!(storage.logical_blob("p", b"intact").unwrap(), b"data");
        });
    }

    #[tokio::test]
    async fn test_set_raw_blob_retires_live_generation() {
        const PARTITION: &str = "partition";
        const NAME: &[u8] = b"blob";
        const INSTALLED: &[u8] = b"current";

        let storage = crate::mocks::Storage::new();
        let (stale, _) = storage.open(PARTITION, NAME).await.unwrap();
        stale
            .write_at(0, b"stale", WriteOptions::default())
            .await
            .unwrap();

        let installed = crate::storage::header::tests::v1_blob_bytes(0, INSTALLED);
        storage.set_raw_blob(PARTITION, NAME, installed.clone());

        assert!(matches!(
            stale.sync().await,
            Err(crate::Error::BlobMissing(_, _))
        ));
        assert_eq!(
            storage.raw_blob(PARTITION, NAME).as_deref(),
            Some(installed.as_slice())
        );

        let (fresh, size, version) = storage
            .open_versioned(PARTITION, NAME, BlobVersion::new(0)..=BlobVersion::new(0))
            .await
            .unwrap();
        assert_eq!(size, INSTALLED.len() as u64);
        assert_eq!(version, BlobVersion::new(0));
        assert_eq!(
            fresh
                .read_at(0, INSTALLED.len(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            INSTALLED
        );
        drop(stale);
        assert!(matches!(
            storage.open(PARTITION, NAME).await,
            Err(crate::Error::BlobAlreadyOpen(_, _))
        ));
        drop(fresh);
        drop(storage.open(PARTITION, NAME).await.unwrap());
    }

    #[tokio::test]
    async fn test_crash_write_merges_durable_bytes_only() {
        let storage = Storage::new();
        let (blob, _) = storage.open("partition", b"blob").await.unwrap();
        blob.write_at(0, b"abcdefgh", WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        blob.write_at(0, b"ABCDEFGH", WriteOptions::default())
            .await
            .unwrap();

        let mut index = 0usize;
        blob.retain_crash_write(0, &IoBufs::from(&b"12345678"[..]), || {
            let keep = index % 2 == 1;
            index += 1;
            keep
        })
        .unwrap();

        let live = blob.read_at(0, 8, ReadOptions::default()).await.unwrap();
        assert_eq!(live.coalesce(), b"ABCDEFGH");
        let (reopened, len) = storage.open("partition", b"blob").await.unwrap();
        assert_eq!(len, 8);
        let durable = reopened
            .read_at(0, 8, ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(durable.coalesce(), b"a2c4e6g8");

        let (sparse, _) = storage.open("partition", b"sparse").await.unwrap();
        let mut index = 0usize;
        sparse
            .retain_crash_write(4, &IoBufs::from(&b"xyz"[..]), || {
                let keep = index == 1;
                index += 1;
                keep
            })
            .unwrap();
        let (sparse, len) = storage.open("partition", b"sparse").await.unwrap();
        assert_eq!(len, 6);
        assert_eq!(
            sparse
                .read_at(0, 6, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"\0\0\0\0\0y"
        );

        let (removed, _) = storage.open("partition", b"removed").await.unwrap();
        storage.remove("partition", Some(b"removed")).await.unwrap();
        let (replacement, _) = storage.open("partition", b"removed").await.unwrap();
        replacement
            .write_at(0, b"new!", WriteOptions::SYNC)
            .await
            .unwrap();
        removed
            .retain_crash_write(0, &IoBufs::from(&b"lost"[..]), || true)
            .unwrap();
        let (replacement, len) = storage.open("partition", b"removed").await.unwrap();
        assert_eq!(len, 4);
        assert_eq!(
            replacement
                .read_at(0, 4, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"new!"
        );
    }

    #[derive(Clone, Copy, Debug)]
    enum SubsetWriteCut {
        FailedWrite,
        Crash,
    }

    async fn assert_subset_write_preserves_header(layout: Layout, cut: SubsetWriteCut) {
        // Alternating case makes a retained subset distinguishable from a contiguous prefix.
        const ORIGINAL: &[u8] = b"abcdefghijklmnop";
        const REPLACEMENT: &[u8] = b"ABCDEFGHIJKLMNOP";
        const RETAINED: &[u8] = b"AbCdEfGhIjKlMnOp";
        const PARTITION: &str = "partition";
        const NAME: &[u8] = b"blob";

        // Seed a canonical image so both layouts enter the same logical blob interface.
        let inner = Storage::new();
        let raw = match layout {
            Layout::V0 => crate::storage::tests::v0_blob_bytes(0, ORIGINAL),
            Layout::V1 => crate::storage::header::tests::v1_blob_bytes(0, ORIGINAL),
        };
        let data_offset = layout.data_offset() as usize;
        let expected_header = raw[..data_offset].to_vec();
        inner.set_raw_blob(PARTITION, NAME, raw);

        // Select whether the subset is retained by a failed write or by a later crash, and script
        // alternating per-byte retention decisions for an exact expected image.
        let failure_rate = match cut {
            SubsetWriteCut::FailedWrite => probability!(1.0),
            SubsetWriteCut::Crash => probability!(0.0),
        };
        let rng: BoxDynRng = Box::new(ScriptedRng::new(
            (0..REPLACEMENT.len()).map(|index| if index % 2 == 0 { 0 } else { u64::MAX }),
        ));
        let faulty = FaultyStorage::new(
            inner.clone(),
            Arc::new(Mutex::new(rng)),
            // The script covers fault draws only, so mutations apply in call order.
            Arc::new(RwLock::new(
                FaultConfig::default()
                    .reorder(probability!(0.0))
                    .write(WriteConfig {
                        failure_rate,
                        retention_rate: probability!(0.5),
                        mode: PartialWriteMode::Subset,
                    }),
            )),
        );

        // Apply the overwrite through the faulty wrapper and assert the selected write boundary.
        let (blob, size, version) = faulty
            .open_versioned(PARTITION, NAME, BlobVersion::new(0)..=BlobVersion::new(0))
            .await
            .unwrap();
        assert_eq!(size, ORIGINAL.len() as u64);
        assert_eq!(version, BlobVersion::new(0));
        let result = blob.write_at(0, REPLACEMENT, WriteOptions::default()).await;
        match cut {
            SubsetWriteCut::FailedWrite => {
                assert!(matches!(result, Err(crate::Error::Io(_))));
            }
            SubsetWriteCut::Crash => result.unwrap(),
        }
        drop(blob);

        // Failed writes retain their subset immediately, while successful unsynchronized writes
        // remain volatile. Neither path may address bytes in the container header.
        let raw = inner.raw_blob(PARTITION, NAME).unwrap();
        assert_eq!(&raw[..data_offset], expected_header);
        let expected_payload = match cut {
            SubsetWriteCut::FailedWrite => RETAINED,
            SubsetWriteCut::Crash => ORIGINAL,
        };
        assert_eq!(&raw[data_offset..], expected_payload);

        // Simulating a crash applies the snapshotted retention policy to the durable payload while
        // leaving the complete container header unchanged.
        faulty.crash().unwrap();
        drop(faulty);
        let recovered = Storage::from_snapshot(inner.take_snapshot());
        let raw = recovered.raw_blob(PARTITION, NAME).unwrap();
        assert_eq!(&raw[..data_offset], expected_header);
        assert_eq!(&raw[data_offset..], RETAINED);

        // Reopen the crashed image through the versioned API to prove the retained subset remains
        // a valid logical blob under both layouts.
        let (blob, size, version) = recovered
            .open_versioned(PARTITION, NAME, BlobVersion::new(0)..=BlobVersion::new(0))
            .await
            .unwrap();
        assert_eq!(size, ORIGINAL.len() as u64);
        assert_eq!(version, BlobVersion::new(0));
        assert_eq!(
            blob.read_at(0, ORIGINAL.len(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            RETAINED
        );
    }

    #[tokio::test]
    async fn test_subset_write_preserves_v0_and_v1_headers() {
        for layout in [Layout::V0, Layout::V1] {
            for cut in [SubsetWriteCut::FailedWrite, SubsetWriteCut::Crash] {
                assert_subset_write_preserves_header(layout, cut).await;
            }
        }
    }

    #[tokio::test]
    async fn test_v0_writer_reopens_with_current_layout() {
        const PARTITION: &str = "legacy";
        const NAME: &[u8] = b"blob";
        const PAYLOAD: &[u8] = b"payload";
        const VERSION: BlobVersion = BlobVersion::new(7);

        let legacy_writer = Storage::new();
        let (blob, size, version) = legacy_writer
            .open_inner(PARTITION, NAME, Layout::V0, VERSION..=VERSION)
            .unwrap();
        assert_eq!(size, 0);
        assert_eq!(version, VERSION);
        blob.write_at(0, PAYLOAD, WriteOptions::SYNC).await.unwrap();
        drop(blob);

        let data_offset = Layout::V0.data_offset() as usize;
        let raw = legacy_writer.raw_blob(PARTITION, NAME).unwrap();
        assert_eq!(&raw[..Header::MAGIC_LENGTH], &Layout::V0.magic());
        assert_eq!(&raw[data_offset..], PAYLOAD);

        let current = Storage::from_snapshot(legacy_writer.take_snapshot());
        let (blob, size, version) = current
            .open_versioned(PARTITION, NAME, VERSION..=VERSION)
            .await
            .unwrap();
        assert_eq!(size, PAYLOAD.len() as u64);
        assert_eq!(version, VERSION);
        assert_eq!(
            blob.read_at(0, PAYLOAD.len(), ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            PAYLOAD
        );

        blob.write_at(PAYLOAD.len() as u64, b"!", WriteOptions::SYNC)
            .await
            .unwrap();
        drop(blob);
        let (blob, size, version) = current
            .open_versioned(PARTITION, NAME, VERSION..=VERSION)
            .await
            .unwrap();
        assert_eq!(size, (PAYLOAD.len() + 1) as u64);
        assert_eq!(version, VERSION);
        assert_eq!(
            blob.read_at(0, PAYLOAD.len() + 1, ReadOptions::default())
                .await
                .unwrap()
                .coalesce(),
            b"payload!"
        );
    }

    #[tokio::test]
    async fn test_blob_header_handling() {
        let storage = Storage::new();

        // New blob (V1 by default) returns logical size 0
        let (blob, size) = storage.open("partition", b"test").await.unwrap();
        assert_eq!(size, 0, "new blob should have logical size 0");

        // Verify raw storage has one header page
        let data_offset = Layout::V1.data_offset() as usize;
        {
            let partitions = storage.partitions.lock();
            let partition = partitions.get("partition").unwrap();
            let raw_content = partition.get(&b"test".to_vec()).unwrap();
            assert_eq!(
                raw_content.len(),
                data_offset,
                "raw storage should have a full header page"
            );
        }

        // Write at logical offset 0 stores at the data offset
        let data = b"hello world";
        blob.write_at(0, data, WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();

        // Verify raw storage layout
        {
            let partitions = storage.partitions.lock();
            let partition = partitions.get("partition").unwrap();
            let raw_content = partition.get(&b"test".to_vec()).unwrap();
            assert_eq!(raw_content.len(), data_offset + data.len());
            assert_eq!(&raw_content[..Header::MAGIC_LENGTH], &Layout::V1.magic());
            assert_eq!(&raw_content[data_offset..], data);
        }

        // Read at logical offset 0 returns data from the data offset
        let read_buf = blob
            .read_at(0, data.len(), ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(read_buf.coalesce(), data);

        // A legacy V0 blob (fabricated raw: creation here produces V1) places data immediately
        // after the 8-byte header and stays fully readable and writable.
        {
            let mut partitions = storage.partitions.lock();
            let partition = partitions.get_mut("partition").unwrap();
            let raw = crate::storage::tests::v0_blob_bytes(0, data);
            partition.insert(b"v0".to_vec(), raw);
        }
        let (blob, size, _) = storage
            .open_versioned(
                "partition",
                b"v0",
                BlobVersion::new(0)..=BlobVersion::new(0),
            )
            .await
            .unwrap();
        assert_eq!(size, data.len() as u64);
        let read_buf = blob
            .read_at(0, data.len(), ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(read_buf.coalesce(), data);
        blob.write_at(data.len() as u64, b"!", WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        {
            let partitions = storage.partitions.lock();
            let partition = partitions.get("partition").unwrap();
            let raw_content = partition.get(&b"v0".to_vec()).unwrap();
            assert_eq!(raw_content.len(), Header::PRELUDE_SIZE + data.len() + 1);
            assert_eq!(&raw_content[..Header::MAGIC_LENGTH], &Layout::V0.magic());
            assert_eq!(&raw_content[Header::PRELUDE_SIZE..], b"hello world!");
        }

        // Corrupted blob recovery (0 < raw_size < 8)
        {
            let mut partitions = storage.partitions.lock();
            let partition = partitions.get_mut("partition").unwrap();
            partition.insert(b"corrupted".to_vec(), vec![0u8; 2]);
        }

        // Opening should truncate and write a fresh header page
        let (_blob, size) = storage.open("partition", b"corrupted").await.unwrap();
        assert_eq!(size, 0, "corrupted blob should return logical size 0");

        // Verify raw storage now has a proper header page
        {
            let partitions = storage.partitions.lock();
            let partition = partitions.get("partition").unwrap();
            let raw_content = partition.get(&b"corrupted".to_vec()).unwrap();
            assert_eq!(
                raw_content.len(),
                data_offset,
                "corrupted blob should be reset to header-only"
            );
        }
    }

    #[tokio::test]
    async fn test_blob_magic_mismatch() {
        let storage = Storage::new();

        // Manually insert a blob whose magic bytes are foreign (not a prefix of any
        // canonical header, so not a torn creation)
        {
            let mut partitions = storage.partitions.lock();
            let partition = partitions.entry("partition".into()).or_default();
            partition.insert(b"bad_magic".to_vec(), b"XXXXXXXX".to_vec());
        }

        // Opening should fail with corrupt error
        let result = storage.open("partition", b"bad_magic").await;
        assert!(
            matches!(result, Err(crate::Error::BlobCorrupt(_, _, reason)) if reason.contains("invalid magic"))
        );
    }

    #[tokio::test]
    async fn test_audit_separates_partition_and_blob_names() {
        let storage_a = Storage::new();
        let (blob_a, _) = storage_a.open("a", b"bc").await.unwrap();
        blob_a
            .write_at(0, b"d", WriteOptions::default())
            .await
            .unwrap();
        blob_a.sync().await.unwrap();

        let storage_b = Storage::new();
        let (blob_b, _) = storage_b.open("ab", b"c").await.unwrap();
        blob_b
            .write_at(0, b"d", WriteOptions::default())
            .await
            .unwrap();
        blob_b.sync().await.unwrap();

        assert_ne!(storage_a.audit(), storage_b.audit());
    }

    /// Required recovery outcome for an installed V0 crash image.
    enum Expect {
        Recreated,
        Kept,
        Rejected,
    }

    /// Exhaustively verify recovery of every torn V0 creation image against the oracle: the
    /// V0 prelude is 8 bytes, so the whole crash-image space (every persisted length, every
    /// zero-hole subset) is enumerable. Recreated images must heal to the canonical V1
    /// region, kept images must open unchanged, and everything else must fail without
    /// mutation.
    #[tokio::test]
    async fn test_v0_creation_images_exhaustive() {
        for version in [0u16, 3, 0x0100, 0xFFFF].map(BlobVersion::new) {
            let versions = version..=version;
            let storage = Storage::new();

            let (blob, _, _) = storage
                .open_versioned("partition", b"v1", versions.clone())
                .await
                .unwrap();
            drop(blob);
            let canonical_v1 = storage.raw_blob("partition", b"v1").unwrap();
            let (blob, _, _) = storage
                .open_inner("partition", b"v0", Layout::V0, versions.clone())
                .unwrap();
            drop(blob);
            let canonical_v0 = storage.raw_blob("partition", b"v0").unwrap();

            for len in 0..=canonical_v0.len() {
                for mask in 0u16..1 << len {
                    let mut image = canonical_v0[..len].to_vec();
                    for (bit, byte) in image.iter_mut().enumerate() {
                        if mask & (1 << bit) != 0 {
                            *byte = 0;
                        }
                    }

                    // Expected outcome per the header spec: a sub-prelude file is always
                    // recreated, an intact prelude parses (the stamped version decides,
                    // and only the version bytes can differ once the first six match), and
                    // anything else heals only as a canonical V1 creation prefix, which a
                    // V0 image can satisfy just through the shared "CWI" brand.
                    let written = image
                        .iter()
                        .rposition(|&byte| byte != 0)
                        .map_or(0, |i| i + 1);
                    let expected = if image.len() < canonical_v0.len() {
                        Expect::Recreated
                    } else if image == canonical_v0 {
                        Expect::Kept
                    } else if image[..6] == canonical_v0[..6] {
                        Expect::Rejected
                    } else if written <= 3 && image[..written] == canonical_v0[..written] {
                        Expect::Recreated
                    } else {
                        Expect::Rejected
                    };

                    // Install the image, reopen, and hold recovery to the expected outcome.
                    storage.set_raw_blob("partition", b"v0", image.clone());
                    let result = storage
                        .open_versioned("partition", b"v0", versions.clone())
                        .await;
                    match expected {
                        Expect::Recreated => {
                            let (_, size, opened) =
                                result.expect("torn creation image did not recover");
                            assert_eq!(size, 0);
                            assert_eq!(opened, version);
                            assert_eq!(storage.raw_blob("partition", b"v0").unwrap(), canonical_v1);
                        }
                        Expect::Kept => {
                            let (_, size, opened) = result.expect("intact image did not open");
                            assert_eq!(size, 0);
                            assert_eq!(opened, version);
                            assert_eq!(storage.raw_blob("partition", b"v0").unwrap(), image);
                        }
                        Expect::Rejected => {
                            assert!(result.is_err(), "non-canonical image was accepted");
                            assert_eq!(storage.raw_blob("partition", b"v0").unwrap(), image);
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn test_blob_torn_creation_recovers() {
        let storage = Storage::new();

        // Manually insert a torn-creation leftover: a prefix of a canonical V1 header
        // region (the full state enumeration lives in the Layout::interrupted_creation
        // unit tables)
        let (region, _) =
            Header::create(&Layout::ALL, &(BlobVersion::new(0)..=BlobVersion::new(0)));
        let states = [region[..10].to_vec()];
        for (i, state) in states.into_iter().enumerate() {
            let name = format!("torn_{i}").into_bytes();
            {
                let mut partitions = storage.partitions.lock();
                let partition = partitions.entry("partition".into()).or_default();
                partition.insert(name.clone(), state);
            }

            // Opening recreates the blob as new
            let (blob, size, _) = storage
                .open_versioned(
                    "partition",
                    &name,
                    BlobVersion::new(0)..=BlobVersion::new(0),
                )
                .await
                .unwrap();
            assert_eq!(size, 0);
            blob.write_at(0, b"data".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            // The healed blob round-trips through a reopen with its data intact.
            let (blob, size, _) = storage
                .open_versioned(
                    "partition",
                    &name,
                    BlobVersion::new(0)..=BlobVersion::new(0),
                )
                .await
                .unwrap();
            assert_eq!(size, 4);
            let read = blob.read_at(0, 4, ReadOptions::default()).await.unwrap();
            assert_eq!(read.coalesce(), b"data");
            drop(blob);
        }
    }

    #[tokio::test]
    async fn test_blob_v1_rejects_nonzero_header_padding() {
        let storage = Storage::new();

        let mut raw = crate::storage::header::tests::v1_blob_bytes(0, b"payload");
        raw[Header::PARSE_LEN] = 0xFF;
        {
            let mut partitions = storage.partitions.lock();
            let partition = partitions.entry("partition".into()).or_default();
            partition.insert(b"dirty_padding".to_vec(), raw);
        }

        let result = storage.open("partition", b"dirty_padding").await;
        assert!(
            matches!(result, Err(crate::Error::BlobCorrupt(_, _, reason)) if reason.contains("header padding"))
        );
    }

    #[tokio::test]
    async fn test_blob_zero_payload_with_lost_crc_stays_corrupt() {
        let storage = Storage::new();

        // A synced V1 blob whose payload is all zeros, with the header's CRC bytes
        // rotted away: the file extends past the header region, so healing it would
        // erase the payload.
        let mut raw = crate::storage::header::tests::v1_blob_bytes(0, &[0u8; 100]);
        raw[8..12].fill(0);
        {
            let mut partitions = storage.partitions.lock();
            let partition = partitions.entry("partition".into()).or_default();
            partition.insert(b"rotted".to_vec(), raw);
        }

        let result = storage.open("partition", b"rotted").await;
        assert!(matches!(result, Err(crate::Error::BlobCorrupt(_, _, _))));
    }
}
