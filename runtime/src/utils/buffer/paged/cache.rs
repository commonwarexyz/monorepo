//! A page cache for caching _logical_ pages of [Blob] data in memory. The cache is unaware of the
//! physical page format used by the blob, which is left to the blob implementation.
//!
//! # Shared Reads
//!
//! Concurrent readers often miss the same pages, for example a prefetch and the read it serves.
//! Rather than read such a page again, a reader joins the read of it already in flight.
//!
//! A contiguous read copies the cached prefix first. If the rest fits on one page, it joins
//! an in-flight read or fetches that page alone. For a longer suffix, consecutive missing pages
//! share one [Blob::read_at]. Gaps and explicit batches use [Blob::read_many] to fetch only
//! the pages no reader has claimed. A warm for a single use reads a lone page directly and
//! can group consecutive misses into bounded ranges within [Blob::read_many].
//!
//! The batch validates and caches each page as it arrives and delivers it to waiting readers.
//! The read that started the batch receives every page and waits for the batch to end, so a
//! late read error still fails it. Other readers join by selecting the pages the batch has yet to
//! publish, which arrive in their own inbox. Fetches and batches run as [Shared] futures that
//! every waiting reader drives, so no reader depends on a slow or dropped one, and each
//! underlying read is polled about once per wake however many readers are waiting.
//!
//! A warm ([CacheRef::warm]) joins and starts batches like a batched miss. It caches the pages
//! its own batch reads as expected entries, and marks each page it joins expected as it arrives.
//! A warm for a single read ([Expectation::Once]) leaves a page it joins as its source cached
//! it, and caches it again as an expected entry only if it was evicted before the warm received
//! it. Other readers join a warm's batch like any other, and take its error if it fails.
//!
//! A reader joins everything it needs before driving any of it, examining its misses over a few
//! holds of the cache's write lock and registering its own batch only at the end of the last
//! hold, so another reader that misses one of those pages in between starts its own read of it,
//! and the page is read twice. A batch claims each page's selections under that lock, so a
//! reader that selects an unpublished page always gets the page or the batch's error. The cache
//! takes its lock before any batch's lock, and holds batches weakly so a finished or dropped
//! batch never needs the cache lock.
//!
//! Pages below a blob's pruning bound are never cached, and reads of them are not shared. A
//! reader that needs one fetches it from the blob on its own ([CacheRef::read_uncached]).
//!
//! # Retired Blobs
//!
//! Each blob read through the cache has one [PageLease], shared by every handle to the blob.
//! Dropping the last handle drops the lease, which retires the blob. Nothing can read a retired
//! blob's cached pages again, so they are of no further use.
//!
//! Retiring a blob leaves its pages in the cache. Removing them all at once would make the cost
//! of the drop grow with the number of pages the blob has cached, so the cache removes them
//! gradually instead. It keeps a list of each blob's resident pages ([Residency]), and every
//! insert first removes one page of the oldest retired blob that still has one
//! ([Cache::reclaim]). A warm that expects a read soon does the same for each cached page it
//! marks, since marking can move the page into Main.
//!
//! Retired pages thus leave at least as fast as new pages arrive. If no new pages arrive they
//! stay in the cache, which wastes nothing: the cache has a fixed number of slots, and a slot
//! is needed only when a new page arrives.

use super::{
    CHECKSUM_SIZE, WarmError, get_page_with_checksum_from_blob, physical_page,
    validate_physical_page,
};
use crate::{BLOB_PAGE_SIZE, Blob, Error, IoBuf, IoBufMut, ReadOptions};
use ahash::{AHashMap, AHashSet};
use bytes::buf::UninitSlice;
use commonware_utils::{
    Widen, cache,
    futures::{Shared, WeakShared},
    sync::{Mutex, RwLock, RwLockWriteGuard},
};
use futures::{
    FutureExt, Stream, StreamExt as _, TryStreamExt as _, future::BoxFuture,
    stream::FuturesUnordered,
};
use std::{
    collections::{VecDeque, hash_map::Entry},
    iter, mem,
    num::{NonZeroU16, NonZeroUsize},
    ops::Range,
    pin::{Pin, pin},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tracing::{debug, error, trace};

/// Shared future for one logical page fetch. The cache keeps one clone in `page_fetches` and
/// each waiter holds another while it is still interested in the result. The `IoBuf` contains
/// only the logical, validated page bytes.
type PageFetch = Shared<BoxFuture<'static, Result<IoBuf, Error>>>;

/// One in-flight fetch generation for a single `(blob_id, page_num)`.
///
/// `fetch` is shared by every waiter that joined this generation. `waiters` counts the still
/// armed waiters whose drop path may need to remove this entry if they become the last
/// unresolved waiter. If `page_fetches[key]` is later replaced by a newer generation, stale
/// waiters from the old generation must ignore it and rely on `Shared::ptr_eq` against their saved
/// `fetch`.
struct PageFetchEntry {
    /// Shared page fetch future that reads and validates the logical page exactly once.
    fetch: PageFetch,
    /// Count of waiters that still need cancellation cleanup for this fetch generation.
    waiters: usize,
}

/// Removes a stale in-flight page fetch when the last unresolved waiter is dropped.
///
/// Dropping an armed guard takes the cache lock, so it must not happen while the lock is held.
struct PageFetchGuard<'a> {
    cache: &'a RwLock<Cache>,
    key: (u64, u64),
    fetch: PageFetch,
    armed: bool,
}

impl<'a> PageFetchGuard<'a> {
    const fn new(cache: &'a RwLock<Cache>, key: (u64, u64), fetch: PageFetch) -> Self {
        Self {
            cache,
            key,
            fetch,
            armed: true,
        }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }

    /// Await the shared fetch. The future itself logs failures, caches the resolved page, and
    /// removes the in-flight marker before it returns, so waiters only need cancellation cleanup
    /// while the fetch is still unresolved.
    async fn wait(mut self) -> Result<IoBuf, Error> {
        let result = (&mut self.fetch).await;
        self.disarm();
        result
    }
}

impl Drop for PageFetchGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }

        // A resolved fetch removes `page_fetches[key]` before waiters resume and disarm their
        // guards. If that fetch failed, the page remains uncached, so a new reader can install a
        // new fetch for the same key before an old waiter is cancelled. Ignore drops from stale
        // waiters so they cannot decrement or remove a newer generation. A surviving waiter keeps
        // the current generation installed, which lets the shared future finish and cache the page
        // on success.
        let mut cache = self.cache.write();
        let Entry::Occupied(mut current) = cache.page_fetches.entry(self.key) else {
            return;
        };
        if !current.get().fetch.ptr_eq(&self.fetch) {
            return;
        }
        if current.get().waiters == 1 {
            current.remove();
        } else {
            current.get_mut().waiters -= 1;
        }
    }
}

/// Missing pages a batched read examines before it yields the cache's write lock to any thread
/// waiting for it, so a read with many misses does not keep cache hits and publishes waiting for
/// its whole scan. A page this read found unread before yielding may be read by another reader
/// before this read registers its batch, so overlapping reads can read such a page more than once.
const MISSES_PER_LOCK: usize = 64;

/// The most pages or slots an eviction examines before it yields the cache's write lock to
/// waiting threads. This keeps a large prune from blocking readers until it finishes.
const PAGES_PER_LOCK: usize = 4096;

/// Ranges [CacheRef::read_cached_many] resolves before copying any of them. Their resolved pages
/// are held on the stack.
///
/// A chunk is long enough for its lookups to keep several misses in flight and short enough to
/// keep the array small, since every call initializes all of it. Chunks of 16 and 32 performed
/// identically in benchmarks, with 64 slower.
const RESOLVE_CHUNK: usize = 32;

/// The read of a [Batch]. It fails if the read fails or does not yield every page exactly once.
type BatchFuture = BoxFuture<'static, Result<(), Error>>;

/// A handle to a [BatchFuture] that any of the batch's readers can drive.
type BatchDriver = Shared<BatchFuture>;

/// Caches a page a [Batch] read, as `(cache, blob id, page, page number)`.
type Insert = fn(&mut Cache, u64, &[u8], u64);

/// What a warm expects of the pages it caches until their first read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Expectation {
    /// A read soon, so each page waits in the page cache's Main section (see
    /// [cache::Cache::get_or_insert_mut_expected] and [cache::Cache::expect]).
    Soon,
    /// A single read soon. A missing page is admitted where a demand miss would admit it,
    /// normally Small, and a resident page in Small keeps its place (see
    /// [cache::Cache::expect_once]). The pages stay cached until read only while Small has room
    /// for them alongside the pages it admits in the meantime, and they displace no Main page
    /// that Small's own admissions would not.
    Once,
}

impl Expectation {
    /// The capacity of the page cache section that bounds how many pages warmed with this
    /// expectation stay cached together until read.
    pub(super) fn capacity(self, cache_ref: &CacheRef) -> usize {
        match self {
            Self::Soon => cache_ref.main_capacity(),
            Self::Once => cache_ref.small_capacity(),
        }
    }

    /// How a warm's own batch caches each page it reads.
    fn insert(self) -> Insert {
        match self {
            Self::Soon => Cache::cache_expected,
            Self::Once => Cache::cache_expected_once,
        }
    }
}

/// A page delivered to a reader, as its tag and either its logical bytes or why it failed
/// validation.
type Delivery = (usize, Result<IoBuf, Error>);

/// The reader that started a [Batch], which receives every page tagged with its index.
const STARTER: usize = 0;

/// Where a page goes for one joiner, as the tag the joiner selected it with and the joiner's
/// reader.
type Joiner = (usize, usize);

/// What a [Batch] has yet to publish, who joined it, and what it published to each reader.
/// `joiners` changes only while the cache lock is also held, so a reader that finds a page
/// unpublished can select it in the same hold.
struct BatchState {
    /// The joiners of each page not yet published. `None` once the page is published, or the
    /// batch fails.
    joiners: Box<[Option<Vec<Joiner>>]>,
    /// The pages published to each reader and not yet taken, by reader, starting with [STARTER].
    /// `None` once the reader is dropped. A dropped reader's slot stays until the batch ends, since
    /// the selections it made still name it, so this grows with every reader that joins.
    inboxes: Vec<Option<VecDeque<Delivery>>>,
    /// Why the batch failed, once it has.
    error: Option<Error>,
}

/// How to fetch the missing pages of a batch. A gap always forces separate page requests.
enum BatchRequest {
    /// One request per page, submitted together.
    Pages,
    /// One point read of the whole range.
    Contiguous,
    /// Several pages per request, submitted together.
    Grouped,
}

/// For four or more consecutive misses on pages up to 4 KiB, use the smallest
/// group that fits the warm in at most two requests. Two parallel ranges let
/// the first page of a 24-page warm arrive sooner on NVMe. For larger batches
/// that need more than two requests, eight-page groups reduced reader stalls.
fn warm_pages_per_read(pages: usize) -> usize {
    [4, 8, 16]
        .into_iter()
        .find(|&size| pages <= 2 * size)
        .unwrap_or(8)
}

/// An in-flight read of some pages of one blob.
struct Batch {
    blob_id: u64,
    /// The page numbers, strictly increasing. A page's index in this list identifies it.
    pages: Box<[u64]>,
    /// How each page is cached as it arrives.
    insert: Insert,
    state: Mutex<BatchState>,
}

impl Batch {
    fn new(blob_id: u64, pages: Vec<u64>, insert: Insert) -> Self {
        let state = BatchState {
            joiners: vec![Some(Vec::new()); pages.len()].into(),
            inboxes: vec![Some(VecDeque::new())],
            error: None,
        };
        Self {
            blob_id,
            pages: pages.into(),
            insert,
            state: Mutex::new(state),
        }
    }

    /// Publish each page as it arrives. A page failing validation is published as failed
    /// while the others continue.
    /// A read error, or a read that does not yield every page exactly once, fails the batch.
    ///
    /// The future owns `_retire` from its creation, so the batch retires once the future ends or
    /// is dropped, polled or not.
    async fn read<B: Blob>(
        self: Arc<Self>,
        cache: Arc<RwLock<Cache>>,
        blob: Arc<B>,
        request: BatchRequest,
        page_size: NonZeroU16,
        _retire: RetireGuard,
    ) -> Result<(), Error> {
        let result = async {
            // Never bridge a gap left by a cache hit or another read.
            let size = page_size.widen();
            let last = self.pages.len() - 1;
            let consecutive = self.pages[last] - self.pages[0] == Widen::widen(last);
            let per_read = match request {
                BatchRequest::Contiguous if consecutive => {
                    let (offset, page_len) = physical_page(self.pages[0], size)?;
                    let len = page_len
                        .checked_mul(self.pages.len())
                        .ok_or(Error::OffsetOverflow)?;
                    let buf = blob.read_at(offset, len, ReadOptions::DONT_CACHE).await?;
                    return self.publish_range(
                        &cache,
                        0..self.pages.len(),
                        buf.coalesce().freeze(),
                        page_size,
                    );
                }
                BatchRequest::Grouped if consecutive => warm_pages_per_read(self.pages.len()),
                _ => 1,
            };

            // Build requests outside the cache lock. Explicit batches keep one
            // request per page so storage can fetch them all in parallel.
            let physical = self
                .pages
                .chunks(per_read)
                .map(|pages| {
                    let (offset, len) = physical_page(pages[0], size)?;
                    let len = len.checked_mul(pages.len()).ok_or(Error::OffsetOverflow)?;
                    Ok((offset, len))
                })
                .collect::<Result<Vec<_>, Error>>()?;
            // CacheRef keeps its own copy of every page at or above the pruning bound.
            let mut stream = pin!(blob.read_many(&physical, ReadOptions::DONT_CACHE));
            while let Some((index, bufs)) = stream.try_next().await? {
                if index >= physical.len() {
                    return Err(Error::ReadFailed);
                }
                let buf = bufs.coalesce().freeze();
                if per_read == 1 {
                    let page = validated_page(buf, self.pages[index], page_size);
                    self.publish(&cache, index, page)?;
                } else {
                    let first = index * per_read;
                    let end = (first + per_read).min(self.pages.len());
                    self.publish_range(&cache, first..end, buf, page_size)?;
                }
            }
            if self.state.lock().joiners.iter().any(Option::is_some) {
                return Err(Error::ReadFailed);
            }
            Ok(())
        }
        .await;
        if let Err(err) = &result {
            self.fail(&cache, err);
        }
        result
    }

    /// Split one storage range at physical page boundaries. A short read fails
    /// the range before publication. Checksum failures are local to each page.
    fn publish_range(
        &self,
        cache: &RwLock<Cache>,
        indices: Range<usize>,
        mut buf: IoBuf,
        page_size: NonZeroU16,
    ) -> Result<(), Error> {
        let page_len = usize::from(page_size.get()) + CHECKSUM_SIZE as usize;
        if page_len.checked_mul(indices.len()) != Some(buf.len()) {
            return Err(Error::ReadFailed);
        }
        for i in indices {
            let page = validated_page(buf.split_to(page_len), self.pages[i], page_size);
            self.publish(cache, i, page)?;
        }
        Ok(())
    }

    /// Publish the outcome of the page at `index`. Caches the page if it is valid and delivers it
    /// to the starter and the page's joiners. Fails if the page was already published.
    fn publish(
        &self,
        cache: &RwLock<Cache>,
        index: usize,
        result: Result<IoBuf, Error>,
    ) -> Result<(), Error> {
        let mut cache = cache.write();
        let mut state = self.state.lock();
        let BatchState {
            joiners, inboxes, ..
        } = &mut *state;
        let Some(joiners) = joiners[index].take() else {
            return Err(Error::ReadFailed);
        };
        if let Ok(page) = &result {
            (self.insert)(&mut cache, self.blob_id, page.as_ref(), self.pages[index]);
        }
        drop(cache);
        for (tag, reader) in joiners {
            if let Some(inbox) = &mut inboxes[reader] {
                inbox.push_back((tag, result.clone()));
            }
        }
        if let Some(inbox) = &mut inboxes[STARTER] {
            inbox.push_back((index, result));
        }
        Ok(())
    }

    /// Fail the batch. Records why and takes its joiners under the cache lock, so no reader
    /// selects a page the batch will never publish.
    fn fail(&self, cache: &RwLock<Cache>, err: &Error) {
        error!(blob_id = self.blob_id, ?err, "Batched page read failed");
        let _cache = cache.write();
        let mut state = self.state.lock();
        state.error = Some(err.clone());
        state.joiners.fill(None);
    }
}

/// Batches to unregister, with their blobs.
type Retired = Arc<Mutex<Vec<(u64, Weak<Batch>)>>>;

/// Queues its [Batch] for [BatchRegistry] to unregister when dropped. Dropping it takes only the
/// queue's lock, never the cache lock.
struct RetireGuard {
    retired: Retired,
    blob_id: u64,
    batch: Weak<Batch>,
}

impl Drop for RetireGuard {
    fn drop(&mut self) {
        let batch = std::mem::take(&mut self.batch);
        self.retired.lock().push((self.blob_id, batch));
    }
}

/// A [Batch] and its driver, as registered.
type Registration = (Weak<Batch>, WeakShared<BatchFuture>);

/// The cache's batches, by blob, so readers that miss a page a batch has yet to publish join it.
///
/// Batches are registered weakly, so the registry never keeps a driver alive. A batch retires when
/// its driver ends or is dropped. The batch's read then drops its [RetireGuard], which queues the
/// batch, and [Self::unregister_retired] removes it.
#[derive(Default)]
struct BatchRegistry {
    by_blob: AHashMap<u64, Vec<Registration>>,
    retired: Retired,
}

impl BatchRegistry {
    /// A batch of `blob_id` that has yet to publish page `page_num`, with the page's index in it
    /// and a handle that drives it.
    fn find_unpublished(
        &self,
        blob_id: u64,
        page_num: u64,
    ) -> Option<(Arc<Batch>, usize, BatchDriver)> {
        self.by_blob
            .get(&blob_id)?
            .iter()
            .find_map(|(batch, driver)| {
                let batch = batch.upgrade()?;
                let index = batch.pages.binary_search(&page_num).ok();
                let index = index.filter(|&index| batch.state.lock().joiners[index].is_some())?;
                // A batch whose driver was dropped since the last unregistration never publishes.
                Some((batch, index, driver.upgrade()?))
            })
    }

    /// A guard that retires `batch` when dropped, for its read to own.
    fn retire_on_drop(&self, batch: &Arc<Batch>) -> RetireGuard {
        RetireGuard {
            retired: self.retired.clone(),
            blob_id: batch.blob_id,
            batch: Arc::downgrade(batch),
        }
    }

    /// Register `batch`, read by `driver`.
    fn register(&mut self, batch: &Arc<Batch>, driver: &BatchDriver) {
        self.by_blob
            .entry(batch.blob_id)
            .or_default()
            .push((Arc::downgrade(batch), driver.downgrade()));
    }

    /// Unregister the batches retired since the last call, scanning each affected blob once.
    fn unregister_retired(&mut self) {
        let mut retired = std::mem::take(&mut *self.retired.lock());
        if retired.is_empty() {
            return;
        }

        // A registered batch's allocation outlives it while the registry holds its weak
        // reference, so no other batch can share its address.
        let batches: AHashSet<*const Batch> =
            retired.iter().map(|(_, batch)| batch.as_ptr()).collect();
        retired.sort_unstable_by_key(|(blob_id, _)| *blob_id);
        retired.dedup_by_key(|(blob_id, _)| *blob_id);
        for (blob_id, _) in retired {
            if let Entry::Occupied(mut registered) = self.by_blob.entry(blob_id) {
                registered
                    .get_mut()
                    .retain(|(batch, _)| !batches.contains(&batch.as_ptr()));
                if registered.get().is_empty() {
                    registered.remove();
                }
            }
        }
    }
}

/// A read's interest in some pages of a [Batch]. Yields each selected page with its tag as the
/// batch publishes it, or an error if the page fails validation or the batch fails first.
struct Subscription {
    batch: Arc<Batch>,
    /// This reader's inbox in [BatchState::inboxes].
    reader: usize,
    /// Deliveries taken from the inbox and not yet yielded.
    taken: VecDeque<Delivery>,
    /// Count of selected pages not yet delivered.
    remaining: usize,
    /// A handle on the batch's driver, released once every selected page is delivered.
    driver: Option<BatchDriver>,
}

impl Subscription {
    /// Subscribe the read that started `batch` to every page, delivered tagged with its index.
    fn starting(batch: Arc<Batch>, driver: BatchDriver) -> Self {
        Self {
            remaining: batch.pages.len(),
            driver: Some(driver),
            batch,
            reader: STARTER,
            taken: VecDeque::new(),
        }
    }

    /// Subscribe a joiner to `batch`, selecting no pages yet.
    fn joining(batch: Arc<Batch>, driver: BatchDriver) -> Self {
        let reader = {
            let mut state = batch.state.lock();
            state.inboxes.push(Some(VecDeque::new()));
            state.inboxes.len() - 1
        };
        Self {
            driver: Some(driver),
            batch,
            reader,
            taken: VecDeque::new(),
            remaining: 0,
        }
    }

    /// Select the page at `index` with `tag`. Call with the cache lock held, after finding the
    /// page unpublished, and before the first poll.
    fn select(&mut self, index: usize, tag: usize) {
        let mut state = self.batch.state.lock();
        let BatchState {
            joiners, inboxes, ..
        } = &mut *state;
        let joiners = joiners[index]
            .as_mut()
            .expect("only unpublished pages are selected");

        // Prune the joiners of dropped subscriptions only when the list is full, then leave as
        // much room as there are live joiners, so each selection costs amortized constant time.
        if joiners.len() == joiners.capacity() {
            joiners.retain(|&(_, reader)| inboxes[reader].is_some());
            joiners.reserve(joiners.len());
        }
        joiners.push((tag, self.reader));
        self.remaining += 1;
    }

    /// Take the next page delivered to this reader, if any.
    fn take(&mut self) -> Option<Delivery> {
        if self.taken.is_empty() {
            let mut state = self.batch.state.lock();
            if let Some(inbox) = &mut state.inboxes[self.reader] {
                mem::swap(inbox, &mut self.taken);
            }
        }
        self.taken.pop_front()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        // Stop deliveries to this reader, and free those it never took after unlocking.
        let inbox = self.batch.state.lock().inboxes[self.reader].take();
        drop(inbox);
    }
}

impl Stream for Subscription {
    type Item = Result<(usize, IoBuf), Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.remaining == 0 {
            return Poll::Ready(None);
        }

        // Take a delivered page, or else drive the batch and look again, since driving may deliver
        // one of this reader's pages while others stay pending. Pages are delivered only while a
        // reader drives the batch, and the driver wakes every reader that found it busy once that
        // reader stops (see [Shared]), so the inbox needs no waker. A completed driver has made
        // every delivery and is never polled again.
        let delivery = match this.take() {
            Some(delivery) => delivery,
            None => {
                let driver = this.driver.as_mut();
                if driver.is_some_and(|driver| driver.poll_unpin(cx).is_ready()) {
                    this.driver = None;
                }
                match this.take() {
                    Some(delivery) => delivery,
                    None if this.driver.is_some() => return Poll::Pending,
                    None => {
                        // The batch ended before delivering every selected page, so it failed.
                        this.remaining = 0;
                        let error = this.batch.state.lock().error.clone();
                        return Poll::Ready(Some(Err(error.unwrap_or(Error::ReadFailed))));
                    }
                }
            }
        };
        let (tag, result) = delivery;
        this.remaining -= 1;
        if this.remaining == 0 {
            this.driver = None;
        }
        Poll::Ready(Some(result.map(|page| (tag, page))))
    }
}

/// Where a page-fault read gets its page. It is chosen under the cache lock and awaited after the
/// lock is released.
enum PageSource {
    /// A standalone fetch of the page.
    Fetch(PageFetch),
    /// A subscription to the page in another reader's batch.
    Batch(Subscription),
}

impl PageSource {
    /// Wait for the page, keyed by `key` in the cache's in-flight fetches.
    async fn wait(self, cache: &RwLock<Cache>, key: (u64, u64)) -> Result<IoBuf, Error> {
        match self {
            Self::Fetch(fetch) => PageFetchGuard::new(cache, key, fetch).wait().await,
            Self::Batch(mut subscription) => {
                let delivery = subscription.try_next().await?;
                let (_, page) = delivery.expect("a subscription yields the page it selected");
                Ok(page)
            }
        }
    }
}

/// The pieces of a read's buffers that one page fills, each `(page number, offset in page,
/// piece)`.
type Pieces<'a, 'b> = &'a mut [(u64, usize, &'b mut UninitSlice)];

/// A batched read's share of a [Batch], which is a subscription to the pages it needs and the
/// pieces each fills.
struct BatchRead<'a, 'b> {
    subscription: Subscription,
    /// The pieces each selected page fills, by tag.
    pieces: Vec<Pieces<'a, 'b>>,
    /// For the read that started the batch, a handle on the driver to await, so a read error after
    /// the batch's last page still fails the read.
    completion: Option<BatchDriver>,
}

impl<'a, 'b> BatchRead<'a, 'b> {
    /// The share of the read that started `batch`, whose pages fill `pieces`, by index.
    fn starting(batch: Arc<Batch>, driver: BatchDriver, pieces: Vec<Pieces<'a, 'b>>) -> Self {
        Self {
            completion: Some(driver.clone()),
            subscription: Subscription::starting(batch, driver),
            pieces,
        }
    }

    /// The share of a read that joins `batch`, selecting no pages yet.
    fn joining(batch: Arc<Batch>, driver: BatchDriver) -> Self {
        Self {
            subscription: Subscription::joining(batch, driver),
            pieces: Vec::new(),
            completion: None,
        }
    }

    /// Select the page at `index` to fill `pieces`. Call with the cache lock held, after finding
    /// the page unpublished, and before the first poll.
    fn select(&mut self, index: usize, pieces: Pieces<'a, 'b>) {
        self.subscription.select(index, self.pieces.len());
        self.pieces.push(pieces);
    }

    /// Copy each selected page into its pieces as the batch delivers it, then, if this read
    /// started the batch, await the driver's end.
    async fn complete(mut self) -> Result<(), Error> {
        while let Some((tag, page)) = self.subscription.try_next().await? {
            copy_page(page.as_ref(), self.pieces[tag]);
        }
        match self.completion {
            Some(driver) => driver.await,
            None => Ok(()),
        }
    }
}

/// Copy the bytes of each `(page number, offset in page, piece)` out of `page`.
fn copy_page(page: &[u8], pieces: Pieces<'_, '_>) {
    for (_, offset, piece) in pieces {
        piece.copy_from_slice(&page[*offset..*offset + piece.len()]);
    }
}

/// Split an uninitialized slice at `mid` without forming `&mut [u8]` over unwritten bytes.
fn split_uninit_at_mut(buf: &mut UninitSlice, mid: usize) -> (&mut UninitSlice, &mut UninitSlice) {
    assert!(mid <= buf.len(), "split index out of bounds");
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    // SAFETY: `mid <= len`, so `0..mid` and `mid..len` are disjoint subranges of `buf` sharing
    // its lifetime.
    unsafe {
        (
            UninitSlice::from_raw_parts_mut(ptr, mid),
            UninitSlice::from_raw_parts_mut(ptr.add(mid), len - mid),
        )
    }
}

/// A [Cache] caches pages of [Blob] data in memory after verifying the integrity of each.
///
/// A single page cache can be used to cache data from multiple blobs by assigning a unique id to
/// each.
///
/// Eviction uses the Clock2Q+ replacement algorithm. All page buffers are pre-allocated at
/// construction and reused in place, so caching never allocates page buffers after construction.
///
/// Reads first resolve pages through `hints`, a fixed-size direct-mapped array from
/// [Self::hint_index] to the [cache::Cache] slot the page was last cached in: a lookup is one array
/// load instead of a hash-table probe chain, which the out-of-order core cannot overlap across
/// items. Hints are best-effort, never truth: [cache::Cache::get_at] only resolves a slot that
/// still holds the page's key live, so entries staled by eviction, invalidation, or hint collisions
/// read as misses and fall back to the [cache::Cache]'s own lookup. Hints need no maintenance on
/// eviction or invalidation, and their memory is fixed at construction, so no blob offset can grow
/// them.
struct Cache {
    /// Maps each (blob id, page number) to its logical page buffer.
    cache: cache::Cache<(u64, u64), IoBufMut>,

    /// Direct-mapped [cache::Cache] slot hints, indexed by [Self::hint_index]. Initialized to
    /// [u32::MAX], which no slot index reaches because the cache holds at most `u32::MAX` pages.
    /// The length is a power of two so [Self::hint_index] can wrap with a mask instead of a
    /// division, and at least four times `capacity`: a full cache holds `capacity` live pages, so
    /// a denser array makes hint collisions (and their slower fallback lookups) common. Entries
    /// are `u32` to keep the array compact.
    hints: Vec<u32>,

    /// Logical size of each page in bytes (the payload stored per page, excluding the CRC
    /// record appended on disk).
    page_size: NonZeroU16,

    /// A map of currently executing page fetches to ensure only one task at a time is trying to
    /// fetch a specific page.
    page_fetches: AHashMap<(u64, u64), PageFetchEntry>,

    /// The batches in flight, so readers that miss one of their unpublished pages join them.
    batches: BatchRegistry,

    /// Lists of each blob's resident slots, so reclamation can find its pages without scanning
    /// the cache.
    residency: Residency,

    /// The pruning bound of each pruned blob. The entry is removed when the blob's last handle
    /// drops.
    pruned: AHashMap<u64, u64>,

    /// The blobs whose last handle dropped while they had resident pages, oldest first. No handle
    /// can read or cache their pages again, and each insert, and each resident page marked
    /// expected, removes one page of the first blob that still has one.
    retired: VecDeque<u64>,
}

/// Marks the end of a list in a link's `prev` or `next`. Slot indices stay below it.
const NONE: u32 = u32::MAX;

/// A cache slot's neighbors in its blob's doubly linked list. The slot's cache key names the blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
    /// Previous slot in the same blob's list, or [NONE] at the head.
    prev: u32,
    /// Next slot in the same blob's list, or [NONE] at the tail.
    next: u32,
}

// Every cache slot carries a link, so `Link` must stay at 8 bytes.
const _: () = assert!(size_of::<Link>() == 8);

/// The link of a slot that holds no page.
const UNLINKED: Link = Link {
    prev: NONE,
    next: NONE,
};

/// The list of one blob's resident pages.
struct List {
    /// The list's first slot.
    head: u32,

    /// How many slots the list has, which is the number of pages the blob has cached.
    len: u32,
}

/// One doubly linked list of resident cache slots per blob, stored in a shared array.
///
/// `links[slot]` holds the indices of the previous and next slots in the same blob's list, and
/// `lists[blob_id]` names its first slot and counts its slots. [NONE] marks either end. Two `u32`
/// indices cost 8 bytes per cache slot, with no separate allocation for each list node. The slot's
/// cache key supplies the blob id.
///
/// ```text
/// lists[A] -> slot 3 <-> slot 8 <-> slot 1
/// lists[B] -> slot 5 <-> slot 2
///
/// links[8] = Link { prev: 3, next: 1 }
/// ```
///
/// Ordinary cache eviction can remove a slot from anywhere in a blob's list. Both links let
/// [Self::unlink] repair its neighbors directly, without searching for the preceding slot.
/// [Cache::reclaim] removes the list head of the oldest blob in [Cache::retired], so
/// reclamation also avoids scanning the cache. The cache's existing policy still chooses
/// ordinary evictions.
///
/// Every occupied slot belongs to exactly one blob's list, and every empty slot is unlinked.
/// Filling a slot reports the key it held before, so a page that displaces another blob's page
/// moves the slot to its own blob's list. Each removal unlinks the slot from its blob's list.
struct Residency {
    /// One link per cache slot, indexed by slot number.
    links: Vec<Link>,
    /// A list of cached pages for each blob that has at least one resident page.
    lists: AHashMap<u64, List>,
}

impl Residency {
    /// Residency for a cache of `capacity` slots, none holding a page yet. [Cache::new] bounds
    /// `capacity` so slot indices stay below [NONE].
    fn new(capacity: usize) -> Self {
        Self {
            links: vec![UNLINKED; capacity],
            lists: AHashMap::new(),
        }
    }

    /// Record that slot `index` holds a page of `blob_id`. `prior` is the blob whose page the
    /// slot held before, if any. An empty slot joins the head of `blob_id`'s list, and one that
    /// held another blob's page moves there from that blob's list. A slot that held a page of
    /// `blob_id` keeps its place.
    fn link(&mut self, index: u32, blob_id: u64, prior: Option<u64>) {
        let slot: usize = Widen::widen(index);
        match prior {
            Some(prior) if prior == blob_id => return,
            Some(prior) => self.unlink(slot, prior),
            None => {}
        }
        let list = self
            .lists
            .entry(blob_id)
            .or_insert(List { head: NONE, len: 0 });
        let head = mem::replace(&mut list.head, index);
        list.len += 1;
        if head != NONE {
            self.links[Widen::widen(head)].prev = index;
        }
        self.links[slot] = Link {
            prev: NONE,
            next: head,
        };
    }

    /// Record that `slot` no longer holds a page of `blob_id`, with one map lookup.
    fn unlink(&mut self, slot: usize, blob_id: u64) {
        let Link { prev, next } = mem::replace(&mut self.links[slot], UNLINKED);
        if prev != NONE {
            self.links[Widen::widen(prev)].next = next;
        }
        if next != NONE {
            self.links[Widen::widen(next)].prev = prev;
        }
        let Entry::Occupied(mut entry) = self.lists.entry(blob_id) else {
            panic!("a listed slot's blob must have a list");
        };
        let list = entry.get_mut();
        list.len -= 1;
        if list.len == 0 {
            entry.remove();
        } else if prev == NONE {
            list.head = next;
        }
    }

    /// The first slot of `blob_id`'s list.
    fn head(&self, blob_id: u64) -> Option<usize> {
        self.lists.get(&blob_id).map(|list| Widen::widen(list.head))
    }

    /// How many of `blob_id`'s pages are resident.
    fn len(&self, blob_id: u64) -> usize {
        self.lists
            .get(&blob_id)
            .map_or(0, |list| Widen::widen(list.len))
    }

    /// The slot after `slot` in its list.
    fn next(&self, slot: usize) -> Option<usize> {
        let next = self.links[slot].next;
        (next != NONE).then_some(Widen::widen(next))
    }

    /// Remove and return the first slot of `blob_id`'s list with one map lookup. The caller must
    /// also remove the slot's cache entry.
    fn pop_head(&mut self, blob_id: u64) -> Option<usize> {
        let Entry::Occupied(mut entry) = self.lists.entry(blob_id) else {
            return None;
        };
        let slot = Widen::widen(entry.get().head);
        let Link { next, .. } = mem::replace(&mut self.links[slot], UNLINKED);
        if next == NONE {
            entry.remove();
        } else {
            let list = entry.get_mut();
            list.head = next;
            list.len -= 1;
            self.links[Widen::widen(next)].prev = NONE;
        }
        Some(slot)
    }
}

/// A reference to a page cache that can be shared across threads via cloning, along with the page
/// size that will be used with it. Provides the API for interacting with the page cache in a
/// thread-safe manner.
#[derive(Clone)]
pub struct CacheRef {
    /// The logical size of each page in the underlying blobs managed by this page cache. A page
    /// occupies `page_size + CHECKSUM_SIZE` bytes on disk (its physical size).
    ///
    /// # Warning
    ///
    /// You cannot change the page size once data has been written without invalidating it. Reads on
    /// blobs written with a different page size fail their integrity check, and reopening such a
    /// blob for writing treats the mismatched pages as invalid trailing data and silently truncates
    /// the blob (potentially to empty). Changing an existing store's page size is a destructive
    /// format migration, not a configuration change.
    page_size: NonZeroU16,

    /// The id of the next blob to lease a page-cache identity from this cache.
    next_id: Arc<AtomicU64>,

    /// Shareable reference to the page cache.
    cache: Arc<RwLock<Cache>>,
}

impl CacheRef {
    /// Create a shared page-cache handle.
    ///
    /// The cache stores at most `capacity` pages, each exactly `page_size` bytes (see
    /// [Self::page_size] for how this relates to a page's physical size on disk).
    /// Initialization eagerly allocates and zeroes all cache slots. Eviction follows
    /// the cache's Clock2Q+ replacement algorithm.
    ///
    /// Any `page_size` is accepted, but physical pages that do not align with blob pages (see the
    /// module docs) amplify cold random reads. Use [super::page_size] to pick an aligned value.
    /// Cache misses request [ReadOptions::DONT_CACHE] because the fetched page is retained here.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` exceeds `u32::MAX`.
    pub fn new(page_size: NonZeroU16, capacity: NonZeroUsize) -> Self {
        let page_size_u64: u64 = page_size.widen();
        let physical_page_size = page_size_u64 + CHECKSUM_SIZE;
        if !physical_page_size.is_multiple_of(u64::from(BLOB_PAGE_SIZE))
            && !u64::from(BLOB_PAGE_SIZE).is_multiple_of(physical_page_size)
        {
            debug!(
                page_size = page_size.get(),
                physical_page_size, "physical pages do not align with blob pages"
            );
        }

        Self {
            page_size,
            next_id: Arc::new(AtomicU64::new(0)),
            cache: Arc::new(RwLock::new(Cache::new(page_size, capacity))),
        }
    }

    /// The page size used by this page cache: the logical payload bytes stored per page. Each
    /// page occupies `page_size() + CHECKSUM_SIZE` bytes on disk (its physical size).
    #[inline]
    pub const fn page_size(&self) -> NonZeroU16 {
        self.page_size
    }

    /// The number of pages the page cache's Main section holds, which bounds how many warmed pages
    /// stay cached together until read.
    pub fn main_capacity(&self) -> usize {
        self.cache.read().cache.main_capacity()
    }

    /// The number of pages the page cache's Small section holds, which bounds how many pages
    /// warmed once stay cached together until read.
    pub fn small_capacity(&self) -> usize {
        self.cache.read().cache.small_capacity()
    }

    /// Returns a unique id for the next blob that will use this page cache. Every id must belong
    /// to a [PageLease], so the blob is retired with the lease.
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Convert a logical offset into the number of the page it belongs to and the offset within
    /// that page.
    pub fn offset_to_page(&self, offset: u64) -> (u64, u64) {
        Cache::offset_to_page(self.page_size, offset)
    }

    /// Try to read the specified bytes from the page cache only. Returns the number of bytes
    /// successfully read from cache and copied to `buf` before a page fault, if any.
    fn read_cached(
        &self,
        blob_id: u64,
        mut buf: &mut UninitSlice,
        mut logical_offset: u64,
    ) -> usize {
        let original_len = buf.len();
        let page_cache = self.cache.read();
        while buf.len() != 0 {
            let count = page_cache.read_at(blob_id, buf, logical_offset);
            if count == 0 {
                // Cache miss. Return how many bytes were read.
                break;
            }
            logical_offset += count as u64;
            buf = &mut buf[count..];
        }
        original_len - buf.len()
    }

    /// Read multiple disjoint byte ranges from the page cache in a single lock acquisition.
    ///
    /// Each element of `ranges` is `(dest_slice, logical_offset)`. Fully-cached ranges have
    /// their data written to the destination slice and are removed from `ranges`. Entries left
    /// in `ranges` keep their order and start at the first missing byte, with any cached prefix
    /// already copied into the destination and excluded from the remaining slice.
    fn read_cached_many(&self, blob_id: u64, ranges: &mut Vec<(&mut [u8], u64)>) {
        let page_cache = self.cache.read();
        let page_size = page_cache.page_size;

        // Resolve a chunk of ranges' first pages before copying any of them. The lookups are
        // independent, so batching them lets the core overlap their memory latency instead of
        // stalling each lookup behind the previous range's copy. Ranges arrive in offset order,
        // so consecutive ranges on one page share its lookup.
        let mut previous = None;
        let mut srcs: [Option<&[u8]>; RESOLVE_CHUNK] = [None; RESOLVE_CHUNK];
        for chunk in ranges.chunks_mut(RESOLVE_CHUNK) {
            for (src, (buf, offset)) in srcs.iter_mut().zip(chunk.iter()) {
                let (page_num, offset_in_page, remaining) = Cache::locate(page_size, *offset);
                let page = match previous {
                    Some((previous_num, page)) if previous_num == page_num => page,
                    _ => {
                        let page = page_cache
                            .get_page(blob_id, page_num)
                            .map(|page| page.as_ref());
                        previous = Some((page_num, page));
                        page
                    }
                };
                let seg = std::cmp::min(buf.len(), remaining);
                *src = page.map(|page| &page[offset_in_page..offset_in_page + seg]);
            }

            // Copy the resolved pages. A fully read range is left empty.
            for (src, (buf, offset)) in srcs.iter().zip(chunk) {
                let Some(src) = *src else {
                    continue;
                };
                buf[..src.len()].copy_from_slice(src);
                let mut done = src.len();
                while done < buf.len() {
                    let count = page_cache.read_at(
                        blob_id,
                        UninitSlice::new(&mut buf[done..]),
                        *offset + done as u64,
                    );
                    if count == 0 {
                        break;
                    }
                    done += count;
                }
                *offset += done as u64;
                *buf = std::mem::take(buf).split_at_mut(done).1;
            }
        }

        // Release the cache, then drop the fully read ranges, keeping the rest in order.
        drop(page_cache);
        ranges.retain(|(buf, _)| !buf.is_empty());
    }

    /// Fill the unread suffixes of a cache probe. Each range is a non-empty
    /// `(destination, logical offset)` pair in ascending offset order.
    ///
    /// Each page the ranges touch is copied from the cache when resident, joined when another
    /// reader is fetching it, alone or in a batch, and otherwise read with one batched blob read
    /// that validates, caches, and serves each page as it arrives. Other readers that miss a page
    /// of that batch join it. Serving never depends on the cache still holding a page, so no page
    /// this call reads is read again to serve it. A page failing validation returns an error, like
    /// a single fetch, as does a failed read of this call's own batch, or of a joined batch while
    /// this call still awaits one of its pages. Pages cached before it remain, subject to normal
    /// eviction.
    async fn read_after_misses<'a, B: Blob, T: Into<&'a mut UninitSlice>>(
        &self,
        blob: &Arc<B>,
        blob_id: u64,
        ranges: impl IntoIterator<Item = (T, u64)>,
        coalesce: bool,
    ) -> Result<(), Error> {
        // Split every range at page boundaries. Copy resident pieces now, before this call's own
        // insertions can evict their pages.
        let mut waiting = Vec::new();
        {
            let cache = self.cache.read();
            for (buf, mut offset) in ranges {
                let mut buf = buf.into();
                while buf.len() != 0 {
                    let (page_num, offset_in_page, remaining) =
                        Cache::locate(self.page_size, offset);
                    let len = remaining.min(buf.len());
                    let (piece, rest) = split_uninit_at_mut(buf, len);
                    if cache.read_at(blob_id, piece, offset) == 0 {
                        waiting.push((page_num, offset_in_page, piece));
                    }
                    offset += Widen::widen(len);
                    buf = rest;
                }
            }
        }

        // The waiting pieces are in page order. Validate the largest physical offset
        // before registering any interest in other reads.
        let Some(&(last, _, _)) = waiting.last() else {
            return Ok(());
        };
        physical_page(last, self.page_size.widen())?;
        let misses: Vec<_> = waiting
            .chunk_by_mut(|(a, _, _), (b, _, _)| a == b)
            .collect();

        // Join a source for every page before driving any. Copy pages that became resident, join
        // the fetches and batches other readers have in flight, and read the rest with one batch
        // of this call's own, registered so later readers join it.
        let mut fetches = Vec::new();
        let mut reads: Vec<BatchRead<'_, '_>> = Vec::new();
        {
            let mut unread = Vec::new();
            let mut cache = self.cache.write();
            cache.batches.unregister_retired();
            for (i, pieces) in misses.into_iter().enumerate() {
                if i > 0 && i % MISSES_PER_LOCK == 0 {
                    RwLockWriteGuard::bump(&mut cache);
                }
                let page_num = pieces[0].0;
                let key = (blob_id, page_num);
                if let Some(page) = cache.get_page(blob_id, page_num) {
                    copy_page(page.as_ref(), pieces);
                } else if let Some(entry) = cache.page_fetches.get_mut(&key) {
                    entry.waiters += 1;
                    let fetch = PageFetchGuard::new(&self.cache, key, entry.fetch.clone());
                    fetches.push((fetch, pieces));
                } else if let Some((batch, index, driver)) =
                    cache.batches.find_unpublished(blob_id, page_num)
                {
                    let joined = reads
                        .iter()
                        .rposition(|read| Arc::ptr_eq(&read.subscription.batch, &batch));
                    let joined = joined.unwrap_or_else(|| {
                        reads.push(BatchRead::joining(batch, driver));
                        reads.len() - 1
                    });
                    reads[joined].select(index, pieces);
                } else {
                    unread.push(pieces);
                }
            }
            if !unread.is_empty() {
                let pages: Vec<_> = unread.iter().map(|pieces| pieces[0].0).collect();

                let request = if coalesce {
                    BatchRequest::Contiguous
                } else {
                    BatchRequest::Pages
                };
                let (batch, driver) =
                    self.start_batch(&mut cache, blob, blob_id, pages, request, Cache::cache);
                reads.push(BatchRead::starting(batch, driver, unread));
            }
        }

        // Copy each page into its pieces as its source supplies it. Completing in any order lets
        // the first error return at once.
        let fetches = fetches
            .into_iter()
            .map(|(fetch, pieces)| async move {
                copy_page(fetch.wait().await?.as_ref(), pieces);
                Ok(())
            })
            .collect::<FuturesUnordered<_>>()
            .try_collect::<()>();
        let reads = reads
            .into_iter()
            .map(BatchRead::complete)
            .collect::<FuturesUnordered<_>>()
            .try_collect::<()>();
        futures::try_join!(fetches, reads)?;
        Ok(())
    }

    /// Read `ranges` (each `(destination, logical offset)`, in ascending offset order) from `blob`
    /// with one [Blob::read_many] call, validating each page they touch. The read takes no cache
    /// lock: it caches no page and no other reader can join it. A page failing validation, or a
    /// read that does not yield every page exactly once, returns an error.
    async fn read_uncached<B: Blob>(
        &self,
        blob: &B,
        ranges: impl IntoIterator<Item = (&mut UninitSlice, u64)>,
    ) -> Result<(), Error> {
        // Split every range at page boundaries.
        let mut pieces = Vec::new();
        for (mut buf, mut offset) in ranges {
            while buf.len() != 0 {
                let (page_num, offset_in_page, remaining) = Cache::locate(self.page_size, offset);
                let len = remaining.min(buf.len());
                let (piece, rest) = split_uninit_at_mut(buf, len);
                pieces.push((page_num, offset_in_page, piece));
                offset += Widen::widen(len);
                buf = rest;
            }
        }

        // Group the pieces by page, which the ranges' offset order keeps adjacent.
        let page_size: u64 = self.page_size.widen();
        let mut physical = Vec::new();
        let mut pages = Vec::new();
        for pieces in pieces.chunk_by_mut(|(a, _, _), (b, _, _)| a == b) {
            physical.push(physical_page(pieces[0].0, page_size)?);
            pages.push(Some(pieces));
        }

        // The cache retains none of these pages, and neither should the OS page cache.
        let mut stream = pin!(blob.read_many(&physical, ReadOptions::DONT_CACHE));
        while let Some((index, bufs)) = stream.try_next().await? {
            let Some(pieces) = pages.get_mut(index).and_then(Option::take) else {
                return Err(Error::ReadFailed);
            };
            let page_num = pieces[0].0;
            let page = validated_page(bufs.coalesce().freeze(), page_num, self.page_size)?;
            copy_page(page.as_ref(), pieces);
        }
        if pages.iter().any(Option::is_some) {
            return Err(Error::ReadFailed);
        }
        Ok(())
    }

    /// Read pages `page_nums` (strictly increasing) of `blob` into the cache ahead of their first
    /// request, placing them as `expectation` selects. On success, returns the number of pages
    /// this call read from the blob. The count excludes resident pages and pages joined from
    /// another reader's fetch or batch.
    ///
    /// Referenced pages and, for a single read, pages in Small already have the protection
    /// this warm would give them (see [cache::Cache::is_referenced] and
    /// [cache::Cache::can_skip_expect_once]). A warm of just those pages takes only the read
    /// lock. The others are examined in chunks of [MISSES_PER_LOCK], each under one hold
    /// of the write lock, like the misses of [Self::read_after_misses]. Resident ones are
    /// marked as `expectation` selects, without recording use.
    ///
    /// Pages another reader is fetching, alone or in a batch, are joined rather than read again.
    /// The warm waits on each like any reader, so the read completes even if the reader that
    /// started it cancels. For a read soon, each joined page is marked the same way as it arrives.
    /// For a single read it is not marked, since the read that supplied it either requested it or
    /// was another warm's. If it was evicted after its source cached it, the warm caches it again
    /// from the bytes it received.
    ///
    /// The remaining pages form a batch that other readers can join. For [Expectation::Once],
    /// groups of [consecutive misses](warm_pages_per_read) can share a storage range. A
    /// reader can use its page as soon as that range arrives. A short or failed range
    /// publishes no pages. The warm waits for the batch to end, so a read error after
    /// its last page still fails it.
    ///
    /// A page that fails validation, or that a failed source never supplies, is not cached. A
    /// failure in one source does not stop the others. Once every source finishes, the warm
    /// returns the first error from the joined sources if any failed, and otherwise the first
    /// error from its own batch.
    async fn warm<B: Blob>(
        &self,
        blob: &Arc<B>,
        blob_id: u64,
        page_nums: &[u64],
        expectation: Expectation,
    ) -> Result<usize, WarmError> {
        // Only these indices in `page_nums` need the write lock.
        let pending: Vec<usize> = {
            let cache = self.cache.read();
            (0..page_nums.len())
                .filter(|&i| {
                    let key = (blob_id, page_nums[i]);
                    match expectation {
                        Expectation::Soon => !cache.cache.is_referenced(&key),
                        Expectation::Once => !cache.cache.can_skip_expect_once(&key),
                    }
                })
                .collect()
        };
        let Some(&last) = pending.last() else {
            return Ok(0);
        };
        // Checking the largest offset covers every pending page, even if a read
        // in flight supplies one of them.
        let (_, page_len) =
            physical_page(page_nums[last], self.page_size.widen()).map_err(|source| WarmError {
                pages_read: 0,
                source,
            })?;

        // Mark resident pages expected, join the fetches and batches other readers have in
        // flight, and read the rest with one batch of this call's own. A joined batch's pages are
        // selected with their index in `page_nums`.
        let mut fetches = Vec::new();
        let mut joined: Vec<Subscription> = Vec::new();
        let own = {
            let mut pages = Vec::new();
            let mut cache = self.cache.write();
            cache.batches.unregister_retired();
            for (examined, i) in pending.into_iter().enumerate() {
                if examined > 0 && examined % MISSES_PER_LOCK == 0 {
                    RwLockWriteGuard::bump(&mut cache);
                }
                let page_num = page_nums[i];
                let key = (blob_id, page_num);
                if cache.expect_as(blob_id, page_num, expectation) {
                    continue;
                }
                if let Some(entry) = cache.page_fetches.get_mut(&key) {
                    entry.waiters += 1;
                    let fetch = PageFetchGuard::new(&self.cache, key, entry.fetch.clone());
                    fetches.push((page_num, fetch));
                } else if let Some((batch, index, driver)) =
                    cache.batches.find_unpublished(blob_id, page_num)
                {
                    let subscription = joined
                        .iter()
                        .rposition(|subscription| Arc::ptr_eq(&subscription.batch, &batch));
                    let subscription = subscription.unwrap_or_else(|| {
                        joined.push(Subscription::joining(batch, driver));
                        joined.len() - 1
                    });
                    joined[subscription].select(index, i);
                } else {
                    pages.push(page_num);
                }
            }
            (!pages.is_empty()).then(|| {
                // Combining even two pages can delay a reader joining the first one.
                let request = match (expectation, pages.len()) {
                    (Expectation::Once, 1) => BatchRequest::Contiguous,
                    (Expectation::Once, 4..) if page_len <= BLOB_PAGE_SIZE as usize => {
                        BatchRequest::Grouped
                    }
                    _ => BatchRequest::Pages,
                };
                let (batch, driver) = self.start_batch(
                    &mut cache,
                    blob,
                    blob_id,
                    pages,
                    request,
                    expectation.insert(),
                );
                (Subscription::starting(batch, driver.clone()), driver)
            })
        };

        // Mark each joined page expected as its source supplies it, or for a single read cache it
        // again only if it is no longer resident, and drive this call's batch, which caches its
        // own pages, until it ends. Pages that arrive together are handled under one hold of the
        // write lock.
        let joins = async {
            if fetches.is_empty() && joined.is_empty() {
                return Ok(());
            }
            let fetches = fetches
                .into_iter()
                .map(|(page_num, fetch)| async move { Ok((page_num, fetch.wait().await?)) })
                .collect::<FuturesUnordered<_>>();
            let joined = futures::stream::select_all(joined)
                .map_ok(|(index, page)| (page_nums[index], page));
            let mut joins =
                pin!(futures::stream::select(fetches, joined).ready_chunks(MISSES_PER_LOCK));
            let mut result = Ok(());
            while let Some(pages) = joins.next().await {
                let mut cache = self.cache.write();
                for page in pages {
                    match page {
                        Ok((page_num, page)) => {
                            let resident = match expectation {
                                Expectation::Soon => cache.expect(blob_id, page_num),
                                Expectation::Once => cache.cache.contains(&(blob_id, page_num)),
                            };
                            if !resident {
                                expectation.insert()(&mut cache, blob_id, page.as_ref(), page_num);
                            }
                        }
                        Err(err) => result = result.and(Err(err)),
                    }
                }
            }
            result
        };
        let own = async {
            let Some((mut subscription, driver)) = own else {
                return (0, Ok(()));
            };
            let mut pages_read = 0;
            let mut result = Ok(());
            while let Some(page) = subscription.next().await {
                match page {
                    Ok(_) => pages_read += 1,
                    Err(err) => result = result.and(Err(err)),
                }
            }
            (pages_read, result.and(driver.await))
        };
        let (joined, (pages_read, own)) = futures::join!(joins, own);
        joined
            .and(own)
            .map(|()| pages_read)
            .map_err(|source| WarmError { pages_read, source })
    }

    /// Start a batch reading `pages` (non-empty, strictly increasing) of `blob` and
    /// caching each valid page with `insert`. Registers the batch in
    /// `cache`, so readers that miss one of its pages join it, and returns it with its driver,
    /// which builds and issues the storage requests only when polled.
    fn start_batch<B: Blob>(
        &self,
        cache: &mut Cache,
        blob: &Arc<B>,
        blob_id: u64,
        pages: Vec<u64>,
        request: BatchRequest,
        insert: Insert,
    ) -> (Arc<Batch>, BatchDriver) {
        let batch = Arc::new(Batch::new(blob_id, pages, insert));
        let retire = cache.batches.retire_on_drop(&batch);
        let read = batch.clone().read(
            self.cache.clone(),
            blob.clone(),
            request,
            self.page_size,
            retire,
        );
        let driver = Shared::new(read.boxed());
        cache.batches.register(&batch, &driver);
        (batch, driver)
    }

    /// Fill the unread suffix of a contiguous read. A miss confined to one page can start
    /// or join a fetch without building a batch.
    async fn read_after_miss<B: Blob>(
        &self,
        blob: &Arc<B>,
        blob_id: u64,
        buf: &mut UninitSlice,
        offset: u64,
    ) -> Result<(), Error> {
        let (page_num, offset_in_page, remaining) = Cache::locate(self.page_size, offset);
        if buf.len() > remaining {
            return self
                .read_after_misses(blob, blob_id, [(buf, offset)], true)
                .await;
        }
        trace!(page_num, blob_id, "page fault");

        // Join the fetch or batch another reader has in flight for this page, or else create a
        // future that retrieves it from the underlying blob. This requires a write lock on the
        // page cache, since joining or creating either one updates the cache's in-flight state.
        let key = (blob_id, page_num);
        let source = {
            let mut cache = self.cache.write();

            // There's a (small) chance the page was fetched & buffered by another task before we
            // were able to acquire the write lock, so check the cache before doing anything else.
            if cache.read_at(blob_id, buf, offset) == buf.len() {
                return Ok(());
            }

            let Cache {
                page_fetches,
                batches,
                ..
            } = &mut *cache;
            match page_fetches.entry(key) {
                Entry::Occupied(o) => {
                    // Another thread is already fetching this page, so clone its existing future.
                    let entry = o.into_mut();
                    entry.waiters += 1;
                    PageSource::Fetch(entry.fetch.clone())
                }
                Entry::Vacant(v) => {
                    batches.unregister_retired();
                    if let Some((batch, index, driver)) =
                        batches.find_unpublished(blob_id, page_num)
                    {
                        // Another reader's batch is reading this page, so join it.
                        let mut subscription = Subscription::joining(batch, driver);
                        subscription.select(index, 0);
                        PageSource::Batch(subscription)
                    } else {
                        // Nobody is currently fetching this page, so create a future that will do
                        // the work. fetch_cacheable_page handles CRC validation and returns only
                        // logical bytes.
                        let blob = blob.clone();
                        let cache = Arc::clone(&self.cache);
                        let page_size = self.page_size;
                        let future = async move {
                            let result =
                                fetch_cacheable_page(blob.as_ref(), page_num, page_size).await;
                            if let Err(err) = &result {
                                error!(page_num, ?err, "Page fetch failed");
                            }

                            // This shared future still owns `page_fetches[key]`. As long as at
                            // least one waiter remains armed, that entry pins this generation in
                            // place, so a replacement fetch for the same page cannot be inserted
                            // before we cache the successful result below. Only when every waiter
                            // cancels can the last guard remove the entry and let a later reader
                            // start a new generation.
                            let mut cache = cache.write();
                            if let Ok(page) = &result {
                                cache.cache(blob_id, page.as_ref(), page_num);
                            }
                            let _ = cache.page_fetches.remove(&key);
                            result
                        };

                        // Make the future shareable and insert it into the map.
                        let fetch = Shared::new(future.boxed());
                        v.insert(PageFetchEntry {
                            fetch: fetch.clone(),
                            waiters: 1,
                        });
                        PageSource::Fetch(fetch)
                    }
                }
            }
        };
        let page_buf = source.wait(&self.cache, key).await?;

        // Copy the requested portion of the page into the buffer.
        buf.copy_from_slice(&page_buf.as_ref()[offset_in_page..offset_in_page + buf.len()]);
        Ok(())
    }

    /// Cache the provided pages of data in the page cache, returning the remaining bytes that
    /// didn't fill a whole page. `offset` must be page aligned.
    ///
    /// # Panics
    ///
    /// Panics if `offset` is not page aligned.
    fn cache(&self, blob_id: u64, buf: &[u8], offset: u64) -> usize {
        let page_size: usize = self.page_size.widen();
        buf.len() - self.cache_pages(blob_id, buf.chunks_exact(page_size), offset)
    }

    /// Insert whole logical pages under one cache lock and return the number of bytes consumed.
    /// A page below the blob's pruning bound is not cached but still counts as consumed.
    fn cache_pages<'a>(
        &self,
        blob_id: u64,
        pages: impl Iterator<Item = &'a [u8]>,
        offset: u64,
    ) -> usize {
        let (page_num, offset_in_page) = self.offset_to_page(offset);
        assert_eq!(offset_in_page, 0);
        self.cache.write().cache_pages(blob_id, pages, page_num)
    }

    /// Drop the cached pages of blob `blob_id` that lie entirely below logical offset `below`, and
    /// never cache them again. The bytes remain readable from the blob.
    ///
    /// The call first records the blob's new pruning bound, which keeps those pages out from then
    /// on. It returns at once if the bound does not advance.
    ///
    /// It then removes the pages between the previous bound and the new one. If the blob's list
    /// of cached pages is short enough to walk in one lock hold, and no longer than that range,
    /// it walks the list ([Cache::evict_resident]). Otherwise it looks up each page in the range
    /// ([Self::evict_range]), or checks every slot once when the range has at least as many pages
    /// as the cache has slots ([Self::evict_slots]). No call visits more pages or slots than the
    /// cache has slots.
    ///
    /// The lookups and the pass over the slots yield the lock as they go, so an earlier call may
    /// still be removing pages below the previous bound when this one returns.
    fn evict(&self, blob_id: u64, below: u64) {
        let page_size: u64 = self.page_size.widen();
        let bound = below / page_size;

        // A bound of zero covers no page, so skip the lock.
        if bound == 0 {
            return;
        }

        // Pages below the previous bound cannot return and the call that recorded it removes them,
        // so a bound that does not advance adds nothing to evict. Check under the read lock
        // first, and recheck under the write lock since another call may advance it in between.
        if bound <= self.cache.read().pruning_bound(blob_id) {
            return;
        }
        let mut cache = self.cache.write();
        let pruned = cache.pruned.entry(blob_id).or_insert(0);
        let start = *pruned;
        if bound <= start {
            return;
        }
        *pruned = bound;

        // A walk cannot yield the lock, since other threads could then change the list under it.
        // So a list is walked only if one lock hold may visit all of it.
        let covered = bound - start;
        let resident = cache.residency.len(blob_id);
        if resident <= PAGES_PER_LOCK && covered >= Widen::widen(resident) {
            cache.evict_resident(blob_id, bound);
        } else if covered < Widen::widen(cache.cache.capacity()) {
            Self::evict_range(cache, blob_id, start..bound);
        } else {
            Self::evict_slots(cache, blob_id, bound);
        }
    }

    /// Look up each page of `blob_id` numbered in `pages` and remove the ones that are cached,
    /// yielding the lock after every [PAGES_PER_LOCK] lookups.
    ///
    /// The caller must record the blob's pruning bound first. Without it, another thread could
    /// cache a page again after the removal has passed it.
    fn evict_range(mut cache: RwLockWriteGuard<'_, Cache>, blob_id: u64, pages: Range<u64>) {
        let end = pages.end;
        for (visited, page_num) in (1usize..).zip(pages) {
            if let Some(slot) = cache.cache.remove_returning_slot(&(blob_id, page_num)) {
                cache.residency.unlink(slot, blob_id);
            }
            if visited.is_multiple_of(PAGES_PER_LOCK) && page_num + 1 < end {
                RwLockWriteGuard::bump(&mut cache);
                #[cfg(test)]
                tests::eviction_yielded(&mut cache);
            }
        }
    }

    /// Check every slot in the cache once and remove each page of `blob_id` numbered below
    /// `bound`, yielding the lock after every [PAGES_PER_LOCK] slots.
    ///
    /// The caller must record the blob's pruning bound first. Without it, another thread could
    /// cache a matching page in a slot the pass has already checked, and the pass would miss it.
    fn evict_slots(mut cache: RwLockWriteGuard<'_, Cache>, blob_id: u64, bound: u64) {
        let capacity = cache.cache.capacity();
        for slot in 0..capacity {
            if let Some(&(owner, page_num)) = cache.cache.key_at(slot)
                && owner == blob_id
                && page_num < bound
            {
                cache.cache.remove_at(slot);
                cache.residency.unlink(slot, owner);
            }
            if (slot + 1).is_multiple_of(PAGES_PER_LOCK) && slot + 1 < capacity {
                RwLockWriteGuard::bump(&mut cache);
                #[cfg(test)]
                tests::eviction_yielded(&mut cache);
            }
        }
    }

    /// Retire `blob_id` once no handle can read the blob again. Its bound is dropped, and its
    /// resident pages are left for later inserts to remove (see [Cache::reclaim]), so the cost
    /// of the call does not depend on how many pages the blob has resident.
    fn retire(&self, blob_id: u64) {
        // A blob with no pruning bound and no cached page has nothing to retire, so return without
        // taking the write lock. The check cannot go stale after the read lock is released, since
        // no handle is left to prune the blob or cache one of its pages.
        let tracked = {
            let cache = self.cache.read();
            cache.pruned.contains_key(&blob_id) || cache.residency.head(blob_id).is_some()
        };
        if !tracked {
            return;
        }
        let mut cache = self.cache.write();
        cache.pruned.remove(&blob_id);
        if cache.residency.head(blob_id).is_some() {
            cache.retired.push_back(blob_id);
        }
    }

    /// Drop all cached pages while retaining the backing page buffers for reuse.
    ///
    /// Call only when no reads are in flight for this cache.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn clear(&self) {
        self.cache.write().clear();
    }
}

impl Cache {
    /// Return a new empty page cache with a max cache capacity of `capacity` pages, each of size
    /// `page_size` bytes.
    ///
    /// # Panics
    ///
    /// Panics if `capacity` exceeds `u32::MAX`, before allocating anything.
    pub fn new(page_size: NonZeroU16, capacity: NonZeroUsize) -> Self {
        assert!(
            capacity.get() <= Widen::widen(NONE),
            "page cache capacity must keep slot indices below the end-of-list marker"
        );
        let slot_size: usize = page_size.widen();
        let mut cache = cache::Cache::new(capacity);
        cache.prefill(|| IoBufMut::zeroed(slot_size));
        let hints = capacity.get().saturating_mul(4).next_power_of_two();
        Self {
            cache,
            hints: vec![u32::MAX; hints],
            page_size,
            page_fetches: AHashMap::new(),
            batches: BatchRegistry::default(),
            residency: Residency::new(capacity.get()),
            pruned: AHashMap::new(),
            retired: VecDeque::new(),
        }
    }

    /// Convert a logical offset into the number of the page it belongs to and the offset within
    /// that page.
    fn offset_to_page(page_size: NonZeroU16, offset: u64) -> (u64, u64) {
        let page_size: u64 = page_size.widen();
        (offset / page_size, offset % page_size)
    }

    /// Locate `offset` within its page: the page number, the offset inside that page, and the
    /// bytes remaining in the page at that offset.
    fn locate(page_size: NonZeroU16, offset: u64) -> (u64, usize, usize) {
        let (page_num, offset_in_page) = Self::offset_to_page(page_size, offset);
        let offset_in_page = offset_in_page as usize;
        let width: usize = page_size.widen();
        let remaining = width - offset_in_page;
        (page_num, offset_in_page, remaining)
    }

    /// Attempt to fetch blob data starting at `offset` from the page cache. Returns the number of
    /// bytes read, which could be 0 if the first page in the requested range isn't buffered, and is
    /// never more than `self.page_size` or the length of `buf`. The returned bytes won't cross a
    /// page boundary, so multiple reads may be required even if all data in the desired range is
    /// buffered.
    fn read_at(&self, blob_id: u64, buf: &mut UninitSlice, logical_offset: u64) -> usize {
        let (page_num, offset_in_page, remaining) = Self::locate(self.page_size, logical_offset);
        let Some(page) = self.get_page(blob_id, page_num) else {
            return 0;
        };
        let page = page.as_ref();

        let bytes_to_copy = std::cmp::min(buf.len(), remaining);
        buf[..bytes_to_copy].copy_from_slice(&page[offset_in_page..offset_in_page + bytes_to_copy]);

        bytes_to_copy
    }

    /// Put the given `page` into the page cache, record its slot hint, and add its slot to the
    /// blob's list, unless the page lies below its blob's pruning bound. The insert first
    /// removes one page of a retired blob, if any remains.
    fn cache(&mut self, blob_id: u64, page: &[u8], page_num: u64) {
        self.cache_pages(blob_id, iter::once(page), page_num);
    }

    /// [Self::cache] for each of the consecutive `pages` of `blob_id`, the first numbered
    /// `page_num`, looking up the blob's pruning bound once. Returns the number of bytes consumed,
    /// which counts the pages below the bound. Stops after the page numbered [u64::MAX].
    fn cache_pages<'a>(
        &mut self,
        blob_id: u64,
        pages: impl Iterator<Item = &'a [u8]>,
        mut page_num: u64,
    ) -> usize {
        let page_size: usize = self.page_size.widen();
        let bound = self.pruning_bound(blob_id);
        let mut consumed = 0;
        for page in pages {
            assert_eq!(page.len(), page_size);
            consumed += page_size;
            if page_num >= bound {
                self.reclaim();
                let cache::SlotEntry {
                    slot,
                    value: buf,
                    prior,
                } = self
                    .cache
                    .get_or_insert_mut_with_prior_key((blob_id, page_num), || {
                        IoBufMut::zeroed(page_size)
                    });
                buf.as_mut().copy_from_slice(page);
                let index = u32::try_from(slot).expect("slot index must fit a u32");
                let hint = self.hint_index(blob_id, page_num);
                self.hints[hint] = index;
                self.residency
                    .link(index, blob_id, prior.map(|(prior, _)| prior));
            }
            let Some(next) = page_num.checked_add(1) else {
                break;
            };
            page_num = next;
        }
        consumed
    }

    /// Remove one page of the oldest retired blob that still has a resident page, freeing its
    /// slot.
    ///
    /// A blob id is leased once and a retired blob has no handle, so nothing reads or caches a
    /// retired blob's pages again. Each insert reclaims one first, so retired pages leave
    /// at least as fast as new pages arrive. [Self::expect] also reclaims one on a hit,
    /// which can make room in Main for a promotion. The promoted page keeps its slot.
    ///
    /// A retired blob left without a page, by this removal or by inserts that displaced its
    /// pages, is forgotten the next time it is at the front, so each retirement adds at most one
    /// such step to a later call.
    fn reclaim(&mut self) {
        while let Some(&blob_id) = self.retired.front() {
            let Some(slot) = self.residency.pop_head(blob_id) else {
                self.retired.pop_front();
                continue;
            };
            assert!(
                self.cache.remove_at(slot),
                "a listed slot must hold a live page"
            );
            return;
        }
    }

    /// Like [Self::cache], for a page read ahead of its first request, which enters the cache as
    /// an expected entry (see [cache::Cache::get_or_insert_mut_expected_with_prior_key]).
    fn cache_expected(&mut self, blob_id: u64, page: &[u8], page_num: u64) {
        let page_size: usize = self.page_size.widen();
        assert_eq!(page.len(), page_size);
        if page_num < self.pruning_bound(blob_id) {
            return;
        }
        self.reclaim();
        let cache::SlotEntry {
            slot,
            value: buf,
            prior,
        } = self
            .cache
            .get_or_insert_mut_expected_with_prior_key((blob_id, page_num), || {
                IoBufMut::zeroed(page_size)
            });
        buf.as_mut().copy_from_slice(page);
        let index = u32::try_from(slot).expect("slot index must fit a u32");
        let hint = self.hint_index(blob_id, page_num);
        self.hints[hint] = index;
        self.residency
            .link(index, blob_id, prior.map(|(prior, _)| prior));
    }

    /// Like [Self::cache_expected], for a page read ahead of a single request. A resident page is
    /// marked as [cache::Cache::expect_once] marks it, and a missing one is cached as a demand miss
    /// would be ([Self::cache]) and then marked the same way.
    fn cache_expected_once(&mut self, blob_id: u64, page: &[u8], page_num: u64) {
        let key = (blob_id, page_num);
        if !self.cache.expect_once(&key) {
            self.cache(blob_id, page, page_num);

            // A page admitted to Main does not count its first request as use either.
            self.cache.expect_once(&key);
        }
    }

    /// [Self::expect] when `expectation` is [Expectation::Soon]. Otherwise marks the page as
    /// [cache::Cache::expect_once] does, which moves no page between Small and Main, so it evicts
    /// no page and removes no retired page.
    fn expect_as(&mut self, blob_id: u64, page_num: u64, expectation: Expectation) -> bool {
        match expectation {
            Expectation::Soon => self.expect(blob_id, page_num),
            Expectation::Once => self.cache.expect_once(&(blob_id, page_num)),
        }
    }

    /// Mark page `page_num` of blob `blob_id` expected if it is cached, and return whether it is
    /// cached.
    ///
    /// A promotion leaves the displaced page in Small, so neither page changes slots.
    /// Reclaim a retired page first if possible to make room in Main.
    fn expect(&mut self, blob_id: u64, page_num: u64) -> bool {
        let key = (blob_id, page_num);

        // A miss cannot promote a page, so it needs no room in Main.
        if !self.retired.is_empty() && self.cache.contains(&key) {
            self.reclaim();
        }
        self.cache.expect(&key)
    }

    /// The first page `blob_id` may cache, which is zero for a blob never pruned.
    fn pruning_bound(&self, blob_id: u64) -> u64 {
        self.pruned.get(&blob_id).copied().unwrap_or(0)
    }

    /// Walk the list of `blob_id` and remove each page numbered below `bound`.
    ///
    /// The walk runs under one hold of the cache's lock, since other threads could change the
    /// list if it yielded. The caller must use it only for a list of at most [PAGES_PER_LOCK]
    /// pages.
    fn evict_resident(&mut self, blob_id: u64, bound: u64) {
        let mut cursor = self.residency.head(blob_id);
        while let Some(slot) = cursor {
            cursor = self.residency.next(slot);
            let &(owner, page_num) = self
                .cache
                .key_at(slot)
                .expect("a listed slot must hold a live page");
            assert_eq!(owner, blob_id, "a listed slot must hold its blob's page");
            if page_num < bound {
                self.cache.remove_at(slot);
                self.residency.unlink(slot, owner);
            }
        }
    }

    /// The hint slot for `(blob_id, page_num)`: the page number offset by a per-blob salt,
    /// wrapped to the array.
    ///
    /// Adding (rather than hashing in) the page number keeps consecutive pages in consecutive
    /// hint entries, so the sorted batches issued by [CacheRef::read_cached_many] walk the
    /// array sequentially instead of taking a cache miss per lookup. Shifting down the top bits
    /// of the golden-ratio product spaces sequential blob IDs across the array. Two blobs whose
    /// ranges still overlap only evict each other's hints, which [Self::get_page] resolves
    /// through the fallback lookup.
    #[inline]
    const fn hint_index(&self, blob_id: u64, page_num: u64) -> usize {
        let len = self.hints.len();
        let salt = blob_id.wrapping_mul(commonware_utils::GOLDEN_RATIO)
            >> (u64::BITS - len.trailing_zeros());
        (page_num.wrapping_add(salt) & (len as u64 - 1)) as usize
    }

    /// Look up a page, preferring its direct-mapped slot hint over the [cache::Cache]'s own lookup.
    #[inline]
    fn get_page(&self, blob_id: u64, page_num: u64) -> Option<&IoBufMut> {
        let key = (blob_id, page_num);
        let slot = Widen::widen(self.hints[self.hint_index(blob_id, page_num)]);
        if let Some(page) = self.cache.get_at(slot, &key) {
            return Some(page);
        }
        self.cache.get(&key)
    }

    /// Drop all cached pages while retaining backing page buffers for reuse.
    #[cfg(any(test, feature = "test-utils"))]
    fn clear(&mut self) {
        self.cache.retain(|_, _| false);
        self.page_fetches.clear();
        self.batches = BatchRegistry::default();
        self.residency.links.fill(UNLINKED);
        self.residency.lists.clear();
        self.retired.clear();
    }
}

/// The page-cache identity of one blob, shared by every handle that can read the blob through
/// the cache. Dropping the last handle drops the lease, which retires the blob: its pruning
/// bound is forgotten, and its cached pages, which nothing can read again, are removed by later
/// inserts.
///
/// Handles reach the cache only through their lease and an id is leased once, so every page the
/// cache holds belongs to a blob some handle still leases or to a retired blob. Dropping takes
/// the cache's lock for an amortized constant amount of work, so the cache itself must never own
/// a lease.
pub(super) struct PageLease {
    cache_ref: CacheRef,
    id: u64,
    /// The blob's pruning bound, kept here as well so reading it does not take the cache's lock.
    bound: AtomicU64,
}

impl PageLease {
    /// Lease a fresh blob id from `cache_ref`.
    pub(super) fn new(cache_ref: CacheRef) -> Self {
        let id = cache_ref.next_id();
        Self {
            cache_ref,
            id,
            bound: AtomicU64::new(0),
        }
    }

    /// The page cache this lease reads and fills.
    pub(super) const fn cache_ref(&self) -> &CacheRef {
        &self.cache_ref
    }

    /// The first page this blob may cache. A concurrent prune may raise it after this returns.
    pub(super) fn pruning_bound(&self) -> u64 {
        self.bound.load(Ordering::Relaxed)
    }

    /// The blob's page-cache id.
    #[cfg(test)]
    pub(super) const fn id(&self) -> u64 {
        self.id
    }

    /// [CacheRef::read_cached] for this blob.
    pub(super) fn read_cached(&self, buf: &mut UninitSlice, offset: u64) -> usize {
        self.cache_ref.read_cached(self.id, buf, offset)
    }

    /// [CacheRef::read_cached_many] for this blob.
    pub(super) fn read_cached_many(&self, ranges: &mut Vec<(&mut [u8], u64)>) {
        self.cache_ref.read_cached_many(self.id, ranges);
    }

    /// How many of the `len` bytes at logical `offset` lie below page `bound`.
    fn pruned_prefix(&self, bound: u64, offset: u64, len: usize) -> usize {
        let page_size: u64 = self.cache_ref.page_size.widen();
        let below = bound.saturating_mul(page_size).saturating_sub(offset);
        below.min(Widen::widen(len)) as usize
    }

    /// [CacheRef::read_after_miss] for this blob, read from `blob`. The bytes below the pruning
    /// bound, whose pages are never cached, are read with [CacheRef::read_uncached] while the rest
    /// are read through the cache.
    pub(super) async fn read_after_miss<B: Blob>(
        &self,
        blob: &Arc<B>,
        buf: &mut UninitSlice,
        offset: u64,
    ) -> Result<(), Error> {
        let len = self.pruned_prefix(self.pruning_bound(), offset, buf.len());
        let (pruned, buf) = split_uninit_at_mut(buf, len);
        if pruned.len() == 0 {
            return self
                .cache_ref
                .read_after_miss(blob, self.id, buf, offset)
                .await;
        }
        let pruned_len: u64 = Widen::widen(pruned.len());
        let uncached = self
            .cache_ref
            .read_uncached(blob.as_ref(), [(pruned, offset)]);
        if buf.len() == 0 {
            return uncached.await;
        }
        futures::try_join!(
            uncached,
            self.cache_ref
                .read_after_miss(blob, self.id, buf, offset + pruned_len),
        )?;
        Ok(())
    }

    /// [CacheRef::read_after_misses] for this blob, read from `blob`. The bytes below the pruning
    /// bound, whose pages are never cached, are read with [CacheRef::read_uncached] while the rest
    /// are read through the cache.
    pub(super) async fn read_after_misses<B: Blob>(
        &self,
        blob: &Arc<B>,
        mut ranges: Vec<(&mut [u8], u64)>,
    ) -> Result<(), Error> {
        // Split every range at the same bound, so no page is read both ways. The ranges ascend,
        // so those reaching below the bound come first.
        let bound = self.pruning_bound();
        let mut pruned = Vec::new();
        for (buf, offset) in &mut ranges {
            let len = self.pruned_prefix(bound, *offset, buf.len());
            if len == 0 {
                break;
            }
            let (head, rest) = std::mem::take(buf).split_at_mut(len);
            pruned.push((head, *offset));
            *offset += Widen::widen(len);
            *buf = rest;
        }
        if pruned.is_empty() {
            return self
                .cache_ref
                .read_after_misses(blob, self.id, ranges, false)
                .await;
        }
        ranges.retain(|(buf, _)| !buf.is_empty());
        let uncached = self.cache_ref.read_uncached(
            blob.as_ref(),
            pruned
                .into_iter()
                .map(|(buf, offset)| (UninitSlice::new(buf), offset)),
        );
        if ranges.is_empty() {
            return uncached.await;
        }
        futures::try_join!(
            uncached,
            self.cache_ref
                .read_after_misses(blob, self.id, ranges, false),
        )?;
        Ok(())
    }

    /// [CacheRef::warm] for this blob, read from `blob`.
    pub(super) async fn warm<B: Blob>(
        &self,
        blob: &Arc<B>,
        page_nums: &[u64],
        expectation: Expectation,
    ) -> Result<usize, WarmError> {
        self.cache_ref
            .warm(blob, self.id, page_nums, expectation)
            .await
    }

    /// [CacheRef::cache] for this blob.
    pub(super) fn cache(&self, buf: &[u8], offset: u64) -> usize {
        self.cache_ref.cache(self.id, buf, offset)
    }

    /// [CacheRef::cache_pages] for this blob.
    pub(super) fn cache_pages<'a>(
        &self,
        pages: impl Iterator<Item = &'a [u8]>,
        offset: u64,
    ) -> usize {
        self.cache_ref.cache_pages(self.id, pages, offset)
    }

    /// [CacheRef::evict] for this blob.
    pub(super) fn evict(&self, below: u64) {
        // Record the bound first, so a warm or a missed read that sees it during the eviction
        // already treats the pages it covers as pruned.
        let page_size: u64 = self.cache_ref.page_size.widen();
        self.bound.fetch_max(below / page_size, Ordering::Relaxed);
        self.cache_ref.evict(self.id, below);
    }
}

impl Drop for PageLease {
    fn drop(&mut self) {
        self.cache_ref.retire(self.id);
    }
}

/// Fetch one logical page for insertion into the page cache.
async fn fetch_cacheable_page(
    blob: &impl Blob,
    page_num: u64,
    page_size: NonZeroU16,
) -> Result<IoBuf, Error> {
    // Ask the OS not to keep this page in its page cache. CacheRef keeps its own copy unless the
    // page lies below the blob's pruning bound.
    let width: u64 = page_size.widen();
    let (page, _) =
        get_page_with_checksum_from_blob(blob, page_num, width, ReadOptions::DONT_CACHE).await?;
    cacheable_page(page, page_num, page_size)
}

/// Validate one physical page of a batch and return its full logical payload.
fn validated_page(buf: IoBuf, page_num: u64, page_size: NonZeroU16) -> Result<IoBuf, Error> {
    validate_physical_page(buf)
        .and_then(|(page, _)| cacheable_page(page, page_num, page_size))
        .inspect_err(|err| error!(page_num, ?err, "Page read from blob failed validation"))
}

/// Return a validated page's logical bytes, rejecting partial pages because cache entries must
/// always contain a full logical page.
fn cacheable_page(page: IoBuf, page_num: u64, page_size: NonZeroU16) -> Result<IoBuf, Error> {
    // We should never be fetching partial pages through the page cache. This can happen if a
    // non-last page is corrupted and falls back to a partial CRC.
    let len = page.len();
    let expected: usize = page_size.widen();
    if len != expected {
        error!(
            page_num,
            expected = page_size,
            actual = len,
            "attempted to fetch partial page from blob"
        );
        return Err(Error::InvalidChecksum);
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Checksum, Writer, page_size,
            view::{Tail, View},
        },
        *,
    };
    use crate::{
        Clock as _, Handle, IoBufMut, IoBufs, IoBufsMut, Runner as _, Spawner as _, Storage as _,
        Supervisor as _, WriteOptions, buffer::paged::CHECKSUM_SIZE, deterministic,
        mocks::MigratingReadBlob,
    };
    use commonware_cryptography_crc::Crc32;
    use commonware_macros::{select, test_traced};
    use commonware_utils::{
        NZU16, NZUsize, TestRng,
        channel::{
            mpsc::{UnboundedReceiver, unbounded_channel},
            oneshot,
        },
        sync::Mutex,
    };
    use futures::{future::pending, poll};
    use rand::{RngExt as _, seq::SliceRandom as _};
    use rstest::rstest;
    use std::{
        cell::{Cell, RefCell},
        future::poll_fn,
        num::NonZeroU16,
        rc::Rc,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Waker,
        time::Duration,
    };

    // Logical page size (what CacheRef uses and what gets cached).
    const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
    const PAGE_SIZE_U64: u64 = PAGE_SIZE.get() as u64;

    fn expected_cached_bytes(logical_offset: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| {
                let page = (logical_offset + i as u64) / PAGE_SIZE_U64;
                page as u8 + 1
            })
            .collect()
    }

    /// A blob that signals once a read starts and then never returns.
    struct BlockingBlob {
        started: Mutex<Option<oneshot::Sender<()>>>,
    }

    impl Blob for BlockingBlob {
        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.read_at_buf(offset, len, IoBufMut::with_capacity(len), options)
                .await
        }

        async fn read_at_buf(
            &self,
            _offset: u64,
            _len: usize,
            _bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            let sender = self
                .started
                .lock()
                .take()
                .expect("blocking blob read started more than once");
            let _ = sender.send(());
            pending::<()>().await;
            unreachable!()
        }

        async fn write_at(
            &self,
            _offset: u64,
            _bufs: impl Into<crate::IoBufs> + Send,
            _options: WriteOptions,
        ) -> Result<(), Error> {
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    enum ControlledBlobResult {
        Success(Vec<u8>),
        Error,
    }

    /// A blob that counts physical reads and can pause a read until released.
    struct ControlledBlob {
        started: Mutex<Option<oneshot::Sender<()>>>,
        release: Mutex<Option<oneshot::Receiver<()>>>,
        reads: Arc<AtomicUsize>,
        result: ControlledBlobResult,
    }

    impl Blob for ControlledBlob {
        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.read_at_buf(offset, len, IoBufMut::with_capacity(len), options)
                .await
        }

        async fn read_at_buf(
            &self,
            _offset: u64,
            _len: usize,
            _bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let release = self.release.lock().take();
            if let Some(release) = release {
                let sender = self
                    .started
                    .lock()
                    .take()
                    .expect("controlled blob start signal missing");
                let _ = sender.send(());
                release.await.expect("release signal dropped");
            }

            match &self.result {
                ControlledBlobResult::Success(page) => Ok(IoBufsMut::from(page.clone())),
                ControlledBlobResult::Error => Err(Error::ReadFailed),
            }
        }

        async fn write_at(
            &self,
            _offset: u64,
            _bufs: impl Into<crate::IoBufs> + Send,
            _options: WriteOptions,
        ) -> Result<(), Error> {
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    #[test_traced]
    fn test_cache_basic() {
        let mut cache: Cache = Cache::new(PAGE_SIZE, NZUsize!(10));

        // Cache stores logical-sized pages.
        let mut buf = vec![0; PAGE_SIZE.get() as usize];
        let bytes_read = cache.read_at(0, UninitSlice::new(&mut buf), 0);
        assert_eq!(bytes_read, 0);

        cache.cache(0, &[1; PAGE_SIZE.get() as usize], 0);
        let bytes_read = cache.read_at(0, UninitSlice::new(&mut buf), 0);
        assert_eq!(bytes_read, PAGE_SIZE.get() as usize);
        assert_eq!(buf, [1; PAGE_SIZE.get() as usize]);

        // Re-caching the same page overwrites it in place.
        cache.cache(0, &[2; PAGE_SIZE.get() as usize], 0);
        let bytes_read = cache.read_at(0, UninitSlice::new(&mut buf), 0);
        assert_eq!(bytes_read, PAGE_SIZE.get() as usize);
        assert_eq!(buf, [2; PAGE_SIZE.get() as usize]);

        // Test exceeding the cache capacity.
        for i in 0u64..11 {
            cache.cache(0, &[i as u8; PAGE_SIZE.get() as usize], i);
        }
        // Page 0 should have been evicted.
        let bytes_read = cache.read_at(0, UninitSlice::new(&mut buf), 0);
        assert_eq!(bytes_read, 0);
        // Page 1-10 should be in the cache.
        for i in 1u64..11 {
            let bytes_read = cache.read_at(0, UninitSlice::new(&mut buf), i * PAGE_SIZE_U64);
            assert_eq!(bytes_read, PAGE_SIZE.get() as usize);
            assert_eq!(buf, [i as u8; PAGE_SIZE.get() as usize]);
        }

        // Test reading from an unaligned offset by adding 2 to an aligned offset. The read
        // should be 2 bytes short of a full logical page.
        let mut buf = vec![0; PAGE_SIZE.get() as usize];
        let bytes_read = cache.read_at(0, UninitSlice::new(&mut buf), PAGE_SIZE_U64 + 2);
        assert_eq!(bytes_read, PAGE_SIZE.get() as usize - 2);
        assert_eq!(
            &buf[..PAGE_SIZE.get() as usize - 2],
            [1; PAGE_SIZE.get() as usize - 2]
        );
    }

    #[test_traced]
    fn test_clear_does_not_orphan_recached_page() {
        // Clearing the cache and reusing its slots must keep each newly cached page readable.
        let mut cache: Cache = Cache::new(PAGE_SIZE, NZUsize!(2));
        let blob_id = 0u64;
        let page_size = PAGE_SIZE.get() as usize;

        // Fill both slots, then clear the cache so both slots are available for reuse.
        cache.cache(blob_id, &vec![0xAA; page_size], 0);
        cache.cache(blob_id, &vec![0xBB; page_size], 1);
        cache.clear();

        // Re-cache page 1 into a reused slot.
        cache.cache(blob_id, &vec![0xCC; page_size], 1);
        let mut buf = vec![0u8; page_size];
        assert_eq!(
            cache.read_at(blob_id, UninitSlice::new(&mut buf), PAGE_SIZE_U64),
            page_size,
            "page 1 should be readable after re-cache"
        );
        assert_eq!(buf, vec![0xCC; page_size]);

        // Cache a new page, which reuses the other freed slot rather than evicting live page 1.
        cache.cache(blob_id, &vec![0xDD; page_size], 2);

        // Slot 0 must still be reachable via its live index entry.
        let mut buf = vec![0u8; page_size];
        assert_eq!(
            cache.read_at(blob_id, UninitSlice::new(&mut buf), PAGE_SIZE_U64),
            page_size,
            "live page 1 was orphaned by stale-slot eviction"
        );
        assert_eq!(buf, vec![0xCC; page_size]);

        // And the newly cached page 2 is also reachable.
        let mut buf = vec![0u8; page_size];
        assert_eq!(
            cache.read_at(blob_id, UninitSlice::new(&mut buf), PAGE_SIZE_U64 * 2),
            page_size
        );
        assert_eq!(buf, vec![0xDD; page_size]);
    }

    #[test_traced]
    fn test_cache_read_with_blob() {
        // Initialize the deterministic context
        let executor = deterministic::Runner::default();
        // Start the test within the executor
        executor.start(|context| async move {
            // Physical page size = logical + CRC record.
            let physical_page_size = PAGE_SIZE_U64 + CHECKSUM_SIZE;

            // Populate a blob with 11 consecutive pages of CRC-protected data.
            let (blob, size) = context
                .open("test", "blob".as_bytes())
                .await
                .expect("Failed to open blob");
            assert_eq!(size, 0);
            let blob = Arc::new(blob);
            for i in 0..11 {
                // Write logical data followed by Checksum.
                let logical_data = vec![i as u8; PAGE_SIZE.get() as usize];
                let crc = Crc32::checksum(&logical_data);
                let record = Checksum::new(PAGE_SIZE.get(), crc);
                let mut page_data = logical_data;
                page_data.extend_from_slice(&record.to_bytes());
                blob.write_at(i * physical_page_size, page_data, WriteOptions::default())
                    .await
                    .unwrap();
            }

            // Fill the page cache with the blob's data through miss completion.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
            assert_eq!(cache_ref.next_id(), 0);
            assert_eq!(cache_ref.next_id(), 1);
            for i in 0..11 {
                // Read expects logical bytes only (CRCs are stripped).
                let mut buf = vec![0; PAGE_SIZE.get() as usize];
                cache_ref
                    .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), i * PAGE_SIZE_U64)
                    .await
                    .unwrap();
                assert_eq!(buf, [i as u8; PAGE_SIZE.get() as usize]);
            }

            // Repeat the read to exercise reading from the page cache. Must start at 1 because
            // page 0 should be evicted.
            for i in 1..11 {
                let mut buf = vec![0; PAGE_SIZE.get() as usize];
                cache_ref
                    .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), i * PAGE_SIZE_U64)
                    .await
                    .unwrap();
                assert_eq!(buf, [i as u8; PAGE_SIZE.get() as usize]);
            }

            // Cleanup.
            blob.sync().await.unwrap();
        });
    }

    #[rstest]
    #[case::deterministic(deterministic::Runner::default(), false)]
    #[case::tokio(crate::tokio::Runner::default(), false)]
    #[cfg_attr(
        target_os = "linux",
        case::iouring(crate::iouring::Runner::default(), true)
    )]
    fn test_page_fetch_migrates_between_dedicated_workers<R: crate::Runner>(
        #[case] runner: R,
        #[case] require_pending: bool,
    ) where
        R::Context: crate::Clock + crate::Spawner + crate::Storage,
    {
        runner.start(|context| async move {
            // Build a valid checksummed page in the runtime's real storage backend.
            let logical_page = vec![7u8; PAGE_SIZE.get() as usize];
            let crc = Crc32::checksum(&logical_page);
            let mut physical_page = logical_page.clone();
            physical_page.extend_from_slice(&Checksum::new(PAGE_SIZE.get(), crc).to_bytes());

            let partition = "cache_page_fetch_migration";
            let (blob, size) = context.open(partition, b"blob").await.unwrap();
            assert_eq!(size, 0);
            blob.write_at(0, physical_page, WriteOptions::default())
                .await
                .unwrap();

            // Count reads beneath an empty cache so duplicate physical misses remain observable.
            let blob = Arc::new(MigratingReadBlob::new(blob, require_pending));
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
            let blob_id = cache_ref.next_id();

            // The source polls its cache read once and then stays alive without repolling it. Once
            // that poll has fully unwound, the destination joins and solely drives the shared fetch
            // to completion before the source is released.
            let concurrent_reads = async {
                let (source_polled_tx, source_polled_rx) = oneshot::channel();
                let (source_release_tx, source_release_rx) = oneshot::channel();
                let first_cache = cache_ref.clone();
                let first_blob = blob.clone();
                let first = context.child("first").dedicated().spawn(move |_| async move {
                    let mut buf = vec![0; PAGE_SIZE.get() as usize];
                    let mut read = Box::pin(first_cache.read_after_miss(
                        &first_blob,
                        blob_id,
                        UninitSlice::new(&mut buf),
                        0,
                    ));

                    // Publish the handoff only after the source's poll has returned, then park on
                    // an unrelated signal so source wakeups cannot repoll the cache read.
                    assert!(poll!(&mut read).is_pending());
                    source_polled_tx
                        .send(())
                        .expect("source poll receiver dropped");
                    source_release_rx
                        .await
                        .expect("source release signal dropped");
                    read.await.unwrap();
                    buf
                });
                source_polled_rx
                    .await
                    .expect("source cache poll never completed");

                // Join the installed PageFetch from a second worker, which becomes its only active
                // poller while the source remains parked.
                let second_cache = cache_ref.clone();
                let second_blob = blob.clone();
                let second = context
                    .child("second")
                    .dedicated()
                    .spawn(move |_| async move {
                        let mut buf = vec![0; PAGE_SIZE.get() as usize];
                        second_cache
                            .read_after_miss(&second_blob, blob_id, UninitSlice::new(&mut buf), 0)
                            .await
                            .unwrap();
                        buf
                    });

                // Release the source only after the destination completes the shared fetch.
                let second_buf = second.await.unwrap();
                source_release_tx
                    .send(())
                    .expect("source worker exited before release");
                (first.await.unwrap(), second_buf)
            };

            // Bound the coordination independently of either worker so a lost migration wakeup
            // fails instead of leaving the runtime parked indefinitely.
            let (first_buf, second_buf) = select! {
                result = concurrent_reads => result,
                _ = context.sleep(Duration::from_secs(10)) => panic!("concurrent page fetch timed out"),
            };

            // Both waiters must receive the validated logical page from one physical backend read.
            assert_eq!(first_buf, logical_page);
            assert_eq!(second_buf, logical_page);
            assert_eq!(blob.reads(), 1);
            context.remove(partition, None).await.unwrap();
        });
    }

    #[test_traced]
    fn test_cache_clear_forces_uncached_blob_read() {
        struct CountingBlob {
            reads: AtomicUsize,
            read_options: Mutex<Vec<ReadOptions>>,
            page: Vec<u8>,
        }

        impl Blob for CountingBlob {
            async fn read_at(
                &self,
                offset: u64,
                len: usize,
                options: ReadOptions,
            ) -> Result<IoBufsMut, Error> {
                self.read_at_buf(offset, len, IoBufsMut::default(), options)
                    .await
            }

            async fn read_at_buf(
                &self,
                _offset: u64,
                _len: usize,
                _bufs: impl Into<IoBufsMut> + Send,
                options: ReadOptions,
            ) -> Result<IoBufsMut, Error> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                self.read_options.lock().push(options);
                Ok(IoBufsMut::from(self.page.clone()))
            }

            async fn write_at(
                &self,
                _offset: u64,
                _bufs: impl Into<IoBufs> + Send,
                _options: WriteOptions,
            ) -> Result<(), Error> {
                Ok(())
            }

            async fn resize(&self, _len: u64) -> Result<(), Error> {
                Ok(())
            }

            async fn sync(&self) -> Result<(), Error> {
                Ok(())
            }

            async fn start_sync(&self) -> Handle<()> {
                Handle::ready(self.sync().await)
            }
        }

        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let page = vec![7u8; PAGE_SIZE.get() as usize];
            let crc = Crc32::checksum(&page);
            let record = Checksum::new(PAGE_SIZE.get(), crc);
            let mut physical_page = page.clone();
            physical_page.extend_from_slice(&record.to_bytes());
            let blob = Arc::new(CountingBlob {
                reads: AtomicUsize::new(0),
                read_options: Mutex::new(Vec::new()),
                page: physical_page,
            });
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));

            let mut buf = vec![0u8; page.len()];
            cache_ref
                .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), 0)
                .await
                .unwrap();
            assert_eq!(buf, page);
            assert_eq!(blob.reads.load(Ordering::Relaxed), 1);

            let mut buf = vec![0u8; page.len()];
            cache_ref
                .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), 0)
                .await
                .unwrap();
            assert_eq!(buf, page);
            assert_eq!(blob.reads.load(Ordering::Relaxed), 1);

            cache_ref.clear();

            let mut buf = vec![0u8; page.len()];
            cache_ref
                .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), 0)
                .await
                .unwrap();
            assert_eq!(buf, page);
            assert_eq!(blob.reads.load(Ordering::Relaxed), 2);
            assert_eq!(
                *blob.read_options.lock(),
                vec![ReadOptions::DONT_CACHE, ReadOptions::DONT_CACHE]
            );
        });
    }

    #[test_traced]
    fn test_cache_max_page() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));

            // Use the largest page-aligned offset representable for the configured PAGE_SIZE.
            let aligned_max_offset = u64::MAX - (u64::MAX % PAGE_SIZE_U64);

            // CacheRef::cache expects only logical bytes (no CRC).
            let logical_data = vec![42u8; PAGE_SIZE.get() as usize];

            // Caching exactly one page at the maximum offset should succeed.
            let remaining = cache_ref.cache(0, logical_data.as_slice(), aligned_max_offset);
            assert_eq!(remaining, 0);

            // Reading from the cache should return the logical bytes.
            let mut buf = vec![0u8; PAGE_SIZE.get() as usize];
            let page_cache = cache_ref.cache.read();
            let bytes_read = page_cache.read_at(0, UninitSlice::new(&mut buf), aligned_max_offset);
            assert_eq!(bytes_read, PAGE_SIZE.get() as usize);
            assert!(buf.iter().all(|b| *b == 42));
        });
    }

    /// Write `pages` CRC-protected physical pages (page `i` filled with byte `i`) and return the
    /// blob.
    async fn checksummed_blob<S: crate::Storage>(storage: &S, pages: u64) -> Arc<S::Blob> {
        let physical_page_size = PAGE_SIZE_U64 + CHECKSUM_SIZE;
        let (blob, size) = storage.open("fill", b"blob").await.unwrap();
        assert_eq!(size, 0);
        for i in 0..pages {
            let logical = vec![i as u8; PAGE_SIZE.get() as usize];
            let crc = Crc32::checksum(&logical);
            let mut page = logical;
            page.extend_from_slice(&Checksum::new(PAGE_SIZE.get(), crc).to_bytes());
            blob.write_at(i * physical_page_size, page, WriteOptions::default())
                .await
                .unwrap();
        }
        Arc::new(blob)
    }

    #[test_traced]
    fn test_read_after_misses_serves_ranges() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let blob = checksummed_blob(&recording, 8).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let page = PAGE_SIZE.get() as usize;

            // Page 2 is already resident, so only the other pages the ranges touch are read: a
            // range inside page 0, one straddling pages 3-4, and one ending in page 6.
            let mut buf = vec![0u8; page];
            cache_ref
                .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), 2 * PAGE_SIZE_U64)
                .await
                .unwrap();
            recordings.clear();
            let ranges = [
                (5u64, 3usize),
                (2 * PAGE_SIZE_U64 + 1, 2),
                (3 * PAGE_SIZE_U64 + page as u64 - 1, 2),
                (5 * PAGE_SIZE_U64, page + 1),
            ];
            let mut bufs: Vec<Vec<u8>> = ranges.iter().map(|&(_, len)| vec![0; len]).collect();
            let pending: Vec<(&mut [u8], u64)> = bufs
                .iter_mut()
                .zip(ranges)
                .map(|(buf, (offset, _))| (buf.as_mut_slice(), offset))
                .collect();
            cache_ref
                .read_after_misses(&blob, 0, pending, false)
                .await
                .unwrap();
            assert_eq!(recordings.snapshot().reads.len(), 5);
            for ((offset, len), buf) in ranges.into_iter().zip(&bufs) {
                let expected: Vec<u8> = (offset..offset + len as u64)
                    .map(|o| (o / PAGE_SIZE_U64) as u8)
                    .collect();
                assert_eq!(buf, &expected);
            }

            // The pages read are cached, so later reads complete without a blob read.
            recordings.clear();
            for (offset, len) in ranges {
                let mut buf = vec![0u8; len];
                cache_ref
                    .read_after_miss(&blob, 0, UninitSlice::new(&mut buf), offset)
                    .await
                    .unwrap();
            }
            assert!(recordings.snapshot().reads.is_empty());

            // Ranges on resident pages alone need no blob read at all.
            let mut inside = [0u8; 1];
            let mut straddling = [0u8; 2];
            cache_ref
                .read_after_misses(
                    &blob,
                    0,
                    vec![
                        (inside.as_mut_slice(), 7),
                        (
                            straddling.as_mut_slice(),
                            3 * PAGE_SIZE_U64 + page as u64 - 1,
                        ),
                    ],
                    false,
                )
                .await
                .unwrap();
            assert_eq!((inside, straddling), ([0], [3, 4]));
            assert!(recordings.snapshot().reads.is_empty());
        });
    }

    #[test_traced]
    fn test_read_after_misses_rejects_corruption() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let blob = checksummed_blob(&context, 3).await;
            let physical_page_size = PAGE_SIZE_U64 + CHECKSUM_SIZE;
            blob.write_at(physical_page_size + 1, vec![0xFF], WriteOptions::default())
                .await
                .unwrap();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));

            // A corrupt page fails the read and never enters the cache. Pages that passed their
            // own validation before the failure may already be resident.
            let mut bufs = [[0u8; 1]; 3];
            let pending: Vec<(&mut [u8], u64)> = bufs
                .iter_mut()
                .zip([0, PAGE_SIZE_U64, 2 * PAGE_SIZE_U64])
                .map(|(buf, offset)| (buf.as_mut_slice(), offset))
                .collect();
            assert!(matches!(
                cache_ref.read_after_misses(&blob, 0, pending, false).await,
                Err(Error::InvalidChecksum)
            ));
            let mut buf = [0u8; 1];
            assert_eq!(
                cache_ref.read_cached(0, UninitSlice::new(&mut buf), PAGE_SIZE_U64),
                0
            );

            // The intact pages are served on their own.
            let mut bufs = [[0u8; 1]; 2];
            let pending: Vec<(&mut [u8], u64)> = bufs
                .iter_mut()
                .zip([0, 2 * PAGE_SIZE_U64])
                .map(|(buf, offset)| (buf.as_mut_slice(), offset))
                .collect();
            cache_ref
                .read_after_misses(&blob, 0, pending, false)
                .await
                .unwrap();
            assert_eq!(bufs, [[0], [2]]);
        });
    }

    #[test_traced]
    fn test_read_many_into_reads_each_missing_page_once() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let blob = checksummed_blob(&recording, 40).await;

            // Fill a 20-page cache, whose probation queue holds only 2 pages, with pages 20..40.
            let lease = PageLease::new(CacheRef::new(PAGE_SIZE, NZUsize!(20)));
            for page in 20..40 {
                let mut buf = [0u8; 1];
                lease
                    .read_after_miss(&blob, UninitSlice::new(&mut buf), page * PAGE_SIZE_U64)
                    .await
                    .unwrap();
            }
            recordings.clear();

            // Caching the 10 missing pages evicts most of them before they are served, but each
            // is still read from the blob once.
            let size = 40 * PAGE_SIZE_U64;
            let view = View {
                blob: &blob,
                lease: &lease,
                size,
                tail_offset: size,
                tail: Tail::Sealed(&[]),
            };
            let offsets: Vec<u64> = (0..10).map(|page| page * PAGE_SIZE_U64).collect();
            let mut buf = vec![0u8; offsets.len()];
            let served = view
                .read_many_into(&mut buf, &offsets, NZUsize!(1))
                .await
                .unwrap();
            assert_eq!(served, 0);
            assert_eq!(buf, (0u8..10).collect::<Vec<_>>());
            assert_eq!(recordings.snapshot().reads.len(), offsets.len());
        });
    }

    #[test_traced]
    fn test_read_many_into_copies_resident_pages_first() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let blob = checksummed_blob(&recording, 6).await;

            // Page 1 is resident in a 2-page cache. Caching the five other pages one item spans
            // evicts it, yet it is never read from the blob.
            let lease = PageLease::new(CacheRef::new(PAGE_SIZE, NZUsize!(2)));
            let mut buf = [0u8; 1];
            lease
                .read_after_miss(&blob, UninitSlice::new(&mut buf), PAGE_SIZE_U64)
                .await
                .unwrap();
            recordings.clear();

            let size = 6 * PAGE_SIZE_U64;
            let view = View {
                blob: &blob,
                lease: &lease,
                size,
                tail_offset: size,
                tail: Tail::Sealed(&[]),
            };
            let mut buf = vec![0u8; size as usize];
            let served = view
                .read_many_into(&mut buf, &[0], NZUsize!(size as usize))
                .await
                .unwrap();
            assert_eq!(served, 0);
            let expected: Vec<u8> = (0..size).map(|o| (o / PAGE_SIZE_U64) as u8).collect();
            assert_eq!(buf, expected);
            assert_eq!(recordings.snapshot().reads.len(), 5);
        });
    }

    /// A physical page whose first `len` logical bytes equal `value` and are covered by its
    /// checksum. The rest of its logical bytes are zero.
    fn page_bytes(value: u8, len: u16) -> Vec<u8> {
        let mut page = vec![value; usize::from(len)];
        let crc = Crc32::checksum(&page);
        page.resize(PAGE_SIZE.get() as usize, 0);
        page.extend_from_slice(&Checksum::new(len, crc).to_bytes());
        page
    }

    /// Physical page `page` of a test blob, whose logical bytes all equal the page's index.
    fn full_page(page: usize) -> Vec<u8> {
        page_bytes(page as u8, PAGE_SIZE.get())
    }

    /// [full_page] with a corrupted first byte, which fails validation.
    fn corrupt_page(page: usize) -> Vec<u8> {
        let mut bytes = full_page(page);
        bytes[0] ^= 0xFF;
        bytes
    }

    /// Serves [full_page]s, holding each page's first read until its gate opens.
    struct GatedBlob {
        gates: Mutex<Vec<Option<oneshot::Receiver<()>>>>,
        reads: Mutex<Vec<usize>>,
        /// A page whose next read returns corrupted bytes.
        corrupt: Mutex<Option<usize>>,
        /// Polls of the streams [Blob::read_many] returns.
        polls: AtomicUsize,
    }

    impl GatedBlob {
        /// A blob of `pages` pages, with the senders that open each page's gate.
        fn new(pages: usize) -> (Arc<Self>, Vec<Option<oneshot::Sender<()>>>) {
            let (opens, gates) = (0..pages)
                .map(|_| {
                    let (open, gate) = oneshot::channel();
                    (Some(open), Some(gate))
                })
                .unzip();
            let blob = Self {
                gates: Mutex::new(gates),
                reads: Mutex::new(Vec::new()),
                corrupt: Mutex::new(None),
                polls: AtomicUsize::new(0),
            };
            (Arc::new(blob), opens)
        }

        /// How many reads of `page` have started.
        fn reads_of(&self, page: usize) -> usize {
            self.reads
                .lock()
                .iter()
                .filter(|&&read| read == page)
                .count()
        }
    }

    impl Blob for GatedBlob {
        async fn read_at(
            &self,
            offset: u64,
            len: usize,
            options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.read_at_buf(offset, len, IoBufsMut::default(), options)
                .await
        }

        async fn read_at_buf(
            &self,
            offset: u64,
            len: usize,
            _bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            let width = PAGE_SIZE_U64 + CHECKSUM_SIZE;
            let first = (offset / width) as usize;
            let count = len / width as usize;
            let mut bufs = Vec::with_capacity(count);
            for page in first..first + count {
                self.reads.lock().push(page);
                let corrupted = self.corrupt.lock().take_if(|corrupt| *corrupt == page);
                let bytes = if corrupted.is_some() {
                    corrupt_page(page)
                } else {
                    full_page(page)
                };
                let gate = self.gates.lock()[page].take();
                if let Some(gate) = gate {
                    let _ = gate.await;
                }
                bufs.push(IoBufMut::from(bytes));
            }
            Ok(bufs.into())
        }

        fn read_many(
            &self,
            ranges: &[(u64, usize)],
            options: ReadOptions,
        ) -> impl futures::Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
            let mut reads = Box::pin(crate::read_each(self, ranges, options));
            futures::stream::poll_fn(move |cx| {
                self.polls.fetch_add(1, Ordering::Relaxed);
                reads.as_mut().poll_next(cx)
            })
        }

        async fn write_at(
            &self,
            _offset: u64,
            _bufs: impl Into<IoBufs> + Send,
            _options: WriteOptions,
        ) -> Result<(), Error> {
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    /// A step of a [ScriptedBlob]'s batched read that runs with the read's context.
    type Hook = Box<dyn FnMut(&mut Context<'_>) -> Poll<()> + Send>;

    /// One step of a [ScriptedBlob]'s batched read.
    enum Step {
        /// Yield these physical bytes as the read of the range at this index.
        Yield(usize, Vec<u8>),
        /// Fail the read.
        Fail(Error),
        /// Wait for the gate to open before taking the next step.
        Wait(oneshot::Receiver<()>),
        /// Poll this, with the context the read is polled with, until it is ready.
        Call(Hook),
    }

    impl Step {
        /// Yield [full_page] `index` as the read of the range at `index`.
        fn page(index: usize) -> Self {
            Self::Yield(index, full_page(index))
        }
    }

    /// A blob whose first batched read yields its script, whatever ranges it is asked for. It
    /// serves no other read.
    struct ScriptedBlob(Mutex<Vec<Step>>);

    impl ScriptedBlob {
        fn new(script: Vec<Step>) -> Arc<Self> {
            Arc::new(Self(Mutex::new(script)))
        }
    }

    impl Blob for ScriptedBlob {
        async fn read_at(
            &self,
            _offset: u64,
            _len: usize,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            unreachable!("only batched reads are scripted")
        }

        async fn read_at_buf(
            &self,
            _offset: u64,
            _len: usize,
            _bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            unreachable!("only batched reads are scripted")
        }

        fn read_many(
            &self,
            _ranges: &[(u64, usize)],
            _options: ReadOptions,
        ) -> impl futures::Stream<Item = Result<(usize, IoBufsMut), Error>> + Send {
            let steps = std::mem::take(&mut *self.0.lock());
            futures::stream::unfold(steps.into_iter(), |mut steps| async move {
                loop {
                    match steps.next()? {
                        Step::Yield(index, bytes) => {
                            return Some((Ok((index, IoBufsMut::from(bytes))), steps));
                        }
                        Step::Fail(err) => return Some((Err(err), steps)),
                        Step::Wait(gate) => {
                            let _ = gate.await;
                        }
                        Step::Call(mut call) => poll_fn(|cx| call(cx)).await,
                    }
                }
            })
        }

        async fn write_at(
            &self,
            _offset: u64,
            _bufs: impl Into<IoBufs> + Send,
            _options: WriteOptions,
        ) -> Result<(), Error> {
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    /// Open every gate in `opens` not yet opened.
    fn open(opens: &mut [Option<oneshot::Sender<()>>]) {
        for open in opens.iter_mut().filter_map(Option::take) {
            let _ = open.send(());
        }
    }

    /// A view of the first `pages` pages of `blob`, cached under `lease`, with nothing in memory.
    fn full_view<'a, B: Blob>(blob: &'a Arc<B>, lease: &'a PageLease, pages: u64) -> View<'a, B> {
        let size = pages * PAGE_SIZE_U64;
        View {
            blob,
            lease,
            size,
            tail_offset: size,
            tail: Tail::Sealed(&[]),
        }
    }

    /// Read the first byte of each of `pages` (ascending) of `blob` (cache id 0) with one batched
    /// read, as a view reads the misses its cache probe leaves.
    async fn read_first_bytes<B: Blob>(
        blob: &Arc<B>,
        cache_ref: &CacheRef,
        pages: &[u64],
    ) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; pages.len()];
        let mut ranges: Vec<_> = buf
            .chunks_mut(1)
            .zip(pages)
            .map(|(byte, page)| (byte, page * PAGE_SIZE_U64))
            .collect();
        cache_ref.read_cached_many(0, &mut ranges);
        if !ranges.is_empty() {
            cache_ref.read_after_misses(blob, 0, ranges, false).await?;
        }
        Ok(buf)
    }

    /// Whether page `page` of the blob cached under `id` is resident, holding that page's bytes.
    fn is_cached(cache_ref: &CacheRef, id: u64, page: u64) -> bool {
        let mut byte = [0u8];
        cache_ref.read_cached(id, UninitSlice::new(&mut byte), page * PAGE_SIZE_U64) == 1
            && byte[0] == page as u8
    }

    /// Fill a 20-page cache with pages of blob 1, after which it admits demand misses through a
    /// 2-page probation queue.
    fn fill_cache(cache_ref: &CacheRef) {
        let bytes = vec![0u8; 20 * PAGE_SIZE.get() as usize];
        assert_eq!(cache_ref.cache(1, &bytes, 0), 0);
    }

    /// Read the first byte of page `page` of `blob` (cache id 0), starting at a cache miss.
    async fn read_first_byte<B: Blob>(
        blob: &Arc<B>,
        cache_ref: &CacheRef,
        page: u64,
    ) -> Result<u8, Error> {
        let mut buf = [0u8; 1];
        cache_ref
            .read_after_miss(blob, 0, UninitSlice::new(&mut buf), page * PAGE_SIZE_U64)
            .await?;
        Ok(buf[0])
    }

    /// Assert that the cache holds no standalone fetch and no live batch.
    fn assert_idle(cache_ref: &CacheRef) {
        let cache = cache_ref.cache.read();
        assert!(cache.page_fetches.is_empty());
        let mut batches = cache.batches.by_blob.values().flatten();
        assert!(batches.all(|(batch, _)| batch.strong_count() == 0));
    }

    /// For each page of each live batch, how many joiners wait on it and how many of those are
    /// still subscribed, or `None` once the page is published.
    fn joiners(cache_ref: &CacheRef) -> Vec<Option<(usize, usize)>> {
        let cache = cache_ref.cache.read();
        let batches = cache.batches.by_blob.values().flatten();
        let batches = batches.filter_map(|(batch, _)| batch.upgrade());
        batches
            .flat_map(|batch| {
                let state = batch.state.lock();
                let pages = state.joiners.iter().map(|joiners| {
                    joiners.as_ref().map(|joiners| {
                        let live = joiners
                            .iter()
                            .filter(|&&(_, reader)| state.inboxes[reader].is_some());
                        (joiners.len(), live.count())
                    })
                });
                pages.collect::<Vec<_>>()
            })
            .collect()
    }

    /// The pages that subscribed joiners selected and have yet to receive.
    fn selected(cache_ref: &CacheRef) -> usize {
        let pages = joiners(cache_ref);
        pages.iter().flatten().map(|(_, live)| live).sum()
    }

    /// Counts the wakes of a task polled by hand.
    #[derive(Default)]
    struct Wakes(AtomicUsize);

    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test_traced]
    fn test_read_many_into_joins_fetch_in_flight() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: u64 = 10;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));

            // Another reader starts fetching page 0.
            let mut first = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(first.as_mut()).is_pending());

            // A batch over every page joins that fetch rather than reading page 0 again, although
            // its own insertions evict page 0 once that fetch completes.
            let pages: Vec<u64> = (0..PAGES).collect();
            let mut second = pin!(read_first_bytes(&blob, &cache_ref, &pages));
            assert!(poll!(second.as_mut()).is_pending());
            opens[0].take().unwrap().send(()).unwrap();
            assert_eq!(first.await.unwrap(), 0);
            open(&mut opens);
            assert_eq!(second.await.unwrap(), (0..PAGES as u8).collect::<Vec<_>>());
            assert_eq!(blob.reads_of(0), 1);
        });
    }

    #[test_traced]
    fn test_overlapping_reads_read_each_page_once() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: u64 = 7;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of pages 0-3 starts reading. An overlapping batch of pages 2-5 joins it for
            // pages 2 and 3 and reads only pages 4 and 5.
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2, 3]));
            assert!(poll!(first.as_mut()).is_pending());
            let mut second = pin!(read_first_bytes(&blob, &cache_ref, &[2, 3, 4, 5]));
            assert!(poll!(second.as_mut()).is_pending());

            // A batch of pages 1, 5, and 6 joins both batches and reads only page 6, and a single
            // read of page 3 joins the first batch.
            let mut third = pin!(read_first_bytes(&blob, &cache_ref, &[1, 5, 6]));
            assert!(poll!(third.as_mut()).is_pending());
            let mut single = pin!(read_first_byte(&blob, &cache_ref, 3));
            assert!(poll!(single.as_mut()).is_pending());
            assert_eq!(selected(&cache_ref), 2 + (1 + 1) + 1);

            open(&mut opens);
            assert_eq!(first.await.unwrap(), [0, 1, 2, 3]);
            assert_eq!(second.await.unwrap(), [2, 3, 4, 5]);
            assert_eq!(third.await.unwrap(), [1, 5, 6]);
            assert_eq!(single.await.unwrap(), 3);
            for page in 0..PAGES as usize {
                assert_eq!(blob.reads_of(page), 1);
            }
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_joining_many_pages_selects_all_before_driving() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: u64 = 3 * MISSES_PER_LOCK as u64;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2 * PAGES as usize));
            let pages: Vec<u64> = (0..PAGES).collect();
            let expected: Vec<u8> = pages.iter().map(|&page| page as u8).collect();

            // A batch of every page starts reading and is left unpolled.
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &pages));
            assert!(poll!(first.as_mut()).is_pending());

            // A read of the same pages, examined over several holds of the lock, selects every
            // page in its first poll.
            let mut second = pin!(read_first_bytes(&blob, &cache_ref, &pages));
            assert!(poll!(second.as_mut()).is_pending());
            assert_eq!(selected(&cache_ref), PAGES as usize);

            open(&mut opens);
            assert_eq!(second.await.unwrap(), expected);
            assert_eq!(first.await.unwrap(), expected);
            assert_eq!(blob.reads.lock().len(), PAGES as usize);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_read_joins_unpolled_batch_under_eviction() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            // Fill a 20-page cache, whose probation queue holds only 2 pages, with pages 20..40.
            let (blob, mut opens) = GatedBlob::new(40);
            open(&mut opens[20..]);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(20));
            for page in 20..40 {
                read_first_byte(&blob, &cache_ref, page).await.unwrap();
            }
            blob.reads.lock().clear();

            // A batch of pages 0..10 starts reading and is left unpolled while its reads finish.
            let pages: Vec<u64> = (0..10).collect();
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &pages));
            assert!(poll!(first.as_mut()).is_pending());
            open(&mut opens);

            // A read of the same pages joins every page and drives the batch. Caching the pages
            // evicts most of them before either read copies them, yet each is read only once.
            let expected: Vec<u8> = (0..10).collect();
            assert_eq!(
                read_first_bytes(&blob, &cache_ref, &pages).await.unwrap(),
                expected
            );
            assert_eq!(first.await.unwrap(), expected);
            assert_eq!(blob.reads.lock().len(), pages.len());
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_read_joining_batch_outlives_its_starter() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(2);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of both pages starts reading, and a read of page 1 joins it.
            let mut first = Box::pin(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(first.as_mut()).is_pending());
            let mut second = pin!(read_first_byte(&blob, &cache_ref, 1));
            assert!(poll!(second.as_mut()).is_pending());

            // The read that started the batch is cancelled, and the joined read completes the
            // batch without reading page 1 again.
            drop(first);
            open(&mut opens);
            assert_eq!(second.await.unwrap(), 1);
            assert_eq!(blob.reads.lock().len(), 2);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_joined_read_finishes_before_its_batch() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(3);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2]));
            assert!(poll!(first.as_mut()).is_pending());

            // A read of page 1 completes once that page arrives, while the batch waits for the
            // others.
            let mut second = pin!(read_first_byte(&blob, &cache_ref, 1));
            assert!(poll!(second.as_mut()).is_pending());
            opens[1].take().unwrap().send(()).unwrap();
            assert_eq!(second.await.unwrap(), 1);
            assert_eq!(joiners(&cache_ref), [Some((0, 0)), None, Some((0, 0))]);

            open(&mut opens);
            assert_eq!(first.await.unwrap(), [0, 1, 2]);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_batch_read_polled_once_per_completion() {
        const PAGES: usize = 32;
        const JOINERS: usize = 4;

        // Stream polls while each page of one batch arrives on its own, with `joiners` other
        // reads of the same pages waiting on the batch.
        let polls = |joiners: usize| {
            deterministic::Runner::default().start(|context| async move {
                let (blob, mut opens) = GatedBlob::new(PAGES);
                let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2 * PAGES));
                let pages: Vec<u64> = (0..PAGES as u64).collect();
                let reads: Vec<_> = (0..=joiners)
                    .map(|_| {
                        let (blob, cache_ref, pages) =
                            (blob.clone(), cache_ref.clone(), pages.clone());
                        context.child("reader").spawn(move |_| async move {
                            read_first_bytes(&blob, &cache_ref, &pages).await.unwrap()
                        })
                    })
                    .collect();
                context.sleep(Duration::from_millis(10)).await;
                let before = blob.polls.load(Ordering::Relaxed);
                for open in &mut opens {
                    let _ = open.take().unwrap().send(());
                    context.sleep(Duration::from_millis(1)).await;
                }
                let expected: Vec<u8> = (0..PAGES as u8).collect();
                for read in futures::future::join_all(reads).await {
                    assert_eq!(read.unwrap(), expected);
                }
                for page in 0..PAGES {
                    assert_eq!(blob.reads_of(page), 1);
                }
                blob.polls.load(Ordering::Relaxed) - before
            })
        };

        // Every completion wakes every reader, but only the first to run polls the read. The
        // others find it not woken since and only wait.
        let alone = polls(0);
        let joined = polls(JOINERS);
        assert!(
            joined <= alone + PAGES,
            "{joined} stream polls with {JOINERS} joiners, {alone} alone"
        );
    }

    #[test]
    fn test_reader_that_stops_driving_rewakes_waiting_reader() {
        type Read = Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + Send>>;
        let starter: Arc<Mutex<Option<Read>>> = Arc::default();
        let starter_wakes = Arc::new(Wakes::default());
        let starter_waker = Waker::from(starter_wakes.clone());
        let woken_before = Arc::new(AtomicUsize::new(0));
        let stalled: Arc<Mutex<Option<Waker>>> = Arc::default();

        // The batch's read stalls, keeping the waker it is polled with, then yields page 0. Next,
        // its read is woken while it is still being polled, and in that window the starter, as if
        // on another thread, takes page 0 and polls the driver. Last, it yields page 1.
        let mut first_call = true;
        let stall = {
            let stalled = stalled.clone();
            move |cx: &mut Context<'_>| {
                if !std::mem::take(&mut first_call) {
                    return Poll::Ready(());
                }
                *stalled.lock() = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        let mut first_call = true;
        let race = {
            let (starter, waker) = (starter.clone(), starter_waker.clone());
            let (wakes, woken_before) = (starter_wakes.clone(), woken_before.clone());
            move |cx: &mut Context<'_>| {
                if !std::mem::take(&mut first_call) {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                let mut starter = starter.lock();
                let read = starter.as_mut().unwrap().as_mut();
                assert!(read.poll(&mut Context::from_waker(&waker)).is_pending());
                woken_before.store(wakes.0.load(Ordering::SeqCst), Ordering::SeqCst);
                Poll::Pending
            }
        };
        let blob = ScriptedBlob::new(vec![
            Step::Call(Box::new(stall)),
            Step::page(0),
            Step::Call(Box::new(race)),
            Step::page(1),
        ]);
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

        // The starter reads both pages with one batch, which stalls.
        *starter.lock() = Some(Box::pin({
            let (blob, cache_ref) = (blob.clone(), cache_ref.clone());
            async move { read_first_bytes(&blob, &cache_ref, &[0, 1]).await }
        }));
        let poll_starter = || {
            let mut starter = starter.lock();
            let read = starter.as_mut().unwrap().as_mut();
            read.poll(&mut Context::from_waker(&starter_waker))
        };
        assert!(poll_starter().is_pending());

        // The stalled read makes progress, which wakes the starter. Before the starter runs, a
        // read of page 0 joins the batch and drives it, gets its page, and stops driving.
        stalled.lock().take().unwrap().wake();
        let mut joiner = pin!(read_first_byte(&blob, &cache_ref, 0));
        let joined = joiner
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(joined, Poll::Ready(Ok(0))));

        // The joiner's poll ended after the read was woken, so it re-woke the starter, which runs
        // again and finishes.
        assert!(starter_wakes.0.load(Ordering::SeqCst) > woken_before.load(Ordering::SeqCst));
        assert!(matches!(poll_starter(), Poll::Ready(Ok(ref bytes)) if bytes == &[0, 1]));
    }

    /// Bounds each wait of [test_reader_that_stops_driving_rewakes_waiting_reader_on_tokio]'s
    /// schedule. Every step normally completes at once, so the bound only turns a stall into a
    /// failure.
    const SCHEDULE_DEADLINE: Duration = Duration::from_secs(30);

    /// A page a batched blob read yields (see [Blob::read_many]).
    type Completion = Result<(usize, IoBufsMut), Error>;

    /// A blob whose batched read of two pages yields the completions another thread sends it, and
    /// pauses its first poll that finds none after the first, keeping the waker it registered.
    struct CompletionBlob {
        completions: Mutex<Option<UnboundedReceiver<Completion>>>,
        /// Signals that the stream paused.
        paused: std::sync::mpsc::Sender<()>,
        /// Resumes the paused stream.
        resume: Mutex<std::sync::mpsc::Receiver<()>>,
        /// Completions the stream yielded.
        yielded: AtomicUsize,
    }

    impl Blob for CompletionBlob {
        async fn read_at(
            &self,
            _offset: u64,
            _len: usize,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            unreachable!("pages are read in batches")
        }

        async fn read_at_buf(
            &self,
            _offset: u64,
            _len: usize,
            _bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            unreachable!("pages are read in batches")
        }

        fn read_many(
            &self,
            ranges: &[(u64, usize)],
            _options: ReadOptions,
        ) -> impl futures::Stream<Item = Completion> + Send {
            assert_eq!(ranges.len(), 2);
            let mut completions = self.completions.lock().take().unwrap();
            let mut paused = false;
            futures::stream::poll_fn(move |cx| {
                if self.yielded.load(Ordering::SeqCst) == 2 {
                    return Poll::Ready(None);
                }
                let result = completions.poll_recv(cx);
                if result.is_ready() {
                    self.yielded.fetch_add(1, Ordering::SeqCst);
                }

                // Hold the first poll that finds no completion after the first was yielded, as
                // when its thread is preempted, so the last completion arrives before it returns.
                if result.is_pending() && self.yielded.load(Ordering::SeqCst) == 1 && !paused {
                    paused = true;
                    self.paused.send(()).unwrap();
                    self.resume.lock().recv_timeout(SCHEDULE_DEADLINE).unwrap();
                }
                result
            })
        }

        async fn write_at(
            &self,
            _offset: u64,
            _bufs: impl Into<IoBufs> + Send,
            _options: WriteOptions,
        ) -> Result<(), Error> {
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            Handle::ready(self.sync().await)
        }
    }

    /// The schedule of [test_reader_that_stops_driving_rewakes_waiting_reader], on worker threads
    /// of the multi-threaded tokio runtime. A two-page batch's last completion arrives while a
    /// read of page 0 that joined the batch drives it, and the batch's starter, woken by the first
    /// completion, is polled meanwhile and finds the batch busy. The joiner gets its page and
    /// stops driving. The starter must still finish, with nothing outside the batch to wake it.
    #[test]
    fn test_reader_that_stops_driving_rewakes_waiting_reader_on_tokio() {
        let runner =
            crate::tokio::Runner::new(crate::tokio::Config::new().with_worker_threads(NZUsize!(4)));
        runner.start(|context| async move {
            for _ in 0..20 {
                let (completions, receiver) = unbounded_channel();
                let (paused_tx, paused_rx) = std::sync::mpsc::channel();
                let (resume_stream_tx, resume_stream_rx) = std::sync::mpsc::channel();
                let blob = Arc::new(CompletionBlob {
                    completions: Mutex::new(Some(receiver)),
                    paused: paused_tx,
                    resume: Mutex::new(resume_stream_rx),
                    yielded: AtomicUsize::new(0),
                });
                let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));

                // The starter reads pages 0 and 1 with one batch, and its first poll finds no
                // completion. Its second poll, after the first completion woke it, holds its
                // thread until the last completion has arrived, then finds the joiner driving.
                let (first_polled_tx, first_polled_rx) = std::sync::mpsc::channel();
                let (second_poll_tx, second_poll_rx) = std::sync::mpsc::channel();
                let (resume_starter_tx, resume_starter_rx) = std::sync::mpsc::channel();
                let (second_polled_tx, second_polled_rx) = std::sync::mpsc::channel();
                let starter = context.child("starter").spawn({
                    let (blob, cache_ref) = (blob.clone(), cache_ref.clone());
                    move |_| async move {
                        let mut read = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
                        let mut polls = 0;
                        poll_fn(move |cx| {
                            polls += 1;
                            if polls == 2 {
                                second_poll_tx.send(()).unwrap();
                                resume_starter_rx.recv_timeout(SCHEDULE_DEADLINE).unwrap();
                            }
                            let result = read.as_mut().poll(cx);
                            if polls <= 2 {
                                assert!(result.is_pending());
                                let polled = if polls == 1 {
                                    &first_polled_tx
                                } else {
                                    &second_polled_tx
                                };
                                polled.send(()).unwrap();
                            }
                            result
                        })
                        .await
                    }
                });

                // Deliver each completion at its point in the schedule, start the joiner once
                // the starter's second poll holds its thread, and resume the paused stream only
                // after the starter found the batch busy.
                let (start_joiner_tx, start_joiner_rx) = oneshot::channel();
                let schedule = std::thread::spawn(move || {
                    first_polled_rx.recv_timeout(SCHEDULE_DEADLINE).unwrap();
                    completions
                        .send(Ok((0, IoBufsMut::from(full_page(0)))))
                        .unwrap();
                    second_poll_rx.recv_timeout(SCHEDULE_DEADLINE).unwrap();
                    start_joiner_tx.send(()).unwrap();
                    paused_rx.recv_timeout(SCHEDULE_DEADLINE).unwrap();
                    completions
                        .send(Ok((1, IoBufsMut::from(full_page(1)))))
                        .unwrap();
                    resume_starter_tx.send(()).unwrap();
                    second_polled_rx.recv_timeout(SCHEDULE_DEADLINE).unwrap();
                    resume_stream_tx.send(()).unwrap();
                });
                select! {
                    result = start_joiner_rx => result.unwrap(),
                    _ = context.sleep(SCHEDULE_DEADLINE) => panic!("starter was not polled again"),
                }

                // The joiner reads page 0, joining the batch and driving it until it pauses.
                let joiner = context.child("joiner").spawn({
                    let (blob, cache_ref) = (blob.clone(), cache_ref.clone());
                    move |_| async move { read_first_byte(&blob, &cache_ref, 0).await }
                });
                let joined = select! {
                    result = joiner => result.unwrap(),
                    _ = context.sleep(SCHEDULE_DEADLINE) => panic!("joiner stalled"),
                };
                assert_eq!(joined.unwrap(), 0);
                schedule.join().unwrap();

                // Nothing outside the batch wakes the starter again.
                let started = select! {
                    result = starter => result.unwrap(),
                    _ = context.sleep(SCHEDULE_DEADLINE) => {
                        panic!("starter stalled after the joiner left")
                    },
                };
                assert_eq!(started.unwrap(), [0, 1]);
                assert_eq!(blob.yielded.load(Ordering::SeqCst), 2);
                assert_idle(&cache_ref);
            }
        });
    }

    #[rstest]
    #[case::ends(false)]
    #[case::fails(true)]
    fn test_starting_read_waits_for_its_batch_to_end(#[case] fail: bool) {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (start, started) = oneshot::channel();
            let (end, ended) = oneshot::channel();
            let mut script = vec![
                Step::Wait(started),
                Step::page(0),
                Step::page(1),
                Step::Wait(ended),
            ];
            if fail {
                script.push(Step::Fail(Error::ReadFailed));
            }
            let blob = ScriptedBlob::new(script);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A read of both pages starts a batch, and a read of page 0 joins it.
            let mut read = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(read.as_mut()).is_pending());
            let mut joiner = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(joiner.as_mut()).is_pending());

            // The joiner finishes with its page. The starting read has both its pages, but waits
            // for its batched read to end, which may still fail it.
            start.send(()).unwrap();
            assert_eq!(joiner.await.unwrap(), 0);
            assert!(poll!(read.as_mut()).is_pending());
            end.send(()).unwrap();
            let result = read.await;
            if fail {
                assert!(matches!(result, Err(Error::ReadFailed)));
            } else {
                assert_eq!(result.unwrap(), [0, 1]);
            }
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_failed_page_fails_its_readers() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(2);
            *blob.corrupt.lock() = Some(1);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of both pages starts reading, and a read of each page joins it.
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(first.as_mut()).is_pending());
            let mut zero = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(zero.as_mut()).is_pending());
            let mut one = pin!(read_first_byte(&blob, &cache_ref, 1));
            assert!(poll!(one.as_mut()).is_pending());

            // Page 1 fails validation, which fails every read waiting on it.
            open(&mut opens[1..]);
            assert!(matches!(first.await, Err(Error::InvalidChecksum)));
            assert!(matches!(one.await, Err(Error::InvalidChecksum)));

            // A later read of page 1 reads it again rather than join the batch, which still reads
            // page 0 for its other read.
            assert_eq!(read_first_byte(&blob, &cache_ref, 1).await.unwrap(), 1);
            open(&mut opens);
            assert_eq!(zero.await.unwrap(), 0);
            assert_eq!(blob.reads_of(1), 2);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_failed_read_fails_readers_still_waiting() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (start, started) = oneshot::channel();
            let (fail, failed) = oneshot::channel();
            let blob = ScriptedBlob::new(vec![
                Step::Wait(started),
                Step::page(0),
                Step::Wait(failed),
                Step::Fail(Error::ReadFailed),
            ]);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of pages 0-2 starts reading. A read of page 0, a read of page 2, and a read
            // of pages 0 and 2 join it.
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2]));
            assert!(poll!(first.as_mut()).is_pending());
            let mut zero = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(zero.as_mut()).is_pending());
            let mut two = pin!(read_first_byte(&blob, &cache_ref, 2));
            assert!(poll!(two.as_mut()).is_pending());
            let mut second = pin!(read_first_bytes(&blob, &cache_ref, &[0, 2]));
            assert!(poll!(second.as_mut()).is_pending());

            // The batch publishes page 0, which completes the read of page 0 alone. Then the
            // batch's read fails, which fails every read still waiting on it, and no later read
            // joins the failed batch.
            start.send(()).unwrap();
            assert_eq!(zero.await.unwrap(), 0);
            fail.send(()).unwrap();
            assert!(matches!(first.await, Err(Error::ReadFailed)));
            assert!(
                cache_ref
                    .cache
                    .read()
                    .batches
                    .find_unpublished(0, 2)
                    .is_none()
            );
            assert!(matches!(two.await, Err(Error::ReadFailed)));
            assert!(matches!(second.await, Err(Error::ReadFailed)));
            assert_idle(&cache_ref);
        });
    }

    #[rstest]
    #[case::out_of_order(vec![Step::page(2), Step::page(0), Step::page(1)], None)]
    #[case::out_of_range(vec![Step::page(0), Step::page(3)], Some(Error::ReadFailed))]
    #[case::duplicate(
        vec![Step::page(0), Step::page(0), Step::page(1), Step::page(2)],
        Some(Error::ReadFailed)
    )]
    #[case::missing(vec![Step::page(0), Step::page(1)], Some(Error::ReadFailed))]
    #[case::corrupt(
        vec![Step::page(0), Step::Yield(1, corrupt_page(1)), Step::page(2)],
        Some(Error::InvalidChecksum)
    )]
    #[case::partial(
        vec![Step::page(0), Step::Yield(1, page_bytes(1, 100)), Step::page(2)],
        Some(Error::InvalidChecksum)
    )]
    #[case::error(
        vec![Step::page(0), Step::Fail(Error::BlobInsufficientLength)],
        Some(Error::BlobInsufficientLength)
    )]
    fn test_batch_checks_read_many_output(
        #[case] script: Vec<Step>,
        #[case] expected: Option<Error>,
        #[values(false, true)] pruned: bool,
    ) {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (start, started) = oneshot::channel();
            let blob =
                ScriptedBlob::new(std::iter::once(Step::Wait(started)).chain(script).collect());
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            let results = if pruned {
                // Below the pruning bound, a read checks the output of its own batched read,
                // which no other read can join, and caches none of its pages.
                let lease = PageLease::new(cache_ref.clone());
                lease.evict(3 * PAGE_SIZE_U64);
                let view = full_view(&blob, &lease, 3);
                let mut read = pin!(async {
                    let mut buf = vec![0u8; 3];
                    let ranges = [(0, 1), (PAGE_SIZE_U64, 1), (2 * PAGE_SIZE_U64, 1)];
                    view.read_ranges_into(&mut buf, &ranges).await.map(|_| buf)
                });
                assert!(poll!(read.as_mut()).is_pending());
                assert_idle(&cache_ref);
                start.send(()).unwrap();
                let result = read.await;
                assert!((0..3).all(|page| !is_cached(&cache_ref, lease.id(), page)));
                vec![result]
            } else {
                // A batch of pages 0-2 starts reading, and a read of the same pages joins it.
                let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2]));
                assert!(poll!(first.as_mut()).is_pending());
                let mut second = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2]));
                assert!(poll!(second.as_mut()).is_pending());

                // Both reads see the batch's result.
                start.send(()).unwrap();
                let (first, second) = futures::join!(first, second);
                vec![first, second]
            };
            for result in results {
                match &expected {
                    None => assert_eq!(result.unwrap(), [0, 1, 2]),
                    Some(expected) => assert_eq!(
                        std::mem::discriminant(&result.unwrap_err()),
                        std::mem::discriminant(expected)
                    ),
                }
            }
            assert_idle(&cache_ref);
        });
    }

    // The cache joins its sources unordered, so every case must fail while the first page is
    // blocked. The 30 and 31 cases straddle the cutoff above which futures-util's `try_join_all`
    // would hold the error behind that page.
    #[rstest]
    #[case::thirty_fetches(30, false)]
    #[case::thirty_one_fetches(31, false)]
    #[case::thirty_batches(30, true)]
    #[case::thirty_one_batches(31, true)]
    fn test_read_fails_as_soon_as_any_source_fails(#[case] count: usize, #[case] batched: bool) {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(count);
            *blob.corrupt.lock() = Some(count - 1);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));

            // Other reads start reading each page, alone or in a batch of one.
            let (blob, cache_ref) = (&blob, &cache_ref);
            let mut sources: Vec<_> = (0..count as u64)
                .map(|page| {
                    Box::pin(async move {
                        if batched {
                            read_first_bytes(blob, cache_ref, &[page]).await.map(|_| ())
                        } else {
                            read_first_byte(blob, cache_ref, page).await.map(|_| ())
                        }
                    })
                })
                .collect();
            for source in &mut sources {
                assert!(poll!(source.as_mut()).is_pending());
            }

            // A read of every page joins them all. The last page fails validation while the
            // first is still blocked, which fails the read at once.
            let pages: Vec<u64> = (0..count as u64).collect();
            let mut read = pin!(read_first_bytes(blob, cache_ref, &pages));
            assert!(poll!(read.as_mut()).is_pending());
            opens[count - 1].take().unwrap().send(()).unwrap();
            assert!(matches!(
                poll!(read.as_mut()),
                Poll::Ready(Err(Error::InvalidChecksum))
            ));
        });
    }

    #[test_traced]
    fn test_each_page_routes_to_its_joiners_only() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: u64 = 4;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let pages: Vec<u64> = (0..PAGES).collect();
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &pages));
            assert!(poll!(first.as_mut()).is_pending());

            // A read of each page joins the batch, so each page waits on that read only.
            let mut singles: Vec<_> = pages
                .iter()
                .map(|&page| Box::pin(read_first_byte(&blob, &cache_ref, page)))
                .collect();
            for single in &mut singles {
                assert!(poll!(single.as_mut()).is_pending());
            }
            assert_eq!(joiners(&cache_ref), [Some((1, 1)); PAGES as usize]);

            open(&mut opens);
            for (page, single) in singles.into_iter().enumerate() {
                assert_eq!(single.await.unwrap(), page as u8);
            }
            assert_eq!(first.await.unwrap(), [0, 1, 2, 3]);
            assert_eq!(blob.reads.lock().len(), PAGES as usize);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_many_reads_join_one_page() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const READS: usize = 128;
            let (blob, mut opens) = GatedBlob::new(1);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0]));
            assert!(poll!(first.as_mut()).is_pending());

            // Many reads of the page join the batch, and every one stays selected.
            let mut reads: Vec<_> = (0..READS)
                .map(|_| Box::pin(read_first_byte(&blob, &cache_ref, 0)))
                .collect();
            for read in &mut reads {
                assert!(poll!(read.as_mut()).is_pending());
            }
            assert_eq!(joiners(&cache_ref), [Some((READS, READS))]);

            open(&mut opens);
            for read in reads {
                assert_eq!(read.await.unwrap(), 0);
            }
            assert_eq!(first.await.unwrap(), [0]);
            assert_eq!(blob.reads.lock().len(), 1);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_subscription_dropped_unpolled_gets_no_pages() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(2);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of pages 0 and 1 starts reading. A subscription selects page 0 and is
            // dropped before it is ever polled.
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(first.as_mut()).is_pending());
            let batch = {
                let cache = cache_ref.cache.write();
                let (batch, index, driver) = cache.batches.find_unpublished(0, 0).unwrap();
                let mut subscription = Subscription::joining(batch.clone(), driver);
                subscription.select(index, 0);
                let reader = subscription.reader;
                drop(subscription);
                assert!(batch.state.lock().inboxes[reader].is_none());
                batch
            };

            // Publishing page 0 skips the dropped subscription, and the batch still serves its
            // starting read.
            open(&mut opens);
            assert_eq!(first.await.unwrap(), [0, 1]);
            let state = batch.state.lock();
            assert!(state.inboxes[1..].iter().all(Option::is_none));
            drop(state);
            drop(batch);
            assert_eq!(blob.reads_of(0), 1);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_page_delivered_before_batch_fails_still_serves_its_reader() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (start, started) = oneshot::channel();
            let blob = ScriptedBlob::new(vec![
                Step::Wait(started),
                Step::page(0),
                Step::Fail(Error::ReadFailed),
            ]);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of pages 0 and 1 starts reading. A read of page 0 and a read of pages 0
            // and 1 join it.
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(first.as_mut()).is_pending());
            let mut zero = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(zero.as_mut()).is_pending());
            let mut both = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(both.as_mut()).is_pending());

            // Only the starting read drives the batch. It publishes page 0 to both joiners, which
            // are not polled meanwhile, and then fails.
            start.send(()).unwrap();
            assert!(matches!(first.await, Err(Error::ReadFailed)));

            // The joiner that already has its page finishes with it. The one still missing page 1
            // fails with the batch.
            assert_eq!(zero.await.unwrap(), 0);
            assert!(matches!(both.await, Err(Error::ReadFailed)));
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_cancelled_joins_do_not_disturb_other_reads() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(3);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let mut first = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2]));
            assert!(poll!(first.as_mut()).is_pending());

            // A read of pages 1 and 2 joins the stalled batch.
            let mut kept = pin!(read_first_bytes(&blob, &cache_ref, &[1, 2]));
            assert!(poll!(kept.as_mut()).is_pending());
            assert_eq!(selected(&cache_ref), 2);

            // Reads that join it and are cancelled stop counting as selections.
            {
                let mut joined = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1, 2]));
                assert!(poll!(joined.as_mut()).is_pending());
                let mut single = pin!(read_first_byte(&blob, &cache_ref, 1));
                assert!(poll!(single.as_mut()).is_pending());
                assert_eq!(selected(&cache_ref), 2 + 3 + 1);
            }
            assert_eq!(selected(&cache_ref), 2);

            // Their selections stay until a later join of the page prunes them, so 64 cancelled
            // joins of page 1 leave only a few behind.
            for _ in 0..64 {
                let mut cancelled = pin!(read_first_byte(&blob, &cache_ref, 1));
                assert!(poll!(cancelled.as_mut()).is_pending());
            }
            let (selections, subscribed) = joiners(&cache_ref)[1].unwrap();
            assert_eq!(subscribed, 1);
            assert!(selections < 8, "{selections} selections remain");

            open(&mut opens);
            assert_eq!(kept.await.unwrap(), [1, 2]);
            assert_eq!(first.await.unwrap(), [0, 1, 2]);
            assert_eq!(blob.reads.lock().len(), 3);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_dropped_batches_are_unregistered() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(8);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // Batches of four blobs, and four more of one of them, start reading and are dropped.
            let started = (0..4)
                .map(|id| (id, id))
                .chain((4..8).map(|page| (0, page)));
            for (id, page) in started {
                let mut buf = [0u8; 1];
                let ranges = vec![(buf.as_mut_slice(), page * PAGE_SIZE_U64)];
                let mut read = pin!(cache_ref.read_after_misses(&blob, id, ranges, false));
                assert!(poll!(read.as_mut()).is_pending());
            }
            assert_idle(&cache_ref);
            open(&mut opens);

            // A later read of a dropped batch's page reads it again, and its lookup unregisters
            // every dropped batch.
            assert_eq!(read_first_byte(&blob, &cache_ref, 0).await.unwrap(), 0);
            assert_eq!(blob.reads_of(0), 2);
            assert!(cache_ref.cache.read().batches.by_blob.is_empty());
        });
    }

    #[test_traced]
    fn test_batch_whose_driver_was_dropped_is_not_joined() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(1);
            open(&mut opens);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of page 0 outlives its driver, as when a read holding it already has its
            // pages but every handle on the driver is dropped.
            let batch = Arc::new(Batch::new(0, vec![0], Cache::cache));
            let driver: BatchDriver = Shared::new(pending::<Result<(), Error>>().boxed());
            cache_ref.cache.write().batches.register(&batch, &driver);
            drop(driver);

            // A read of page 0 reads it itself rather than wait on the batch forever.
            assert_eq!(read_first_byte(&blob, &cache_ref, 0).await.unwrap(), 0);
            assert_eq!(blob.reads_of(0), 1);
        });
    }

    #[test_traced]
    fn test_overlapping_reads_with_cancellations() {
        for seed in 0..16 {
            let executor = deterministic::Runner::seeded(seed);
            executor.start(|mut context| async move {
                const PAGES: u64 = MISSES_PER_LOCK as u64 + 8;
                let (blob, mut opens) = GatedBlob::new(PAGES as usize);
                let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));

                // Batched reads of every page or of random pages, and single reads, start at
                // random times.
                let mut readers = Vec::new();
                for _ in 0..8 {
                    let mut pages: Vec<u64> = if context.random_bool(0.25) {
                        (0..PAGES).collect()
                    } else {
                        (0..PAGES).filter(|_| context.random_bool(0.3)).collect()
                    };
                    if pages.is_empty() {
                        pages.push(context.random_range(0..PAGES));
                    }
                    let single = pages.len() == 1 && context.random_bool(0.5);
                    let expected: Vec<u8> = pages.iter().map(|&page| page as u8).collect();
                    let (blob, cache_ref) = (blob.clone(), cache_ref.clone());
                    let reader = context.child("reader").spawn(move |_| async move {
                        if single {
                            read_first_byte(&blob, &cache_ref, pages[0])
                                .await
                                .map(|byte| vec![byte])
                        } else {
                            read_first_bytes(&blob, &cache_ref, &pages).await
                        }
                    });
                    readers.push((reader, expected));
                    let delay = context.random_range(0..3);
                    context.sleep(Duration::from_millis(delay)).await;
                }

                // Pages arrive in a random order while random reads are cancelled.
                let mut order: Vec<usize> = (0..PAGES as usize).collect();
                order.shuffle(&mut context);
                for page in order {
                    open(&mut opens[page..=page]);
                    if context.random_bool(0.05) {
                        readers[context.random_range(0..readers.len())].0.abort();
                    }
                    context.sleep(Duration::from_millis(1)).await;
                }

                // Every read that was not cancelled returns its pages.
                for (reader, expected) in readers {
                    if let Ok(result) = reader.await {
                        assert_eq!(result.unwrap(), expected);
                    }
                }
                assert_idle(&cache_ref);
            });
        }
    }

    #[test_traced]
    fn test_concurrent_reads_read_each_page_once() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Concurrent reads of every page of a blob that spans several holds of the lock,
            // through a cache that holds every page.
            const PAGES: u64 = 3 * MISSES_PER_LOCK as u64;
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let blob = checksummed_blob(&recording, PAGES).await;
            let context = recording.inner;
            recordings.clear();
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2 * PAGES as usize));
            let readers = (0..4).map(|_| {
                let (blob, cache_ref) = (blob.clone(), cache_ref.clone());
                context.child("reader").spawn(move |_| async move {
                    let pages: Vec<u64> = (0..PAGES).collect();
                    read_first_bytes(&blob, &cache_ref, &pages).await.unwrap()
                })
            });
            let expected: Vec<u8> = (0..PAGES).map(|page| page as u8).collect();
            for reader in futures::future::join_all(readers).await {
                assert_eq!(reader.unwrap(), expected);
            }

            // On one thread, no read runs between another's lock holds, so each joins the batch
            // of the first, and every page is read once.
            assert_eq!(recordings.snapshot().reads.len(), PAGES as usize);
        });
    }

    #[rstest]
    #[case::deterministic(deterministic::Runner::default())]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_read_many_into_serves_misses<R: crate::Runner>(#[case] runner: R)
    where
        R::Context: crate::Storage,
    {
        runner.start(|context| async move {
            // Items straddling every page boundary of 40 pages, read through a 4-page cache
            // that evicts most pages before they are served.
            let blob = checksummed_blob(&context, 40).await;
            let lease = PageLease::new(CacheRef::new(PAGE_SIZE, NZUsize!(4)));
            let size = 40 * PAGE_SIZE_U64;
            let view = View {
                blob: &blob,
                lease: &lease,
                size,
                tail_offset: size,
                tail: Tail::Sealed(&[]),
            };
            let offsets: Vec<u64> = (1..40).map(|page| page * PAGE_SIZE_U64 - 2).collect();
            let mut buf = vec![0u8; offsets.len() * 4];
            view.read_many_into(&mut buf, &offsets, NZUsize!(4))
                .await
                .unwrap();
            let expected: Vec<u8> = offsets
                .iter()
                .flat_map(|&offset| (offset..offset + 4).map(|o| (o / PAGE_SIZE_U64) as u8))
                .collect();
            assert_eq!(buf, expected);
        });
    }

    #[rstest]
    #[case::deterministic(deterministic::Runner::default())]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_concurrent_reads_with_eviction_and_cancellation<R: crate::Runner>(#[case] runner: R)
    where
        R::Context: crate::Clock + crate::Spawner + crate::Storage,
    {
        runner.start(|context| async move {
            // Overlapping reads of a blob that spans several holds of the lock, through a 4-page
            // cache, with every third read cancelled.
            const PAGES: u64 = 3 * MISSES_PER_LOCK as u64;
            let blob = checksummed_blob(&context, PAGES).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));
            let readers: Vec<_> = (0..8)
                .map(|reader| {
                    let pages: Vec<u64> = (reader * 8..PAGES).collect();
                    let (blob, cache_ref) = (blob.clone(), cache_ref.clone());
                    let handle = context.child("reader").spawn(move |_| async move {
                        read_first_bytes(&blob, &cache_ref, &pages).await
                    });
                    (reader, handle)
                })
                .collect();
            context.sleep(Duration::from_millis(1)).await;
            for (_, handle) in readers.iter().step_by(3) {
                handle.abort();
            }

            // Every read that was not cancelled returns its pages.
            for (reader, handle) in readers {
                select! {
                    result = handle => {
                        if reader % 3 != 0 {
                            let expected: Vec<u8> =
                                (reader * 8..PAGES).map(|page| page as u8).collect();
                            assert_eq!(result.unwrap().unwrap(), expected);
                        }
                    },
                    _ = context.sleep(Duration::from_secs(10)) => panic!("a read hung"),
                }
            }
        });
    }

    #[test_traced]
    fn test_warm_caps_oversized_ranges() {
        deterministic::Runner::default().start(|context| async move {
            let blob = checksummed_blob(&context, 20).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            let view = full_view(&blob, &lease, 20);

            // Main holds 15 pages, so only the first seven covered pages are considered.
            let ranges = [(PAGE_SIZE_U64, 1), (3 * PAGE_SIZE_U64, u64::MAX)];
            assert_eq!(view.warm(&ranges).await.unwrap(), 7);
            assert!(is_cached(&cache_ref, id, 1));
            assert!(!is_cached(&cache_ref, id, 2));
            assert!(is_cached(&cache_ref, id, 8));
            assert!(!is_cached(&cache_ref, id, 9));
            assert_eq!(view.warm(&ranges).await.unwrap(), 0);
        });
    }

    #[test_traced]
    fn test_warm_once_caps_oversized_ranges_to_half_of_small() {
        deterministic::Runner::default().start(|context| async move {
            let blob = checksummed_blob(&context, 20).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(150));
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            let view = full_view(&blob, &lease, 20);

            // Small holds 15 pages, so only the first seven covered pages are considered.
            let ranges = [(PAGE_SIZE_U64, 1), (3 * PAGE_SIZE_U64, u64::MAX)];
            assert_eq!(view.warm_once(&ranges).await.unwrap(), 7);
            assert!(is_cached(&cache_ref, id, 1));
            assert!(!is_cached(&cache_ref, id, 2));
            assert!(is_cached(&cache_ref, id, 8));
            assert!(!is_cached(&cache_ref, id, 9));
            assert_eq!(view.warm_once(&ranges).await.unwrap(), 0);
        });
    }

    #[test_traced]
    fn test_batch_checks_highest_offset_before_starting_reads() {
        deterministic::Runner::default().start(|_| async move {
            let (blob, _opens) = GatedBlob::new(1);
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            // The last logical page is addressable, but its checksums put it past u64::MAX.
            let pages = [0, (u64::MAX - 1) / PAGE_SIZE_U64];
            assert!(matches!(
                cache.warm(&blob, 0, &pages, Expectation::Once).await,
                Err(WarmError {
                    pages_read: 0,
                    source: Error::OffsetOverflow
                })
            ));
            // Even a failed batch would leave a weak registration until the next lookup.
            assert!(cache.cache.read().batches.by_blob.is_empty());
            assert!(matches!(
                read_first_bytes(&blob, &cache, &pages).await,
                Err(Error::OffsetOverflow)
            ));
            assert!(cache.cache.read().batches.by_blob.is_empty());
            assert!(blob.reads.lock().is_empty());
            assert_idle(&cache);
        });
    }

    #[test_traced]
    fn test_warm_once_of_small_pages_takes_only_the_read_lock() {
        deterministic::Runner::default().start(|context| async move {
            let blob = checksummed_blob(&context, 2).await;
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            let pages = [0, 1];
            assert_eq!(
                cache
                    .warm(&blob, 0, &pages, Expectation::Once)
                    .await
                    .unwrap(),
                2
            );
            // Both entries are unreferenced in Small, where a single-use warm leaves them.
            let held = cache.cache.read();
            assert!(pages.iter().all(|&p| !held.cache.is_referenced(&(0, p))));
            assert!(matches!(
                cache
                    .warm(&blob, 0, &pages, Expectation::Once)
                    .now_or_never(),
                Some(Ok(0))
            ));
            drop(held);
            assert_idle(&cache);
        });
    }

    #[test_traced]
    fn test_warm_once_groups_only_consecutive_misses_and_validates_each_page() {
        deterministic::Runner::default().start(|context| async move {
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let blob = checksummed_blob(&recording, 8).await;
            let physical = PAGE_SIZE_U64 + CHECKSUM_SIZE;
            blob.write_at(2 * physical, vec![0xff], WriteOptions::default())
                .await
                .unwrap();
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(256));
            let lease = PageLease::new(cache.clone());
            let view = full_view(&blob, &lease, 8);

            // Pages 1 through 4 share a range. Only page 2 is corrupt.
            recordings.clear();
            assert!(matches!(
                view.warm_once(&[(PAGE_SIZE_U64, 4 * PAGE_SIZE_U64)]).await,
                Err(WarmError {
                    pages_read: 3,
                    source: Error::InvalidChecksum
                })
            ));
            assert_eq!(recordings.snapshot().batches, [1]);
            assert!(is_cached(&cache, lease.id(), 1));
            assert!(!is_cached(&cache, lease.id(), 2));
            assert!(is_cached(&cache, lease.id(), 3));
            assert!(is_cached(&cache, lease.id(), 4));

            // Five misses remain. Keep them separate to avoid reading cached pages.
            recordings.clear();
            assert!(matches!(
                view.warm_once(&[(0, 8 * PAGE_SIZE_U64)]).await,
                Err(WarmError {
                    pages_read: 4,
                    source: Error::InvalidChecksum
                })
            ));
            assert_eq!(recordings.snapshot().batches, [5]);
            for page in 0..8 {
                assert_eq!(is_cached(&cache, lease.id(), page), page != 2);
            }

            // Only the corrupt page is still missing. A single range needs no batch.
            recordings.clear();
            let err = view.warm_once(&[(0, 8 * PAGE_SIZE_U64)]).await.unwrap_err();
            assert_eq!(err.pages_read, 0);
            assert!(matches!(err.source, Error::InvalidChecksum));
            let recorded = recordings.snapshot();
            assert_eq!(recorded.reads, [ReadOptions::DONT_CACHE]);
            assert!(recorded.batches.is_empty());
            assert_idle(&cache);
        });
    }

    #[rstest]
    #[case::two_pages(1, Step::Fail(Error::ReadFailed))]
    #[case::four(4, Step::Yield(0, full_page(0)))]
    #[case::eight(8, Step::Yield(0, full_page(0)))]
    #[case::sixteen(16, Step::Yield(0, full_page(0)))]
    fn test_warm_once_publishes_one_range_before_another_fails(
        #[case] last: usize,
        #[case] failure: Step,
    ) {
        deterministic::Runner::default().start(|_| async move {
            let (start, started) = oneshot::channel();
            let (finish, finished) = oneshot::channel();
            let blob = ScriptedBlob::new(vec![
                Step::Wait(started),
                Step::Yield(1, full_page(last)),
                Step::Wait(finished),
                failure,
            ]);
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(128));
            let pages: Vec<_> = (0..=last as u64).collect();
            let mut warm = pin!(cache.warm(&blob, 0, &pages, Expectation::Once));
            assert!(poll!(warm.as_mut()).is_pending());
            let mut first = pin!(read_first_byte(&blob, &cache, 0));
            let mut tail = pin!(read_first_byte(&blob, &cache, last as u64));
            assert!(poll!(first.as_mut()).is_pending());
            assert!(poll!(tail.as_mut()).is_pending());

            // The final range arrives first. Its joiner need not wait for the rest.
            start.send(()).unwrap();
            assert_eq!(tail.await.unwrap(), last as u8);
            assert!(poll!(first.as_mut()).is_pending());
            finish.send(()).unwrap();
            assert!(matches!(
                warm.await,
                Err(WarmError {
                    pages_read: 1,
                    source: Error::ReadFailed
                })
            ));
            assert!(matches!(first.await, Err(Error::ReadFailed)));
            assert!(!is_cached(&cache, 0, 0));
            assert!(is_cached(&cache, 0, last as u64));
            assert_idle(&cache);
        });
    }

    #[test_traced]
    fn test_warm_once_does_not_count_a_racing_fill_as_a_hit() {
        deterministic::Runner::default().start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(3);
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(20));
            let mut warm = pin!(cache.warm(&blob, 0, &[2], Expectation::Once));
            assert!(poll!(warm.as_mut()).is_pending());

            // A competing read fills Small with pages 0 and 1 and puts page 2 in Main.
            for page in 0..3 {
                cache.cache(
                    0,
                    &vec![page as u8; PAGE_SIZE.widen()],
                    page * PAGE_SIZE_U64,
                );
            }
            open(&mut opens);
            assert_eq!(warm.await.unwrap(), 1);
            // The racing fill still gets the first-hit policy. Only the second
            // demand lookup earns a second chance.
            assert!(!cache.cache.read().cache.is_referenced(&(0, 2)));
            assert!(is_cached(&cache, 0, 2));
            assert!(!cache.cache.read().cache.is_referenced(&(0, 2)));
            assert!(is_cached(&cache, 0, 2));
            assert!(cache.cache.read().cache.is_referenced(&(0, 2)));
            assert_idle(&cache);
        });
    }

    #[rstest]
    #[case::aligned(4096, &[
        (2, 2), (3, 3), (4, 1), (5, 2), (8, 2), (9, 2), (16, 2), (17, 2),
        (32, 2), (33, 5), (64, 8), (65, 9), (96, 12),
    ])]
    #[case::large(8192, &[(4, 4)])]
    fn test_warm_once_bounds_each_storage_range(
        #[case] physical: u32,
        #[case] cases: &[(usize, usize)],
    ) {
        deterministic::Runner::default().start(|context| async move {
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let cache = CacheRef::new(page_size(physical), NZUsize!(2048));
            let logical: usize = cache.page_size().widen();
            let (blob, size) = recording.open("warm", b"limit").await.unwrap();
            let writer = Writer::new(blob, size, physical as usize, cache.clone())
                .await
                .unwrap();
            let count = cases.last().unwrap().0;
            let (writer, _) = writer.append(&vec![0; count * logical]).await.unwrap();
            let (sealed, sync) = writer.seal().await.unwrap();
            sync.await.unwrap();

            for &(pages, requests) in cases {
                cache.clear();
                recordings.clear();
                let len = (pages * logical) as u64;
                assert_eq!(sealed.warm_once(&[(0, len)]).await.unwrap(), pages);
                assert_eq!(recordings.snapshot().batches, [requests], "pages={pages}");
            }
        });
    }

    #[test_traced]
    fn test_warm_once_admits_pages_like_demand_misses() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // A full 400-page cache of blob 0. Warm-up admits pages 0 to 39 to Small and the rest
            // to Main.
            let blob = checksummed_blob(&context, 400).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(400));
            assert_eq!(cache_ref.next_id(), 0);
            let pages: Vec<u64> = (0..400).collect();
            read_first_bytes(&blob, &cache_ref, &pages).await.unwrap();

            // Warm 20 pages of blob 1, half of what Small holds, through ranges that start and end
            // inside pages.
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            let warmed = full_view(&blob, &lease, 20);
            let ranges = [
                (7, 3 * PAGE_SIZE_U64),
                (5 * PAGE_SIZE_U64 - 1, 15 * PAGE_SIZE_U64),
            ];
            assert_eq!(warmed.warm_once(&ranges).await.unwrap(), 20);
            assert_eq!(
                warmed.warm_once(&ranges).await.unwrap(),
                0,
                "resident pages are not read again"
            );

            // Every warmed page is still cached. The warm displaced only the oldest Small pages,
            // and every page Main held is still cached.
            for page in 0..20 {
                assert!(is_cached(&cache_ref, id, page), "page {page}");
            }
            for page in 0..400 {
                assert_eq!(is_cached(&cache_ref, 0, page), page >= 20, "page {page}");
            }
        });
    }

    #[test_traced]
    fn test_warm_survives_full_cache() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // A full 50-page cache (Small holds 5 pages) of blob 0.
            let blob = checksummed_blob(&context, 60).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            assert_eq!(cache_ref.next_id(), 0);
            let pages: Vec<u64> = (0..60).collect();
            read_first_bytes(&blob, &cache_ref, &pages).await.unwrap();
            let hot: Vec<u64> = (0..60)
                .filter(|&page| is_cached(&cache_ref, 0, page))
                .take(15)
                .collect();
            assert_eq!(hot.len(), 15);

            // Warm 20 pages of blob 1, more than Small holds and within the cache, through ranges
            // that start and end inside pages.
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            let warmed = full_view(&blob, &lease, 20);
            let ranges = [
                (7, 3 * PAGE_SIZE_U64),
                (5 * PAGE_SIZE_U64 - 1, 15 * PAGE_SIZE_U64),
            ];
            assert_eq!(warmed.warm(&ranges).await.unwrap(), 20);
            assert_eq!(
                warmed.warm(&ranges).await.unwrap(),
                0,
                "resident pages are not read again"
            );

            // Every warmed page and every page resident before the warm is still cached.
            for page in 0..20 {
                assert!(is_cached(&cache_ref, id, page), "page {page}");
            }
            for page in hot {
                assert!(is_cached(&cache_ref, 0, page), "page {page}");
            }
        });
    }

    #[test_traced]
    fn test_warm_spans_lock_chunks() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Every third page of a blob spanning several lock holds is resident.
            const PAGES: u64 = 3 * MISSES_PER_LOCK as u64 + 7;
            let blob = checksummed_blob(&context, PAGES).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1024));
            let resident: Vec<u64> = (0..PAGES).step_by(3).collect();
            read_first_bytes(&blob, &cache_ref, &resident)
                .await
                .unwrap();

            // A warm of every page reads only the others, and caches them all.
            let pages: Vec<u64> = (0..PAGES).collect();
            let missing = PAGES as usize - resident.len();
            assert_eq!(
                cache_ref
                    .warm(&blob, 0, &pages, Expectation::Soon)
                    .await
                    .unwrap(),
                missing
            );
            for page in 0..PAGES {
                assert!(is_cached(&cache_ref, 0, page), "page {page}");
            }
            assert_idle(&cache_ref);
        });
    }

    #[rstest]
    #[case::full_sweep(5, 2)]
    #[case::across_lock_holds(8192, 2400)]
    fn test_warm_of_residents_keeps_every_page_without_reading(
        #[case] capacity: usize,
        #[case] end: u64,
    ) {
        deterministic::Runner::default().start(|_| async move {
            for referenced in [false, true] {
                let (blob, mut opens) = GatedBlob::new(capacity);
                open(&mut opens);
                let cache = CacheRef::new(PAGE_SIZE, NZUsize!(capacity));
                let lease = PageLease::new(cache.clone());
                // Fill Small first, then Main in hand order. With five pages,
                // promoting 0 puts 1 in Small. If 2..=4 are referenced, promoting
                // 1 spends their second chances and puts 0 back in Small.
                for page in 0..capacity as u64 {
                    lease.cache(&vec![page as u8; PAGE_SIZE.widen()], page * PAGE_SIZE_U64);
                }
                if referenced {
                    for page in end..capacity as u64 {
                        assert!(is_cached(&cache, lease.id(), page));
                    }
                }

                let view = full_view(&blob, &lease, capacity as u64);
                let fetched = view.warm(&[(0, end * PAGE_SIZE_U64)]).await.unwrap();
                let reads = blob.reads.lock().len();
                let lost = (0..capacity as u64)
                    .filter(|&page| !is_cached(&cache, lease.id(), page))
                    .count();
                assert_eq!((fetched, reads, lost), (0, 0, 0), "referenced={referenced}");
                cache.cache.read().check_residency();
            }
        });
    }

    #[test_traced]
    fn test_warm_keeps_resident_pages() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // A full 50-page cache (Main holds 45) of blob 0, none of it referenced.
            let blob = checksummed_blob(&context, 60).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            let pages: Vec<u64> = (0..60).collect();
            read_first_bytes(&blob, &cache_ref, &pages).await.unwrap();
            let resident: Vec<u64> = {
                let cache = cache_ref.cache.read();
                (0..60)
                    .filter(|&page| cache.cache.contains(&(0, page)))
                    .collect()
            };
            assert_eq!(resident.len(), 50);

            // Warm the 10 oldest resident pages of blob 0, then 30 pages of blob 1. Together
            // within Main (45 pages), the second warm sweeps the hand past where those resident
            // pages would otherwise be evicted.
            assert_eq!(
                cache_ref
                    .warm(&blob, 0, &resident[..10], Expectation::Soon)
                    .await
                    .unwrap(),
                0
            );
            let second: Vec<u64> = (0..30).collect();
            assert_eq!(
                cache_ref
                    .warm(&blob, 1, &second, Expectation::Soon)
                    .await
                    .unwrap(),
                30
            );
            for &page in &resident[..10] {
                assert!(is_cached(&cache_ref, 0, page), "page {page}");
            }
        });
    }

    #[test_traced]
    fn test_warm_of_referenced_pages_takes_only_the_read_lock() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Warm 10 pages into Main, then read each twice so it is referenced, since the first
            // read of an expected page records no use.
            let blob = checksummed_blob(&context, 10).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            let pages: Vec<u64> = (0..10).collect();
            assert_eq!(
                cache_ref
                    .warm(&blob, 0, &pages, Expectation::Soon)
                    .await
                    .unwrap(),
                10
            );
            for &page in &pages {
                assert!(is_cached(&cache_ref, 0, page), "page {page}");
                assert!(!cache_ref.cache.read().cache.is_referenced(&(0, page)));
                assert!(is_cached(&cache_ref, 0, page), "page {page}");
                assert!(cache_ref.cache.read().cache.is_referenced(&(0, page)));
            }

            // A warm of them completes while a read guard is held, which would block the write
            // lock.
            let held = cache_ref.cache.read();
            assert!(matches!(
                cache_ref
                    .warm(&blob, 0, &pages, Expectation::Soon)
                    .now_or_never(),
                Some(Ok(0))
            ));
            drop(held);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_overlapping_warms_and_reads_fetch_each_page_once() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: usize = 6;
            let (blob, mut opens) = GatedBlob::new(PAGES);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A warm of pages 0-3 starts reading. An overlapping warm of pages 2-5 joins it for
            // pages 2 and 3 and reads only pages 4 and 5.
            let mut first = pin!(cache_ref.warm(&blob, 0, &[0, 1, 2, 3], Expectation::Soon));
            assert!(poll!(first.as_mut()).is_pending());
            let mut second = pin!(cache_ref.warm(&blob, 0, &[2, 3, 4, 5], Expectation::Soon));
            assert!(poll!(second.as_mut()).is_pending());

            // A read of pages 1 and 5 joins both warms.
            let mut read = pin!(read_first_bytes(&blob, &cache_ref, &[1, 5]));
            assert!(poll!(read.as_mut()).is_pending());
            assert_eq!(selected(&cache_ref), 2 + 2);

            open(&mut opens);
            assert_eq!(first.await.unwrap(), 4);
            assert_eq!(second.await.unwrap(), 2);
            assert_eq!(read.await.unwrap(), [1, 5]);
            for page in 0..PAGES {
                assert_eq!(blob.reads_of(page), 1);
            }
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_overlapping_warms_keep_page_in_main_in_either_order() {
        deterministic::Runner::default().start(|_| async move {
            for (first, second) in [
                (Expectation::Once, Expectation::Soon),
                (Expectation::Soon, Expectation::Once),
            ] {
                let (blob, mut opens) = GatedBlob::new(4);
                let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(20));
                fill_cache(&cache_ref);

                // Both warms request page 0 before its read completes.
                let mut starter = pin!(cache_ref.warm(&blob, 0, &[0], first));
                assert!(poll!(starter.as_mut()).is_pending());
                let mut joiner = pin!(cache_ref.warm(&blob, 0, &[0], second));
                assert!(poll!(joiner.as_mut()).is_pending());
                assert_eq!(selected(&cache_ref), 1);
                open(&mut opens);
                assert_eq!(starter.await.unwrap(), 1);
                assert_eq!(joiner.await.unwrap(), 0);
                assert_eq!(blob.reads_of(0), 1);

                // Three demand misses evict page 1 from the two-page Small queue. The Soon
                // request keeps page 0 in Main even when it joined the Once request.
                for page in 1..4 {
                    read_first_byte(&blob, &cache_ref, page).await.unwrap();
                }
                assert!(!is_cached(&cache_ref, 0, 1));
                assert!(is_cached(&cache_ref, 0, 0));
                assert_idle(&cache_ref);
            }
        });
    }

    #[test_traced]
    fn test_warm_expects_page_another_reader_is_fetching() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: u64 = 12;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(20));
            fill_cache(&cache_ref);

            // A read of page 0 blocks in its fetch while a warm joins it.
            let mut first = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(first.as_mut()).is_pending());
            let mut warm = pin!(cache_ref.warm(&blob, 0, &[0], Expectation::Soon));
            assert!(poll!(warm.as_mut()).is_pending());
            open(&mut opens);
            assert_eq!(first.await.unwrap(), 0);

            // Demand misses churn the probation queue and evict page 0 before the warm receives
            // it, so the warm caches it again from the bytes it received.
            for page in 1..3 {
                assert_eq!(
                    read_first_byte(&blob, &cache_ref, page).await.unwrap(),
                    page as u8
                );
            }
            assert!(!is_cached(&cache_ref, 0, 0));
            assert_eq!(warm.await.unwrap(), 0);
            assert!(is_cached(&cache_ref, 0, 0));

            // Later demand misses churn the probation queue, but the warm expects page 0.
            for page in 3..PAGES {
                assert_eq!(
                    read_first_byte(&blob, &cache_ref, page).await.unwrap(),
                    page as u8
                );
            }
            assert!(is_cached(&cache_ref, 0, 0));
            assert_eq!(blob.reads.lock().len(), PAGES as usize);
        });
    }

    #[test_traced]
    fn test_warm_expects_page_another_batch_is_reading() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            const PAGES: u64 = 12;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(20));
            fill_cache(&cache_ref);

            // A batch of pages 0 and 1 blocks in its read while a warm joins it for page 0.
            let mut batch = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(batch.as_mut()).is_pending());
            let mut warm = pin!(cache_ref.warm(&blob, 0, &[0], Expectation::Soon));
            assert!(poll!(warm.as_mut()).is_pending());
            assert_eq!(selected(&cache_ref), 1);
            open(&mut opens[..2]);
            assert_eq!(batch.await.unwrap(), [0, 1]);
            assert_eq!(warm.await.unwrap(), 0);
            assert_idle(&cache_ref);

            // Later demand misses churn the probation queue, but the warm expects page 0.
            open(&mut opens);
            for page in 2..PAGES {
                assert_eq!(
                    read_first_byte(&blob, &cache_ref, page).await.unwrap(),
                    page as u8
                );
            }
            assert!(is_cached(&cache_ref, 0, 0));
            assert_eq!(blob.reads.lock().len(), PAGES as usize);
        });
    }

    #[test_traced]
    fn test_warm_once_marks_a_page_it_admits_to_main_expected() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // A one-page cache has no probation queue, so the warm admits page 0 to Main.
            let blob = checksummed_blob(&context, 1).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1));
            assert_eq!(
                cache_ref
                    .warm(&blob, 0, &[0], Expectation::Once)
                    .await
                    .unwrap(),
                1
            );

            // The request the warm expected records no use, so only the next one references the
            // page.
            assert!(is_cached(&cache_ref, 0, 0));
            assert!(!cache_ref.cache.read().cache.is_referenced(&(0, 0)));
            assert!(is_cached(&cache_ref, 0, 0));
            assert!(cache_ref.cache.read().cache.is_referenced(&(0, 0)));
        });
    }

    #[test_traced]
    fn test_warm_once_leaves_a_page_its_reader_requested_unmarked() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(1);

            // A one-page cache has no probation queue, so every insert enters Main.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1));

            // A read of page 0 blocks in its fetch while a warm for a single read joins it, and
            // the fetch caches the page in Main.
            let mut first = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(first.as_mut()).is_pending());
            let mut warm = pin!(cache_ref.warm(&blob, 0, &[0], Expectation::Once));
            assert!(poll!(warm.as_mut()).is_pending());
            open(&mut opens);
            assert_eq!(first.await.unwrap(), 0);
            assert_eq!(warm.await.unwrap(), 0);

            // The reader requested page 0, so the warm neither marked it expected nor recorded
            // use, and its next request references it.
            assert!(!cache_ref.cache.read().cache.is_referenced(&(0, 0)));
            assert!(is_cached(&cache_ref, 0, 0));
            assert!(cache_ref.cache.read().cache.is_referenced(&(0, 0)));
        });
    }

    #[test_traced]
    fn test_warm_completes_fetch_of_cancelled_reader() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(1);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A read of page 0 blocks in its fetch, and a warm of the page joins it.
            let mut read = Box::pin(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(read.as_mut()).is_pending());
            let mut warm = pin!(cache_ref.warm(&blob, 0, &[0], Expectation::Soon));
            assert!(poll!(warm.as_mut()).is_pending());

            // The reader cancels, and the warm completes the fetch it joined.
            drop(read);
            open(&mut opens);
            assert_eq!(warm.await.unwrap(), 0);
            assert!(is_cached(&cache_ref, 0, 0));
            assert_eq!(blob.reads_of(0), 1);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_warm_reports_failures_after_caching_other_pages() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (start, started) = oneshot::channel();
            let blob = ScriptedBlob::new(vec![
                Step::Wait(started),
                Step::page(0),
                Step::Fail(Error::ReadFailed),
            ]);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A batch of pages 0 and 1 starts reading, and a warm of both pages joins it.
            let mut batch = pin!(read_first_bytes(&blob, &cache_ref, &[0, 1]));
            assert!(poll!(batch.as_mut()).is_pending());
            let mut warm = pin!(cache_ref.warm(&blob, 0, &[0, 1], Expectation::Soon));
            assert!(poll!(warm.as_mut()).is_pending());

            // The batch publishes page 0 and then fails. The warm reports the batch's error and
            // keeps page 0 cached.
            start.send(()).unwrap();
            assert!(matches!(batch.await, Err(Error::ReadFailed)));
            assert!(matches!(
                warm.await,
                Err(WarmError {
                    source: Error::ReadFailed,
                    ..
                })
            ));
            assert!(is_cached(&cache_ref, 0, 0));
            assert!(!is_cached(&cache_ref, 0, 1));
            assert_idle(&cache_ref);

            // A warm whose own read returns a page failing validation caches the other pages.
            let (blob, mut opens) = GatedBlob::new(3);
            *blob.corrupt.lock() = Some(1);
            open(&mut opens);
            let pages = [0, 1, 2];
            assert!(matches!(
                cache_ref.warm(&blob, 2, &pages, Expectation::Soon).await,
                Err(WarmError {
                    pages_read: 2,
                    source: Error::InvalidChecksum
                })
            ));
            assert!(is_cached(&cache_ref, 2, 0));
            assert!(!is_cached(&cache_ref, 2, 1));
            assert!(is_cached(&cache_ref, 2, 2));
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_warm_fails_on_read_error_after_last_page() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            // The warm's own batch delivers its only page, and then its read fails.
            let blob = ScriptedBlob::new(vec![Step::page(0), Step::Fail(Error::ReadFailed)]);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            assert!(matches!(
                cache_ref.warm(&blob, 0, &[0], Expectation::Soon).await,
                Err(WarmError {
                    pages_read: 1,
                    source: Error::ReadFailed
                })
            ));
            assert!(is_cached(&cache_ref, 0, 0));
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_dropped_warm_releases_its_sources() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(4);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A read fetches page 0 and a batch reads pages 1 and 2. A warm of every page joins
            // both and reads page 3 itself.
            let mut fetch = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(fetch.as_mut()).is_pending());
            let mut batch = pin!(read_first_bytes(&blob, &cache_ref, &[1, 2]));
            assert!(poll!(batch.as_mut()).is_pending());
            let mut warm = Box::pin(cache_ref.warm(&blob, 0, &[0, 1, 2, 3], Expectation::Soon));
            assert!(poll!(warm.as_mut()).is_pending());
            assert_eq!(cache_ref.cache.read().page_fetches[&(0, 0)].waiters, 2);
            assert_eq!(selected(&cache_ref), 2);

            // Dropping the warm releases what it joined and its own batch, which nobody joined.
            drop(warm);
            assert_eq!(cache_ref.cache.read().page_fetches[&(0, 0)].waiters, 1);
            assert_eq!(selected(&cache_ref), 0);
            open(&mut opens);
            assert_eq!(fetch.await.unwrap(), 0);
            assert_eq!(batch.await.unwrap(), [1, 2]);
            assert!(!is_cached(&cache_ref, 0, 3));
            assert_idle(&cache_ref);
        });
    }

    #[rstest]
    #[case::batch(Expectation::Soon)]
    #[case::grouped(Expectation::Once)]
    fn test_read_joining_dropped_warm_completes_it(#[case] expectation: Expectation) {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(4);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A warm of four pages blocks in its read, and a read of page 1 joins it.
            let mut warm = Box::pin(cache_ref.warm(&blob, 0, &[0, 1, 2, 3], expectation));
            assert!(poll!(warm.as_mut()).is_pending());
            let mut read = pin!(read_first_byte(&blob, &cache_ref, 1));
            assert!(poll!(read.as_mut()).is_pending());

            // The warm is dropped, and the read completes the warm's batch rather than reading
            // page 1 again, leaving no stale registration.
            drop(warm);
            open(&mut opens);
            assert_eq!(read.await.unwrap(), 1);
            assert_eq!(blob.reads.lock().len(), 4);
            assert!(is_cached(&cache_ref, 0, 0));
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_read_joining_unpolled_warm_completes() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (blob, mut opens) = GatedBlob::new(2);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

            // A warm of both pages starts its read, then is retained without being polled while
            // its pages arrive.
            let mut warm = pin!(cache_ref.warm(&blob, 0, &[0, 1], Expectation::Soon));
            assert!(poll!(warm.as_mut()).is_pending());
            assert_eq!(blob.reads.lock().len(), 2);
            open(&mut opens);

            // A read of page 1 joins the warm and completes without reading the page again.
            select! {
                result = read_first_byte(&blob, &cache_ref, 1) => {
                    assert_eq!(result.unwrap(), 1);
                },
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("read joining an unpolled warm did not complete");
                },
            }
            assert_eq!(blob.reads.lock().len(), 2);

            // The warm completes from the pages already read.
            assert_eq!(warm.await.unwrap(), 2);
            assert_eq!(blob.reads.lock().len(), 2);
            assert_idle(&cache_ref);
        });
    }

    #[test_traced]
    fn test_reads_joining_failed_warm_take_its_error() {
        deterministic::Runner::default().start(|_| async move {
            for batched in [false, true] {
                // The blob serves only the warm's batch, so a read that did not join it would
                // panic rather than fail.
                let (fail, failed) = oneshot::channel();
                let blob =
                    ScriptedBlob::new(vec![Step::Wait(failed), Step::Fail(Error::ReadFailed)]);
                let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));

                // A warm of pages 0 and 1 starts its batch, and a read of page 1 joins it. The
                // batch's read then fails, which fails the read joined to it.
                let mut warm = pin!(cache_ref.warm(&blob, 0, &[0, 1], Expectation::Soon));
                assert!(poll!(warm.as_mut()).is_pending());
                if batched {
                    let mut read = pin!(read_first_bytes(&blob, &cache_ref, &[1]));
                    assert!(poll!(read.as_mut()).is_pending());
                    fail.send(()).unwrap();
                    assert!(matches!(read.await, Err(Error::ReadFailed)));
                } else {
                    let mut read = pin!(read_first_byte(&blob, &cache_ref, 1));
                    assert!(poll!(read.as_mut()).is_pending());
                    fail.send(()).unwrap();
                    assert!(matches!(read.await, Err(Error::ReadFailed)));
                }

                // The warm fails with the same error, having cached nothing.
                assert!(matches!(
                    warm.await,
                    Err(WarmError {
                        source: Error::ReadFailed,
                        pages_read: 0,
                    })
                ));
                assert!(!is_cached(&cache_ref, 0, 1));
                assert_idle(&cache_ref);
            }
        });
    }

    #[test_traced]
    fn test_cache_at_high_offset() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            // Use the minimum page size (CHECKSUM_SIZE + 1 = 13) with high offset.
            const MIN_PAGE_SIZE: u64 = CHECKSUM_SIZE + 1;
            let cache_ref = CacheRef::new(NZU16!(MIN_PAGE_SIZE as u16), NZUsize!(2));

            // Create two pages worth of logical data without CRCs, since CacheRef::cache expects
            // logical bytes only.
            let data = vec![1u8; MIN_PAGE_SIZE as usize * 2];

            // Cache pages at a high (but not max) aligned offset so we can verify both pages.
            // Use an offset that's a few pages below max to avoid overflow when verifying.
            let aligned_max_offset = u64::MAX - (u64::MAX % MIN_PAGE_SIZE);
            let high_offset = aligned_max_offset - (MIN_PAGE_SIZE * 2);
            let remaining = cache_ref.cache(0, &data, high_offset);
            // Both pages should be cached.
            assert_eq!(remaining, 0);

            // Verify the first page was cached correctly.
            let mut buf = vec![0u8; MIN_PAGE_SIZE as usize];
            let page_cache = cache_ref.cache.read();
            assert_eq!(
                page_cache.read_at(0, UninitSlice::new(&mut buf), high_offset),
                MIN_PAGE_SIZE as usize
            );
            assert!(buf.iter().all(|b| *b == 1));

            // Verify the second page was cached correctly.
            assert_eq!(
                page_cache.read_at(0, UninitSlice::new(&mut buf), high_offset + MIN_PAGE_SIZE),
                MIN_PAGE_SIZE as usize
            );
            assert!(buf.iter().all(|b| *b == 1));
        });
    }

    #[test_traced]
    fn test_page_fetches_entry_removed_when_first_fetcher_cancelled() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Set up a small cache and a blob whose read never completes once started.
            let blob_id = 0;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
            let (started_tx, started_rx) = oneshot::channel();
            let blob = Arc::new(BlockingBlob {
                started: Mutex::new(Some(started_tx)),
            });
            let mut read_buf = vec![0u8; PAGE_SIZE.get() as usize];

            // Spawn the first fetcher. It will insert into `page_fetches` and then block forever.
            let cache_ref_for_task = cache_ref.clone();
            let blob_for_task = blob.clone();
            let handle = context.spawn(move |_| async move {
                let _ = cache_ref_for_task
                    .read_after_miss(&blob_for_task, blob_id, UninitSlice::new(&mut read_buf), 0)
                    .await;
            });

            // Wait until the underlying read has started, ensuring the in-flight marker exists.
            started_rx.await.expect("blocking read never started");
            {
                let page_cache = cache_ref.cache.read();
                assert!(page_cache.page_fetches.contains_key(&(blob_id, 0)));
            }

            // Cancel the first fetcher before it reaches explicit cleanup.
            handle.abort();
            assert!(matches!(handle.await, Err(Error::Closed)));

            // The guard drop path should have removed the stale in-flight entry.
            let page_cache = cache_ref.cache.read();
            assert!(
                !page_cache.page_fetches.contains_key(&(blob_id, 0)),
                "cancelled first fetcher should not leave stale page_fetches entry"
            );
        });
    }

    #[test_traced]
    fn test_followers_keep_single_flight_after_first_fetcher_cancellation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let blob_id = 0;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));

            // Return one valid full page, but hold the underlying read until the test releases it.
            let logical_page = vec![7u8; PAGE_SIZE.get() as usize];
            let crc = Crc32::checksum(&logical_page);
            let mut physical_page = logical_page.clone();
            physical_page.extend_from_slice(&Checksum::new(PAGE_SIZE.get(), crc).to_bytes());
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let reads = Arc::new(AtomicUsize::new(0));
            let blob = Arc::new(ControlledBlob {
                started: Mutex::new(Some(started_tx)),
                release: Mutex::new(Some(release_rx)),
                reads: reads.clone(),
                result: ControlledBlobResult::Success(physical_page),
            });

            // Start the fetch that installs the shared in-flight entry.
            let mut first_buf = vec![0u8; PAGE_SIZE.get() as usize];
            let cache_ref_for_first = cache_ref.clone();
            let blob_for_first = blob.clone();
            let first = context.child("first").spawn(move |_| async move {
                let _ = cache_ref_for_first
                    .read_after_miss(
                        &blob_for_first,
                        blob_id,
                        UninitSlice::new(&mut first_buf),
                        0,
                    )
                    .await;
            });
            started_rx.await.expect("first read never started");

            // Join as a follower while the first fetch is still blocked in the blob.
            let mut second_buf = vec![0u8; PAGE_SIZE.get() as usize];
            let cache_ref_for_second = cache_ref.clone();
            let blob_for_second = blob.clone();
            let second = context.child("second").spawn(move |_| async move {
                cache_ref_for_second
                    .read_after_miss(
                        &blob_for_second,
                        blob_id,
                        UninitSlice::new(&mut second_buf),
                        0,
                    )
                    .await
                    .expect("second read failed");
                second_buf
            });

            // Wait until both tasks are registered against the same in-flight fetch.
            loop {
                let joined = {
                    let page_cache = cache_ref.cache.read();
                    page_cache
                        .page_fetches
                        .get(&(blob_id, 0))
                        .map(|fetch| fetch.waiters == 2)
                        .unwrap_or(false)
                };
                if joined {
                    break;
                }
                context.sleep(Duration::from_millis(1)).await;
            }

            // Cancel the original fetcher; the follower should keep the generation alive.
            first.abort();
            assert!(matches!(first.await, Err(Error::Closed)));

            // A later reader should still join the existing in-flight fetch instead of starting a
            // second blob read.
            let mut third_buf = vec![0u8; PAGE_SIZE.get() as usize];
            let cache_ref_for_third = cache_ref.clone();
            let blob_for_third = blob.clone();
            let third = context.child("third").spawn(move |_| async move {
                cache_ref_for_third
                    .read_after_miss(
                        &blob_for_third,
                        blob_id,
                        UninitSlice::new(&mut third_buf),
                        0,
                    )
                    .await
                    .expect("third read failed");
                third_buf
            });

            // Either the third reader bumps the waiter count back to 2, or a bug starts a second
            // blob read.
            loop {
                let third_entered = {
                    let page_cache = cache_ref.cache.read();
                    reads.load(Ordering::Relaxed) > 1
                        || page_cache
                            .page_fetches
                            .get(&(blob_id, 0))
                            .map(|fetch| fetch.waiters == 2)
                            .unwrap_or(false)
                };
                if third_entered {
                    break;
                }
                context.sleep(Duration::from_millis(1)).await;
            }

            // Let the single underlying fetch complete and satisfy both surviving waiters.
            let _ = release_tx.send(());
            let second_buf = second.await.expect("second task failed");
            let third_buf = third.await.expect("third task failed");
            assert_eq!(second_buf, logical_page);
            assert_eq!(third_buf, logical_page);

            // All waiters should have shared the same blob read.
            assert_eq!(reads.load(Ordering::Relaxed), 1);

            // The successful fetch should populate the cache for later readers.
            let mut cached = vec![0u8; PAGE_SIZE.get() as usize];
            assert_eq!(
                cache_ref.read_cached(blob_id, UninitSlice::new(&mut cached), 0),
                PAGE_SIZE.get() as usize
            );
            assert_eq!(cached, logical_page);

            // A later read should hit the cached page and avoid touching the blob again.
            let mut fourth_buf = vec![0u8; PAGE_SIZE.get() as usize];
            cache_ref
                .read_after_miss(&blob, blob_id, UninitSlice::new(&mut fourth_buf), 0)
                .await
                .unwrap();
            assert_eq!(fourth_buf, logical_page);
            assert_eq!(reads.load(Ordering::Relaxed), 1);

            let page_cache = cache_ref.cache.read();
            assert!(
                !page_cache.page_fetches.contains_key(&(blob_id, 0)),
                "completed fetch should leave no stale page_fetches entry"
            );
        });
    }

    #[test_traced]
    fn test_page_fetch_error_removes_entry_for_all_waiters() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let blob_id = 0;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));

            // Hold one shared fetch in flight, then make the underlying read fail.
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let reads = Arc::new(AtomicUsize::new(0));
            let blob = Arc::new(ControlledBlob {
                started: Mutex::new(Some(started_tx)),
                release: Mutex::new(Some(release_rx)),
                reads: reads.clone(),
                result: ControlledBlobResult::Error,
            });

            // Start the fetch that creates the in-flight entry.
            let mut first_buf = vec![0u8; PAGE_SIZE.get() as usize];
            let cache_ref_for_first = cache_ref.clone();
            let blob_for_first = blob.clone();
            let first = context.child("first").spawn(move |_| async move {
                cache_ref_for_first
                    .read_after_miss(
                        &blob_for_first,
                        blob_id,
                        UninitSlice::new(&mut first_buf),
                        0,
                    )
                    .await
            });
            started_rx.await.expect("first erroring read never started");

            // Join with a second waiter that should observe the same failure.
            let mut second_buf = vec![0u8; PAGE_SIZE.get() as usize];
            let cache_ref_for_second = cache_ref.clone();
            let blob_for_second = blob.clone();
            let second = context.child("second").spawn(move |_| async move {
                cache_ref_for_second
                    .read_after_miss(
                        &blob_for_second,
                        blob_id,
                        UninitSlice::new(&mut second_buf),
                        0,
                    )
                    .await
            });

            // Wait until both tasks share the same in-flight fetch entry.
            loop {
                let joined = {
                    let page_cache = cache_ref.cache.read();
                    page_cache
                        .page_fetches
                        .get(&(blob_id, 0))
                        .map(|fetch| fetch.waiters == 2)
                        .unwrap_or(false)
                };
                if joined {
                    break;
                }
                context.sleep(Duration::from_millis(1)).await;
            }

            // Release the blocked read so the shared fetch resolves with an error.
            let _ = release_tx.send(());

            assert!(matches!(first.await, Ok(Err(Error::ReadFailed))));
            assert!(matches!(second.await, Ok(Err(Error::ReadFailed))));
            // Both waiters should still have shared a single blob read.
            assert_eq!(reads.load(Ordering::Relaxed), 1);

            // The failed generation must remove its in-flight entry and avoid caching data.
            {
                let page_cache = cache_ref.cache.read();
                assert!(
                    !page_cache.page_fetches.contains_key(&(blob_id, 0)),
                    "erroring fetch should leave no stale page_fetches entry"
                );
            }
            let mut cached = vec![0u8; PAGE_SIZE.get() as usize];
            assert_eq!(
                cache_ref.read_cached(blob_id, UninitSlice::new(&mut cached), 0),
                0
            );

            // A later read should start a fresh fetch rather than reusing stale error state.
            let mut third_buf = vec![0u8; PAGE_SIZE.get() as usize];
            assert!(matches!(
                cache_ref
                    .read_after_miss(&blob, blob_id, UninitSlice::new(&mut third_buf), 0)
                    .await,
                Err(Error::ReadFailed)
            ));
            assert_eq!(reads.load(Ordering::Relaxed), 2);
        });
    }

    #[test_traced]
    fn test_cancelled_stale_waiter_preserves_new_fetch() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let blob_id = 0;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let reads = Arc::new(AtomicUsize::new(0));
            let blob = Arc::new(ControlledBlob {
                started: Mutex::new(Some(started_tx)),
                release: Mutex::new(Some(release_rx)),
                reads: reads.clone(),
                result: ControlledBlobResult::Error,
            });

            // Keep the follower suspended while another waiter completes the failed fetch.
            let mut first_buf = vec![0; PAGE_SIZE.get() as usize];
            let mut first = Box::pin(cache_ref.read_after_miss(
                &blob,
                blob_id,
                UninitSlice::new(&mut first_buf),
                0,
            ));
            assert!(poll!(&mut first).is_pending());
            started_rx.await.unwrap();
            let mut stale_buf = vec![0; PAGE_SIZE.get() as usize];
            let mut stale = Box::pin(cache_ref.read_after_miss(
                &blob,
                blob_id,
                UninitSlice::new(&mut stale_buf),
                0,
            ));
            assert!(poll!(&mut stale).is_pending());
            assert_eq!(reads.load(Ordering::Relaxed), 1);
            release_tx.send(()).unwrap();
            assert!(matches!(first.await, Err(Error::ReadFailed)));

            // A retry may start before the suspended follower consumes the old result.
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            *blob.started.lock() = Some(started_tx);
            *blob.release.lock() = Some(release_rx);
            let mut retry_buf = vec![0; PAGE_SIZE.get() as usize];
            let mut retry = Box::pin(cache_ref.read_after_miss(
                &blob,
                blob_id,
                UninitSlice::new(&mut retry_buf),
                0,
            ));
            assert!(poll!(&mut retry).is_pending());
            started_rx.await.unwrap();
            assert_eq!(reads.load(Ordering::Relaxed), 2);

            // Cancelling the old follower must leave the retry available for new readers to join.
            drop(stale);
            let mut joined_buf = vec![0; PAGE_SIZE.get() as usize];
            let mut joined = Box::pin(cache_ref.read_after_miss(
                &blob,
                blob_id,
                UninitSlice::new(&mut joined_buf),
                0,
            ));
            assert!(poll!(&mut joined).is_pending());
            assert_eq!(reads.load(Ordering::Relaxed), 2);
            release_tx.send(()).unwrap();
            assert!(matches!(retry.await, Err(Error::ReadFailed)));
            assert!(matches!(joined.await, Err(Error::ReadFailed)));
            assert_eq!(reads.load(Ordering::Relaxed), 2);
        });
    }

    #[test_traced]
    fn test_read_cached_many_all_cached() {
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
        let blob_id = cache_ref.next_id();
        let page0 = vec![0xAA; PAGE_SIZE.get() as usize];
        let page1 = vec![0xBB; PAGE_SIZE.get() as usize];

        // Populate two pages with distinct data.
        {
            let mut cache = cache_ref.cache.write();
            cache.cache(blob_id, &page0, 0);
            cache.cache(blob_id, &page1, 1);
        }

        let mut buf0 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut buf1 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut ranges: Vec<(&mut [u8], u64)> = vec![(&mut buf0, 0), (&mut buf1, PAGE_SIZE_U64)];

        cache_ref.read_cached_many(blob_id, &mut ranges);

        // All ranges served from cache, so the vec is now empty.
        assert!(ranges.is_empty());
        drop(ranges);

        // Buffers should contain the cached page data.
        assert!(buf0 == page0);
        assert!(buf1 == page1);
    }

    #[test_traced]
    fn test_read_cached_many_resumes_after_evicted_prefix() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(3));
            let blob_id = cache_ref.next_id();
            let page_size = PAGE_SIZE.get() as usize;
            cache_ref.cache(blob_id, &vec![0x11; page_size], 0);
            cache_ref.cache(blob_id, &vec![0x22; page_size], PAGE_SIZE_U64);

            let mut buf = vec![0; page_size + 8];
            let mut ranges = vec![(buf.as_mut_slice(), PAGE_SIZE_U64 - 3)];
            cache_ref.read_cached_many(blob_id, &mut ranges);
            assert_eq!(ranges.len(), 1);
            assert_eq!(ranges[0].1, PAGE_SIZE_U64 * 2);
            assert_eq!(ranges[0].0.len(), 5);

            // The destination owns copied bytes even after their source pages are evicted.
            cache_ref.clear();
            let mut physical_page = vec![0x33; page_size];
            let crc = Crc32::checksum(&physical_page);
            physical_page.extend_from_slice(&Checksum::new(PAGE_SIZE.get(), crc).to_bytes());
            let reads = Arc::new(AtomicUsize::new(0));
            let blob = Arc::new(ControlledBlob {
                started: Mutex::new(None),
                release: Mutex::new(None),
                reads: reads.clone(),
                result: ControlledBlobResult::Success(physical_page),
            });
            for (remaining, offset) in ranges {
                cache_ref
                    .read_after_miss(&blob, blob_id, UninitSlice::new(remaining), offset)
                    .await
                    .unwrap();
            }
            assert_eq!(reads.load(Ordering::Relaxed), 1);
            assert_eq!(&buf[..3], &[0x11; 3]);
            assert!(buf[3..3 + page_size].iter().all(|&byte| byte == 0x22));
            assert_eq!(&buf[3 + page_size..], &[0x33; 5]);
        });
    }

    #[test_traced]
    fn test_observed_miss_filled_before_completion() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1));
            let blob_id = cache_ref.next_id();
            let mut buf = [0; 8];
            assert_eq!(
                cache_ref.read_cached(blob_id, UninitSlice::new(&mut buf), 3),
                0
            );
            let reads = Arc::new(AtomicUsize::new(0));
            let blob = Arc::new(ControlledBlob {
                started: Mutex::new(None),
                release: Mutex::new(None),
                reads: reads.clone(),
                result: ControlledBlobResult::Error,
            });

            // Another reader may populate the page before the completion future is polled.
            let completion =
                cache_ref.read_after_miss(&blob, blob_id, UninitSlice::new(&mut buf), 3);
            cache_ref.cache(blob_id, &vec![0x44; PAGE_SIZE.get() as usize], 0);
            completion.await.unwrap();
            assert_eq!(reads.load(Ordering::Relaxed), 0);
            assert_eq!(buf, [0x44; 8]);
        });
    }

    #[test_traced]
    fn test_read_cached_many_none_cached() {
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
        let blob_id = cache_ref.next_id();

        let mut buf0 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut buf1 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut ranges: Vec<(&mut [u8], u64)> = vec![(&mut buf0, 0), (&mut buf1, PAGE_SIZE_U64)];

        // Empty cache: both ranges should miss and remain in the vec unchanged.
        cache_ref.read_cached_many(blob_id, &mut ranges);
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].1, 0);
        assert_eq!(ranges[1].1, PAGE_SIZE_U64);
    }

    #[test_traced]
    fn test_read_cached_many_scattered_misses() {
        // Verify that read_cached_many checks ALL ranges, not just up to the
        // first miss. Pages 0 and 2 are cached, page 1 is not.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
        let blob_id = cache_ref.next_id();

        let page0 = vec![0x11; PAGE_SIZE.get() as usize];
        let page2 = vec![0x33; PAGE_SIZE.get() as usize];
        {
            let mut cache = cache_ref.cache.write();
            cache.cache(blob_id, &page0, 0);
            // page 1 deliberately not cached
            cache.cache(blob_id, &page2, 2);
        }

        let mut buf0 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut buf1 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut buf2 = vec![0u8; PAGE_SIZE_U64 as usize];
        let mut ranges: Vec<(&mut [u8], u64)> = vec![
            (&mut buf0, 0),
            (&mut buf1, PAGE_SIZE_U64),
            (&mut buf2, PAGE_SIZE_U64 * 2),
        ];

        cache_ref.read_cached_many(blob_id, &mut ranges);

        // Only the page 1 miss should remain (page 2 is still processed despite
        // the earlier miss).
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].1, PAGE_SIZE_U64);
        drop(ranges);

        // Cached pages should have their data written to the buffers.
        assert!(buf0 == page0);
        assert!(buf2 == page2);
        // Missed page's buffer should be untouched (still zeroed).
        assert!(buf1.iter().all(|b| *b == 0));
    }

    /// Ranges sharing pages across several resolution chunks are served, including pages whose
    /// ranges straddle a chunk boundary and a short last chunk, and the ranges left unread keep
    /// their order.
    #[test_traced]
    fn test_read_cached_many_across_chunks() {
        const PER_PAGE: usize = 5;
        const { assert!(!RESOLVE_CHUNK.is_multiple_of(PER_PAGE)) };
        for page_size in [NZU16!(1024), NZU16!(100)] {
            let width = page_size.get() as usize;
            let pages = RESOLVE_CHUNK as u64 + 1;
            let cache_ref = CacheRef::new(page_size, NZUsize!(64));
            let blob_id = cache_ref.next_id();
            let byte = |page: u64, at: usize| (page as usize * 7 + at) as u8;

            // Cache every page but each third one.
            {
                let mut cache = cache_ref.cache.write();
                for page in (0..pages).filter(|page| page % 3 != 1) {
                    let bytes: Vec<u8> = (0..width).map(|at| byte(page, at)).collect();
                    cache.cache(blob_id, &bytes, page);
                }
            }

            // Read five short ranges from each page, more than three chunks in all. Five does not
            // divide the chunk size, so some pages' ranges straddle a chunk boundary, and the last
            // chunk is short.
            let len = width / (2 * PER_PAGE);
            let offsets: Vec<u64> = (0..pages)
                .flat_map(|page| {
                    (0..PER_PAGE).map(move |i| page * width as u64 + (i * 2 * len) as u64)
                })
                .collect();
            assert!(offsets.len() > 3 * RESOLVE_CHUNK);
            assert!(!offsets.len().is_multiple_of(RESOLVE_CHUNK));
            let mut bufs = vec![vec![0u8; len]; offsets.len()];
            let mut ranges: Vec<(&mut [u8], u64)> = bufs
                .iter_mut()
                .zip(&offsets)
                .map(|(buf, &offset)| (buf.as_mut_slice(), offset))
                .collect();
            cache_ref.read_cached_many(blob_id, &mut ranges);

            let unread: Vec<u64> = ranges.iter().map(|(_, offset)| *offset).collect();
            let missing: Vec<u64> = offsets
                .iter()
                .copied()
                .filter(|offset| offset / width as u64 % 3 == 1)
                .collect();
            assert_eq!(unread, missing);
            drop(ranges);
            for (buf, &offset) in bufs.iter().zip(&offsets) {
                let page = offset / width as u64;
                if page % 3 == 1 {
                    assert!(buf.iter().all(|&b| b == 0));
                    continue;
                }
                let at = (offset % width as u64) as usize;
                let expected: Vec<u8> = (at..at + len).map(|at| byte(page, at)).collect();
                assert_eq!(buf, &expected);
            }
        }
    }

    #[test_traced]
    fn test_read_cached_many_stale_hint_after_eviction() {
        // Insert one page past capacity so page 0 is evicted and its slot is reused for page 2.
        // Page 0's hint now points at a slot holding page 2's key, so the batched read must report
        // page 0 as a miss (never page 2's bytes) while still serving the live pages.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
        let blob_id = cache_ref.next_id();
        let page_size = PAGE_SIZE.get() as usize;
        {
            let mut cache = cache_ref.cache.write();
            for page in 0u64..3 {
                cache.cache(blob_id, &vec![page as u8 + 1; page_size], page);
            }
        }

        let mut bufs: Vec<Vec<u8>> = (0..3).map(|_| vec![0u8; page_size]).collect();
        let mut iter = bufs.iter_mut();
        let mut ranges: Vec<(&mut [u8], u64)> = (0..3u64)
            .map(|page| (iter.next().unwrap().as_mut_slice(), page * PAGE_SIZE_U64))
            .collect();
        cache_ref.read_cached_many(blob_id, &mut ranges);

        // Page 0 was evicted: it must be the one remaining miss, untouched.
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].1, 0);
        drop(ranges);
        assert!(bufs[0].iter().all(|b| *b == 0));
        assert_eq!(bufs[1], vec![2u8; page_size]);
        assert_eq!(bufs[2], vec![3u8; page_size]);
    }

    #[test_traced]
    fn test_read_cached_many_cross_blob_hint_collision() {
        // Two blobs whose salted ranges overlap share a hint entry, and the later insert
        // overwrites the earlier blob's hint. The hint only proposes a [cache::Cache] slot.
        // [cache::Cache::get_at] validates the full (blob, page) key, so each blob reads back its
        // own bytes (the clobbered one through the fallback lookup), never the other's.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));
        let blob_a = cache_ref.next_id();
        let blob_b = cache_ref.next_id();
        let page_size = PAGE_SIZE.get() as usize;
        let page_a = 5u64;
        let page_b = {
            let mut cache = cache_ref.cache.write();

            // Solve hint_index(blob_b, page_b) == hint_index(blob_a, page_a) for page_b.
            let mask = cache.hints.len() - 1;
            let page_b = (cache
                .hint_index(blob_a, page_a)
                .wrapping_sub(cache.hint_index(blob_b, 0))
                & mask) as u64;
            assert_eq!(
                cache.hint_index(blob_a, page_a),
                cache.hint_index(blob_b, page_b)
            );
            cache.cache(blob_a, &vec![0xAA; page_size], page_a);
            cache.cache(blob_b, &vec![0xBB; page_size], page_b);
            page_b
        };

        for (blob, page, byte) in [(blob_a, page_a, 0xAAu8), (blob_b, page_b, 0xBB)] {
            let mut buf = vec![0u8; page_size];
            let mut ranges: Vec<(&mut [u8], u64)> = vec![(&mut buf, page * PAGE_SIZE_U64)];
            cache_ref.read_cached_many(blob, &mut ranges);
            assert!(
                ranges.is_empty(),
                "blob {blob} page {page} should be cached"
            );
            drop(ranges);
            assert_eq!(buf, vec![byte; page_size]);
        }
    }

    #[test_traced]
    fn test_read_cached_many_sparse_page_number_keeps_hints_fixed() {
        // Hint memory is fixed at construction: caching at an extreme page number must not
        // grow any structure, and the page is still served through the hint path.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
        let blob_id = cache_ref.next_id();
        let page_size = PAGE_SIZE.get() as usize;
        let page_num = u64::MAX / PAGE_SIZE_U64 - 1;
        {
            let mut cache = cache_ref.cache.write();
            let hints = cache.hints.len();
            cache.cache(blob_id, &vec![0x5A; page_size], page_num);
            assert_eq!(cache.hints.len(), hints);
        }

        let mut buf = vec![0u8; page_size];
        let mut ranges: Vec<(&mut [u8], u64)> = vec![(&mut buf, page_num * PAGE_SIZE_U64)];
        cache_ref.read_cached_many(blob_id, &mut ranges);
        assert!(ranges.is_empty());
        drop(ranges);
        assert_eq!(buf, vec![0x5A; page_size]);
    }

    #[test]
    fn test_eviction_walks_resident_pages_only() {
        // An insert that displaces a page takes its slot out of the old blob's list, so evicting
        // a blob removes exactly its resident pages and leaves other blobs' pages in place. A
        // partial eviction keeps the pages at or above its bound.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));
        let page_size: usize = PAGE_SIZE.widen();
        let cached = |blob_id: u64, page: u64| {
            let mut probe = vec![0u8; page_size];
            cache_ref.read_cached(blob_id, UninitSlice::new(&mut probe), page * PAGE_SIZE_U64)
                == page_size
        };
        let resident =
            |blob_id: u64, pages: u64| (0..pages).filter(|&page| cached(blob_id, page)).count();
        let list_len = |blob_id: u64| {
            let cache = cache_ref.cache.read();
            let mut len = 0;
            let mut cursor = cache.residency.head(blob_id);
            while let Some(slot) = cursor {
                len += 1;
                cursor = cache.residency.next(slot);
            }
            len
        };

        // Fill the cache with blob 0, then let blob 1 displace at least one of its pages. Each
        // list's length equals its blob's resident page count.
        for page in 0..4 {
            cache_ref.cache(0, &vec![1; page_size], page * PAGE_SIZE_U64);
        }
        for page in 0..2 {
            cache_ref.cache(1, &vec![2; page_size], page * PAGE_SIZE_U64);
        }
        let (blob0, blob1) = (resident(0, 4), resident(1, 2));
        assert_eq!(blob0 + blob1, 4);
        assert!(blob0 < 4);
        assert_eq!((list_len(0), list_len(1)), (blob0, blob1));

        // Evicting blob 0 leaves blob 1's pages, and blob 0's list is gone.
        cache_ref.cache.write().evict_resident(0, u64::MAX);
        assert_eq!(resident(0, 4), 0);
        assert_eq!(resident(1, 2), blob1);
        assert_eq!((list_len(0), list_len(1)), (0, blob1));

        // A partial eviction of blob 2 below page 2 removes pages 0 and 1 and keeps page 2.
        for page in 0..3 {
            cache_ref.cache(2, &vec![3; page_size], page * PAGE_SIZE_U64);
        }
        assert!(cached(2, 0) && cached(2, 1) && cached(2, 2));
        cache_ref.evict(2, 2 * PAGE_SIZE_U64);
        assert!(!cached(2, 0) && !cached(2, 1) && cached(2, 2));
        assert_eq!(list_len(2), resident(2, 3));

        // The evicted pages stay out when cached again, a lower bound changes nothing, and
        // retiring the blob drops its bound.
        cache_ref.cache(2, &vec![3; page_size], 0);
        assert!(!cached(2, 0));
        cache_ref.evict(2, PAGE_SIZE_U64);
        assert!(!cached(2, 0) && cached(2, 2));
        cache_ref.cache(2, &vec![3; page_size], PAGE_SIZE_U64);
        assert!(!cached(2, 1));
        assert!(cache_ref.cache.read().pruned.contains_key(&2));
        cache_ref.retire(2);
        assert!(cache_ref.cache.read().pruned.is_empty());
    }

    /// Called with the lock released at each yield of an eviction.
    type EvictionHook = Box<dyn FnMut()>;

    thread_local! {
        /// The hook for evictions on this thread.
        static EVICTION_YIELD: RefCell<Option<EvictionHook>> = const { RefCell::new(None) };
    }

    /// Run this thread's [EVICTION_YIELD] hook, if any, with `cache` unlocked. Evictions the hook
    /// starts do not run it again.
    pub(super) fn eviction_yielded(cache: &mut RwLockWriteGuard<'_, Cache>) {
        let Some(mut hook) = EVICTION_YIELD.take() else {
            return;
        };
        RwLockWriteGuard::unlocked(cache, &mut hook);
        EVICTION_YIELD.set(Some(hook));
    }

    /// Prune the pages of `blob_id` below `below` while `churn` changes the cache at each yield,
    /// and return how often the prune yielded. Panics if it yields more often than a pass over
    /// every slot of the cache would.
    fn prune_with_churn(
        cache_ref: &CacheRef,
        blob_id: u64,
        below: u64,
        mut churn: impl FnMut() + 'static,
    ) -> usize {
        let max_yields = (cache_ref.cache.read().cache.capacity() - 1) / PAGES_PER_LOCK;
        let yields = Rc::new(Cell::new(0));
        let counted = yields.clone();
        EVICTION_YIELD.set(Some(Box::new(move || {
            counted.set(counted.get() + 1);
            assert!(
                counted.get() <= max_yields,
                "a prune must yield at most {max_yields} times"
            );
            churn();
        })));
        cache_ref.evict(blob_id, below);
        EVICTION_YIELD.set(None);
        yields.get()
    }

    impl CacheRef {
        /// Whether page `page` of blob `blob_id` is cached.
        pub(in super::super) fn is_cached(&self, blob_id: u64, page: u64) -> bool {
            let page_size: u64 = self.page_size.widen();
            let mut probe = vec![0u8; self.page_size.widen()];
            self.read_cached(blob_id, UninitSlice::new(&mut probe), page * page_size) == probe.len()
        }

        /// How many pages of retired blobs are still resident.
        pub(in super::super) fn retired_pages(&self) -> usize {
            let cache = self.cache.read();
            cache
                .retired
                .iter()
                .map(|&blob_id| cache.residency.len(blob_id))
                .sum()
        }
    }

    #[test]
    fn test_blob_eviction_yields_every_pages_per_lock() {
        // The bound covers as many pages as the cache has slots, so the prune checks every slot.
        // It yields after every PAGES_PER_LOCK slots and removes every page.
        let pages = 3 * PAGES_PER_LOCK + 1;
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(pages));
        cache_ref.cache(0, &vec![1; page_size * pages], 0);
        let bound: u64 = Widen::widen(pages);
        let yields = prune_with_churn(&cache_ref, 0, bound * PAGE_SIZE_U64, || {});
        assert_eq!(yields, 3);
        assert!(cache_ref.cache.read().residency.head(0).is_none());
        assert!((0..bound).all(|page| !cache_ref.is_cached(0, page)));
    }

    #[test]
    fn test_cache_pages_across_bound_caches_pages_at_or_above_it() {
        // One call inserts pages on both sides of the bound. Every page counts as consumed, but
        // only the pages at or above the bound are cached.
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(8));
        let lease = PageLease::new(cache_ref.clone());
        lease.evict(2 * PAGE_SIZE_U64);
        let data = vec![1; page_size * 4];
        assert_eq!(
            lease.cache_pages(data.chunks_exact(page_size), 0),
            data.len()
        );
        for page in 0..4 {
            assert_eq!(cache_ref.is_cached(lease.id(), page), page >= 2);
        }
        cache_ref.cache.read().check_residency();
    }

    #[test]
    fn test_partial_eviction_refuses_inserts_below_bound_while_yielding() {
        // Eviction records its bound before removing the blob's pages, so pages below the bound
        // that another thread caches while the removal yields are refused. The blob's list is too
        // long to walk and the bound covers as many pages as the cache has slots, so the eviction
        // checks every slot.
        let kept = PAGES_PER_LOCK + 1;
        let bound: u64 = Widen::widen(kept + 2);
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(kept + 2));

        // Fill every slot, then free slots 0 and 1. The scan passes both before yielding, so it
        // cannot remove pages inserted into them during the yield.
        cache_ref.cache(0, &vec![1; page_size * 2], 0);
        cache_ref.cache(0, &vec![1; page_size * kept], bound * PAGE_SIZE_U64);
        CacheRef::evict_range(cache_ref.cache.write(), 0, 0..2);
        {
            let cache = cache_ref.cache.read();
            assert!(cache.cache.key_at(0).is_none());
            assert!(cache.cache.key_at(1).is_none());
        }
        let kept_pages = || bound..bound + Widen::widen(kept);
        assert!(kept_pages().all(|page| cache_ref.is_cached(0, page)));

        // At the yield, another thread caches pages 0 and 1. Both lie below the bound, and the
        // only vacant slots are behind the scan, so only the bound keeps them out.
        let churn_ref = cache_ref.clone();
        let yields = prune_with_churn(&cache_ref, 0, bound * PAGE_SIZE_U64, move || {
            churn_ref.cache(0, &vec![2; page_size * 2], 0);
        });
        assert_eq!(yields, 1);

        // The pages below the bound stayed out, and every kept page remains.
        assert!(!cache_ref.is_cached(0, 0) && !cache_ref.is_cached(0, 1));
        assert!(kept_pages().all(|page| cache_ref.is_cached(0, page)));
        cache_ref.cache.read().check_residency();
    }

    #[test]
    fn test_prune_by_key_refuses_inserts_while_yielding() {
        // The bound covers fewer pages than are resident, so the prune removes them by key and
        // yields once halfway through.
        let covered = PAGES_PER_LOCK + 1;
        let resident = 2 * covered;
        let bound: u64 = Widen::widen(covered);
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(resident + 2));
        cache_ref.cache(0, &vec![1; page_size * resident], 0);

        // At the yield, another thread caches a page the prune removed, evicts and caches again the
        // last page it has yet to look up, and caches a page above the bound into a vacant slot.
        let churn_ref = cache_ref.clone();
        let above: u64 = Widen::widen(resident);
        let yields = prune_with_churn(&cache_ref, 0, bound * PAGE_SIZE_U64, move || {
            churn_ref.cache(0, &vec![2; page_size], 0);
            CacheRef::evict_range(churn_ref.cache.write(), 0, bound - 1..bound);
            churn_ref.cache(0, &vec![2; page_size], (bound - 1) * PAGE_SIZE_U64);
            churn_ref.cache(0, &vec![2; page_size], above * PAGE_SIZE_U64);
        });
        assert_eq!(yields, 1);

        // Every page below the bound is gone, and every page at or above it remains.
        assert!((0..bound).all(|page| !cache_ref.is_cached(0, page)));
        assert!((bound..=above).all(|page| cache_ref.is_cached(0, page)));
        cache_ref.cache.read().check_residency();
    }

    #[test]
    fn test_prune_during_earlier_prune_yield_keeps_larger_bound() {
        // The first prune removes its pages by key and yields once, with the last page it covers
        // still to look up.
        let covered = PAGES_PER_LOCK + 1;
        let resident = 2 * covered;
        let bound: u64 = Widen::widen(covered);
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(resident + 2));
        cache_ref.cache(0, &vec![1; page_size * resident], 0);

        // At the yield, a second prune advances the bound by two pages. It removes those two pages
        // and returns while the first prune's last page is still cached.
        let churn_ref = cache_ref.clone();
        let later = bound + 2;
        let yields = prune_with_churn(&cache_ref, 0, bound * PAGE_SIZE_U64, move || {
            churn_ref.evict(0, later * PAGE_SIZE_U64);
            let cache = churn_ref.cache.read();
            assert_eq!(cache.pruned.get(&0), Some(&later));
            assert_eq!(cache.residency.len(0), resident - PAGES_PER_LOCK - 2);
            assert!(cache.cache.contains(&(0, bound - 1)));
        });
        assert_eq!(yields, 1);

        // The later bound stays recorded. Every page below it is gone, and every page at or above
        // it remains.
        assert_eq!(cache_ref.cache.read().pruned.get(&0), Some(&later));
        assert!((0..later).all(|page| !cache_ref.is_cached(0, page)));
        assert!((later..Widen::widen(resident)).all(|page| cache_ref.is_cached(0, page)));
        cache_ref.cache.read().check_residency();
    }

    #[test]
    fn test_prune_walks_only_lists_one_lock_hold_can_visit() {
        let page_size: usize = PAGE_SIZE.widen();
        let fail = || panic!("the prune must not yield");

        // The blob has more resident pages than one lock hold may visit. A bound that advances by
        // one page removes that page by key, without yielding.
        let capacity = 3 * PAGES_PER_LOCK + 1;
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(capacity));
        cache_ref.cache(0, &vec![1; page_size * capacity], 0);
        for bound in 1..=2 {
            assert_eq!(
                prune_with_churn(&cache_ref, 0, bound * PAGE_SIZE_U64, fail),
                0
            );
            assert!(!cache_ref.is_cached(0, bound - 1) && cache_ref.is_cached(0, bound));
        }

        // A bound far past a blob's only resident page walks its one-slot list instead of checking
        // every slot, so the prune does not yield.
        let far = 1u64 << 40;
        cache_ref.cache(1, &vec![1; page_size], far * PAGE_SIZE_U64);
        assert_eq!(
            prune_with_churn(&cache_ref, 1, (far + 1) * PAGE_SIZE_U64, fail),
            0
        );
        assert!(!cache_ref.is_cached(1, far));
        cache_ref.cache.read().check_residency();

        // Each bound below covers more pages than the cache has slots. A list of PAGES_PER_LOCK
        // pages is walked without yielding. A list one page longer is not walked, so the prune
        // checks every slot and yields.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(capacity));
        let first: u64 = Widen::widen(capacity);
        for (blob_id, resident, yields) in [(0, PAGES_PER_LOCK, 0), (1, PAGES_PER_LOCK + 1, 3)] {
            cache_ref.cache(
                blob_id,
                &vec![1; page_size * resident],
                first * PAGE_SIZE_U64,
            );
            assert_eq!(cache_ref.cache.read().residency.len(blob_id), resident);
            let len: u64 = Widen::widen(resident);
            let below = (first + len) * PAGE_SIZE_U64;
            assert_eq!(prune_with_churn(&cache_ref, blob_id, below, || {}), yields);
            assert_eq!(cache_ref.cache.read().residency.len(blob_id), 0);
        }
        cache_ref.cache.read().check_residency();
    }

    #[test]
    fn test_cache_tracks_every_blob_id() {
        // No blob id is reserved, so pages of the lowest and highest ids are cached and leave
        // after their own blob is retired.
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(4));
        for blob_id in [0, u64::MAX] {
            cache_ref.cache(blob_id, &vec![1; page_size], 0);
            assert!(cache_ref.is_cached(blob_id, 0));
        }
        cache_ref.retire(0);
        cache_ref.cache(1, &vec![1; page_size], 0);
        assert!(!cache_ref.is_cached(0, 0) && cache_ref.is_cached(u64::MAX, 0));
        cache_ref.retire(u64::MAX);
        cache_ref.cache(1, &vec![1; page_size], PAGE_SIZE_U64);
        assert!(!cache_ref.is_cached(u64::MAX, 0));
    }

    #[test]
    fn test_dropping_last_lease_removes_no_pages() {
        // The blob has more resident pages than an eviction visits between yields, and a pruning
        // bound. Dropping its lease drops the bound without yielding or removing a page.
        let pages = 3 * PAGES_PER_LOCK + 1;
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(pages));
        let lease = PageLease::new(cache_ref.clone());
        let id = lease.id();
        lease.cache(&vec![1; page_size * pages], 0);
        lease.evict(PAGE_SIZE_U64);
        assert_eq!(cache_ref.cache.read().residency.len(id), pages - 1);
        assert_eq!(cache_ref.retired_pages(), 0);

        EVICTION_YIELD.set(Some(Box::new(|| panic!("the drop must not yield"))));
        drop(lease);
        EVICTION_YIELD.set(None);
        assert_eq!(cache_ref.retired_pages(), pages - 1);
        assert!(cache_ref.cache.read().pruned.is_empty());
        cache_ref.cache.read().check_residency();

        // A blob with no resident page leaves nothing behind.
        drop(PageLease::new(cache_ref.clone()));
        assert_eq!(cache_ref.cache.read().retired.len(), 1);
    }

    #[test]
    fn test_inserts_remove_retired_pages_before_taking_a_slot() {
        // A retired blob and a live blob fill the cache.
        let page_size: usize = PAGE_SIZE.widen();
        let page = vec![1u8; page_size];
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
        let retired = PageLease::new(cache_ref.clone());
        let live = PageLease::new(cache_ref.clone());
        let (retired_id, live_id) = (retired.id(), live.id());
        retired.cache(&vec![1; page_size * 12], 0);
        live.cache(&vec![1; page_size * 4], 0);
        drop(retired);
        assert_eq!(cache_ref.retired_pages(), 12);

        // Each page a new blob caches removes one retired page and takes a free slot, so the
        // retired pages leave one per insert and no page of a leased blob is displaced.
        let fresh = PageLease::new(cache_ref.clone());
        assert_ne!(fresh.id(), retired_id);
        for inserted in 1..=12u64 {
            fresh.cache(&page, (inserted - 1) * PAGE_SIZE_U64);
            assert_eq!(cache_ref.retired_pages(), 12 - inserted as usize);
            assert!((0..inserted).all(|page| cache_ref.is_cached(fresh.id(), page)));
            assert!((0..4).all(|page| cache_ref.is_cached(live_id, page)));
            cache_ref.cache.read().check_residency();
        }
        assert!((0..12).all(|page| !cache_ref.is_cached(retired_id, page)));

        // The next insert finds the retired blob without a page and forgets it.
        assert_eq!(cache_ref.cache.read().retired.len(), 1);
        live.cache(&page, 0);
        assert!(cache_ref.cache.read().retired.is_empty());
    }

    /// A Ghost hit is admitted to Main even when the insert just reclaimed a retired page from
    /// Small. With Main full, the insert evicts the Main page and leaves the reclaimed slot free.
    #[test]
    fn test_ghost_hit_into_full_main_evicts_despite_reclaimed_slot() {
        // Capacity two splits into one Small and one Main slot. The live blob's page 1 fills
        // Main, and the retired blob's page pushes the live blob's page 0 from Small to Ghost.
        let page_size: usize = PAGE_SIZE.widen();
        let page = vec![1u8; page_size];
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
        let live = PageLease::new(cache_ref.clone());
        let retired = PageLease::new(cache_ref.clone());
        let (live_id, retired_id) = (live.id(), retired.id());
        live.cache(&vec![1; page_size * 2], 0);
        retired.cache(&page, 0);
        assert!(!cache_ref.is_cached(live_id, 0));
        assert!(cache_ref.is_cached(live_id, 1));
        assert!(cache_ref.is_cached(retired_id, 0));
        drop(retired);
        assert_eq!(cache_ref.retired_pages(), 1);

        // Re-caching page 0 removes the retired page, then the Ghost hit takes Main from page 1
        // instead of the freed Small slot.
        live.cache(&page, 0);
        assert_eq!(cache_ref.retired_pages(), 0);
        assert!(cache_ref.is_cached(live_id, 0));
        assert!(!cache_ref.is_cached(live_id, 1));
        assert_eq!(cache_ref.cache.read().cache.len(), 1);
        cache_ref.cache.read().check_residency();
    }

    /// Marking a page expected can move it from Small into a full Main. With a retired page
    /// resident, the call removes that page first, so the move displaces no leased blob's page.
    #[test]
    fn test_expect_reclaims_a_retired_page_before_promotion() {
        // Capacity 20 splits into 2 Small and 18 Main slots. The live blob's first two pages
        // stay in Small, and its other pages and the retired blob's fill Main.
        let page_size: usize = PAGE_SIZE.widen();
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(20));
        let live = PageLease::new(cache_ref.clone());
        let retired = PageLease::new(cache_ref.clone());
        let live_id = live.id();
        live.cache(&vec![1; page_size * 10], 0);
        retired.cache(&vec![1; page_size * 10], 0);
        drop(retired);
        assert_eq!(cache_ref.retired_pages(), 10);

        // Reclaiming a retired page makes room in Main for page 0.
        assert!(cache_ref.cache.write().expect(live_id, 0));
        assert_eq!(cache_ref.cache.read().residency.len(live_id), 10);
        assert_eq!(cache_ref.retired_pages(), 9);
        cache_ref.cache.read().check_residency();

        // A miss leaves the retired pages alone.
        assert!(!cache_ref.cache.write().expect(live_id, 10));
        assert_eq!(cache_ref.retired_pages(), 9);
        assert_eq!(cache_ref.cache.read().residency.len(live_id), 10);
        cache_ref.cache.read().check_residency();
    }

    #[test]
    fn test_retired_blobs_are_reclaimed_oldest_first() {
        // Two blobs retire in turn. Inserts remove the first blob's page, and the insert that
        // finds the first blob empty goes on to remove a page of the second.
        let page_size: usize = PAGE_SIZE.widen();
        let page = vec![1u8; page_size];
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(8));
        let first = PageLease::new(cache_ref.clone());
        let second = PageLease::new(cache_ref.clone());
        let (first_id, second_id) = (first.id(), second.id());
        first.cache(&page, 0);
        second.cache(&vec![1; page_size * 2], 0);
        drop(first);
        drop(second);
        let resident = |blob_id| cache_ref.cache.read().residency.len(blob_id);

        let fresh = PageLease::new(cache_ref.clone());
        fresh.cache(&page, 0);
        assert_eq!((resident(first_id), resident(second_id)), (0, 2));
        fresh.cache(&page, PAGE_SIZE_U64);
        assert_eq!((resident(first_id), resident(second_id)), (0, 1));
        fresh.cache(&page, 2 * PAGE_SIZE_U64);
        assert_eq!(cache_ref.retired_pages(), 0);
        assert!((0..3).all(|page| cache_ref.is_cached(fresh.id(), page)));

        // An insert refused by its blob's pruning bound removes no retired page. An insert that
        // rewrites a resident page still removes one.
        let pruned = PageLease::new(cache_ref.clone());
        pruned.cache(&vec![1; page_size * 2], 0);
        let pruned_id = pruned.id();
        drop(pruned);
        fresh.evict(PAGE_SIZE_U64);
        fresh.cache(&page, 0);
        assert_eq!(resident(pruned_id), 2);
        fresh.cache(&page, PAGE_SIZE_U64);
        assert_eq!(resident(pruned_id), 1);
        cache_ref.cache.read().check_residency();
    }

    #[test_traced]
    fn test_warm_keeps_residency_exact() {
        deterministic::Runner::default().start(|context| async move {
            // Fill a 50-page cache with one blob's pages. Main holds 45 and Small the last 5 read.
            let blob = checksummed_blob(&context, 60).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(50));
            let first = PageLease::new(cache_ref.clone());
            let first_id = first.id();
            let mut byte = [0u8; 1];
            for page in 0..60 {
                first
                    .read_after_miss(&blob, UninitSlice::new(&mut byte), page * PAGE_SIZE_U64)
                    .await
                    .unwrap();
            }
            let resident = |blob_id| cache_ref.cache.read().residency.len(blob_id);
            assert_eq!(resident(first_id), 50);

            // Warming a page in Small exchanges its queue with a Main resident. Both keep
            // their slots and their places in the blob's list.
            let view = full_view(&blob, &first, 60);
            let small = [(55 * PAGE_SIZE_U64, 5 * PAGE_SIZE_U64)];
            assert_eq!(view.warm(&small).await.unwrap(), 0);
            assert_eq!(resident(first_id), 50);
            cache_ref.cache.read().check_residency();

            // Warming another blob's pages displaces the first blob's pages from their slots.
            let second = PageLease::new(cache_ref.clone());
            let second_id = second.id();
            let warmed = full_view(&blob, &second, 25);
            assert_eq!(warmed.warm(&[(0, 20 * PAGE_SIZE_U64)]).await.unwrap(), 20);
            assert_eq!((resident(first_id), resident(second_id)), (30, 20));
            cache_ref.cache.read().check_residency();

            // Once the first blob is retired, each warmed page first removes one of its pages.
            drop(first);
            let rest = [(20 * PAGE_SIZE_U64, 5 * PAGE_SIZE_U64)];
            assert_eq!(warmed.warm(&rest).await.unwrap(), 5);
            assert_eq!((resident(first_id), resident(second_id)), (25, 25));
            assert_eq!(cache_ref.retired_pages(), 25);
            cache_ref.cache.read().check_residency();
        });
    }

    #[test_traced]
    fn test_warm_once_keeps_residency_exact() {
        deterministic::Runner::default().start(|context| async move {
            // Fill a 100-page cache with one blob's pages. Small holds the last 10 read and Main
            // the 90 before them.
            let blob = checksummed_blob(&context, 110).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(100));
            let first = PageLease::new(cache_ref.clone());
            let first_id = first.id();
            let mut byte = [0u8; 1];
            for page in 0..110 {
                first
                    .read_after_miss(&blob, UninitSlice::new(&mut byte), page * PAGE_SIZE_U64)
                    .await
                    .unwrap();
            }
            let resident = |blob_id| cache_ref.cache.read().residency.len(blob_id);
            assert_eq!(resident(first_id), 100);

            // Warming resident pages in Main and Small once changes no slot's occupant.
            let view = full_view(&blob, &first, 110);
            let held = [
                (10 * PAGE_SIZE_U64, 2 * PAGE_SIZE_U64),
                (105 * PAGE_SIZE_U64, 3 * PAGE_SIZE_U64),
            ];
            assert_eq!(view.warm_once(&held).await.unwrap(), 0);
            assert_eq!(resident(first_id), 100);
            cache_ref.cache.read().check_residency();

            // Warming another blob's pages displaces the first blob's pages from their slots.
            let second = PageLease::new(cache_ref.clone());
            let second_id = second.id();
            let warmed = full_view(&blob, &second, 10);
            assert_eq!(
                warmed.warm_once(&[(0, 5 * PAGE_SIZE_U64)]).await.unwrap(),
                5
            );
            assert_eq!((resident(first_id), resident(second_id)), (95, 5));
            cache_ref.cache.read().check_residency();

            // Once the first blob is retired, each warmed page first removes one of its pages.
            drop(first);
            let rest = [(5 * PAGE_SIZE_U64, 5 * PAGE_SIZE_U64)];
            assert_eq!(warmed.warm_once(&rest).await.unwrap(), 5);
            assert_eq!((resident(first_id), resident(second_id)), (90, 10));
            assert_eq!(cache_ref.retired_pages(), 90);
            cache_ref.cache.read().check_residency();
        });
    }

    #[test_traced]
    fn test_warm_leaves_pruned_pages_out() {
        deterministic::Runner::default().start(|context| async move {
            let blob = checksummed_blob(&context, 20).await;
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(64));
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            lease.evict(5 * PAGE_SIZE_U64);

            // A warm below the bound reads nothing. A warm across it reads and caches only the
            // pages at or above it.
            let view = full_view(&blob, &lease, 20);
            assert_eq!(view.warm(&[(0, 5 * PAGE_SIZE_U64)]).await.unwrap(), 0);
            assert_eq!(view.warm(&[(0, 10 * PAGE_SIZE_U64)]).await.unwrap(), 5);
            for page in 0..10 {
                assert_eq!(is_cached(&cache_ref, id, page), page >= 5, "page {page}");
            }
            cache_ref.cache.read().check_residency();
        });
    }

    #[test_traced]
    fn test_warm_pruned_pages_do_not_consume_budget() {
        deterministic::Runner::default().start(|context| async move {
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(64));
            let limit: u64 = Widen::widen(cache_ref.main_capacity() / 2);
            let bound = limit + 1;
            let pages = bound + limit + 1;
            let blob = checksummed_blob(&context, pages).await;
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            lease.evict(bound * PAGE_SIZE_U64);

            // The pruned prefix exceeds the budget, but the warm spends it on the retained suffix.
            let view = full_view(&blob, &lease, pages);
            assert_eq!(
                view.warm(&[(0, pages * PAGE_SIZE_U64)]).await.unwrap(),
                limit as usize
            );
            for page in 0..pages {
                assert_eq!(
                    is_cached(&cache_ref, id, page),
                    (bound..bound + limit).contains(&page),
                    "page {page}"
                );
            }
            cache_ref.cache.read().check_residency();
        });
    }

    /// Assert that no reader could join a read of pages `pages` of the blob cached under `id`.
    fn assert_unshared(cache_ref: &CacheRef, id: u64, pages: Range<u64>) {
        let cache = cache_ref.cache.read();
        for page in pages {
            assert!(!cache.page_fetches.contains_key(&(id, page)));
            assert!(cache.batches.find_unpublished(id, page).is_none());
        }
    }

    #[test_traced]
    fn test_read_below_pruning_bound_bypasses_cache() {
        deterministic::Runner::default().start(|_| async move {
            const PAGES: u64 = 6;
            const BOUND: u64 = 3;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            lease.evict(BOUND * PAGE_SIZE_U64);
            let view = full_view(&blob, &lease, PAGES);

            // A read from inside page 1 to inside page 4 crosses the bound. While it reads its
            // pruned pages, the cache holds nothing another reader could join for them, and its
            // batch of pages 3 and 4 is already in flight.
            let start = PAGE_SIZE_U64 + 7;
            let mut buf = vec![0u8; 3 * PAGE_SIZE.get() as usize];
            {
                let mut read = pin!(view.read_into(&mut buf, start));
                assert!(poll!(read.as_mut()).is_pending());
                assert_unshared(&cache_ref, id, 0..BOUND);
                {
                    let cache = cache_ref.cache.read();
                    assert!(cache.batches.find_unpublished(id, BOUND).is_some());
                    assert!(cache.batches.find_unpublished(id, BOUND + 1).is_some());
                }
                open(&mut opens);
                read.await.unwrap();
            }
            for (i, byte) in buf.iter().enumerate() {
                assert_eq!(
                    *byte,
                    ((start + i as u64) / PAGE_SIZE_U64) as u8,
                    "byte {i}"
                );
            }

            // Only the pages at or above the bound were cached, and each page was read once.
            for page in 0..PAGES {
                assert_eq!(is_cached(&cache_ref, id, page), page == 3 || page == 4);
                assert_eq!(
                    blob.reads_of(page as usize),
                    usize::from((1..=4).contains(&page))
                );
            }

            // Reading the pruned pages again reads the blob again.
            let mut buf = vec![0u8; 2 * PAGE_SIZE.get() as usize];
            view.read_into(&mut buf, PAGE_SIZE_U64).await.unwrap();
            assert_eq!(buf[0], 1);
            assert_eq!(buf[buf.len() - 1], 2);
            assert_eq!(blob.reads_of(1), 2);
            assert_eq!(blob.reads_of(2), 2);
            assert!(!is_cached(&cache_ref, id, 1));
            cache_ref.cache.read().check_residency();
        });
    }

    #[test_traced]
    fn test_read_ranges_below_pruning_bound_bypass_cache() {
        deterministic::Runner::default().start(|_| async move {
            const PAGES: u64 = 6;
            const BOUND: u64 = 3;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            lease.evict(BOUND * PAGE_SIZE_U64);
            let view = full_view(&blob, &lease, PAGES);

            // Two ranges in pruned page 0, one crossing from pruned page 2 into page 3, and one
            // in page 5.
            let ranges = [
                (3, 4),
                (100, 8),
                (3 * PAGE_SIZE_U64 - 5, 10),
                (5 * PAGE_SIZE_U64 + 1, 6),
            ];
            let mut buf = vec![0u8; ranges.iter().map(|(_, len)| len).sum()];
            {
                let mut read = pin!(view.read_ranges_into(&mut buf, &ranges));
                assert!(poll!(read.as_mut()).is_pending());
                assert_unshared(&cache_ref, id, 0..BOUND);

                // The batch reading pages 3 and 5 through the cache is already in flight.
                {
                    let cache = cache_ref.cache.read();
                    assert!(cache.batches.find_unpublished(id, BOUND).is_some());
                }
                open(&mut opens);
                assert_eq!(read.await.unwrap(), 0);
            }
            let expected: Vec<u8> = ranges
                .iter()
                .flat_map(|&(offset, len)| {
                    (offset..offset + len as u64).map(|at| (at / PAGE_SIZE_U64) as u8)
                })
                .collect();
            assert_eq!(buf, expected);

            // The two ranges in page 0 shared one read of it, and no pruned page was cached.
            for page in 0..PAGES {
                assert_eq!(is_cached(&cache_ref, id, page), page == 3 || page == 5);
                assert_eq!(
                    blob.reads_of(page as usize),
                    usize::from([0, 2, 3, 5].contains(&page))
                );
            }
            cache_ref.cache.read().check_residency();
        });
    }

    #[rstest]
    #[case::read(false)]
    #[case::read_ranges(true)]
    fn test_prune_during_read_keeps_pruned_pages_out(#[case] batched: bool) {
        deterministic::Runner::default().start(|_| async move {
            const PAGES: u64 = 4;
            const BOUND: u64 = 3;
            let (blob, mut opens) = GatedBlob::new(PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(16));
            let lease = PageLease::new(cache_ref.clone());
            let id = lease.id();
            let view = full_view(&blob, &lease, PAGES);

            // The read starts before the prune, so it reads every page through the cache.
            let page_len = PAGE_SIZE.get() as usize;
            let mut buf = vec![0u8; PAGES as usize * page_len];
            {
                let mut read = pin!(async {
                    if batched {
                        let ranges: Vec<_> = (0..PAGES)
                            .map(|page| (page * PAGE_SIZE_U64, page_len))
                            .collect();
                        view.read_ranges_into(&mut buf, &ranges).await.map(|_| ())
                    } else {
                        view.read_into(&mut buf, 0).await
                    }
                });
                assert!(poll!(read.as_mut()).is_pending());
                assert_eq!(blob.reads_of(0), 1);

                // Prune while the read of page 0 is in flight, then let every read finish.
                lease.evict(BOUND * PAGE_SIZE_U64);
                open(&mut opens);
                read.await.unwrap();
            }
            for (i, byte) in buf.iter().enumerate() {
                assert_eq!(*byte, (i / page_len) as u8, "byte {i}");
            }

            // Only the page at the bound was cached.
            for page in 0..PAGES {
                assert_eq!(is_cached(&cache_ref, id, page), page == BOUND);
                assert_eq!(blob.reads_of(page as usize), 1);
            }
            cache_ref.cache.read().check_residency();
        });
    }

    impl Cache {
        /// Check that the residency lists mirror the cache. Each list visits only live slots of
        /// its blob, links each slot back to its predecessor, and spans its recorded length. Every
        /// live slot is in exactly one list, every free slot is unlinked, no page lies below its
        /// blob's pruning bound, and no retired blob keeps a bound.
        fn check_residency(&self) {
            let links = &self.residency.links;
            let mut listed = vec![false; links.len()];
            for (&blob_id, list) in &self.residency.lists {
                let mut prev = NONE;
                let mut len = 0;
                let mut cursor = Some(Widen::widen(list.head));
                while let Some(slot) = cursor {
                    assert!(!listed[slot], "slot {slot} must be listed once");
                    listed[slot] = true;
                    assert!(
                        matches!(self.cache.key_at(slot), Some(&(owner, _)) if owner == blob_id),
                        "slot {slot} must hold blob {blob_id}"
                    );
                    assert_eq!(links[slot].prev, prev, "slot {slot} must link back");
                    prev = u32::try_from(slot).unwrap();
                    len += 1;
                    cursor = self.residency.next(slot);
                }
                assert_eq!(
                    list.len, len,
                    "blob {blob_id} must record its list's length"
                );
            }
            for (slot, &link) in links.iter().enumerate() {
                if let Some(&(blob_id, page_num)) = self.cache.key_at(slot) {
                    assert!(listed[slot], "live slot {slot} must be in a list");
                    let bound = self.pruning_bound(blob_id);
                    assert!(page_num >= bound, "page {page_num} must not be pruned");
                } else {
                    assert_eq!(link, UNLINKED, "free slot {slot} must be unlinked");
                }
            }
            for blob_id in &self.retired {
                assert!(
                    !self.pruned.contains_key(blob_id),
                    "retired blob {blob_id} must not keep a bound"
                );
            }
        }
    }

    #[test]
    fn test_residency_mirrors_cache_under_random_operations() {
        // Random fills, prefetch fills, expectations, hits, removals, prunes, retirements, and
        // clears drive Clock2Q+ through Ghost admission and eviction at several small capacities,
        // so pages displace each other within and across blobs. Prunes both walk lists and remove
        // pages by key. A retired blob is replaced by one with a fresh id, as a reopened blob is.
        // The lists must mirror the cache after each operation, and a retired blob's pages only
        // leave.
        const BLOBS: usize = 3;
        const PAGES: u64 = 12;
        let page = vec![0u8; PAGE_SIZE.widen()];

        // Small promotes a page to Main only at capacities of 20 and above.
        for capacity in [1, 2, 3, 5, 8, 13, 20, 32] {
            let mut rng = TestRng::new(Widen::widen(capacity));
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(capacity));
            let mut ids: Vec<u64> = (0..BLOBS).map(|_| cache_ref.next_id()).collect();
            let mut retired: Vec<(u64, usize)> = Vec::new();
            for _ in 0..2_000 {
                let blob = rng.random_range(0..BLOBS);
                let blob_id = ids[blob];
                let page_num = rng.random_range(0..PAGES);
                match rng.random_range(0..100) {
                    0..35 => {
                        cache_ref.cache(blob_id, &page, page_num * PAGE_SIZE_U64);
                    }
                    35..45 => {
                        let mut cache = cache_ref.cache.write();
                        cache.cache_expected(blob_id, &page, page_num);
                    }
                    45..55 => {
                        cache_ref.cache.write().expect(blob_id, page_num);
                    }
                    55..80 => {
                        cache_ref.is_cached(blob_id, page_num);
                    }
                    80..92 => {
                        CacheRef::evict_range(
                            cache_ref.cache.write(),
                            blob_id,
                            page_num..page_num + 1,
                        );
                    }
                    92..96 => cache_ref.evict(blob_id, page_num * PAGE_SIZE_U64),
                    96..99 => {
                        cache_ref.retire(blob_id);
                        retired.push((blob_id, capacity));
                        ids[blob] = cache_ref.next_id();
                    }
                    _ => cache_ref.clear(),
                }
                let cache = cache_ref.cache.read();
                cache.check_residency();
                for (blob_id, resident) in &mut retired {
                    let now = cache.residency.len(*blob_id);
                    assert!(now <= *resident, "retired blob {blob_id} must not grow");
                    *resident = now;
                }
            }

            // As many inserts as the cache has slots remove every retired page, and one more
            // forgets the retired blobs.
            for page_num in 0..=Widen::widen(capacity) {
                cache_ref.cache(ids[0], &page, (PAGES + page_num) * PAGE_SIZE_U64);
            }
            let cache = cache_ref.cache.read();
            cache.check_residency();
            assert!(cache.retired.is_empty());
            assert!(
                retired
                    .iter()
                    .all(|&(blob_id, _)| cache.residency.len(blob_id) == 0)
            );
        }
    }

    #[test_traced]
    fn test_read_cached_many_serves_unhinted_page() {
        // A hint entry that does not name the page's slot leaves the cached page to the cache's
        // own lookup.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(2));
        let blob_id = cache_ref.next_id();
        let page_size = PAGE_SIZE.get() as usize;
        {
            let mut cache = cache_ref.cache.write();
            cache.cache(blob_id, &vec![0x5A; page_size], 3);
            let hint = cache.hint_index(blob_id, 3);
            let slot = Widen::widen(cache.hints[hint]);
            assert!(cache.cache.get_at(slot, &(blob_id, 3)).is_some());
            cache.hints[hint] = u32::MAX;
        }

        let mut buf = vec![0u8; page_size];
        let mut ranges: Vec<(&mut [u8], u64)> = vec![(&mut buf, 3 * PAGE_SIZE_U64)];
        cache_ref.read_cached_many(blob_id, &mut ranges);
        assert!(ranges.is_empty());
        drop(ranges);
        assert_eq!(buf, vec![0x5A; page_size]);
    }

    #[test_traced]
    fn test_hint_index_spaces_sequential_blobs() {
        // Sequential blob IDs take the top bits of the golden-ratio product, so moderate runs
        // across consecutive blobs stay disjoint.
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(256));
        let cache = &*cache_ref.cache.read();
        let indices: AHashSet<usize> = (0..8)
            .flat_map(|_| {
                let blob_id = cache_ref.next_id();
                (0..32).map(move |page_num| cache.hint_index(blob_id, page_num))
            })
            .collect();
        assert_eq!(indices.len(), 8 * 32);
    }

    #[test_traced]
    fn test_read_cached_many_evicted_page_is_a_miss() {
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(1));
        let blob_id = cache_ref.next_id();
        let page_size = PAGE_SIZE.get() as usize;
        let read_page = |page: u64| {
            let mut buf = vec![0u8; page_size];
            let mut ranges: Vec<(&mut [u8], u64)> = vec![(&mut buf, page * PAGE_SIZE_U64)];
            cache_ref.read_cached_many(blob_id, &mut ranges);
            let hit = ranges.is_empty();
            drop(ranges);
            hit.then_some(buf)
        };

        cache_ref.cache(blob_id, &vec![1; page_size], 0);
        assert_eq!(read_page(0), Some(vec![1; page_size]));

        // The one-page cache must evict page zero when page one arrives.
        cache_ref.cache(blob_id, &vec![2; page_size], PAGE_SIZE_U64);
        assert_eq!(read_page(0), None);
        assert_eq!(read_page(1), Some(vec![2; page_size]));

        // A reused slot must expose the replacement bytes through the hint path.
        cache_ref.cache(blob_id, &vec![0xCC; page_size], 0);
        assert_eq!(read_page(0), Some(vec![0xCC; page_size]));
        assert_eq!(read_page(1), None);
    }

    #[rstest]
    #[case::empty_read(vec![], 0, 0, 0)]
    #[case::single_cached_page(vec![0], 3, 5, 5)]
    #[case::cached_range_can_cross_pages(vec![0, 1], PAGE_SIZE_U64 - 2, 4, 4)]
    #[case::missing_first_page_reads_nothing(vec![1], 0, 4, 0)]
    #[case::missing_later_page_truncates_read(vec![0], PAGE_SIZE_U64 - 2, 4, 2)]
    fn test_read_cached(
        #[case] cached_pages: Vec<u64>,
        #[case] logical_offset: u64,
        #[case] len: usize,
        #[case] expected_count: usize,
    ) {
        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(10));
        let blob_id = cache_ref.next_id();
        let sentinel = 0xEE;
        let page_size = PAGE_SIZE.get() as usize;

        {
            let mut cache = cache_ref.cache.write();
            for page in cached_pages {
                // Use a distinct byte per page so cross-page reads prove both halves were copied.
                cache.cache(blob_id, &vec![page as u8 + 1; page_size], page);
            }
        }

        let mut buf = vec![sentinel; len];
        let count = cache_ref.read_cached(blob_id, UninitSlice::new(&mut buf), logical_offset);
        assert_eq!(count, expected_count);

        // The satisfied prefix holds cached bytes; everything past the first fault is untouched.
        assert_eq!(buf[..count], expected_cached_bytes(logical_offset, count));
        assert!(buf[count..].iter().all(|b| *b == sentinel));
    }

    /// Full pages below the tail of a [filled_view].
    const FILLED_PAGES: u64 = 4;

    /// Offset of the tail of a [filled_view].
    const FILLED_TAIL_OFFSET: u64 = FILLED_PAGES * PAGE_SIZE_U64;

    /// Byte no page or tail of these tests holds, used to prefill caller buffers.
    const STALE: u8 = 0xEE;

    /// The tail of a [filled_view].
    fn filled_tail() -> Vec<u8> {
        (0..300).map(|i| 0x80 + (i % 64) as u8).collect()
    }

    /// A view of [FILLED_PAGES] pages, page `i` filled with byte `i`, followed by `tail`.
    fn filled_view<'a, B: Blob>(
        blob: &'a Arc<B>,
        lease: &'a PageLease,
        tail: &'a [u8],
    ) -> View<'a, B> {
        View {
            blob,
            lease,
            size: FILLED_TAIL_OFFSET + tail.len() as u64,
            tail_offset: FILLED_TAIL_OFFSET,
            tail: Tail::Sealed(tail),
        }
    }

    /// The bytes a [filled_view] over `tail` holds at `offset..offset + len`.
    fn filled_bytes(tail: &[u8], offset: u64, len: usize) -> Vec<u8> {
        (offset..offset + len as u64)
            .map(|o| {
                o.checked_sub(FILLED_TAIL_OFFSET)
                    .map_or((o / PAGE_SIZE_U64) as u8, |in_tail| tail[in_tail as usize])
            })
            .collect()
    }

    /// An empty buffer of `capacity` bytes that all hold [STALE], like a reused buffer.
    fn stale_buf(capacity: usize) -> IoBufMut {
        let mut buf = IoBufMut::from(vec![STALE; capacity]);
        buf.clear();
        buf
    }

    /// Compare every byte `read_at` returns for the range. An unwritten byte is an
    /// uninitialized read, which Miri reports.
    async fn assert_read_at<B: Blob>(view: View<'_, B>, tail: &[u8], offset: u64, len: usize) {
        let got = view.read_at(offset, len).await.unwrap().coalesce();
        assert_eq!(got.as_ref(), filled_bytes(tail, offset, len));
    }

    /// Compare every byte `read_up_to` returns when asked for more than the range, into a
    /// buffer that holds [STALE] and into a new one. An unwritten byte keeps [STALE] in the
    /// first and is an uninitialized read, which Miri reports, in the second.
    async fn assert_read_up_to<B: Blob>(view: View<'_, B>, tail: &[u8], offset: u64, len: usize) {
        let want = len + 5;
        let available = (view.size - offset).min(want as u64) as usize;
        for buf in [stale_buf(want), IoBufMut::with_capacity(want)] {
            let result = view.read_up_to(offset, want, buf).await;
            if available == 0 {
                assert!(matches!(result, Err(Error::BlobInsufficientLength)));
                continue;
            }
            let (buf, read) = result.unwrap();
            assert_eq!(read, available);
            assert_eq!(buf.as_ref(), filled_bytes(tail, offset, available));
        }
    }

    /// Every byte `read_at` and `read_up_to` return was written, whichever of the tail, the
    /// cache, and the blob served it.
    #[commonware_macros::test_group("miri")]
    #[rstest]
    // A one-page cache evicts on every miss.
    #[case::one_page(1, &[])]
    // A larger cache starts cold.
    #[case::cold(8, &[])]
    // Alternate pages are cached, so hits and misses interleave within one read.
    #[case::alternate_pages_cached(8, &[0, 2])]
    #[test_traced]
    fn test_view_reads_write_every_returned_byte(
        #[case] capacity: usize,
        #[case] cached: &'static [u64],
    ) {
        deterministic::Runner::default().start(|_| async move {
            let tail = filled_tail();
            let size = FILLED_TAIL_OFFSET + tail.len() as u64;
            let ranges = [
                // Inside the tail, inside one page, and across a page boundary.
                (FILLED_TAIL_OFFSET + 7, 100),
                (0, PAGE_SIZE.get() as usize),
                (PAGE_SIZE_U64 - 3, 6),
                // Across the last page and the tail, and the whole blob.
                (FILLED_TAIL_OFFSET - 24, 74),
                (0, size as usize),
                // Empty, inside the blob and at its end.
                (5, 0),
                (size, 0),
            ];

            // Each read starts from a fresh cache holding only the `cached` pages.
            for (offset, len) in ranges {
                for up_to in [false, true] {
                    let (blob, mut opens) = GatedBlob::new(FILLED_PAGES as usize);
                    open(&mut opens);
                    let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(capacity));
                    let lease = PageLease::new(cache_ref.clone());
                    for &page in cached {
                        read_first_byte(&blob, &cache_ref, page).await.unwrap();
                    }
                    let view = filled_view(&blob, &lease, &tail);
                    if up_to {
                        assert_read_up_to(view, &tail, offset, len).await;
                    } else {
                        assert_read_at(view, &tail, offset, len).await;
                    }
                }
            }
        });
    }

    #[test_traced]
    fn test_view_read_at_batches_missing_pages() {
        deterministic::Runner::default().start(|context| async move {
            let (recording, recordings) = crate::mocks::RecordingContext::new(context);
            let blob = checksummed_blob(&recording, FILLED_PAGES).await;
            let lease = PageLease::new(CacheRef::new(PAGE_SIZE, NZUsize!(2)));
            let tail = filled_tail();
            let view = filled_view(&blob, &lease, &tail);

            // Cache the start of the read and a page between the two misses.
            for page in [0, 2] {
                assert_read_at(view, &tail, page * PAGE_SIZE_U64, 1).await;
            }
            assert!(recordings.snapshot().batches.is_empty());
            recordings.clear();

            // Both misses must share one batch, even when filling it evicts a resident page.
            assert_read_at(view, &tail, 7, view.size as usize - 7).await;
            let snapshot = recordings.snapshot();
            assert_eq!(snapshot.batches, [2]);
            assert_eq!(snapshot.reads, [ReadOptions::DONT_CACHE; 2]);

            // With no gaps, all four pages fit in one physical read.
            lease.cache_ref().clear();
            recordings.clear();
            assert_read_at(view, &tail, 7, view.size as usize - 7).await;
            let snapshot = recordings.snapshot();
            assert_eq!(snapshot.reads, [ReadOptions::DONT_CACHE]);
            assert!(snapshot.batches.is_empty());

            // A journal can merge adjacent records into one range. Its batch still
            // submits the four pages together so they can complete independently.
            lease.cache_ref().clear();
            recordings.clear();
            let len = view.size as usize - 7;
            let mut buf = vec![0; len];
            let hits = view.read_ranges_into(&mut buf, &[(7, len)]).await.unwrap();
            assert_eq!(hits, 0);
            assert_eq!(buf, filled_bytes(&tail, 7, len));
            assert_eq!(recordings.snapshot().batches, [4]);
        });
    }

    #[test_traced]
    fn test_view_read_at_checks_each_page_in_a_run() {
        deterministic::Runner::default().start(|_| async move {
            let (blob, mut opens) = GatedBlob::new(3);
            *blob.corrupt.lock() = Some(1);
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(3));
            let lease = PageLease::new(cache.clone());
            let view = full_view(&blob, &lease, 3);

            // A second reader needs only the page after the corrupt one.
            let mut all = pin!(view.read_at(0, view.size as usize));
            assert!(poll!(all.as_mut()).is_pending());
            let mut last = pin!(view.read_at(2 * PAGE_SIZE_U64, 1));
            assert!(poll!(last.as_mut()).is_pending());

            // The failed page stays out of the cache. The joiner still gets its valid page.
            open(&mut opens);
            assert!(matches!(all.await, Err(Error::InvalidChecksum)));
            assert!(!is_cached(&cache, lease.id(), 1));
            assert_eq!(last.await.unwrap().coalesce().as_ref(), &[2]);
            assert_eq!(blob.reads_of(2), 1);
        });
    }

    /// `read_at` served by another reader's fetch and batch still returns only written bytes.
    #[commonware_macros::test_group("miri")]
    #[test_traced]
    fn test_view_read_at_joins_other_readers() {
        deterministic::Runner::default().start(|_| async move {
            let tail = filled_tail();
            let len = FILLED_TAIL_OFFSET as usize + tail.len();
            let (blob, mut opens) = GatedBlob::new(FILLED_PAGES as usize);
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(8));
            let lease = PageLease::new(cache_ref.clone());
            let view = filled_view(&blob, &lease, &tail);

            // A fetch of page 0 and a batch of pages 1-3 are in flight.
            let mut fetch = pin!(read_first_byte(&blob, &cache_ref, 0));
            assert!(poll!(fetch.as_mut()).is_pending());
            let mut batch = pin!(read_first_bytes(&blob, &cache_ref, &[1, 2, 3]));
            assert!(poll!(batch.as_mut()).is_pending());

            // The read joins them instead of reading any page again.
            let mut read = pin!(view.read_at(0, len));
            assert!(poll!(read.as_mut()).is_pending());
            open(&mut opens);
            let got = read.await.unwrap().coalesce();
            assert_eq!(got.as_ref(), filled_bytes(&tail, 0, len));
            assert_eq!(fetch.await.unwrap(), 0);
            assert_eq!(batch.await.unwrap(), [1, 2, 3]);
            for page in 0..FILLED_PAGES as usize {
                assert_eq!(blob.reads_of(page), 1);
            }
        });
    }
}
