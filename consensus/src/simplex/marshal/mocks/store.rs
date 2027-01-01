use crate::{
    Heightable,
    simplex::{
        marshal::store::{BlockReader, Blocks, CertificateReader, Certificates},
        types::Finalization,
    },
    types::Height,
};
use commonware_cryptography::Digestible;
use commonware_runtime::{Clock as _, Handle, deterministic};
use commonware_storage::{Error as StorageError, archive::Identifier};
use commonware_utils::{channel::oneshot, sync::Mutex};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

/// A finalized-block store operation observed by [`Recording`].
#[derive(Debug, PartialEq, Eq)]
pub enum Op {
    /// A `put` of the block at this height and the payload address passed to storage.
    Put(Height, usize),
    /// A `get` by height, or by digest when `None`.
    Get(Option<Height>),
}

/// A finalized-block store that records `put` and `get` calls in order.
pub struct Recording<T: Blocks> {
    inner: T,
    ops: Arc<Mutex<Vec<Op>>>,
    payload_address: fn(&T::Block) -> usize,
}

impl<T: Blocks> Recording<T> {
    /// Wraps `inner`, recording payload addresses with `payload_address`.
    pub fn new(inner: T, payload_address: fn(&T::Block) -> usize) -> Self {
        Self {
            inner,
            ops: Arc::new(Mutex::new(Vec::new())),
            payload_address,
        }
    }

    /// Returns the shared operation log.
    pub fn ops(&self) -> Arc<Mutex<Vec<Op>>> {
        Arc::clone(&self.ops)
    }
}

impl<T: Blocks> Blocks for Recording<T> {
    type Block = T::Block;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        self.ops
            .lock()
            .push(Op::Put(block.height(), (self.payload_address)(block)));
        self.inner = self.inner.put(digest, block).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        let height = match &id {
            Identifier::Index(index) => Some(Height::new(*index)),
            Identifier::Key(_) => None,
        };
        self.ops.lock().push(Op::Get(height));
        self.inner.get(id).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.inner.missing_items(start, max)
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        self.inner.next_gap(value)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }
}

/// Wraps a certificate store so it lists its ranges from the highest to the lowest.
pub struct DescendingRanges<T>(pub T);

impl<T: Certificates> Certificates for DescendingRanges<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.0.reader()
    }

    async fn put(
        self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        self.0.put(height, digest, finalization).await.map(Self)
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        self.0.sync().await.map(Self)
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        let (inner, handle) = self.0.start_sync().await?;
        Ok((Self(inner), handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        self.0.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.0.has(height).await
    }

    async fn prune(self, min: Height) -> Result<Self, Self::Error> {
        self.0.prune(min).await.map(Self)
    }

    fn last_index(&self) -> Option<Height> {
        self.0.last_index()
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        let mut ranges: Vec<_> = self.0.ranges_from(from).collect();
        ranges.sort_unstable();
        ranges.into_iter().rev()
    }
}

/// Wraps a certificate store so its syncs never complete. A crash then loses every
/// finalization it buffered, and the block store keeps its synced writes.
pub(crate) struct WithheldSync<T> {
    inner: T,
    sync_started: Arc<AtomicBool>,
}

impl<T> WithheldSync<T> {
    /// Wraps the store without changing its reads or buffered writes.
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            sync_started: Arc::default(),
        }
    }

    /// Returns a flag set when a sync begins waiting.
    pub(crate) fn sync_started(&self) -> Arc<AtomicBool> {
        self.sync_started.clone()
    }
}

impl<T: Certificates> Certificates for WithheldSync<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(height, digest, finalization).await?;
        Ok(self)
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        // Record that the sync began, so a test can tell a stalled sync from one that never
        // started, and never complete it.
        self.sync_started.store(true, Ordering::Release);
        std::future::pending().await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        // Polling the returned handle marks the sync as started. The handle then stays pending.
        let started = self.sync_started.clone();
        let handle = Handle::from_future(async move {
            started.store(true, Ordering::Release);
            std::future::pending().await
        });
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        self.inner.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.inner.has(height).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        self.inner.ranges_from(from)
    }
}

/// A finalized-store wrapper that delays durability by `pace` of
/// deterministic time to model a slow sync: `sync` blocks the caller for
/// the pace, while `start_sync` returns immediately with a handle that
/// completes after the pace (like an archive with a non-blocking sync
/// path, e.g. [`commonware_storage::archive::prunable::Archive`]).
pub(crate) struct PacedStore<T> {
    pub(crate) inner: T,
    pub(crate) context: deterministic::Context,
    pub(crate) pace: Duration,
}

impl<T: Blocks> Blocks for PacedStore<T> {
    type Block = T::Block;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(digest, block).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.context.sleep(self.pace).await;
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        let sleep = self.context.sleep(self.pace);
        Ok((
            self,
            Handle::from_future(async move {
                sleep.await;
                handle.await
            }),
        ))
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        self.inner.get(id).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.inner.missing_items(start, max)
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        self.inner.next_gap(value)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }
}

impl<T: Certificates> Certificates for PacedStore<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Reader = T::Reader;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        self.inner.reader()
    }

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(height, digest, finalization).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.context.sleep(self.pace).await;
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        let sleep = self.context.sleep(self.pace);
        Ok((
            self,
            Handle::from_future(async move {
                sleep.await;
                handle.await
            }),
        ))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        self.inner.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.inner.has(height).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        self.inner.ranges_from(from)
    }
}

/// Holds its callers while closed, so a test can act while a store call is in flight.
#[derive(Clone, Default)]
pub(crate) struct Gate(Arc<Mutex<GateState>>);

#[derive(Default)]
struct GateState {
    closed: bool,
    held: Vec<oneshot::Sender<()>>,
}

impl Gate {
    /// Holds every later caller until the gate opens.
    pub(crate) fn close(&self) {
        self.0.lock().closed = true;
    }

    /// Releases the held callers and lets later ones pass.
    pub(crate) fn open(&self) {
        let mut state = self.0.lock();
        state.closed = false;
        for held in state.held.drain(..) {
            let _ = held.send(());
        }
    }

    /// Returns the number of callers that arrived at the closed gate since it last opened. A
    /// caller that was cancelled while it waited is still counted.
    pub(crate) fn held(&self) -> usize {
        self.0.lock().held.len()
    }

    /// Waits while the gate is closed.
    async fn pass(&self) {
        let released = {
            let mut state = self.0.lock();
            if !state.closed {
                return;
            }
            let (held, released) = oneshot::channel();
            state.held.push(held);
            released
        };
        let _ = released.await;
    }
}

/// The handles a test keeps to steer a [`Held`] store and its readers.
#[derive(Clone, Default)]
pub(crate) struct Controls {
    /// Holds `sync` and `start_sync` before they reach the store.
    pub(crate) sync: Gate,
    /// Holds `prune` before it reaches the store.
    pub(crate) prune: Gate,
    /// Holds every reader `get` before it reaches the store's reader.
    pub(crate) read: Gate,
    /// Holds the actor's block lookup before it reaches the archive.
    pub(crate) block_lookup: Gate,
    /// Fails the next reader `get`.
    pub(crate) fail_read: Arc<AtomicBool>,
    /// Interrupts the next reader `get` as if the storage worker closed.
    pub(crate) close_read: Arc<AtomicBool>,
    /// Counts the reader `get` calls.
    pub(crate) reads: Arc<AtomicUsize>,
    /// Counts the readers that are alive.
    pub(crate) readers: Arc<AtomicUsize>,
}

/// A finalized store with gates, failure injection and read counters for tests.
pub(crate) struct Held<T> {
    inner: T,
    controls: Controls,
}

impl<T> Held<T> {
    /// Wraps the store with every gate open.
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            controls: Controls::default(),
        }
    }

    /// Returns the handles that steer this store and its readers.
    pub(crate) fn controls(&self) -> Controls {
        self.controls.clone()
    }
}

/// The error of a [`HeldReader`] read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadError<E> {
    #[error("injected read failure")]
    Injected,
    #[error("reader closed")]
    Closed,
    #[error(transparent)]
    Store(E),
}

impl<E: StorageError> StorageError for ReadError<E> {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Injected => false,
            Self::Closed => true,
            Self::Store(err) => err.is_closed_or_aborted(),
        }
    }
}

/// Reads through a [`Held`] store's reader under its [`Controls`].
pub(crate) struct HeldReader<R> {
    inner: R,
    controls: Controls,
}

impl<R> HeldReader<R> {
    fn new(inner: R, controls: Controls) -> Self {
        controls.readers.fetch_add(1, Ordering::AcqRel);
        Self { inner, controls }
    }

    /// Takes the injected failure, if one is armed.
    fn fail<E>(&self) -> Result<(), ReadError<E>> {
        if self.controls.fail_read.swap(false, Ordering::AcqRel) {
            return Err(ReadError::Injected);
        }
        if self.controls.close_read.swap(false, Ordering::AcqRel) {
            return Err(ReadError::Closed);
        }
        Ok(())
    }
}

impl<R> Drop for HeldReader<R> {
    fn drop(&mut self) {
        self.controls.readers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<R: CertificateReader> CertificateReader for HeldReader<R> {
    type Commitment = R::Commitment;
    type Verifier = R::Verifier;
    type Error = ReadError<R::Error>;

    async fn get(
        &self,
        height: Height,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        self.controls.reads.fetch_add(1, Ordering::AcqRel);
        self.controls.read.pass().await;
        self.fail()?;
        self.inner.get(height).await.map_err(ReadError::Store)
    }
}

impl<R: BlockReader> BlockReader for HeldReader<R> {
    type Block = R::Block;
    type Error = ReadError<R::Error>;

    async fn get(&self, height: Height) -> Result<Option<Self::Block>, Self::Error> {
        self.controls.reads.fetch_add(1, Ordering::AcqRel);
        self.controls.read.pass().await;
        self.fail()?;
        self.inner.get(height).await.map_err(ReadError::Store)
    }
}

impl<T: Blocks> Blocks for Held<T> {
    type Block = T::Block;
    type Reader = HeldReader<T::Reader>;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        HeldReader::new(self.inner.reader(), self.controls.clone())
    }

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(digest, block).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.controls.sync.pass().await;
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        self.controls.sync.pass().await;
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, <Self::Block as Digestible>::Digest>,
    ) -> Result<Option<Self::Block>, Self::Error> {
        self.controls.block_lookup.pass().await;
        self.inner.get(id).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.controls.prune.pass().await;
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        self.inner.missing_items(start, max)
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        self.inner.next_gap(value)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }
}

impl<T: Certificates> Certificates for Held<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Reader = HeldReader<T::Reader>;
    type Error = T::Error;

    fn reader(&self) -> Self::Reader {
        HeldReader::new(self.inner.reader(), self.controls.clone())
    }

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Verifier, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(height, digest, finalization).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        self.controls.sync.pass().await;
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(mut self) -> Result<(Self, Handle<()>), Self::Error> {
        self.controls.sync.pass().await;
        let handle;
        (self.inner, handle) = self.inner.start_sync().await?;
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Verifier, Self::Commitment>>, Self::Error> {
        self.inner.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.inner.has(height).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.controls.prune.pass().await;
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn last_index(&self) -> Option<Height> {
        self.inner.last_index()
    }

    fn ranges_from(&self, from: Height) -> impl Iterator<Item = (Height, Height)> {
        self.inner.ranges_from(from)
    }
}
