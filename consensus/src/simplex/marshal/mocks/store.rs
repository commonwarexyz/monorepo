use crate::{
    Heightable,
    simplex::{
        marshal::store::{Blocks, Certificates},
        types::Finalization,
    },
    types::Height,
};
use commonware_cryptography::Digestible;
use commonware_runtime::{Clock as _, Handle, deterministic};
use commonware_storage::archive::Identifier;
use commonware_utils::{channel::oneshot, sync::Mutex};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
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
    type Error = T::Error;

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

/// Wraps a certificate store so its syncs never reach the disk. A crash then loses every
/// finalization it buffered, and the block store keeps its synced writes.
pub(crate) struct WithheldSync<T> {
    inner: T,
    sync_started: Arc<AtomicBool>,
    /// Whether a sync reports that it finished. Marshal writes a certificate only after the
    /// previous certificate sync finishes, so a sync that stays pending admits one write.
    finishes: bool,
}

impl<T> WithheldSync<T> {
    /// Wraps the store so its syncs never complete.
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            sync_started: Arc::default(),
            finishes: false,
        }
    }

    /// Wraps the store so each sync reports that it finished, although it wrote nothing.
    pub(crate) fn finishing(inner: T) -> Self {
        Self {
            inner,
            sync_started: Arc::default(),
            finishes: true,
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
    type Error = T::Error;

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
        // started.
        self.sync_started.store(true, Ordering::Release);
        if self.finishes {
            return Ok(self);
        }
        std::future::pending().await
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        // Polling the returned handle marks the sync as started.
        let started = self.sync_started.clone();
        let finishes = self.finishes;
        let handle = Handle::from_future(async move {
            started.store(true, Ordering::Release);
            if finishes {
                return Ok(());
            }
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

/// Holds [`PacedStore`] reads while closed, so a test can act while a read is in flight.
#[derive(Clone, Default)]
pub(crate) struct ReadGate(Arc<Mutex<GateState>>);

#[derive(Default)]
struct GateState {
    closed: bool,
    waiters: Vec<oneshot::Sender<()>>,
}

impl ReadGate {
    pub(crate) fn close(&self) {
        self.0.lock().closed = true;
    }

    pub(crate) fn open(&self) {
        let mut state = self.0.lock();
        state.closed = false;
        for waiter in state.waiters.drain(..) {
            let _ = waiter.send(());
        }
    }

    /// Reads currently held at the gate.
    pub(crate) fn held(&self) -> usize {
        self.0.lock().waiters.len()
    }

    async fn pass(&self) {
        let released = {
            let mut state = self.0.lock();
            if !state.closed {
                return;
            }
            let (waiter, released) = oneshot::channel();
            state.waiters.push(waiter);
            released
        };
        let _ = released.await;
    }
}

/// A finalized-store wrapper that delays durability by `pace` of
/// deterministic time to model a slow sync: `sync` blocks the caller for
/// the pace, while `start_sync` returns immediately with a handle that
/// completes after the pace (like an archive with a non-blocking sync
/// path, e.g. [`commonware_storage::archive::prunable::Archive`]). Every
/// `get` waits at `gate`, then sleeps `read_pace`.
pub(crate) struct PacedStore<T> {
    pub(crate) inner: T,
    pub(crate) context: deterministic::Context,
    pub(crate) pace: Duration,
    pub(crate) read_pace: Duration,
    pub(crate) gate: ReadGate,
    /// Injects one certificate lookup error so the test can observe the mailbox retry.
    pub(crate) fail_next_read: Arc<AtomicBool>,
}

impl<T> PacedStore<T> {
    /// Hold at the gate, then sleep `read_pace`.
    async fn pace_read(&self) {
        self.gate.pass().await;
        if !self.read_pace.is_zero() {
            self.context.sleep(self.read_pace).await;
        }
    }
}

impl<T: Blocks> Blocks for PacedStore<T> {
    type Block = T::Block;
    type Error = T::Error;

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
        self.pace_read().await;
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

impl<T: Certificates<Error = commonware_storage::archive::Error>> Certificates for PacedStore<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Verifier = T::Verifier;
    type Error = T::Error;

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
        self.pace_read().await;
        if self.fail_next_read.swap(false, Ordering::Relaxed) {
            return Err(commonware_storage::archive::Error::RecordCorrupted);
        }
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
