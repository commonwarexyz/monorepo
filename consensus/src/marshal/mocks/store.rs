use crate::{
    Heightable,
    marshal::store::{Blocks, Certificates},
    simplex::types::Finalization,
    types::Height,
};
use commonware_cryptography::Digestible;
use commonware_runtime::{Clock as _, Handle, deterministic};
use commonware_storage::archive::Identifier;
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

/// A finalized-block store that records `put` and `get` calls in order and counts blocking
/// `sync` calls.
pub struct Recording<T: Blocks> {
    inner: T,
    ops: Arc<Mutex<Vec<Op>>>,
    syncs: Arc<AtomicUsize>,
    payload_address: fn(&T::Block) -> usize,
}

impl<T: Blocks> Recording<T> {
    /// Wraps `inner`, recording payload addresses with `payload_address`.
    pub fn new(inner: T, payload_address: fn(&T::Block) -> usize) -> Self {
        Self {
            inner,
            ops: Arc::new(Mutex::new(Vec::new())),
            syncs: Arc::default(),
            payload_address,
        }
    }

    /// Returns the shared operation log.
    pub fn ops(&self) -> Arc<Mutex<Vec<Op>>> {
        Arc::clone(&self.ops)
    }

    /// Returns the shared count of blocking `sync` calls.
    pub fn syncs(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.syncs)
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
        self.syncs.fetch_add(1, Ordering::Relaxed);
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

/// A certificate store call that [`WithheldSync`] passed to the store it wraps, recorded when
/// the call is made.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Passed {
    /// A blocking `sync`.
    Sync,
    /// A `prune` to this height.
    Prune(Height),
}

/// Wraps a certificate store and withholds its syncs. [`Self::new`] withholds blocking and pooled
/// syncs, so no sync reaches the store. [`Self::pooled`] withholds only pooled syncs and passes
/// blocking syncs to the store.
///
/// A withheld blocking sync never returns. A withheld pooled sync returns a handle that stays
/// pending until a test sends on its sender from [`Self::withheld`]. Sending completes the handle
/// without syncing the store, and dropping the sender leaves the handle pending.
pub(crate) struct WithheldSync<T> {
    inner: T,
    sync_started: Arc<AtomicBool>,
    withhold_blocking: bool,
    passed: Arc<Mutex<Vec<Passed>>>,
    withheld: Arc<Mutex<Vec<oneshot::Sender<()>>>>,
}

impl<T> WithheldSync<T> {
    /// Wraps the store so its blocking and pooled syncs are withheld.
    pub(crate) fn new(inner: T) -> Self {
        Self {
            inner,
            sync_started: Arc::default(),
            withhold_blocking: true,
            passed: Arc::default(),
            withheld: Arc::default(),
        }
    }

    /// Wraps the store so only its pooled syncs are withheld.
    pub(crate) fn pooled(inner: T) -> Self {
        Self {
            withhold_blocking: false,
            ..Self::new(inner)
        }
    }

    /// Returns a flag set when a sync begins waiting.
    pub(crate) fn sync_started(&self) -> Arc<AtomicBool> {
        self.sync_started.clone()
    }

    /// Returns the blocking syncs and prunes passed to the store, in call order.
    pub(crate) fn passed(&self) -> Arc<Mutex<Vec<Passed>>> {
        self.passed.clone()
    }

    /// Returns the senders of the withheld pooled syncs, in call order.
    pub(crate) fn withheld(&self) -> Arc<Mutex<Vec<oneshot::Sender<()>>>> {
        self.withheld.clone()
    }
}

impl<T: Certificates> Certificates for WithheldSync<T> {
    type BlockDigest = T::BlockDigest;
    type Commitment = T::Commitment;
    type Scheme = T::Scheme;
    type Error = T::Error;

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Scheme, Self::Commitment>,
    ) -> Result<Self, Self::Error> {
        self.inner = self.inner.put(height, digest, finalization).await?;
        Ok(self)
    }

    async fn sync(mut self) -> Result<Self, Self::Error> {
        // Record that the sync began, so a test can tell a stalled sync from one that never
        // started. A withheld blocking sync never returns.
        self.sync_started.store(true, Ordering::Release);
        if self.withhold_blocking {
            return std::future::pending().await;
        }

        // Only pooled syncs are withheld, so this sync reaches the store.
        self.passed.lock().push(Passed::Sync);
        self.inner = self.inner.sync().await?;
        Ok(self)
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), Self::Error> {
        // The first poll of the returned handle marks the sync as started. The handle then stays
        // pending until a test sends on its sender, and stays pending if the sender is dropped.
        let started = self.sync_started.clone();
        let (release, released) = oneshot::channel();
        self.withheld.lock().push(release);
        let handle = Handle::from_future(async move {
            started.store(true, Ordering::Release);
            if released.await.is_err() {
                std::future::pending::<()>().await;
            }
            Ok(())
        });
        Ok((self, handle))
    }

    async fn get(
        &self,
        id: Identifier<'_, Self::BlockDigest>,
    ) -> Result<Option<Finalization<Self::Scheme, Self::Commitment>>, Self::Error> {
        self.inner.get(id).await
    }

    async fn has(&self, height: Height) -> Result<bool, Self::Error> {
        self.inner.has(height).await
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.passed.lock().push(Passed::Prune(min));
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
    type Scheme = T::Scheme;
    type Error = T::Error;

    async fn put(
        mut self,
        height: Height,
        digest: Self::BlockDigest,
        finalization: &Finalization<Self::Scheme, Self::Commitment>,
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
    ) -> Result<Option<Finalization<Self::Scheme, Self::Commitment>>, Self::Error> {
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
