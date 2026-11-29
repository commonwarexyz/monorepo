use crate::{
    Heightable,
    marshal::store::{Blocks, Certificates},
    simplex::types::Finalization,
    types::Height,
};
use commonware_cryptography::Digestible;
use commonware_runtime::{Clock as _, Handle, deterministic};
use commonware_storage::archive::Identifier;
use commonware_utils::sync::Mutex;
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

/// Wraps a block store and keeps the block at one height out of the store it wraps. This models
/// a write whose archive section did not sync before a stop: the block is readable while the
/// process runs, and it is gone when the store is reopened.
///
/// Until then the store answers every read as if the block were stored. The block is returned
/// by height and by digest, and its height counts in `last_index`, `next_gap` and
/// `missing_items`.
pub(crate) struct LostWrite<T: Blocks> {
    inner: T,
    height: Height,
    block: Option<(<T::Block as Digestible>::Digest, T::Block)>,
}

impl<T: Blocks> LostWrite<T> {
    /// Wraps the store so the block put at `height` never reaches it.
    pub(crate) const fn new(inner: T, height: Height) -> Self {
        Self {
            inner,
            height,
            block: None,
        }
    }
}

impl<T: Blocks> Blocks for LostWrite<T> {
    type Block = T::Block;
    type Error = T::Error;

    async fn put(
        mut self,
        digest: <Self::Block as Digestible>::Digest,
        block: &Self::Block,
    ) -> Result<Self, Self::Error> {
        // Hold the block at the chosen height here. Every other block reaches the store.
        if block.height() == self.height {
            self.block = Some((digest, block.clone()));
            return Ok(self);
        }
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
        match (&self.block, &id) {
            (Some((_, block)), Identifier::Index(index)) if *index == self.height.get() => {
                Ok(Some(block.clone()))
            }
            (Some((digest, block)), Identifier::Key(key)) if *key == digest => {
                Ok(Some(block.clone()))
            }
            _ => self.inner.get(id).await,
        }
    }

    async fn prune(mut self, min: Height) -> Result<Self, Self::Error> {
        self.inner = self.inner.prune(min).await?;
        Ok(self)
    }

    fn missing_items(&self, start: Height, max: usize) -> Vec<Height> {
        // Collect the heights of each gap that has a stored range above it, lowest first, as the
        // wrapped store does, with the held height counted as stored.
        let mut missing = Vec::new();
        let mut cursor = start;
        while let (end, Some(next)) = self.next_gap(cursor) {
            let first = end.map_or(cursor, Height::next);
            for height in first.get()..next.get() {
                if missing.len() == max {
                    return missing;
                }
                missing.push(Height::new(height));
            }
            cursor = next;
        }
        missing
    }

    fn next_gap(&self, value: Height) -> (Option<Height>, Option<Height>) {
        let (end, next) = self.inner.next_gap(value);
        if self.block.is_none() {
            return (end, next);
        }

        // The range that holds the held height ends where the stored range just above it ends.
        // A stored range that ends just below the held height, and the held height itself, end
        // there too.
        let held = self.height;
        let held_end = self.inner.next_gap(held.next()).0.unwrap_or(held);
        let end = match end {
            Some(end) if end.next() == held => Some(held_end),
            None if value == held => Some(held_end),
            end => end,
        };

        // The next range starts at the held height when that height is above this range and the
        // height below it is not stored. Otherwise it starts where the next stored range starts.
        let from = end.unwrap_or(value);
        let stored = self.inner.next_gap(from).1;
        let starts = held > from
            && held
                .previous()
                .is_none_or(|below| self.inner.next_gap(below).0.is_none());
        let next = if starts {
            Some(stored.map_or(held, |next| next.min(held)))
        } else {
            stored
        };
        (end, next)
    }

    fn last_index(&self) -> Option<Height> {
        let held = self.block.as_ref().map(|_| self.height);
        self.inner.last_index().max(held)
    }
}
