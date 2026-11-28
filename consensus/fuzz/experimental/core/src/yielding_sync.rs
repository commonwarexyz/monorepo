//! A storage context whose durability operations wait a fixed number of scheduler turns.
//!
//! The deterministic runtime completes a blob sync in the poll that starts it, so a task can
//! never be aborted while a sync is in flight. [`YieldingSyncContext`] wraps a context and makes
//! every [`Blob::sync`], and every [`Blob::write_at`] with [`WriteOptions::SYNC`], return
//! `Pending` a fixed number of times before the wrapped blob receives the call. An abort that
//! lands inside that wait leaves the wrapped blob untouched, as a crash during a real sync does.
//!
//! The number of turns comes from a thread-local mode set with [`scope`]. With zero turns the
//! wrapper forwards every call in the same poll.

use commonware_runtime::{
    Blob, BlobVersion, Clock, Error, Handle, IoBufs, IoBufsMut, Metrics, Name, ReadOptions,
    Spawner, Storage, Supervisor, WriteOptions, reschedule,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use governor::clock::{Clock as GovernorClock, ReasonablyRealtime};
use rand::{TryCryptoRng, TryRng};
use std::{cell::Cell, future::Future, ops::RangeInclusive, time::SystemTime};

/// Scheduler turns a durability operation waits before it reaches the wrapped blob, in the
/// drivers that turn the mode on.
pub const SYNC_SUSPEND_TURNS: u32 = 32;

thread_local! {
    static TURNS: Cell<u32> = const { Cell::new(0) };
}

/// Turns in force on this thread (0 = mode off).
pub fn turns() -> u32 {
    TURNS.with(Cell::get)
}

/// Sets [`turns`] to `turns` on this thread until the returned guard drops. The guard restores
/// the previous value, also when the thread unwinds.
#[must_use = "the mode ends when the guard drops"]
pub fn scope(turns: u32) -> Scope {
    let previous = TURNS.with(|cell| cell.replace(turns));
    Scope { previous }
}

/// Guard of [`scope`]: restores the previous number of turns on drop.
pub struct Scope {
    previous: u32,
}

impl Drop for Scope {
    fn drop(&mut self) {
        TURNS.with(|cell| cell.set(self.previous));
    }
}

/// Returns `Pending` `turns` times, waking itself each time, then completes.
async fn suspend(turns: u32) {
    for _ in 0..turns {
        reschedule().await;
    }
}

/// Context wrapper whose blobs wait `turns` scheduler turns before each durability operation.
///
/// Every runtime trait is forwarded to the wrapped context. Derived contexts (`child`,
/// `with_attribute`, `shared`, `dedicated`, and the context a spawned task receives) keep
/// the same `turns`.
#[derive(Clone)]
pub struct YieldingSyncContext<E> {
    inner: E,
    turns: u32,
}

impl<E> YieldingSyncContext<E> {
    /// Wraps `inner`; its blobs wait `turns` turns before each durability operation.
    pub const fn new(inner: E, turns: u32) -> Self {
        Self { inner, turns }
    }
}

impl<E: Supervisor> Supervisor for YieldingSyncContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            turns: self.turns,
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            turns: self.turns,
        }
    }
}

impl<E: Clock> Clock for YieldingSyncContext<E> {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(
        &self,
        duration: std::time::Duration,
    ) -> impl Future<Output = ()> + Send + 'static + use<E> {
        self.inner.sleep(duration)
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<E> {
        self.inner.sleep_until(deadline)
    }
}

impl<E: Clock> GovernorClock for YieldingSyncContext<E> {
    type Instant = SystemTime;

    fn now(&self) -> Self::Instant {
        self.current()
    }
}

impl<E: Clock> ReasonablyRealtime for YieldingSyncContext<E> {}

impl<E: Metrics> Metrics for YieldingSyncContext<E> {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl<E: TryRng> TryRng for YieldingSyncContext<E> {
    type Error = E::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.inner.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.inner.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.try_fill_bytes(dest)
    }
}

impl<E: TryCryptoRng> TryCryptoRng for YieldingSyncContext<E> {}

impl<E: Spawner> Spawner for YieldingSyncContext<E> {
    fn shared(mut self, blocking: bool) -> Self {
        self.inner = self.inner.shared(blocking);
        self
    }

    fn dedicated(mut self) -> Self {
        self.inner = self.inner.dedicated();
        self
    }

    fn spawn<F, Fut, T>(self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let turns = self.turns;
        self.inner.spawn(move |inner| f(Self { inner, turns }))
    }

    async fn stop(self, value: i32, timeout: Option<std::time::Duration>) -> Result<(), Error> {
        self.inner.stop(value, timeout).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Storage> Storage for YieldingSyncContext<E> {
    type Blob = YieldingSyncBlob<E::Blob>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let (inner, len, version) = self.inner.open_versioned(partition, name, versions).await?;
        Ok((
            YieldingSyncBlob {
                inner,
                turns: self.turns,
            },
            len,
            version,
        ))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.inner.remove(partition, name).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.scan(partition).await
    }
}

/// Blob of a [`YieldingSyncContext`].
///
/// [`Blob::sync`] and a [`Blob::write_at`] whose options contain [`WriteOptions::SYNC`] return
/// `Pending` exactly `turns` times before the wrapped blob receives any call; a future dropped
/// during that wait makes no call. Every other method, `start_sync` included, forwards at once.
pub struct YieldingSyncBlob<B> {
    inner: B,
    turns: u32,
}

impl<B> YieldingSyncBlob<B> {
    /// Wraps `inner`; its durability operations wait `turns` turns.
    pub const fn new(inner: B, turns: u32) -> Self {
        Self { inner, turns }
    }
}

impl<B: Blob> Blob for YieldingSyncBlob<B> {
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.inner.read_at_buf(offset, len, bufs, options).await
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        self.inner.read_at(offset, len, options).await
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        if options.contains(WriteOptions::SYNC) {
            suspend(self.turns).await;
        }
        self.inner.write_at(offset, bufs, options).await
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        self.inner.resize(len).await
    }

    async fn sync(&self) -> Result<(), Error> {
        suspend(self.turns).await;
        self.inner.sync().await
    }

    async fn start_sync(&self) -> Handle<()> {
        self.inner.start_sync().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use futures::poll;
    use std::{panic, pin::pin, sync::Arc, task::Poll};

    /// Polls `future` to completion and returns how many times it was `Pending`.
    async fn pendings<F: Future>(future: F) -> (usize, F::Output) {
        let mut future = pin!(future);
        let mut count = 0;
        loop {
            match poll!(future.as_mut()) {
                Poll::Ready(output) => return (count, output),
                Poll::Pending => count += 1,
            }
        }
    }

    #[test]
    fn durability_operations_wait_the_configured_turns() {
        deterministic::Runner::default().start(|context| async move {
            for turns in [0u32, 1, 2, 32] {
                let (inner, _) = context.open("yielding", b"blob").await.unwrap();
                let blob = YieldingSyncBlob::new(inner, turns);
                let (waits, result) =
                    pendings(blob.write_at(0, b"abcd".to_vec(), WriteOptions::SYNC)).await;
                result.unwrap();
                assert_eq!(waits, turns as usize, "synced write, turns {turns}");
                let (waits, result) = pendings(blob.sync()).await;
                result.unwrap();
                assert_eq!(waits, turns as usize, "sync, turns {turns}");
                let (waits, result) =
                    pendings(blob.write_at(4, b"efgh".to_vec(), WriteOptions::default())).await;
                result.unwrap();
                assert_eq!(waits, 0, "plain write, turns {turns}");
                let (waits, result) = pendings(blob.read_at(0, 8, ReadOptions::default())).await;
                assert_eq!(result.unwrap().coalesce().as_ref(), b"abcdefgh");
                assert_eq!(waits, 0, "read, turns {turns}");
                let (waits, result) = pendings(blob.resize(8)).await;
                result.unwrap();
                assert_eq!(waits, 0, "resize, turns {turns}");
                context.remove("yielding", None).await.unwrap();
            }
        });
    }

    #[test]
    fn dropped_wait_makes_no_call() {
        deterministic::Runner::default().start(|context| async move {
            let (inner, _) = context.open("yielding", b"blob").await.unwrap();
            let inner = Arc::new(inner);
            let blob = YieldingSyncBlob::new(inner.clone(), 2);
            {
                let mut write = pin!(blob.write_at(0, b"abcd".to_vec(), WriteOptions::SYNC));
                assert!(poll!(write.as_mut()).is_pending());
            }
            {
                let mut sync = pin!(blob.sync());
                assert!(poll!(sync.as_mut()).is_pending());
            }
            assert!(
                inner.read_at(0, 4, ReadOptions::default()).await.is_err(),
                "a dropped wait must not reach the wrapped blob"
            );
        });
    }

    #[test]
    fn context_blobs_carry_the_turns() {
        deterministic::Runner::default().start(|context| async move {
            let wrapped = YieldingSyncContext::new(context, 3).child("child");
            let (blob, _) = wrapped.open("yielding", b"blob").await.unwrap();
            let (waits, result) = pendings(blob.sync()).await;
            result.unwrap();
            assert_eq!(waits, 3);
            let turns = wrapped
                .child("spawned")
                .spawn(|spawned| async move { spawned.turns })
                .await
                .unwrap();
            assert_eq!(turns, 3);
        });
    }

    #[test]
    fn scope_sets_and_restores_turns() {
        assert_eq!(turns(), 0);
        {
            let _outer = scope(5);
            assert_eq!(turns(), 5);
            {
                let _inner = scope(7);
                assert_eq!(turns(), 7);
            }
            assert_eq!(turns(), 5);
        }
        assert_eq!(turns(), 0);
        let unwound = panic::catch_unwind(|| {
            let _guard = scope(9);
            assert_eq!(turns(), 9);
            panic!("unwind");
        });
        assert!(unwound.is_err());
        assert_eq!(turns(), 0);
    }
}
