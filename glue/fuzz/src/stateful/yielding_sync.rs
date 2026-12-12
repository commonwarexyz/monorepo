//! A storage context whose durability operations wait a fixed number of scheduler turns.
//!
//! A copy of the consensus fuzzers' wrapper, kept here so this crate does not depend on them;
//! only [`SYNC_SUSPEND_TURNS`] differs, and here only tests wrap a bare blob.
//!
//! The deterministic runtime completes a blob sync in the poll that starts it, so a task can
//! never be aborted while a sync is in flight. [`YieldingSyncContext`] wraps a context and makes
//! every [`Blob::sync`] return `Pending` a fixed number of times before the wrapped blob receives
//! the call, and every [`Blob::write_at`] with [`WriteOptions::SYNC`] hand its bytes to the
//! wrapped blob unsynced, wait as long, and only then write them synced. An abort that lands
//! inside a wait leaves those bytes unsynced, so the next open of the blob keeps or discards
//! them whole (`FaultConfig::reopen_flush_rate`), and a runtime crash inside one finds the
//! synced write's bytes in flight, as a crash during a real sync does.
//! A [`Blob::start_sync`] returns at once and syncs in a task of its own after the same wait, so
//! the caller runs on while the sync is in flight, and an abort of the task that owns the blob
//! drops that sync unmade.
//!
//! The number of turns comes from a thread-local mode set with [`scope`]. With zero turns the
//! wrapper forwards every call in the same poll. A waiting operation stays ready, so the
//! deterministic executor never skips idle time while one waits, and every turn costs one
//! executor iteration, which advances the clock by one cycle.

use commonware_runtime::{
    Blob, BlobVersion, Clock, Error, Handle, IoBufs, IoBufsMut, Metrics, Name, ReadOptions,
    Spawner, Storage, Supervisor, WriteOptions, reschedule,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use governor::clock::{Clock as GovernorClock, ReasonablyRealtime};
use rand::{TryCryptoRng, TryRng};
use std::{cell::Cell, future::Future, ops::RangeInclusive, sync::Arc, time::SystemTime};

/// Scheduler turns a durability operation waits before it reaches the wrapped blob, in the
/// drivers that turn the mode on. Each turn costs one cycle of the deterministic clock; at this
/// count a joiner's peer sync still completes within the longest joiner crash delay an input can
/// give, so a crash can land both during and after it.
pub const SYNC_SUSPEND_TURNS: u32 = 16;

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
    let _waiting = Waiting::enter();
    for _ in 0..turns {
        reschedule().await;
    }
}

thread_local! {
    static WAITING: Cell<usize> = const { Cell::new(0) };
}

/// The durability operations on this thread that are waiting out their turns now: a runtime
/// crash at this instant finds each of them in flight.
pub fn waiting() -> usize {
    WAITING.with(Cell::get)
}

/// Counts one durability operation as waiting until it is dropped.
struct Waiting;

impl Waiting {
    fn enter() -> Self {
        WAITING.with(|waiting| waiting.set(waiting.get() + 1));
        Self
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.with(|waiting| waiting.set(waiting.get() - 1));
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

impl<E> Storage for YieldingSyncContext<E>
where
    E: Storage + Spawner,
{
    type Blob = YieldingSyncBlob<E::Blob, E>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let (inner, len, version) = self.inner.open_versioned(partition, name, versions).await?;
        // Only a blob that defers its started syncs needs a context to spawn them from.
        let context = (self.turns > 0).then(|| self.inner.child("yielding_sync"));
        Ok((
            YieldingSyncBlob {
                inner: Arc::new(inner),
                context,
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
/// [`Blob::sync`] returns `Pending` exactly `turns` times before the wrapped blob receives any
/// call; a future dropped during that wait makes no call. A [`Blob::write_at`] whose options
/// contain [`WriteOptions::SYNC`] writes its bytes to the wrapped blob without the flag, returns
/// `Pending` exactly `turns` times, and then writes them again with it; a future dropped during
/// that wait leaves them unsynced. The wrapped blob's own writes may return `Pending` as well.
///
/// With `turns > 0`, [`Blob::start_sync`] completes in the poll that starts it: it spawns a task
/// from a child of the context the blob was opened with, and that task waits `turns` turns and then
/// calls [`Blob::sync`] on the wrapped blob. The returned handle resolves with that sync's
/// result, and the task runs on when the handle is dropped. The task is a descendant of the task
/// that owns the opening context, so aborting that task drops a sync still waiting, and the
/// wrapped blob stays unsynced. With `turns == 0` it forwards to the wrapped blob's `start_sync`.
///
/// Every other method forwards at once.
pub struct YieldingSyncBlob<B, E> {
    inner: Arc<B>,
    context: Option<E>,
    turns: u32,
}

impl<B, E> YieldingSyncBlob<B, E> {
    /// Wraps `inner`; its durability operations wait `turns` turns, and a started sync runs in a
    /// task spawned from a child of `context`.
    #[cfg(test)]
    pub fn new(inner: B, context: E, turns: u32) -> Self {
        Self {
            inner: Arc::new(inner),
            context: Some(context),
            turns,
        }
    }
}

impl<B, E> Blob for YieldingSyncBlob<B, E>
where
    B: Blob,
    E: Spawner,
{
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
        let bufs = bufs.into();
        if self.turns > 0 && options.contains(WriteOptions::SYNC) {
            // The bytes reach the blob unsynced before the wait, so a runtime crash in the wait
            // finds them in flight, as a crash during a real synced write does.
            self.inner
                .write_at(offset, bufs.clone(), options.without(WriteOptions::SYNC))
                .await?;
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
        let Some(context) = self.context.as_ref().filter(|_| self.turns > 0) else {
            return self.inner.start_sync().await;
        };
        let inner = self.inner.clone();
        let turns = self.turns;
        let sync = context.child("start_sync").spawn(move |_| async move {
            suspend(turns).await;
            inner.sync().await
        });
        Handle::from_future(async move { sync.await? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use futures::poll;
    use std::{panic, pin::pin, task::Poll, time::Duration};

    /// Polls `future` to completion and returns how many times it was `Pending` in a wait of
    /// the wrapper. The storage may also defer a write or a resize of the wrapped blob; those
    /// polls are not counted.
    async fn pendings<F: Future>(future: F) -> (usize, F::Output) {
        let mut future = pin!(future);
        let mut count = 0;
        loop {
            match poll!(future.as_mut()) {
                Poll::Ready(output) => return (count, output),
                Poll::Pending if waiting() > 0 => count += 1,
                Poll::Pending => {}
            }
        }
    }

    #[test]
    fn durability_operations_wait_the_configured_turns() {
        deterministic::Runner::default().start(|context| async move {
            for turns in [0u32, 1, 2, 16] {
                let (inner, _) = context.open("yielding", b"blob").await.unwrap();
                let blob = YieldingSyncBlob::new(inner, context.child("blob"), turns);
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

    /// A synced write cut by a runtime crash in its wait is in flight: its bytes reached the
    /// blob unsynced, so a torn crash keeps part of them and a clean one loses them all.
    #[test]
    fn a_synced_write_cut_in_its_wait_is_torn_by_the_crash() {
        use crate::stateful::torn_crash::{self as torn_crash, Phase, TornCrash};
        use commonware_runtime::deterministic::PartialWriteMode;
        const LEN: usize = 4096;
        let kept = |torn: bool| {
            let plan = TornCrash {
                torn,
                mode: PartialWriteMode::Prefix,
                retention: 99,
                wait: Duration::ZERO,
            };
            let runner = deterministic::Runner::new(deterministic::Config::new().with_seed(7));
            torn_crash::run(runner, move |context, carry: Option<()>| async move {
                let (blob, len) = context.open("yielding", b"torn").await.unwrap();
                if carry.is_none() {
                    plan.arm(&context);
                    let blob = YieldingSyncBlob::new(Arc::new(blob), context.child("blob"), 8);
                    let mut write = pin!(blob.write_at(0, vec![0xbb; LEN], WriteOptions::SYNC));
                    // The storage may pass over the unsynced write, so poll until the wait
                    // that follows it starts.
                    while waiting() == 0 {
                        assert!(poll!(write.as_mut()).is_pending());
                    }
                    return Phase::Crash(());
                }
                let read = blob
                    .read_at(0, len as usize, ReadOptions::default())
                    .await
                    .unwrap()
                    .coalesce();
                Phase::Done(read.as_ref().iter().filter(|byte| **byte == 0xbb).count())
            })
        };
        let torn = kept(true);
        assert!(
            torn > 0 && torn < LEN,
            "a torn crash keeps part of the write ({torn})"
        );
        assert_eq!(kept(false), 0, "a clean crash loses the whole write");
    }

    #[test]
    fn dropped_wait_makes_nothing_durable() {
        deterministic::Runner::default().start(|context| async move {
            let (inner, _) = context.open("yielding", b"blob").await.unwrap();
            let blob = YieldingSyncBlob::new(Arc::new(inner), context.child("blob"), 2);
            {
                let mut write = pin!(blob.write_at(0, b"abcd".to_vec(), WriteOptions::SYNC));
                assert!(poll!(write.as_mut()).is_pending());
            }
            {
                let mut sync = pin!(blob.sync());
                assert!(poll!(sync.as_mut()).is_pending());
            }
            drop(blob);
            assert!(
                durable(&context, b"blob").await.is_empty(),
                "a dropped wait must make nothing durable"
            );
        });
    }

    /// Reads the durable content of `name` through a fresh open, once every task that held the
    /// blob has dropped it.
    async fn durable(context: &deterministic::Context, name: &[u8]) -> Vec<u8> {
        for _ in 0..16 {
            match context.open("yielding", name).await {
                Ok((blob, len)) => {
                    let read = blob
                        .read_at(0, len as usize, ReadOptions::default())
                        .await
                        .unwrap();
                    return read.coalesce().as_ref().to_vec();
                }
                Err(Error::BlobAlreadyOpen(..)) => reschedule().await,
                Err(error) => panic!("reopen failed: {error}"),
            }
        }
        panic!("blob still open after 16 passes");
    }

    #[test]
    fn start_sync_returns_at_once_and_syncs_after_the_turns() {
        deterministic::Runner::default().start(|context| async move {
            for (turns, name) in [(0u32, b"zero".as_slice()), (1, b"one"), (16, b"many")] {
                let (inner, _) = context.open("yielding", name).await.unwrap();
                let blob = YieldingSyncBlob::new(inner, context.child("blob"), turns);
                blob.write_at(0, b"abcd".to_vec(), WriteOptions::default())
                    .await
                    .unwrap();
                let started = context.current();
                let (waits, handle) = pendings(blob.start_sync()).await;
                assert_eq!(waits, 0, "start_sync, turns {turns}");
                handle.await.unwrap();
                // Each turn is one executor iteration, so one cycle of the clock.
                let elapsed = context.current().duration_since(started).unwrap();
                assert!(
                    elapsed >= Duration::from_millis(u64::from(turns))
                        && elapsed <= Duration::from_millis(u64::from(turns) + 2),
                    "turns {turns} took {elapsed:?}"
                );
                drop(blob);
                assert_eq!(durable(&context, name).await, b"abcd", "turns {turns}");
            }
        });
    }

    #[test]
    fn dropped_start_sync_handle_still_syncs() {
        deterministic::Runner::default().start(|context| async move {
            let (inner, _) = context.open("yielding", b"blob").await.unwrap();
            let blob = YieldingSyncBlob::new(inner, context.child("blob"), 4);
            blob.write_at(0, b"abcd".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            drop(blob.start_sync().await);
            drop(blob);
            let content = durable(&context, b"blob").await;
            assert_eq!(content, b"abcd");
        });
    }

    #[test]
    fn aborted_owner_drops_a_waiting_start_sync() {
        deterministic::Runner::default().start(|context| async move {
            let (started, mut started_rx) = futures::channel::mpsc::unbounded();
            let owner = context.child("owner").spawn(move |owner| async move {
                let storage = YieldingSyncContext::new(owner.child("storage"), 1_000);
                let (blob, _) = storage.open("yielding", b"blob").await.unwrap();
                blob.write_at(0, b"abcd".to_vec(), WriteOptions::default())
                    .await
                    .unwrap();
                let handle = blob.start_sync().await;
                started.unbounded_send(()).unwrap();
                handle.await.unwrap();
                futures::future::pending::<()>().await;
            });
            futures::StreamExt::next(&mut started_rx).await.unwrap();
            owner.abort();
            assert!(owner.await.is_err());
            let content = durable(&context, b"blob").await;
            assert!(
                content.is_empty(),
                "an aborted start_sync must leave the blob unsynced"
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
