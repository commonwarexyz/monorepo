//! Storage operations that complete late by a sampled delay.
//!
//! The deterministic runtime's storage sets no latency on the clock: it holds an operation back
//! only while it defers a write or a resize to a later executor tick, or behind another storage
//! operation.
//! [`StorageLatencyContext`] wraps a context and, under a [`StorageLatencyPlan::Sampled`] plan,
//! makes a share of its storage operations sleep a delay drawn by its
//! [`StorageLatencyController`] on the runtime clock before they reach the wrapped storage, so
//! timers fire, other tasks run and aborts land while an operation waits. A delayed operation
//! records [`reach::labels::fault::STORAGE_LATENCY_ACTIVE`].
//!
//! Each [`Storage::open_versioned`], [`Storage::remove`] and [`Storage::scan`] and each
//! [`Blob::read_at`], [`Blob::read_at_buf`], [`Blob::write_at`], [`Blob::resize`],
//! [`Blob::sync`], [`Blob::start_sync`] and [`Blob::start_read_many`] is one operation;
//! [`Blob::read_many`] reads each range through [`Blob::read_at`]. A delayed operation makes no
//! call before its delay ends, so an abort in the delay leaves it unmade. A [`Blob::start_sync`]
//! or [`Blob::start_read_many`] returns at once and, when delayed, starts the sync or the read in
//! a task of its own after the delay, so the caller runs on while the operation is in flight and
//! an abort of the task that owns the blob drops it unmade.
//!
//! The controller of a run comes from a thread-local mode set with [`scope`] ([`current`]).
//! Outside a scope, and under [`StorageLatencyPlan::Off`], every call forwards to the wrapped
//! storage and no random value is drawn, so a run without a sampled plan is unchanged.

use crate::reach;
use commonware_runtime::{
    Blob, BlobVersion, Clock, Error, Handle, IoBufs, IoBufsMut, Metrics, Name, ReadOptions,
    Spawner, Storage, Supervisor, WriteOptions,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use commonware_utils::{FuzzRng, sync::Mutex};
use rand::{Rng, RngExt as _, TryCryptoRng, TryRng};
use std::{
    cell::RefCell,
    future::Future,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Tag XORed over the bytes a storage-latency stream is drawn from, so the stream does not repeat
/// the runtime's random stream or another tagged stream drawn from the same bytes.
pub const STORAGE_LATENCY_TAG: u8 = 0x73;

/// One in this many non-empty tapes draws a sampled plan; every other tape draws
/// [`StorageLatencyPlan::Off`].
pub const STORAGE_LATENCY_ODDS: u8 = 4;

/// The shares of storage operations, in percent, a drawn sampled plan delays.
pub const STORAGE_LATENCY_RATES_PCT: [u8; 3] = [5, 10, 20];

/// The shortest delay of any plan a controller accepts, and of a drawn plan.
pub const STORAGE_LATENCY_MIN_DELAY: Duration = Duration::from_millis(1);

/// The longest delay of any plan a controller accepts, and of a drawn plan.
pub const STORAGE_LATENCY_MAX_DELAY: Duration = Duration::from_millis(10);

/// What a [`StorageLatencyController`] does to the storage operations it sees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StorageLatencyPlan {
    /// Every operation forwards at once.
    #[default]
    Off,
    /// `rate_pct` percent of the operations sleep a delay drawn uniformly, in nanoseconds, from
    /// `min_delay..=max_delay` before they forward; the others forward at once.
    Sampled {
        rate_pct: u8,
        min_delay: Duration,
        max_delay: Duration,
    },
}

impl StorageLatencyPlan {
    /// The plan of a run over the runtime tape `tape`: [`Self::Off`] for an empty tape, else the
    /// first draw of a stream of the tape, each byte XORed with [`STORAGE_LATENCY_TAG`]
    /// ([`Self::sample`]).
    pub fn draw(tape: &[u8]) -> Self {
        if tape.is_empty() {
            return Self::Off;
        }
        Self::sample(&mut stream(tape))
    }

    /// Draws a plan: sampled with odds 1 in [`STORAGE_LATENCY_ODDS`], with a rate from
    /// [`STORAGE_LATENCY_RATES_PCT`] and delays from [`STORAGE_LATENCY_MIN_DELAY`] to
    /// [`STORAGE_LATENCY_MAX_DELAY`]; [`Self::Off`] otherwise.
    pub fn sample(rng: &mut impl Rng) -> Self {
        if rng.random_range(0..STORAGE_LATENCY_ODDS) != 0 {
            return Self::Off;
        }
        let rate_pct =
            STORAGE_LATENCY_RATES_PCT[rng.random_range(0..STORAGE_LATENCY_RATES_PCT.len())];
        Self::Sampled {
            rate_pct,
            min_delay: STORAGE_LATENCY_MIN_DELAY,
            max_delay: STORAGE_LATENCY_MAX_DELAY,
        }
    }
}

/// The stream of `tape` that storage-latency draws come from: each byte XORed with
/// [`STORAGE_LATENCY_TAG`].
fn stream(tape: &[u8]) -> FuzzRng {
    FuzzRng::new(tape.iter().map(|byte| byte ^ STORAGE_LATENCY_TAG).collect())
}

/// What a [`StorageLatencyController`] did so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Operations a sampled plan drew for.
    pub ops: u64,
    /// Of those, the operations it delayed.
    pub delayed: u64,
}

/// The plan of one run and the stream it draws each operation's delay from.
pub struct StorageLatencyController {
    plan: StorageLatencyPlan,
    state: Mutex<(FuzzRng, Counters)>,
}

impl StorageLatencyController {
    /// A controller that runs `plan`, drawing from `rng`.
    ///
    /// # Panics
    ///
    /// Panics if a sampled plan has a rate above 100, a shortest delay below
    /// [`STORAGE_LATENCY_MIN_DELAY`], a shortest delay above its longest one, or a longest delay
    /// above [`STORAGE_LATENCY_MAX_DELAY`].
    pub fn new(plan: StorageLatencyPlan, rng: FuzzRng) -> Self {
        if let StorageLatencyPlan::Sampled {
            rate_pct,
            min_delay,
            max_delay,
        } = plan
        {
            assert!(rate_pct <= 100, "storage-latency rate {rate_pct} above 100");
            assert!(
                STORAGE_LATENCY_MIN_DELAY <= min_delay
                    && min_delay <= max_delay
                    && max_delay <= STORAGE_LATENCY_MAX_DELAY,
                "storage-latency delays {min_delay:?}..={max_delay:?} outside {STORAGE_LATENCY_MIN_DELAY:?}..={STORAGE_LATENCY_MAX_DELAY:?}"
            );
        }
        Self {
            plan,
            state: Mutex::new((rng, Counters::default())),
        }
    }

    /// The controller of a run over the runtime tape `tape`: the plan
    /// [`StorageLatencyPlan::draw`] gives, with the rest of the same stream drawing the delays, or
    /// `None` when the plan is [`StorageLatencyPlan::Off`]. With `CONSENSUS_FUZZ_LOG` set it
    /// prints a sampled plan on standard error.
    pub fn from_tape(tape: &[u8]) -> Option<Arc<Self>> {
        if tape.is_empty() {
            return None;
        }
        let mut rng = stream(tape);
        let plan = StorageLatencyPlan::sample(&mut rng);
        if plan == StorageLatencyPlan::Off {
            return None;
        }
        if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
            eprintln!("storage latency: {plan:?}");
        }
        Some(Arc::new(Self::new(plan, rng)))
    }

    /// The plan this controller runs.
    pub const fn plan(&self) -> StorageLatencyPlan {
        self.plan
    }

    /// What this controller did so far.
    pub fn counters(&self) -> Counters {
        self.state.lock().1
    }

    /// The delay of one storage operation: zero under [`StorageLatencyPlan::Off`], with no draw.
    /// Under a sampled plan it counts the operation and draws whether to delay it; a delayed
    /// operation is counted, records [`reach::labels::fault::STORAGE_LATENCY_ACTIVE`] and gets a
    /// delay drawn uniformly in nanoseconds from the plan's range.
    pub fn sample_delay(&self) -> Duration {
        let StorageLatencyPlan::Sampled {
            rate_pct,
            min_delay,
            max_delay,
        } = self.plan
        else {
            return Duration::ZERO;
        };
        let nanos = |delay: Duration| u64::try_from(delay.as_nanos()).expect("bounded delay");
        let delay = {
            let mut state = self.state.lock();
            let (rng, counters) = &mut *state;
            counters.ops += 1;
            if rng.random_range(0..100u8) >= rate_pct {
                return Duration::ZERO;
            }
            counters.delayed += 1;
            Duration::from_nanos(rng.random_range(nanos(min_delay)..=nanos(max_delay)))
        };
        reach::record(reach::labels::fault::STORAGE_LATENCY_ACTIVE);
        delay
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<StorageLatencyController>>> = const { RefCell::new(None) };
}

/// The controller of the [`scope`] in force on this thread, if any.
pub fn current() -> Option<Arc<StorageLatencyController>> {
    CURRENT.with_borrow(Clone::clone)
}

/// Sets [`current`] to `controller` on this thread until the returned guard drops. The guard
/// restores the previous controller, also when the thread unwinds.
#[must_use = "the controller is in force until the guard drops"]
pub fn scope(controller: Option<Arc<StorageLatencyController>>) -> Scope {
    let previous = CURRENT.with_borrow_mut(|current| std::mem::replace(current, controller));
    Scope { previous }
}

/// Guard of [`scope`]: restores the previous controller on drop.
pub struct Scope {
    previous: Option<Arc<StorageLatencyController>>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CURRENT.with_borrow_mut(|current| *current = previous);
    }
}

/// Context wrapper whose storage operations complete late by the delays its controller draws.
///
/// Every other runtime trait is forwarded to the wrapped context. Derived contexts (`child`,
/// `with_attribute`, `shared`, `dedicated`, and the context a spawned task receives) keep the
/// same controller. Without a sampled controller every call forwards to the wrapped context, and
/// the blobs it opens forward to theirs.
#[derive(Clone)]
pub struct StorageLatencyContext<E> {
    inner: E,
    controller: Option<Arc<StorageLatencyController>>,
}

impl<E> StorageLatencyContext<E> {
    /// Wraps `inner`; under a sampled `controller` its storage operations take the delays the
    /// controller draws. A controller of [`StorageLatencyPlan::Off`] is dropped, so every call
    /// forwards as it does without one.
    pub fn new(inner: E, controller: Option<Arc<StorageLatencyController>>) -> Self {
        let controller =
            controller.filter(|controller| controller.plan() != StorageLatencyPlan::Off);
        Self { inner, controller }
    }
}

impl<E: Supervisor> Supervisor for StorageLatencyContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            controller: self.controller.clone(),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            controller: self.controller,
        }
    }
}

impl<E: Clock> Clock for StorageLatencyContext<E> {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<E> {
        self.inner.sleep(duration)
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<E> {
        self.inner.sleep_until(deadline)
    }
}

impl<E: Metrics> Metrics for StorageLatencyContext<E> {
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

impl<E: TryRng> TryRng for StorageLatencyContext<E> {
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

impl<E: TryCryptoRng> TryCryptoRng for StorageLatencyContext<E> {}

impl<E: Spawner> Spawner for StorageLatencyContext<E> {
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
        let controller = self.controller;
        self.inner.spawn(move |inner| f(Self { inner, controller }))
    }

    async fn stop(self, value: i32, timeout: Option<Duration>) -> Result<(), Error> {
        self.inner.stop(value, timeout).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E> Storage for StorageLatencyContext<E>
where
    E: Storage + Clock + Spawner,
{
    type Blob = StorageLatencyBlob<E::Blob, E>;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        let Some(controller) = &self.controller else {
            let (inner, len, version) =
                self.inner.open_versioned(partition, name, versions).await?;
            return Ok((StorageLatencyBlob(Latency::Forward(inner)), len, version));
        };
        let delay = controller.sample_delay();
        if !delay.is_zero() {
            self.inner.sleep(delay).await;
        }
        let (inner, len, version) = self.inner.open_versioned(partition, name, versions).await?;
        let blob = StorageLatencyBlob(Latency::Delayed {
            inner: Arc::new(inner),
            controller: controller.clone(),
            context: self.inner.child("storage_latency"),
        });
        Ok((blob, len, version))
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        let Some(controller) = &self.controller else {
            return self.inner.remove(partition, name).await;
        };
        let delay = controller.sample_delay();
        if !delay.is_zero() {
            self.inner.sleep(delay).await;
        }
        self.inner.remove(partition, name).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        let Some(controller) = &self.controller else {
            return self.inner.scan(partition).await;
        };
        let delay = controller.sample_delay();
        if !delay.is_zero() {
            self.inner.sleep(delay).await;
        }
        self.inner.scan(partition).await
    }
}

/// Blob of a [`StorageLatencyContext`].
///
/// Under a sampled controller, [`Blob::read_at`], [`Blob::read_at_buf`], [`Blob::write_at`],
/// [`Blob::resize`] and [`Blob::sync`] each draw a delay and, when it is not zero, sleep it before
/// the wrapped blob receives any call; a future dropped during the sleep makes no call.
///
/// A delayed [`Blob::start_sync`] or [`Blob::start_read_many`] completes in the poll that starts
/// it: it spawns a task from a child of the context the blob was opened with, and that task sleeps
/// the delay and then starts the sync or the read on the wrapped blob and awaits it. The returned
/// handle resolves with that result, and the task runs on when the handle is dropped. The task is
/// a descendant of the task that owns the opening context, so aborting that task drops a sync or a
/// read still sleeping, and the wrapped blob receives no call.
///
/// Opened without a controller, or under [`StorageLatencyPlan::Off`], every method forwards to the
/// wrapped blob, which the wrapper holds as it is.
pub struct StorageLatencyBlob<B, E>(Latency<B, E>);

/// How a [`StorageLatencyBlob`] reaches its wrapped blob.
enum Latency<B, E> {
    /// Every call forwards.
    Forward(B),
    /// Calls draw their delays from `controller`, sleeping and spawning on `context`, a child of
    /// the opening context.
    Delayed {
        inner: Arc<B>,
        controller: Arc<StorageLatencyController>,
        context: E,
    },
}

impl<B, E> StorageLatencyBlob<B, E> {
    /// Wraps `inner`; under a sampled `controller` its operations take the delays the controller
    /// draws, sleeping and spawning on `context`, and under [`StorageLatencyPlan::Off`] they
    /// forward.
    pub fn new(inner: B, controller: Arc<StorageLatencyController>, context: E) -> Self {
        if controller.plan() == StorageLatencyPlan::Off {
            return Self(Latency::Forward(inner));
        }
        Self(Latency::Delayed {
            inner: Arc::new(inner),
            controller,
            context,
        })
    }
}

/// Draws the delay of one operation from `controller` and sleeps it on `context`.
async fn delay<E: Clock>(controller: &StorageLatencyController, context: &E) {
    let delay = controller.sample_delay();
    if !delay.is_zero() {
        context.sleep(delay).await;
    }
}

impl<B, E> Blob for StorageLatencyBlob<B, E>
where
    B: Blob,
    E: Clock + Spawner,
{
    async fn read_at_buf(
        &self,
        offset: u64,
        len: usize,
        bufs: impl Into<IoBufsMut> + Send,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        match &self.0 {
            Latency::Forward(inner) => inner.read_at_buf(offset, len, bufs, options).await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => {
                let bufs = bufs.into();
                delay(controller, context).await;
                inner.read_at_buf(offset, len, bufs, options).await
            }
        }
    }

    async fn read_at(
        &self,
        offset: u64,
        len: usize,
        options: ReadOptions,
    ) -> Result<IoBufsMut, Error> {
        match &self.0 {
            Latency::Forward(inner) => inner.read_at(offset, len, options).await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => {
                delay(controller, context).await;
                inner.read_at(offset, len, options).await
            }
        }
    }

    async fn write_at(
        &self,
        offset: u64,
        bufs: impl Into<IoBufs> + Send,
        options: WriteOptions,
    ) -> Result<(), Error> {
        match &self.0 {
            Latency::Forward(inner) => inner.write_at(offset, bufs, options).await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => {
                let bufs = bufs.into();
                delay(controller, context).await;
                inner.write_at(offset, bufs, options).await
            }
        }
    }

    async fn resize(&self, len: u64) -> Result<(), Error> {
        match &self.0 {
            Latency::Forward(inner) => inner.resize(len).await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => {
                delay(controller, context).await;
                inner.resize(len).await
            }
        }
    }

    async fn sync(&self) -> Result<(), Error> {
        match &self.0 {
            Latency::Forward(inner) => inner.sync().await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => {
                delay(controller, context).await;
                inner.sync().await
            }
        }
    }

    async fn start_sync(&self) -> Handle<()> {
        let (inner, controller, context) = match &self.0 {
            Latency::Forward(inner) => return inner.start_sync().await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => (inner, controller, context),
        };
        let delay = controller.sample_delay();
        if delay.is_zero() {
            return inner.start_sync().await;
        }
        let inner = inner.clone();
        let sync = context
            .child("start_sync")
            .spawn(move |context| async move {
                context.sleep(delay).await;
                inner.start_sync().await.await
            });
        Handle::from_future(async move { sync.await? })
    }

    async fn start_read_many(
        &self,
        ranges: &[(u64, usize)],
        options: ReadOptions,
    ) -> Handle<Vec<IoBufsMut>> {
        let (inner, controller, context) = match &self.0 {
            Latency::Forward(inner) => return inner.start_read_many(ranges, options).await,
            Latency::Delayed {
                inner,
                controller,
                context,
            } => (inner, controller, context),
        };
        let delay = controller.sample_delay();
        if delay.is_zero() {
            return inner.start_read_many(ranges, options).await;
        }
        let inner = inner.clone();
        let ranges = ranges.to_vec();
        let reads = context
            .child("start_read_many")
            .spawn(move |context| async move {
                context.sleep(delay).await;
                inner.start_read_many(&ranges, options).await.await
            });
        Handle::from_future(async move { reads.await? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_macros::select;
    use commonware_runtime::{Runner as _, deterministic};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const PARTITION: &str = "storage_latency";

    /// The fixed delay of [`fixed`] plans.
    const DELAY: Duration = Duration::from_millis(5);

    /// A sampled plan of `rate_pct` whose every delay is [`DELAY`].
    fn fixed(rate_pct: u8) -> Arc<StorageLatencyController> {
        Arc::new(StorageLatencyController::new(
            StorageLatencyPlan::Sampled {
                rate_pct,
                min_delay: DELAY,
                max_delay: DELAY,
            },
            FuzzRng::new(vec![7; 32]),
        ))
    }

    /// The simulated time `future` takes, with its output.
    async fn timed<F: Future>(
        context: &deterministic::Context,
        future: F,
    ) -> (Duration, F::Output) {
        let start = context.current();
        let output = future.await;
        let elapsed = context
            .current()
            .duration_since(start)
            .expect("the clock never goes back");
        (elapsed, output)
    }

    /// The operations a [`Recording`] blob received, in order.
    type Log = Arc<Mutex<Vec<&'static str>>>;

    /// A blob that records the operations it receives and holds no bytes.
    struct Recording(Log);

    impl Blob for Recording {
        async fn read_at_buf(
            &self,
            _offset: u64,
            _len: usize,
            bufs: impl Into<IoBufsMut> + Send,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.0.lock().push("read_at_buf");
            Ok(bufs.into())
        }

        async fn read_at(
            &self,
            _offset: u64,
            _len: usize,
            _options: ReadOptions,
        ) -> Result<IoBufsMut, Error> {
            self.0.lock().push("read_at");
            Ok(IoBufsMut::default())
        }

        async fn write_at(
            &self,
            _offset: u64,
            _bufs: impl Into<IoBufs> + Send,
            _options: WriteOptions,
        ) -> Result<(), Error> {
            self.0.lock().push("write_at");
            Ok(())
        }

        async fn resize(&self, _len: u64) -> Result<(), Error> {
            self.0.lock().push("resize");
            Ok(())
        }

        async fn sync(&self) -> Result<(), Error> {
            self.0.lock().push("sync");
            Ok(())
        }

        async fn start_sync(&self) -> Handle<()> {
            self.0.lock().push("start_sync");
            Handle::ready(Ok(()))
        }

        async fn start_read_many(
            &self,
            ranges: &[(u64, usize)],
            _options: ReadOptions,
        ) -> Handle<Vec<IoBufsMut>> {
            self.0.lock().push("start_read_many");
            Handle::ready(Ok(ranges.iter().map(|_| IoBufsMut::default()).collect()))
        }
    }

    #[test]
    fn plans_come_from_the_tagged_stream_within_their_bounds() {
        assert_eq!(StorageLatencyPlan::draw(&[]), StorageLatencyPlan::Off);
        assert!(StorageLatencyController::from_tape(&[]).is_none());
        let mut sampled = 0;
        for byte in 0..=u8::MAX {
            let tape = [byte, byte.wrapping_mul(31), 3];
            let plan = StorageLatencyPlan::draw(&tape);
            assert_eq!(plan, StorageLatencyPlan::sample(&mut stream(&tape)));
            let controller = StorageLatencyController::from_tape(&tape);
            assert_eq!(controller.as_ref().map(|c| c.plan()), {
                (plan != StorageLatencyPlan::Off).then_some(plan)
            });
            if let StorageLatencyPlan::Sampled {
                rate_pct,
                min_delay,
                max_delay,
            } = plan
            {
                sampled += 1;
                assert!(STORAGE_LATENCY_RATES_PCT.contains(&rate_pct), "{plan:?}");
                assert_eq!(min_delay, STORAGE_LATENCY_MIN_DELAY);
                assert_eq!(max_delay, STORAGE_LATENCY_MAX_DELAY);
            }
        }
        assert!(
            0 < sampled && sampled < 256,
            "{sampled} of 256 tapes sampled"
        );
    }

    #[test]
    fn a_controller_rejects_a_plan_outside_its_bounds() {
        let plans = [
            (101, STORAGE_LATENCY_MIN_DELAY, STORAGE_LATENCY_MAX_DELAY),
            (10, Duration::ZERO, STORAGE_LATENCY_MAX_DELAY),
            (10, DELAY, STORAGE_LATENCY_MIN_DELAY),
            (10, STORAGE_LATENCY_MIN_DELAY, STORAGE_LATENCY_MAX_DELAY * 2),
        ];
        for (rate_pct, min_delay, max_delay) in plans {
            let plan = StorageLatencyPlan::Sampled {
                rate_pct,
                min_delay,
                max_delay,
            };
            let built = catch_unwind(|| StorageLatencyController::new(plan, FuzzRng::new(vec![1])));
            assert!(built.is_err(), "{plan:?} must be rejected");
        }
    }

    #[test]
    fn a_controller_counts_its_draws_and_delays_inside_the_plan() {
        reach::reset();
        let off = StorageLatencyController::new(StorageLatencyPlan::Off, FuzzRng::new(vec![1]));
        assert_eq!(off.sample_delay(), Duration::ZERO);
        assert_eq!(off.counters(), Counters::default());

        let none = fixed(0);
        for _ in 0..50 {
            assert_eq!(none.sample_delay(), Duration::ZERO);
        }
        assert_eq!(
            none.counters(),
            Counters {
                ops: 50,
                delayed: 0
            }
        );
        assert_eq!(
            reach::count(reach::labels::fault::STORAGE_LATENCY_ACTIVE),
            0
        );

        let every = StorageLatencyController::new(
            StorageLatencyPlan::Sampled {
                rate_pct: 100,
                min_delay: STORAGE_LATENCY_MIN_DELAY,
                max_delay: STORAGE_LATENCY_MAX_DELAY,
            },
            FuzzRng::new(vec![9; 64]),
        );
        for _ in 0..50 {
            let delay = every.sample_delay();
            assert!(
                (STORAGE_LATENCY_MIN_DELAY..=STORAGE_LATENCY_MAX_DELAY).contains(&delay),
                "{delay:?}"
            );
        }
        assert_eq!(
            every.counters(),
            Counters {
                ops: 50,
                delayed: 50
            }
        );
        assert_eq!(
            reach::count(reach::labels::fault::STORAGE_LATENCY_ACTIVE),
            50
        );
    }

    #[test]
    fn a_scope_installs_and_restores_its_controller() {
        assert!(current().is_none());
        let controller = fixed(10);
        {
            let _outer = scope(Some(controller.clone()));
            assert!(current().is_some_and(|c| Arc::ptr_eq(&c, &controller)));
            {
                let _inner = scope(None);
                assert!(current().is_none());
            }
            assert!(current().is_some_and(|c| Arc::ptr_eq(&c, &controller)));
        }
        assert!(current().is_none());
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let _scope = scope(Some(controller.clone()));
            panic!("the run fails");
        }));
        assert!(unwound.is_err());
        assert!(current().is_none());
    }

    /// Opens, writes, syncs, reads, resizes, scans and removes one blob of `storage`, with a
    /// started sync and a started read; returns the bytes read back.
    async fn workload<S: Storage>(storage: &S) -> Vec<u8> {
        let (blob, _) = storage.open(PARTITION, b"blob").await.unwrap();
        blob.write_at(0, b"abcdefgh".to_vec(), WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        blob.write_at(8, b"ijkl".to_vec(), WriteOptions::SYNC)
            .await
            .unwrap();
        blob.start_sync().await.await.unwrap();
        let read = blob.read_at(0, 12, ReadOptions::default()).await.unwrap();
        let many = blob
            .start_read_many(&[(0, 4), (8, 4)], ReadOptions::default())
            .await
            .await
            .unwrap();
        assert_eq!(many.len(), 2);
        blob.resize(4).await.unwrap();
        assert_eq!(
            storage.scan(PARTITION).await.unwrap(),
            vec![b"blob".to_vec()]
        );
        drop(blob);
        storage.remove(PARTITION, None).await.unwrap();
        read.coalesce().as_ref().to_vec()
    }

    /// The auditor state and the elapsed time of [`workload`] on a runtime of `seed`, run on the
    /// raw context or, with `wrap`, on a [`StorageLatencyContext`] with `controller`.
    fn run(
        seed: u64,
        wrap: bool,
        controller: Option<Arc<StorageLatencyController>>,
    ) -> (String, Duration, Vec<u8>) {
        deterministic::Runner::seeded(seed).start(|context| async move {
            let (elapsed, read) = if wrap {
                let storage = StorageLatencyContext::new(context.child("storage"), controller);
                timed(&context, workload(&storage)).await
            } else {
                let storage = context.child("storage");
                timed(&context, workload(&storage)).await
            };
            (context.auditor().state(), elapsed, read)
        })
    }

    #[test]
    fn without_a_controller_the_wrapper_changes_nothing() {
        let raw = run(3, false, None);
        assert_eq!(raw.2, b"abcdefghijkl");
        assert_eq!(run(3, true, None), raw);
        let off = Arc::new(StorageLatencyController::new(
            StorageLatencyPlan::Off,
            FuzzRng::new(vec![1]),
        ));
        assert_eq!(run(3, true, Some(off.clone())), raw);
        assert_eq!(off.counters(), Counters::default());
    }

    #[test]
    fn an_unarmed_wrapper_opens_blobs_that_forward() {
        deterministic::Runner::default().start(|context| async move {
            let off = Arc::new(StorageLatencyController::new(
                StorageLatencyPlan::Off,
                FuzzRng::new(vec![1]),
            ));
            for controller in [None, Some(off.clone())] {
                let storage = StorageLatencyContext::new(context.child("storage"), controller);
                assert!(storage.controller.is_none());
                let (blob, _) = storage.open(PARTITION, b"blob").await.unwrap();
                assert!(matches!(blob.0, Latency::Forward(_)));
            }
            let blob =
                StorageLatencyBlob::new(Recording(Log::default()), off, context.child("blob"));
            assert!(matches!(blob.0, Latency::Forward(_)));
            let storage = StorageLatencyContext::new(context.child("storage"), Some(fixed(0)));
            let (blob, _) = storage.open(PARTITION, b"blob").await.unwrap();
            assert!(matches!(blob.0, Latency::Delayed { .. }));
        });
    }

    #[test]
    fn a_sampled_run_replays_exactly() {
        let sampled = || {
            Arc::new(StorageLatencyController::new(
                StorageLatencyPlan::Sampled {
                    rate_pct: 50,
                    min_delay: STORAGE_LATENCY_MIN_DELAY,
                    max_delay: STORAGE_LATENCY_MAX_DELAY,
                },
                FuzzRng::new(vec![5, 4, 3, 2, 1]),
            ))
        };
        let (first_controller, second_controller) = (sampled(), sampled());
        reach::reset();
        let first = run(3, true, Some(first_controller.clone()));
        let first_reach = reach::count(reach::labels::fault::STORAGE_LATENCY_ACTIVE);
        reach::reset();
        let second = run(3, true, Some(second_controller.clone()));
        assert_eq!(first, second);
        assert_eq!(first_controller.counters(), second_controller.counters());
        assert_eq!(first_reach, first_controller.counters().delayed);
        assert_eq!(first.2, b"abcdefghijkl");
    }

    #[test]
    fn every_operation_of_a_full_rate_plan_waits_its_delay() {
        deterministic::Runner::default().start(|context| async move {
            let controller = fixed(100);
            let storage =
                StorageLatencyContext::new(context.child("storage"), Some(controller.clone()));
            let (elapsed, opened) = timed(&context, storage.open(PARTITION, b"blob")).await;
            let (blob, _) = opened.unwrap();
            assert!(elapsed >= DELAY, "open took {elapsed:?}");
            let (elapsed, written) = timed(
                &context,
                blob.write_at(0, b"abcd".to_vec(), WriteOptions::default()),
            )
            .await;
            written.unwrap();
            assert!(elapsed >= DELAY, "write took {elapsed:?}");
            let (elapsed, synced) = timed(&context, blob.sync()).await;
            synced.unwrap();
            assert!(elapsed >= DELAY, "sync took {elapsed:?}");
            let (elapsed, read) = timed(&context, blob.read_at(0, 4, ReadOptions::default())).await;
            assert_eq!(read.unwrap().coalesce().as_ref(), b"abcd");
            assert!(elapsed >= DELAY, "read took {elapsed:?}");
            let (elapsed, read) = timed(
                &context,
                blob.read_at_buf(
                    0,
                    4,
                    commonware_runtime::IoBufMut::with_capacity(4),
                    ReadOptions::default(),
                ),
            )
            .await;
            assert_eq!(read.unwrap().coalesce().as_ref(), b"abcd");
            assert!(elapsed >= DELAY, "read_at_buf took {elapsed:?}");
            // Each range of a batch read is a read of its own.
            let (elapsed, reads) = timed(&context, async {
                let mut reads =
                    std::pin::pin!(blob.read_many(&[(0, 2), (2, 2)], ReadOptions::default()));
                let mut bufs = Vec::new();
                while let Some(read) = futures::StreamExt::next(&mut reads).await {
                    let (index, buf) = read.unwrap();
                    bufs.push((index, buf.coalesce().as_ref().to_vec()));
                }
                bufs.sort();
                bufs
            })
            .await;
            assert_eq!(reads, [(0, b"ab".to_vec()), (1, b"cd".to_vec())]);
            assert!(elapsed >= DELAY, "read_many took {elapsed:?}");
            let (elapsed, resized) = timed(&context, blob.resize(2)).await;
            resized.unwrap();
            assert!(elapsed >= DELAY, "resize took {elapsed:?}");
            assert_eq!(controller.counters(), Counters { ops: 8, delayed: 8 });
        });
    }

    #[test]
    fn a_delayed_start_sync_returns_at_once_and_syncs_after_its_delay() {
        deterministic::Runner::default().start(|context| async move {
            let log = Log::default();
            let blob =
                StorageLatencyBlob::new(Recording(log.clone()), fixed(100), context.child("blob"));
            let (elapsed, handle) = timed(&context, blob.start_sync()).await;
            assert_eq!(elapsed, Duration::ZERO);
            assert!(log.lock().is_empty(), "the sync waits its delay");
            let (elapsed, synced) = timed(&context, handle).await;
            synced.unwrap();
            assert!(elapsed >= DELAY, "the sync took {elapsed:?}");
            assert_eq!(*log.lock(), ["start_sync"]);

            // A dropped handle does not stop the sync.
            drop(blob.start_sync().await);
            context.sleep(DELAY * 2).await;
            assert_eq!(*log.lock(), ["start_sync", "start_sync"]);
        });
    }

    #[test]
    fn an_abort_in_the_delay_of_a_started_sync_or_read_drops_it_unmade() {
        deterministic::Runner::default().start(|context| async move {
            let log = Log::default();
            let (started, waiting) = futures::channel::oneshot::channel();
            let owner = context.child("owner").spawn({
                let log = log.clone();
                move |context| async move {
                    let blob =
                        StorageLatencyBlob::new(Recording(log), fixed(100), context.child("blob"));
                    let _sync = blob.start_sync().await;
                    let _read = blob
                        .start_read_many(&[(0, 4)], ReadOptions::default())
                        .await;
                    started.send(()).unwrap();
                    futures::future::pending::<()>().await;
                }
            });
            waiting.await.unwrap();
            owner.abort();
            context.sleep(DELAY * 2).await;
            assert!(
                log.lock().is_empty(),
                "an aborted operation reached the blob"
            );
        });
    }

    #[test]
    fn a_delayed_started_read_reaches_the_blob_only_after_its_delay() {
        deterministic::Runner::default().start(|context| async move {
            let log = Log::default();
            let blob =
                StorageLatencyBlob::new(Recording(log.clone()), fixed(100), context.child("blob"));
            let (elapsed, handle) = timed(
                &context,
                blob.start_read_many(&[(4, 4), (0, 4)], ReadOptions::default()),
            )
            .await;
            assert_eq!(elapsed, Duration::ZERO);
            assert!(log.lock().is_empty(), "the read waits its delay");
            context.sleep(DELAY / 2).await;
            assert!(log.lock().is_empty(), "the read waits its whole delay");
            let (elapsed, bufs) = timed(&context, handle).await;
            assert_eq!(bufs.unwrap().len(), 2);
            assert!(elapsed >= DELAY / 2, "the read took {elapsed:?}");
            assert_eq!(*log.lock(), ["start_read_many"]);

            // A dropped handle does not stop the read.
            drop(
                blob.start_read_many(&[(0, 4)], ReadOptions::default())
                    .await,
            );
            context.sleep(DELAY * 2).await;
            assert_eq!(*log.lock(), ["start_read_many", "start_read_many"]);
        });
    }

    #[test]
    fn a_delayed_started_read_yields_its_bytes_after_the_delay() {
        deterministic::Runner::default().start(|context| async move {
            let (inner, _) = context.open(PARTITION, b"blob").await.unwrap();
            inner
                .write_at(0, b"abcdefgh".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            let blob = StorageLatencyBlob::new(inner, fixed(100), context.child("blob"));
            let (elapsed, handle) = timed(
                &context,
                blob.start_read_many(&[(4, 4), (0, 4)], ReadOptions::default()),
            )
            .await;
            assert_eq!(elapsed, Duration::ZERO, "the read started in {elapsed:?}");
            let (elapsed, bufs) = timed(&context, handle).await;
            let bufs: Vec<_> = bufs
                .unwrap()
                .into_iter()
                .map(|buf| buf.coalesce().as_ref().to_vec())
                .collect();
            assert_eq!(bufs, [b"efgh".to_vec(), b"abcd".to_vec()]);
            assert!(elapsed >= DELAY, "the bytes came after {elapsed:?}");
        });
    }

    /// Reads one written blob of a [`StorageLatencyContext`] with `controller` under a deadline
    /// shorter than any delay a plan accepts, and panics with `STORAGE-LATENCY-TIMEOUT:` when the
    /// read misses it.
    fn read_under_deadline(controller: Option<Arc<StorageLatencyController>>) -> Vec<u8> {
        const DEADLINE: Duration = Duration::from_micros(500);
        deterministic::Runner::default().start(|context| async move {
            let (inner, _) = context.open(PARTITION, b"blob").await.unwrap();
            inner
                .write_at(0, b"abcd".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            let blob = match controller {
                Some(controller) => {
                    StorageLatencyBlob::new(inner, controller, context.child("blob"))
                }
                None => StorageLatencyBlob(Latency::Forward(inner)),
            };
            select! {
                read = blob.read_at(0, 4, ReadOptions::default()) => {
                    read.unwrap().coalesce().as_ref().to_vec()
                },
                _ = context.sleep(DEADLINE) => {
                    panic!("STORAGE-LATENCY-TIMEOUT: the read missed its {DEADLINE:?} deadline")
                },
            }
        })
    }

    #[test]
    fn a_read_under_a_deadline_times_out_only_under_latency() {
        assert_eq!(read_under_deadline(None), b"abcd");
        assert_eq!(read_under_deadline(Some(fixed(0))), b"abcd");
        let payload = catch_unwind(|| read_under_deadline(Some(fixed(100))))
            .expect_err("a delayed read misses the deadline");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(ToString::to_string))
            .expect("a message");
        assert!(message.starts_with("STORAGE-LATENCY-TIMEOUT:"), "{message}");
    }
}
