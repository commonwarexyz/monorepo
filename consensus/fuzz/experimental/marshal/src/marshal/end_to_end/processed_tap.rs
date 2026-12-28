//! Keeps the processed height a Marshal actor incarnation recorded after its
//! actor ends.
//!
//! The actor sets its `processed_height` gauge when it takes an
//! acknowledgement, before it syncs that height, so the gauge bounds the
//! durable processed height from above. A handle the sink takes after the
//! actor ended does not move it. The gauge leaves the runtime's registry when
//! the actor's task ends. [`TappedContext`] wraps the context the actor is
//! created on, forwards every runtime trait to it, and keeps a clone of the
//! raw gauge the actor registers on it in its [`ProcessedTap`]. The clone
//! shares the gauge's value and holds no registry entry.

use commonware_runtime::{
    BlobVersion, Clock, Error, Handle, Metrics, Name, Spawner, Storage, Supervisor,
    signal::Signal,
    telemetry::metrics::{Metric, Registered, raw},
};
use commonware_utils::sync::Mutex;
use rand::{TryCryptoRng, TryRng};
use std::{any::Any, future::Future, ops::RangeInclusive, pin::Pin, sync::Arc, time::SystemTime};

/// The name the Marshal actor registers its processed height under.
const PROCESSED_HEIGHT: &str = "processed_height";

/// The processed-height gauge of one Marshal actor incarnation, once its
/// actor registered it.
#[derive(Clone, Default)]
pub(crate) struct ProcessedTap(Arc<Mutex<Option<raw::Gauge>>>);

impl ProcessedTap {
    /// The processed height the actor recorded last, or `None` when it
    /// registered no gauge. A fresh gauge reads 0 both for no processed
    /// height and for height 0.
    pub(crate) fn recorded(&self) -> Option<u64> {
        self.0
            .lock()
            .as_ref()
            .map(|gauge| u64::try_from(gauge.get()).expect("a processed height is not negative"))
    }

    /// A tap whose actor recorded `height`.
    #[cfg(test)]
    pub(crate) fn recording(height: u64) -> Self {
        let gauge = raw::Gauge::default();
        gauge.set(i64::try_from(height).expect("a test height fits a gauge"));
        Self(Arc::new(Mutex::new(Some(gauge))))
    }
}

/// A context that forwards every runtime trait to `inner` and keeps a clone
/// of the `processed_height` gauge registered on it in its tap. Derived
/// contexts (`child`, `with_attribute` and the context a spawned task
/// receives) forward without a tap.
#[derive(Clone)]
pub(crate) struct TappedContext<E> {
    inner: E,
    tap: Option<ProcessedTap>,
}

impl<E> TappedContext<E> {
    /// Wraps `inner`, whose `processed_height` registration `tap` keeps.
    pub(crate) const fn new(inner: E, tap: ProcessedTap) -> Self {
        Self {
            inner,
            tap: Some(tap),
        }
    }

    /// Wraps `inner` without a tap.
    const fn untapped(inner: E) -> Self {
        Self { inner, tap: None }
    }
}

impl<E: Supervisor> Supervisor for TappedContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self::untapped(self.inner.child(label))
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self::untapped(self.inner.with_attribute(key, value))
    }
}

impl<E: Clock> Clock for TappedContext<E> {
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

impl<E: Metrics> Metrics for TappedContext<E> {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        let name = name.into();
        if let Some(tap) = &self.tap
            && name == PROCESSED_HEIGHT
            && let Some(gauge) = (&metric as &dyn Any).downcast_ref::<raw::Gauge>()
        {
            *tap.0.lock() = Some(gauge.clone());
        }
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl<E: TryRng> TryRng for TappedContext<E> {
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

impl<E: TryCryptoRng> TryCryptoRng for TappedContext<E> {}

impl<E: Spawner> Spawner for TappedContext<E> {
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
        self.inner.spawn(move |inner| f(Self::untapped(inner)))
    }

    async fn stop(self, value: i32, timeout: Option<std::time::Duration>) -> Result<(), Error> {
        boxed(self.inner.stop(value, timeout)).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Storage> Storage for TappedContext<E> {
    type Blob = E::Blob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        boxed(self.inner.open_versioned(partition, name, versions)).await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        boxed(self.inner.remove(partition, name)).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        boxed(self.inner.scan(partition)).await
    }
}

/// `future` behind a pointer, so the wrapper adds nothing to the depth of the
/// layout of the futures that await it.
fn boxed<'a, T>(
    future: impl Future<Output = T> + Send + 'a,
) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    Box::pin(future)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{
        Runner as _, deterministic,
        telemetry::metrics::{GaugeExt as _, MetricsExt as _},
    };
    use std::time::Duration;

    /// The processed-height gauges in the metrics of `context`.
    fn registered(context: &deterministic::Context) -> usize {
        context
            .encode()
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains("_processed_height"))
            .count()
    }

    /// The tap keeps the last value of the gauge its context registered after
    /// the task that owns the gauge panics, while the gauge leaves the
    /// registry; a gauge of a derived context is not kept.
    #[test]
    fn the_tap_keeps_the_gauge_value_after_its_task_panics() {
        let config = deterministic::Config::new().with_catch_panics(true);
        deterministic::Runner::new(config).start(|context| async move {
            let tap = ProcessedTap::default();
            assert_eq!(tap.recorded(), None);
            let actor = TappedContext::new(context.child("actor"), tap.clone());
            let child = actor
                .child("cache")
                .gauge(PROCESSED_HEIGHT, "a child's gauge");
            let _ = child.try_set(9);
            assert_eq!(tap.recorded(), None);
            drop(child);
            let gauge = actor.gauge(PROCESSED_HEIGHT, "the actor's gauge");
            let task = context.child("task").spawn(move |context| async move {
                let _ = gauge.try_set(3);
                context.sleep(Duration::from_millis(10)).await;
                let _ = gauge.try_set(4);
                panic!("a storage failure");
            });
            context.sleep(Duration::from_millis(5)).await;
            assert_eq!(tap.recorded(), Some(3));
            assert_eq!(registered(&context), 1);
            assert!(task.await.is_err());
            assert_eq!(registered(&context), 0);
            assert_eq!(tap.recorded(), Some(4));
        });
    }
}
