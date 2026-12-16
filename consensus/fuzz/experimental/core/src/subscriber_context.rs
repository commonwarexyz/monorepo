//! A runtime context wrapper that propagates the current tracing subscriber across spawned tasks.
//!
//! The deterministic runtime polls spawned tasks without attaching the spawn-time tracing
//! subscriber, so a per-node subscriber installed with [`tracing::dispatcher::with_default`]
//! around validator setup would not be active when the validator's tasks are polled.
//! [`SubscriberContext`] wraps a context and captures the thread-local tracing [`Dispatch`] on
//! every [`Spawner::spawn`], entering it both while the spawn closure runs and on every poll of
//! the returned future. Because derived contexts (`child`, `with_attribute`, `shared`,
//! `dedicated`, and the context passed into `spawn`) remain wrapped, child tasks inherit their
//! parent task's subscriber recursively.

use commonware_runtime::{
    BlobVersion, Clock, Error, Handle, Metrics, Name, Spawner, Storage, Supervisor,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use rand::{TryCryptoRng, TryRng};
use std::{future::Future, ops::RangeInclusive, time::SystemTime};
use tracing::{Dispatch, dispatcher, instrument::WithSubscriber as _};

/// Context wrapper that propagates the spawn-time tracing [`Dispatch`] to every spawned task.
///
/// Every runtime trait forwards directly to the wrapped context. Derived contexts (`child`,
/// `with_attribute`, `shared`, `dedicated`, and the context passed to a spawned task) stay
/// wrapped so subscriber propagation is recursive across the spawned task tree.
#[derive(Clone)]
pub struct SubscriberContext<E> {
    inner: E,
}

impl<E> SubscriberContext<E> {
    /// Wraps `inner` so tasks spawned through it inherit the current tracing subscriber.
    pub const fn new(inner: E) -> Self {
        Self { inner }
    }
}

impl<E: Supervisor> Supervisor for SubscriberContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
        }
    }
}

impl<E: Clock> Clock for SubscriberContext<E> {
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

impl<E: Metrics> Metrics for SubscriberContext<E> {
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

impl<E: TryRng> TryRng for SubscriberContext<E> {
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

impl<E: TryCryptoRng> TryCryptoRng for SubscriberContext<E> {}

impl<E: Spawner> Spawner for SubscriberContext<E> {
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
        let dispatch: Dispatch = dispatcher::get_default(Dispatch::clone);
        self.inner.spawn(move |inner| {
            let fut = dispatcher::with_default(&dispatch, || f(Self { inner }));
            fut.with_subscriber(dispatch)
        })
    }

    async fn stop(self, value: i32, timeout: Option<std::time::Duration>) -> Result<(), Error> {
        self.inner.stop(value, timeout).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Storage> Storage for SubscriberContext<E> {
    type Blob = E::Blob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        self.inner.open_versioned(partition, name, versions).await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.inner.remove(partition, name).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.scan(partition).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yielding_sync::YieldingSyncContext;
    use commonware_runtime::{Blob as _, Runner as _, WriteOptions, deterministic};
    use commonware_utils::sync::Mutex;
    use std::{fmt::Write as _, sync::Arc};

    struct NodeCollector {
        node: u32,
        sink: Arc<Mutex<Vec<String>>>,
    }

    impl tracing::Subscriber for NodeCollector {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.is_event()
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Msg(String);
            impl tracing::field::Visit for Msg {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "message" {
                        self.0.push_str(value);
                    }
                }

                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        let _ = write!(self.0, "{value:?}");
                    }
                }
            }
            let mut m = Msg(String::new());
            event.record(&mut m);
            if !m.0.is_empty() {
                self.sink.lock().push(format!("node={} {}", self.node, m.0));
            }
        }
    }

    fn collector_dispatch(node: u32, sink: &Arc<Mutex<Vec<String>>>) -> Dispatch {
        Dispatch::new(NodeCollector {
            node,
            sink: Arc::clone(sink),
        })
    }

    #[test]
    fn dispatch_propagation_attributes_by_node() {
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let executor = deterministic::Runner::default();
        {
            let sink = Arc::clone(&sink);
            executor.start(move |context| async move {
                let mut handles = Vec::new();
                for node in 0u32..2 {
                    let dispatch = collector_dispatch(node, &sink);
                    let ctx = SubscriberContext::new(context.child("node"));
                    let handle = dispatcher::with_default(&dispatch, || {
                        ctx.child("outer")
                            .with_attribute("node", node)
                            .shared(false)
                            .spawn(move |context| {
                                tracing::info!("sync setup event");
                                async move {
                                    tracing::info!("parent event");
                                    let child = context.child("child").spawn(|_| async move {
                                        tracing::info!("child event");
                                    });
                                    child.await.unwrap();
                                    let dedicated = context.child("dedicated").dedicated().spawn(
                                        |_| async move {
                                            tracing::info!("dedicated event");
                                        },
                                    );
                                    dedicated.await.unwrap();
                                }
                            })
                    });
                    handles.push(handle);
                }
                for h in handles {
                    h.await.unwrap();
                }
            });
        }

        let log = sink.lock().clone();
        for node in 0u32..2 {
            for msg in [
                "sync setup event",
                "parent event",
                "child event",
                "dedicated event",
            ] {
                let expected = format!("node={node} {msg}");
                assert!(
                    log.iter().any(|l| l == &expected),
                    "{expected} not in {log:?}"
                );
            }
        }
    }

    #[test]
    fn nested_with_default_overrides_inherited_subscriber() {
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let executor = deterministic::Runner::default();
        {
            let sink = Arc::clone(&sink);
            executor.start(move |context| async move {
                let d0 = collector_dispatch(0, &sink);
                let d1 = collector_dispatch(1, &sink);
                let ctx = SubscriberContext::new(context.child("outer"));
                let handle = dispatcher::with_default(&d0, || {
                    ctx.spawn(move |context| async move {
                        tracing::info!("before override");
                        let child = dispatcher::with_default(&d1, || {
                            context.child("inner").spawn(|_| async move {
                                tracing::info!("overridden child");
                            })
                        });
                        child.await.unwrap();
                        tracing::info!("after override");
                    })
                });
                handle.await.unwrap();
            });
        }

        let log = sink.lock().clone();
        assert!(log.iter().any(|l| l == "node=0 before override"), "{log:?}");
        assert!(
            log.iter().any(|l| l == "node=1 overridden child"),
            "{log:?}"
        );
        assert!(log.iter().any(|l| l == "node=0 after override"), "{log:?}");
        assert!(
            !log.iter().any(|l| l == "node=0 overridden child"),
            "{log:?}"
        );
    }

    #[test]
    fn propagates_through_yielding_sync_context() {
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let executor = deterministic::Runner::default();
        {
            let sink = Arc::clone(&sink);
            executor.start(move |context| async move {
                let dispatch = collector_dispatch(7, &sink);
                let ctx =
                    YieldingSyncContext::new(SubscriberContext::new(context.child("yielding")), 2);
                let handle = dispatcher::with_default(&dispatch, || {
                    ctx.spawn(|context| async move {
                        let (blob, _) = context.open("sub_test", b"blob").await.unwrap();
                        blob.write_at(0, b"abcd".to_vec(), WriteOptions::default())
                            .await
                            .unwrap();
                        blob.start_sync().await.await.unwrap();
                        tracing::info!("after yielding sync");
                    })
                });
                handle.await.unwrap();
            });
        }

        let log = sink.lock().clone();
        assert!(
            log.iter().any(|l| l == "node=7 after yielding sync"),
            "{log:?}"
        );
    }
}
