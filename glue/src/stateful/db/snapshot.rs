//! Publishing database snapshots to the resolvers that serve peers.

use commonware_consensus::types::Height;
use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{GaugeValue, Registered},
};
use commonware_utils::sync::{Mutex, Notify};
use prometheus_client::metrics::{counter::Counter, gauge::Gauge};
use std::sync::Arc;

/// Shared between the [`Publisher`] and its [`Subscriber`]s.
struct Cell<S> {
    /// Empty before the first publication and after the publisher drops.
    latest: Mutex<Option<Publication<S>>>,
    published: Arc<Notify>,
    metrics: Metrics,
}

impl<S> Cell<S> {
    /// Release the lock before waking serves or dropping the old storage handles.
    fn replace(&self, latest: Option<Publication<S>>) {
        let replaced = std::mem::replace(&mut *self.latest.lock(), latest);
        self.published.notify_waiters();
        drop(replaced);
    }
}

struct Publication<S> {
    snapshots: Arc<S>,
    /// The writer has started applying a successor to this publication.
    pending: bool,
}

/// Publication metrics.
struct Metrics {
    /// Height at which every member was last published.
    height: Registered<Gauge>,
    /// Publications since startup.
    published: Registered<Counter>,
}

impl Metrics {
    fn register<E: RuntimeMetrics>(context: &E) -> Self {
        let height = context.register(
            "published_height",
            "Published height capped at the gauge maximum, or -1 when nothing is servable",
            Gauge::default(),
        );
        height.set(-1);
        Self {
            height,
            published: context.register(
                "publications",
                "Publications since startup",
                Counter::default(),
            ),
        }
    }
}

/// Publishes the latest snapshots to its [`Subscriber`]s, on the schedule described in
/// [Serving](crate::stateful::db#serving).
///
/// Only the [`Stateful`](crate::stateful::Stateful) actor publishes. Pass the publisher in its
/// config, and hand the subscriber, or for a set of several databases each of its
/// [members](Subscriber::members), to the resolver that serves that database.
pub struct Publisher<S> {
    /// The cell subscribers take the served snapshots from.
    cell: Arc<Cell<S>>,
    /// Height of the latest published snapshots.
    last_published: Option<Height>,
}

impl<S> Publisher<S> {
    /// Create a [`Publisher`] and a [`Subscriber`] of the published values.
    ///
    /// The publisher registers its metrics on `context`, so give each publisher a context of its
    /// own.
    pub fn new<E: RuntimeMetrics>(context: &E) -> (Self, Subscriber<S>) {
        let cell = Arc::new(Cell {
            latest: Mutex::new(None),
            published: Arc::new(Notify::new()),
            metrics: Metrics::register(context),
        });
        (
            Self {
                cell: cell.clone(),
                last_published: None,
            },
            Subscriber {
                cell,
                view: |snapshots| snapshots,
            },
        )
    }

    /// Let misses wait for the next publication before any member starts writing.
    /// Further applies must not wake requests waiting for that publication.
    pub(crate) fn begin_apply(&mut self) {
        if let Some(latest) = &mut *self.cell.latest.lock() {
            latest.pending = true;
        }
    }

    /// Serve `snapshots`, every member taken at `height`.
    pub(crate) fn publish(&mut self, height: Height, snapshots: S) {
        assert!(
            self.last_published.is_none_or(|last| height >= last),
            "published height must not regress"
        );
        self.last_published = Some(height);
        self.cell.replace(Some(Publication {
            snapshots: Arc::new(snapshots),
            pending: false,
        }));
        self.cell
            .metrics
            .height
            .set(height.get().try_into().unwrap_or(GaugeValue::MAX));
        self.cell.metrics.published.inc();
    }
}

impl<S> Drop for Publisher<S> {
    fn drop(&mut self) {
        // Without a publisher the served snapshots would only grow staler. Clear
        // the cell so reads decline instead.
        self.cell.replace(None);
        self.cell.metrics.height.set(-1);
    }
}

/// Reads the latest published snapshots.
pub struct Subscriber<S, M = S> {
    /// The cell containing the latest published snapshots.
    cell: Arc<Cell<S>>,
    /// A function to select a part of the snapshot set.
    view: fn(&S) -> &M,
}

impl<S, M> Clone for Subscriber<S, M> {
    fn clone(&self) -> Self {
        Self {
            cell: self.cell.clone(),
            view: self.view,
        }
    }
}

impl<S> Subscriber<S> {
    /// Derive a subscriber for the part of each snapshot set that `view` returns.
    fn view<M>(&self, view: fn(&S) -> &M) -> Subscriber<S, M> {
        Subscriber {
            cell: self.cell.clone(),
            view,
        }
    }
}

/// Implements `members` for subscribers of a snapshot set with the given members.
macro_rules! impl_members {
    ($($M:ident : $idx:tt),+) => {
        impl_members!(@set ($($M,)+); $($M: $idx),+);
    };
    (@set $S:ty; $($M:ident : $idx:tt),+) => {
        impl<$($M),+> Subscriber<$S> {
            /// One subscriber per member of the published sets, in set order.
            pub fn members(&self) -> ($(Subscriber<$S, $M>,)+) {
                ($(self.view(|set| &set.$idx),)+)
            }
        }
    };
}

impl_members!(M1: 0);
impl_members!(M1: 0, M2: 1);
impl_members!(M1: 0, M2: 1, M3: 2);
impl_members!(M1: 0, M2: 1, M3: 2, M4: 3);
impl_members!(M1: 0, M2: 1, M3: 2, M4: 3, M5: 4);
impl_members!(M1: 0, M2: 1, M3: 2, M4: 3, M5: 4, M6: 5);
impl_members!(M1: 0, M2: 1, M3: 2, M4: 3, M5: 4, M6: 5, M7: 6);
impl_members!(M1: 0, M2: 1, M3: 2, M4: 3, M5: 4, M6: 5, M7: 6, M8: 7);

impl<S, M> Subscriber<S, M> {
    /// The latest published snapshots, or `None` before the first publish or
    /// after the publisher drops.
    ///
    /// A held snapshot keeps the storage it was captured from, even across later prunes, so drop
    /// it once the read is done.
    pub fn latest(&self) -> Option<M>
    where
        M: Clone,
    {
        let snapshots = self.cell.latest.lock().as_ref()?.snapshots.clone();
        Some((self.view)(&snapshots).clone())
    }

    /// Pin the current member and, if a newer apply has begun, subscribe to the next
    /// publication under the same lock. A publication during the first read counts.
    pub(in crate::stateful) fn for_serve(
        &self,
    ) -> Option<(M, impl Future<Output = Option<M>> + use<S, M>)>
    where
        M: Clone,
    {
        let (snapshots, next) = {
            // A broadcast counts from the creation of the waiter, even before its first poll.
            let latest = self.cell.latest.lock();
            let publication = latest.as_ref()?;
            let next = publication
                .pending
                .then(|| self.cell.published.clone().notified_owned());
            (publication.snapshots.clone(), next)
        };

        // A miss releases its snapshot before waiting. Several publishes can coalesce.
        let next = next.map(|waiter| (waiter, self.clone()));
        let retry = async move {
            let (waiter, subscriber) = next?;
            waiter.await;
            subscriber.latest()
        };
        Some(((self.view)(&snapshots).clone(), retry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic};
    use commonware_utils::channel::mpsc;

    fn published_height(context: &deterministic::Context) -> GaugeValue {
        context
            .encode()
            .lines()
            .find_map(|line| line.strip_prefix("published_height "))
            .expect("gauge must be registered")
            .parse()
            .expect("gauge must be an integer")
    }

    /// A trusted anchor can exceed the signed gauge's range on the first publication.
    #[test]
    fn high_publication_is_distinct_from_no_state() {
        deterministic::Runner::default().start(|context| async move {
            let (mut publisher, subscriber) = Publisher::new(&context);
            publisher.publish(Height::new(1 << 63), 7);
            assert_eq!(subscriber.latest(), Some(7));
            assert_eq!(published_height(&context), GaugeValue::MAX);

            drop(publisher);
            assert_eq!(published_height(&context), -1);
        });
    }

    #[test]
    fn empty_then_live_then_closed() {
        deterministic::Runner::default().start(|context| async move {
            let (mut publisher, subscriber) = Publisher::<u32>::new(&context);
            assert!(subscriber.latest().is_none());
            assert_eq!(published_height(&context), -1);

            publisher.publish(Height::new(1), 7);
            assert_eq!(subscriber.latest(), Some(7));
            assert_eq!(published_height(&context), 1);

            publisher.publish(Height::new(2), 8);
            assert_eq!(subscriber.latest(), Some(8));
            assert_eq!(published_height(&context), 2);

            // A snapshot taken before the publisher drops keeps working.
            let held = subscriber.latest().unwrap();
            drop(publisher);
            assert!(subscriber.latest().is_none());
            assert_eq!(held, 8);
            assert_eq!(published_height(&context), -1);
        });
    }

    #[test]
    #[should_panic(expected = "published height must not regress")]
    fn publish_rejects_a_lower_height() {
        deterministic::Runner::default().start(|context| async move {
            let (mut publisher, _subscriber) = Publisher::<u32>::new(&context);
            publisher.publish(Height::new(2), 1);
            publisher.publish(Height::new(1), 2);
        });
    }

    #[test]
    fn only_publication_or_close_wakes_a_retry() {
        deterministic::Runner::default().start(|context| async move {
            // At the applied tip a miss has no publication to wait for.
            let (mut publisher, subscriber) = Publisher::new(&context);
            publisher.publish(Height::zero(), (1, 10));
            let (_, second) = subscriber.members();
            let (_, retry) = second.for_serve().unwrap();
            assert_eq!(retry.await, None);

            // The next publication may cover several applies.
            publisher.begin_apply();
            let (current, retry) = second.for_serve().unwrap();
            assert_eq!(current, 10);
            let mut retry = std::pin::pin!(retry);
            publisher.begin_apply();
            assert!(futures::poll!(&mut retry).is_pending());
            publisher.publish(Height::new(2), (3, 30));
            assert_eq!(retry.await, Some(30));

            // Publications during the first read coalesce before a retry is polled.
            publisher.begin_apply();
            let (_, retry) = second.for_serve().unwrap();
            publisher.publish(Height::new(3), (4, 40));
            publisher.publish(Height::new(4), (5, 50));
            assert_eq!(retry.await, Some(50));

            // Closing while a retry is outstanding releases it without serving stale state.
            publisher.begin_apply();
            let (_, retry) = second.for_serve().unwrap();
            drop(publisher);
            assert_eq!(retry.await, None);
        });
    }

    #[test]
    fn waiting_retries_wake_in_the_same_order_for_the_same_seed() {
        // Returns the order in which retries waiting for one publication ran.
        fn run() -> Vec<u32> {
            deterministic::Runner::seeded(7).start(|context| async move {
                let (mut publisher, subscriber) = Publisher::<u32>::new(&context);
                publisher.publish(Height::new(1), 1);
                publisher.begin_apply();

                // Park each retry in a task of its own.
                let order = Arc::new(Mutex::new(Vec::new()));
                let (parked, mut ready) = mpsc::unbounded_channel();
                let mut tasks = Vec::new();
                for index in 0..32 {
                    let (_, retry) = subscriber.for_serve().unwrap();
                    let order = order.clone();
                    let parked = parked.clone();
                    tasks.push(context.child("retry").with_attribute("index", index).spawn(
                        move |_| async move {
                            let mut retry = std::pin::pin!(retry);
                            assert!(futures::poll!(&mut retry).is_pending());
                            parked.send(()).unwrap();
                            let next = retry.await;
                            order.lock().push(index);
                            next
                        },
                    ));
                }
                drop(parked);
                for _ in &tasks {
                    ready.recv().await.unwrap();
                }
                assert!(order.lock().is_empty());

                // One publication wakes them all.
                publisher.publish(Height::new(2), 2);
                for task in tasks {
                    assert_eq!(task.await.unwrap(), Some(2));
                }
                let order = order.lock().clone();
                order
            })
        }
        assert_eq!(run(), run());
    }

    #[test]
    fn members_serve_their_part_of_the_snapshot() {
        deterministic::Runner::default().start(|context| async move {
            let (mut publisher, subscriber) = Publisher::<(u32, u64)>::new(&context);
            let (first, second) = subscriber.members();
            assert!(first.latest().is_none() && second.latest().is_none());
            publisher.publish(Height::new(1), (1, 10));
            assert_eq!((first.latest(), second.latest()), (Some(1), Some(10)));
            publisher.publish(Height::new(2), (2, 20));
            assert_eq!((first.latest(), second.latest()), (Some(2), Some(20)));
        });
    }
}
