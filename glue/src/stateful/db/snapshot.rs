//! Publishing database snapshots to the resolvers that serve peers.

use commonware_consensus::types::Height;
use commonware_runtime::{
    Metrics as RuntimeMetrics,
    telemetry::metrics::{GaugeExt as _, Registered},
};
use commonware_utils::sync::Mutex;
use prometheus_client::metrics::{counter::Counter, gauge::Gauge};
use std::{mem::replace, sync::Arc};

enum State<S> {
    Empty,
    Published(Arc<S>),
    Closed,
}

/// Shared between the [`Publisher`] and its [`Subscriber`]s.
struct Cell<S> {
    state: Mutex<State<S>>,
    metrics: Metrics,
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
            "Height at which every member was last published, or -1 when nothing is servable",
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
            state: Mutex::new(State::Empty),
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

    /// Serve `snapshots`, every member taken at `height`.
    pub(crate) fn publish(&mut self, height: Height, snapshots: S) {
        assert!(
            self.last_published.is_none_or(|last| height >= last),
            "published height must not regress"
        );
        self.last_published = Some(height);
        let replaced = replace(
            &mut *self.cell.state.lock(),
            State::Published(Arc::new(snapshots)),
        );
        let _ = self.cell.metrics.height.try_set(height.get());
        self.cell.metrics.published.inc();

        // Releasing the last reference to a snapshot can close storage handles, so do it
        // after the lock that readers take.
        drop(replaced);
    }
}

impl<S> Drop for Publisher<S> {
    fn drop(&mut self) {
        // Without a publisher the served snapshots would only grow staler. Close
        // the cell so reads decline instead.
        let replaced = replace(&mut *self.cell.state.lock(), State::Closed);
        self.cell.metrics.height.set(-1);
        drop(replaced);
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
        let snapshots = match &*self.cell.state.lock() {
            State::Published(snapshots) => snapshots.clone(),
            State::Empty | State::Closed => return None,
        };
        Some((self.view)(&snapshots).clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};

    /// The value of the gauge `name`.
    fn gauge(context: &deterministic::Context, name: &str) -> i64 {
        let prefix = format!("{name} ");
        context
            .encode()
            .lines()
            .find_map(|line| line.strip_prefix(prefix.as_str()).map(str::to_string))
            .expect("gauge must be registered")
            .parse()
            .expect("gauge must be an integer")
    }

    /// The value of the `published_height` gauge.
    fn published_height(context: &deterministic::Context) -> i64 {
        gauge(context, "published_height")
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
