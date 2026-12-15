//! Work that a worker releases only once its state is not borrowed.
//!
//! Waking a task, dropping a waker, a result buffer or a request's retired
//! owners, and sending on a channel can all run user code, which may reenter
//! the worker. So nothing does these while the worker's state is borrowed.
//! Whatever holds that borrow (the driver and the waiter table in a service
//! pass, an admission or the release of an observer, the timers, the poll of an
//! operation) appends them to a [`Deferred`] batch, one lane per kind. The
//! worker swaps that batch for an emptied one, releases the borrow, and calls
//! [`Deferred::run`], so a callback that reenters appends to the fresh batch.
//!
//! [`Deferred::run`] is the only drain in production and empties the lanes in a
//! fixed order: wakes, waker drops, outputs, retired resources, then detached
//! sync completions and forwarded results. A channel receiver therefore learns
//! of a completion only after the request's owners are destroyed. Each item
//! runs under [`Panics::run`], which retains the first panic in the worker's
//! [`Panics`] and leaks later payloads, so one panicking callback cannot cut
//! the batch short.

use super::request::{RequestOutput, RetiredResources};
use crate::{Error, iouring::panics::Panics};
use commonware_utils::channel::oneshot;
use std::task::Waker;

/// Sync completion notification published outside the worker's borrow.
pub type Completion = (oneshot::Sender<Result<(), Error>>, Result<(), Error>);

/// I/O result forwarded to another thread, including any returned buffers or descriptors.
pub type OperationResult = (
    oneshot::Sender<Result<RequestOutput, Error>>,
    Result<RequestOutput, Error>,
);

/// Callbacks and resources collected while the worker's state is borrowed and
/// run once it is not.
///
/// A worker alternates two batches, so callbacks can append to the one in its
/// state while it drains the other. Each vector retains its capacity.
#[derive(Default)]
pub struct Deferred {
    /// Notifications of I/O completion, timer expiry, or worker closure.
    pub wakes: Vec<Waker>,
    /// Wakers whose registrations were replaced or cancelled.
    pub drops: Vec<Waker>,
    /// Results whose observation has ended.
    pub outputs: Vec<RequestOutput>,
    /// Buffers and descriptors no longer used by the kernel.
    pub(in crate::iouring) resources: Vec<RetiredResources>,
    /// Detached sync notifications without I/O output.
    pub completions: Vec<Completion>,
    /// Forwarded I/O output or worker-closure errors.
    pub results: Vec<OperationResult>,
}

impl Deferred {
    /// Whether the batch contains no callbacks or owners to release.
    pub const fn is_empty(&self) -> bool {
        self.wakes.is_empty()
            && self.drops.is_empty()
            && self.outputs.is_empty()
            && self.resources.is_empty()
            && self.completions.is_empty()
            && self.results.is_empty()
    }

    /// Run each callback independently, retaining failures until cleanup
    /// finishes. The caller must hold no borrow of the worker's state.
    pub fn run(&mut self, panics: &mut Panics) {
        for waker in self.wakes.drain(..) {
            panics.run(|| waker.wake());
        }
        for waker in self.drops.drain(..) {
            panics.run(|| drop(waker));
        }
        for output in self.outputs.drain(..) {
            panics.run(|| drop(output));
        }
        for resources in self.resources.drain(..) {
            panics.run(|| drop(resources));
        }

        // Publish results after releasing the completed requests' owners.
        for (sender, output) in self.completions.drain(..) {
            panics.run(|| {
                let _ = sender.send(output);
            });
        }
        for (sender, output) in self.results.drain(..) {
            panics.run(|| {
                let _ = sender.send(output);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IoBuf, IoBufs};
    use bytes::Bytes;
    use commonware_utils::sync::Mutex;
    use futures::task::{ArcWake, waker};
    use std::{
        future::Future as _,
        os::unix::net::UnixStream,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Wake},
    };

    type Events = Arc<Mutex<Vec<&'static str>>>;

    struct DropEvent(Events, &'static str);

    impl AsRef<[u8]> for DropEvent {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    // This waker records destruction through the event's Drop implementation.
    #[allow(clippy::manual_noop_waker)]
    impl Wake for DropEvent {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for DropEvent {
        fn drop(&mut self) {
            self.0.lock().push(self.1);
            if self.1 == "panicking drop" {
                panic!("first deferred drop failed");
            }
        }
    }

    struct WakeEvent(Events, &'static str);

    impl Wake for WakeEvent {
        fn wake(self: Arc<Self>) {
            self.0.lock().push(self.1);
        }
    }

    fn observe<T>(receiver: &mut oneshot::Receiver<T>, events: &Events, name: &'static str) {
        let waker = Waker::from(Arc::new(WakeEvent(events.clone(), name)));
        assert!(
            Pin::new(receiver)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }

    /// [`Deferred::run`] drops wakers and retired owners before it sends
    /// completions and forwarded results, so a receiver woken by a send sees
    /// the request's buffers already destroyed. A panicking waker drop is
    /// retained without skipping the rest of the batch.
    #[test]
    fn test_deferred_releases_owners_before_notifying_receivers() {
        // Each receiver records its wake in the shared event log.
        let events = Events::default();
        let (synced, mut sync) = oneshot::channel();
        let (forwarded, mut forward) = oneshot::channel();
        observe(&mut sync, &events, "sync");
        observe(&mut forward, &events, "forward");

        // The retired send buffer records its destruction in the same log.
        let (socket, _peer) = UnixStream::pair().unwrap();
        let owner = Bytes::from_owner(DropEvent(events.clone(), "owner"));
        let mut deferred = Deferred {
            drops: ["panicking drop", "second drop"]
                .map(|name| Waker::from(Arc::new(DropEvent(events.clone(), name))))
                .into(),
            resources: vec![RetiredResources::Send {
                _fd: Arc::new(socket.into()),
                _write: IoBufs::from(IoBuf::from(owner)).into(),
            }],
            completions: vec![(synced, Ok(()))],
            results: vec![(forwarded, Err(Error::Closed))],
            ..Deferred::default()
        };

        let mut panics = Panics::default();
        deferred.run(&mut panics);

        // The first drop's panic is retained for the caller.
        assert_eq!(
            panics.take().unwrap().downcast_ref::<&str>(),
            Some(&"first deferred drop failed")
        );

        // Every lane drained, and the owner was destroyed after both waker
        // drops but before either receiver was woken.
        assert!(deferred.is_empty());
        assert_eq!(
            *events.lock(),
            ["panicking drop", "second drop", "owner", "sync", "forward"]
        );

        // Both receivers got the values that were deferred for them.
        assert!(matches!(sync.try_recv(), Ok(Ok(()))));
        assert!(matches!(forward.try_recv(), Ok(Err(Error::Closed))));
    }

    /// A wake that panics does not stop [`Deferred::run`] from running the
    /// remaining wakes in the batch, and its panic is retained exactly once.
    #[test]
    fn test_callback_failure_does_not_skip_siblings() {
        /// Record a wake before optionally panicking so later callbacks remain
        /// observable.
        struct Callback {
            /// Total invocations across both wakers.
            calls: Arc<AtomicUsize>,
            /// Whether this callback fails after recording its invocation.
            panics: bool,
        }

        impl ArcWake for Callback {
            fn wake_by_ref(arc_self: &Arc<Self>) {
                arc_self.calls.fetch_add(1, Ordering::Relaxed);
                assert!(!arc_self.panics, "wake failed");
            }
        }

        // The first waker panics and the second does not.
        let calls = Arc::new(AtomicUsize::new(0));
        let callbacks = [true, false].map(|panics| {
            waker(Arc::new(Callback {
                calls: calls.clone(),
                panics,
            }))
        });
        let mut deferred = Deferred {
            wakes: callbacks.into(),
            ..Deferred::default()
        };
        let mut panics = Panics::default();

        assert!(panics.take().is_none());

        // The first wake fails, but the rest of the batch must still run.
        deferred.run(&mut panics);

        // Both wakes ran and the batch is empty.
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(deferred.is_empty());

        // Only the first panic was retained.
        assert_eq!(
            panics.take().unwrap().downcast_ref::<&str>(),
            Some(&"wake failed")
        );
        assert!(panics.take().is_none());
    }
}
