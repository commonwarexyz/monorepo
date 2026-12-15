//! Mechanisms for coordinating actions across many tasks.

#[commonware_macros::stability(ALPHA)]
use crate::deterministic::Revocation;
use commonware_utils::{
    channel::oneshot::{self, error::RecvError},
    sync::Mutex,
};
use futures::{FutureExt, future::Shared, task::noop_waker_ref};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

/// A one-time broadcast that can be awaited by many tasks. It is often used for
/// coordinating shutdown across many tasks.
///
/// Each [Signal] tracks its lifecycle to enable proper shutdown coordination.
/// To minimize overhead, it is recommended to wait on a reference to it
/// (i.e. `&mut signal`) in loops rather than creating multiple `Signal`s.
///
/// # Example
///
/// ## Basic Usage
///
/// ```rust
/// use commonware_runtime::{Spawner, Runner, deterministic, signal::Signaler};
///
/// let executor = deterministic::Runner::default();
/// executor.start(|context| async move {
///     // Setup signaler and get future
///     let (signaler, signal) = Signaler::new();
///
///     // Signal shutdown
///     signaler.signal(2);
///
///     // Wait for shutdown in task
///     let sig = signal.await.unwrap();
///     println!("Received signal: {}", sig);
/// });
/// ```
///
/// ## Advanced Usage
///
/// While `Futures::Shared` is efficient, there is still meaningful overhead
/// to cloning it (i.e. in each iteration of a loop). To avoid
/// a performance regression from introducing `Signaler`, it is recommended
/// to wait on a reference to `Signal` (i.e. `&mut signal`).
///
/// _Note: Polling the same `Signal` after it has resolved will always panic.
/// When waiting on a reference to a `Signal`, ensure it is either fused
/// or not polled again after it has yielded a result._
///
/// ```rust
/// use commonware_macros::select;
/// use commonware_runtime::{Clock, Spawner, Runner, Supervisor, deterministic, Metrics, signal::Signaler};
/// use commonware_utils::channel::oneshot;
/// use std::time::Duration;
///
/// let executor = deterministic::Runner::default();
/// executor.start(|context| async move {
///     // Setup signaler and get future
///     let (signaler, mut signal) = Signaler::new();
///
///     // Loop on the signal until resolved
///     let (tx, rx) = oneshot::channel();
///     context.child("waiter").spawn(|context| async move {
///         // Wait for signal or sleep
///         loop {
///             select! {
///                 sig = &mut signal => {
///                     println!("Received signal: {}", sig.unwrap());
///                     break;
///                 },
///                 _ = context.sleep(Duration::from_secs(1)) => {},
///             }
///         }
///         let _ = tx.send(());
///     });
///
///     // Send signal
///     signaler.signal(9);
///
///     // Wait for task
///     rx.await.expect("shutdown signaled");
/// });
/// ```
#[derive(Clone)]
pub enum Signal {
    /// A signal that will resolve when the signaler marks it as resolved.
    Open(Receiver),
    /// A signal that has been resolved with a known value.
    Closed(i32),
}

impl Future for Signal {
    type Output = Result<i32, RecvError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Self::Open(live) => live.inner.poll_unpin(cx),
            Self::Closed(value) => Poll::Ready(Ok(*value)),
        }
    }
}

/// An open [Signal] with completion tracking.
#[derive(Clone)]
pub struct Receiver {
    inner: Observed<oneshot::Receiver<i32>>,
    _guard: Arc<Guard>,
}

/// A guard used to coordinate the resolution of a [Signal].
struct Guard {
    tx: Option<oneshot::Sender<()>>,
    completed: Option<Waiters>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(());
            if let Some(completed) = &self.completed {
                completed.notify();
            }
        }
    }
}

/// Coordinates a one-time signal across many tasks.
pub struct Signaler {
    tx: oneshot::Sender<i32>,
    completion_rx: oneshot::Receiver<()>,
}

impl Signaler {
    /// Create a new [Signaler].
    ///
    /// Returns a [Signaler] and a [Signal] that will resolve when [Signaler::signal] is called.
    pub fn new() -> (Self, Signal) {
        Self::with_observers(None)
    }

    fn with_observers(observers: Option<&Observers>) -> (Self, Signal) {
        let (tx, rx) = oneshot::channel();
        let (completion_tx, completion_rx) = oneshot::channel();

        let signaler = Self { tx, completion_rx };
        let signal = Signal::Open(Receiver {
            inner: Observed::new(rx.shared(), observers.map(|o| &o.stopped)),
            _guard: Arc::new(Guard {
                tx: Some(completion_tx),
                completed: observers.map(|o| o.completed.clone()),
            }),
        });

        (signaler, signal)
    }

    /// Resolve all [Signal]s associated with this [Signaler].
    pub fn signal(self, value: i32) -> oneshot::Receiver<()> {
        let _ = self.tx.send(value);
        self.completion_rx
    }
}

/// Employs [Signaler] to coordinate the graceful shutdown of many tasks.
pub enum Stopper {
    /// The stopper is running and stop has not been called yet.
    Running {
        // We must use an Option here because we need to move the signaler out of the
        // Running state when stopping.
        signaler: Option<Signaler>,
        signal: Signal,
    },
    /// Stop has been called and completion is pending or resolved.
    Stopped {
        stop_value: i32,
        completion: Shared<oneshot::Receiver<()>>,
    },
}

impl Stopper {
    /// Create a new stopper in running mode.
    pub fn new() -> Self {
        Self::with_observers(None)
    }

    fn with_observers(observers: Option<&Observers>) -> Self {
        let (signaler, signal) = Signaler::with_observers(observers);
        Self::Running {
            signaler: Some(signaler),
            signal,
        }
    }

    /// Get the signal for runtime users to await.
    pub fn stopped(&self) -> Signal {
        match self {
            Self::Running { signal, .. } => signal.clone(),
            Self::Stopped { stop_value, .. } => Signal::Closed(*stop_value),
        }
    }

    /// Initiate shutdown returning a completion future.
    /// Always returns a completion future, even if stop was already called.
    /// If stop was already called, returns the same shared completion future
    /// that will resolve immediately if already completed.
    pub fn stop(&mut self, value: i32) -> Shared<oneshot::Receiver<()>> {
        match self {
            Self::Running { signaler, .. } => {
                let sig = signaler.take().unwrap();

                // Signal shutdown and get the completion receiver
                let completion_rx = sig.signal(value);
                let shared_completion = completion_rx.shared();

                // Transition to Stopped state
                *self = Self::Stopped {
                    stop_value: value,
                    completion: shared_completion.clone(),
                };

                shared_completion
            }
            Self::Stopped { completion, .. } => {
                // Ignore the stop value (always return the first used)

                // Return existing completion (may already be resolved)
                completion.clone()
            }
        }
    }
}

impl Default for Stopper {
    fn default() -> Self {
        Self::new()
    }
}

// Shared wakes its subscribers under a lock. A host observer can crash the host,
// dropping other subscriptions in that callback. Keep their wakers outside Shared.
//
//   stop -----+--> publish value --> unlock --> wake stopped() observers
//   crash ----+
//   last receiver dropped --------> publish --> wake stop() waiters
#[derive(Default)]
struct Observers {
    stopped: Waiters,
    completed: Waiters,
}

#[derive(Clone, Default)]
struct Waiters(Arc<Mutex<Registrations>>);

#[derive(Default)]
struct Registrations {
    next: u64,
    waiting: BTreeMap<u64, Waker>,
}

impl Waiters {
    fn notify(&self) {
        // A wake may remove the next waiter.
        while let Some((_, waker)) = {
            let mut state = self.0.lock();
            state.waiting.pop_first()
        } {
            waker.wake();
        }
    }
}

struct Observed<F: Future> {
    value: Shared<F>,
    waiters: Option<Waiters>,
    // Each clone registers independently, on its first pending poll.
    key: Option<u64>,
}

impl<F: Future> Observed<F> {
    fn new(value: Shared<F>, waiters: Option<&Waiters>) -> Self {
        Self {
            value,
            waiters: waiters.cloned(),
            key: None,
        }
    }
}

impl<F: Future> Clone for Observed<F> {
    fn clone(&self) -> Self {
        Self::new(self.value.clone(), self.waiters.as_ref())
    }
}

impl<F: Future> Drop for Observed<F> {
    fn drop(&mut self) {
        if let (Some(waiters), Some(key)) = (&self.waiters, self.key) {
            let retired = waiters.0.lock().waiting.remove(&key);
            drop(retired);
        }
    }
}

impl<F: Future<Output: Clone>> Future for Observed<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let Some(waiters) = &this.waiters else {
            return this.value.poll_unpin(cx);
        };

        // Clone the caller's waker before locking. Register it under the same
        // lock as the readiness check so publication cannot miss a waiter.
        let waker = cx.waker().clone();
        let mut state = waiters.0.lock();

        // Only publication wakes these waiters. A cooperative yield after the
        // last notification would send the retry to the inert waker.
        let result = tokio::task::coop::unconstrained(&mut this.value)
            .poll_unpin(&mut Context::from_waker(noop_waker_ref()));
        let retired = if result.is_pending() {
            let key = *this.key.get_or_insert_with(|| {
                let key = state.next;
                state.next = key.checked_add(1).expect("shutdown observer ID overflow");
                key
            });
            state.waiting.insert(key, waker)
        } else {
            this.key.take().and_then(|key| state.waiting.remove(&key))
        };
        drop(state);
        drop(retired);
        result
    }
}

/// Broadcast shutdown and let a controller revoke outstanding signals on a crash.
#[commonware_macros::stability(ALPHA)]
pub(crate) struct Shutdown {
    stopper: Mutex<Stopper>,
    observers: Option<Observers>,
}

#[commonware_macros::stability(ALPHA)]
impl Shutdown {
    pub(crate) fn new(multi: bool) -> Self {
        let observers = multi.then(Observers::default);
        Self {
            stopper: Mutex::new(Stopper::with_observers(observers.as_ref())),
            observers,
        }
    }

    /// A crash closes an unpublished signal. A published value remains observable.
    pub(crate) fn stopped(&self, revoked: &Revocation) -> Signal {
        let stopper = self.stopper.lock();
        if matches!(*stopper, Stopper::Running { .. }) && revoked.is_set() {
            return Signaler::with_observers(self.observers.as_ref()).1;
        }
        stopper.stopped()
    }

    pub(crate) fn stop(
        &self,
        value: i32,
        revoked: &Revocation,
    ) -> Option<impl Future<Output = Result<(), RecvError>> + use<>> {
        // Check authority under the publication lock. Revocation precedes sender
        // closure, and a late caller can still join a published shutdown.
        let (completion, first) = {
            let mut stopper = self.stopper.lock();
            let first = match *stopper {
                Stopper::Stopped { .. } => false,
                Stopper::Running {
                    signaler: Some(_), ..
                } if !revoked.is_set() => true,
                Stopper::Running { .. } => return None,
            };
            (stopper.stop(value), first)
        };

        // Only the publisher wakes listeners. A listener can itself call stop.
        if first {
            self.notify();
        }
        Some(Observed::new(
            completion,
            self.observers.as_ref().map(|o| &o.completed),
        ))
    }

    /// Close a running signal without dispatching multi-host observer callbacks.
    /// A published stop owns its notifications, even during a reentrant crash.
    pub(crate) fn interrupt(&self) -> bool {
        let signaler = match &mut *self.stopper.lock() {
            Stopper::Running { signaler, .. } => signaler.take(),
            Stopper::Stopped { .. } => return false,
        };
        drop(signaler);
        true
    }

    /// Finish shutdown after releasing the host's tasks and storage owners.
    pub(crate) fn close(&self) {
        if self.interrupt() {
            self.notify();
        }
    }

    fn notify(&self) {
        if let Some(observers) = &self.observers {
            observers.stopped.notify();
        }
    }
}
