use crate::{
    Error,
    telemetry::metrics::raw::Gauge,
    utils::{
        abort::{AbortHandle, Abortable, Aborted},
        guard,
        supervision::Tree,
    },
};
use commonware_utils::{
    channel::oneshot,
    futures::Shared,
    sync::{Exclusive, Once},
};
use futures::{FutureExt as _, future::poll_fn};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    vec::IntoIter,
};
use tokio::task::coop::{Unconstrained, unconstrained};

/// Handle to an asynchronous result.
///
/// Handles returned by [`crate::Spawner::spawn`] abort the spawned task. Completion handles only
/// stop waiting when aborted, resolving to [`Error::Aborted`], and do not cancel the underlying
/// work. A spawned task's panic is never delivered through its handle.
/// See the [panic policy](crate#panics).
pub struct Handle<T>
where
    T: Send + 'static,
{
    state: HandleState<T>,
}

/// A boxed future that completes a handle.
type BoxedCompletion<T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'static>>;

/// Distinguishes handles that own spawned work from handles that only wait on completion.
enum HandleState<T>
where
    T: Send + 'static,
{
    Task {
        receiver: oneshot::Receiver<T>,
        abort_handle: AbortHandle,
        metric: MetricHandle,
    },
    Completion {
        future: Abortable<Completion<T>>,
        abort_handle: AbortHandle,
    },
}

/// Signals all aborts before dropping any handle, whose result or completion future may depend
/// on another task in the group during destruction.
struct HandleGroup<T>(IntoIter<AbortOnDrop<T>>)
where
    T: Send + 'static;

impl<T: Send + 'static> HandleGroup<T> {
    fn abort(&self) {
        for guard in self.0.as_slice() {
            guard.0.abort();
        }
    }
}

impl<T> Drop for HandleGroup<T>
where
    T: Send + 'static,
{
    fn drop(&mut self) {
        self.abort();
    }
}

/// Closes supervision and finishes metrics when a task exits or is discarded.
pub(crate) struct TaskGuard {
    /// Supervision subtree owned by the task.
    tree: Arc<Tree>,
    /// Running-task metric, finished once even if cancellation already updated it.
    metric: MetricHandle,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.tree.abort();
        self.metric.finish();
    }
}

/// Normalizes receiver-backed and future-backed completions behind one abortable future.
enum Completion<T>
where
    T: Send + 'static,
{
    Receiver(oneshot::Receiver<Result<T, Error>>),
    /// The future is polled only through exclusive access, so the handle stays `Sync`.
    Future(Exclusive<BoxedCompletion<T>>),
}

impl<T> Unpin for Completion<T> where T: Send + 'static {}

impl<T> Future for Completion<T>
where
    T: Send + 'static,
{
    type Output = Result<T, Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Self::Receiver(receiver) => Pin::new(receiver)
                .poll(cx)
                .map(|result| result.unwrap_or(Err(Error::Closed))),
            Self::Future(future) => future.get_mut().as_mut().poll(cx),
        }
    }
}

mod cell {
    use std::{
        cell::UnsafeCell,
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    /// Polls a task's future without exposing its suspended borrows.
    ///
    /// The future lives in an [`UnsafeCell`], which has the same layout as `F`, so the shared
    /// reference [`Abortable`](crate::utils::abort::Abortable) takes to check for cancellation
    /// does not invalidate borrows the future holds into its own state.
    // Miri treats creating a shared reference as a read of everything outside an `UnsafeCell`,
    // which conflicts with a suspended future's borrows of itself (rust-lang/rust#137750) until
    // coroutines are built on `UnsafePinned` (rust-lang/rust#125735).
    pub(super) struct FutureCell<F>(UnsafeCell<F>);

    impl<F: Send> FutureCell<F> {
        /// Wraps a future already proven [`Send`], which the cell's [`Send`] impl relies on.
        pub(super) const fn new(future: F) -> Self {
            Self(UnsafeCell::new(future))
        }
    }

    // SAFETY: The field is private to this module and `FutureCell::new` requires `F: Send`, so
    // every cell holds a `Send` future. Implementing `Send` for any `F` ends a proof that a
    // spawned task is `Send` at its cell. Otherwise each crate that instantiates a spawn proves it
    // again over the whole future when it hands the task to an executor, and a deep future
    // exceeds the recursion limit (rust-lang/rust#159228).
    unsafe impl<F> Send for FutureCell<F> {}

    impl<F: Future> Future for FutureCell<F> {
        type Output = F::Output;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            // SAFETY: The future is structurally pinned: `FutureCell` has no `Drop` impl, is
            // `Unpin` only when `F` is, and reaches the future only through this pinned
            // projection.
            let future = unsafe { self.map_unchecked_mut(|cell| cell.0.get_mut()) };
            future.poll(cx)
        }
    }
}

impl<T> Handle<T>
where
    T: Send + 'static,
{
    /// Register cancellation before publishing a task. Keep the guard alive
    /// through the last poll and send the result only after dropping the future.
    #[inline(always)]
    pub(crate) fn register<F: Future + Send>(
        future: F,
        metric: MetricHandle,
        tree: Arc<Tree>,
    ) -> (
        TaskGuard,
        impl Future<Output = Result<F::Output, Aborted>> + Send,
        oneshot::Sender<T>,
        Self,
    ) {
        let cell = cell::FutureCell::new(future);
        let (sender, receiver) = oneshot::channel();
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        tree.register(Aborter::new(abort_handle.clone(), metric.clone()));
        let guard = TaskGuard {
            tree,
            metric: metric.clone(),
        };

        (
            guard,
            Abortable::task(cell, abort_registration),
            sender,
            Self {
                state: HandleState::Task {
                    receiver,
                    abort_handle,
                    metric,
                },
            },
        )
    }

    /// Constructs a task supervised by `tree`.
    ///
    /// The task's cancellation is registered on `tree` before this returns, so a closed `tree`
    /// cancels the task before it can be polled.
    #[inline(always)]
    pub(crate) fn init<F>(
        f: F,
        metric: MetricHandle,
        tree: Arc<Tree>,
    ) -> (impl Future<Output = ()>, Self)
    where
        F: Future<Output = T> + Send + 'static,
    {
        // Guard the user poll and destruction before any owning await can drop the future.
        let (guard, future, sender, handle) = Self::register(guard::task(f), metric, tree);

        // Tuple fields drop in order, while separate captures drop in an unspecified one. One
        // tuple makes a task destroyed before its first poll close supervision and finish its
        // metric before it destroys the future, whose captures may observe both.
        let unpolled = (guard, future);

        // Use a single async block. In debug builds each combinator in a chain
        // adds a stack slot the size of the future.
        let task = async move {
            // Keep supervision alive through cancellation and destruction of the future.
            let (_guard, future) = unpolled;
            let result = future.await;

            // On cancellation, leave the sender in the task so _guard closes
            // the subtree before dropping the sender wakes the handle.
            if let Ok(output) = result {
                // A rejected output can panic on drop. Abort before unwinding
                // into the caller can release its shutdown reservation.
                guard::run(|| {
                    let _ = sender.send(output);
                });
            }
        };

        (task, handle)
    }

    /// Returns a handle backed by a completion receiver.
    pub fn from_receiver(receiver: oneshot::Receiver<Result<T, Error>>) -> Self {
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        Self {
            state: HandleState::Completion {
                future: Abortable::new(Completion::Receiver(receiver), abort_registration),
                abort_handle,
            },
        }
    }

    /// Returns a handle backed by a completion future.
    pub fn from_future<F>(future: F) -> Self
    where
        F: Future<Output = Result<T, Error>> + Send + 'static,
    {
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        Self {
            state: HandleState::Completion {
                future: Abortable::new(
                    Completion::Future(Exclusive::new(Box::pin(future))),
                    abort_registration,
                ),
                abort_handle,
            },
        }
    }

    /// Returns a handle that is already complete.
    pub fn ready(result: Result<T, Error>) -> Self {
        let (sender, receiver) = oneshot::channel();
        let _ = sender.send(result);
        Self::from_receiver(receiver)
    }

    /// Waits for the first handle to complete and aborts all handles before returning.
    ///
    /// Dropping the returned future also aborts every handle. Selection is biased toward handles
    /// that appear earlier in the iterator.
    ///
    /// Runtime supervision already aborts a task's descendants when that task exits. This method
    /// is intended for an owned group whose teardown boundary is the first handle completion,
    /// independent of whether the caller exits immediately afterward.
    ///
    /// # Examples
    ///
    /// ```
    /// # futures::executor::block_on(async {
    /// use commonware_runtime::Handle;
    ///
    /// let handles = [
    ///     Handle::ready(Ok(7)),
    ///     Handle::from_future(futures::future::pending()),
    /// ];
    /// assert_eq!(Handle::select(handles).await.unwrap(), 7);
    /// # });
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::Closed`] if `handles` is empty.
    pub fn select(
        handles: impl IntoIterator<Item = Self>,
    ) -> impl Future<Output = Result<T, Error>> + Send + 'static {
        // Construct the guard before returning so dropping the future without polling still aborts
        // every handle.
        let mut handles = HandleGroup(
            handles
                .into_iter()
                .map(Self::abort_on_drop)
                .collect::<Vec<_>>()
                .into_iter(),
        );

        async move {
            if handles.0.as_slice().is_empty() {
                return Err(Error::Closed);
            }

            poll_fn(move |cx| {
                for guard in handles.0.as_mut_slice() {
                    if let Poll::Ready(result) = Pin::new(&mut guard.0).poll(cx) {
                        return Poll::Ready(result);
                    }
                }
                Poll::Pending
            })
            .await
        }
    }

    /// Returns a handle that resolves to [`Error::Closed`] without spawning work.
    pub(crate) fn closed(metric: MetricHandle) -> Self {
        // Mark the task as finished immediately so gauges remain accurate.
        metric.finish();

        // Create a receiver that will yield `Err(Error::Closed)` when awaited.
        let (sender, receiver) = oneshot::channel();
        drop(sender);

        Self::from_receiver(receiver)
    }

    /// Abort the spawned task or stop waiting for a completion.
    pub fn abort(&self) {
        match &self.state {
            HandleState::Task {
                abort_handle,
                metric,
                ..
            } => {
                abort_handle.abort();

                // We might never poll the future again after aborting it, so run the
                // metric cleanup right away.
                metric.finish();
            }
            HandleState::Completion { abort_handle, .. } => {
                abort_handle.abort();
            }
        }
    }

    /// Returns a helper that aborts the task and updates metrics consistently.
    #[cfg(test)]
    pub(crate) fn aborter(&self) -> Option<Aborter> {
        match &self.state {
            HandleState::Task {
                abort_handle,
                metric,
                ..
            } => Some(Aborter::new(abort_handle.clone(), metric.clone())),
            HandleState::Completion { .. } => None,
        }
    }

    /// Wrap this handle so dropping the wrapper calls [`Handle::abort`].
    pub const fn abort_on_drop(self) -> AbortOnDrop<T> {
        AbortOnDrop(self)
    }
}

impl Handle<()> {
    /// Poll this handle once with the caller's waker.
    ///
    /// Use only for bounded completion checks. The poll bypasses the task's
    /// cooperative budget when one applies.
    pub fn poll_sync(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        unconstrained(self).poll_unpin(cx)
    }

    /// Let multiple observers wait independently for this handle's result.
    /// Each poll uses the same scheduling rules as [`Self::poll_sync`].
    pub fn share_sync(self) -> SyncCompletion {
        // Shared remembers Pending until the next wake. A scheduling yield here
        // would hide a delivered result even from a caller with budget left.
        SyncCompletion(Shared::new(unconstrained(self)))
    }
}

/// A sync result shared by all observers.
///
/// Clones can wait concurrently. Dropping one leaves the others able to
/// observe the same result, including a failure.
#[derive(Clone)]
#[must_use = "dropping a sync completion discards its result"]
pub struct SyncCompletion(Shared<Unconstrained<Handle<()>>>);

impl SyncCompletion {
    /// Return an independent observer. Aborting it only ends that wait.
    pub fn handle(&self) -> Handle<()> {
        Handle::from_future(self.clone())
    }

    /// Check once without consuming the result. Returns `None` if the sync
    /// is pending or another observer is polling it.
    pub fn peek(&self) -> Option<Result<(), Error>> {
        self.clone().now_or_never()
    }
}

impl Future for SyncCompletion {
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.poll_unpin(cx)
    }
}

/// Calls [`Handle::abort`] when dropped.
///
/// Supervision ties spawned tasks to their spawning task's lifetime, but work spawned from a plain
/// future outlives that future's drop. Wrapping the handle (see [`Handle::abort_on_drop`]) ties the
/// task's cancellation to the guard instead. Dropping the guard signals cancellation. Use
/// [`AbortOnDrop::abort`] to also join the handle. Completion handles only stop waiting and
/// do not cancel the underlying work (see [`Handle`]).
pub struct AbortOnDrop<T: Send + 'static>(Handle<T>);

impl<T: Send + 'static> AbortOnDrop<T> {
    /// Abort and join the handle. Completion handles only stop waiting for the underlying work.
    pub async fn abort(mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }

    /// Join the handle.
    pub async fn join(mut self) -> Result<T, Error> {
        // Poll the handle by reference: the guard must keep owning it so dropping this future
        // mid-join still aborts the task.
        (&mut self.0).await
    }
}

impl<T, E1> AbortOnDrop<Result<T, E1>>
where
    T: Send + 'static,
    E1: Send + 'static,
{
    /// Join `guards` in order, collecting each task's output.
    ///
    /// On the first failure (a task error or a failed join), abort every remaining guard, discard
    /// collected outputs, and drain the remaining guards concurrently before surfacing the error.
    /// Joining in order makes the surfaced failure deterministic.
    ///
    /// Spawned tasks are cancelled and joined. Completion handles only stop waiting for their
    /// underlying work.
    ///
    /// Dropping the returned future signals every cancellation before destroying any owned
    /// outputs or completion futures.
    pub fn join_all<E2>(guards: Vec<Self>) -> impl Future<Output = Result<Vec<T>, E2>>
    where
        E2: From<E1> + From<Error>,
    {
        let guards = HandleGroup(guards.into_iter());
        async move {
            // Cancellation must drop the group before destroying collected outputs.
            let mut joined = Vec::with_capacity(guards.0.len());
            let mut guards = guards;
            while let Some(guard) = guards.0.as_mut_slice().first_mut() {
                // Error conversion may destroy resources, so signal all cancellations first.
                let result = (&mut guard.0).await;
                if !matches!(result, Ok(Ok(_))) {
                    guards.abort();
                }
                match result
                    .map_err(E2::from)
                    .and_then(|result| result.map_err(E2::from))
                {
                    Ok(output) => joined.push(output),
                    Err(error) => {
                        // Release collected outputs before waiting on dependent tasks.
                        drop(joined);
                        drop(guards.0.next());
                        futures::future::join_all(guards.0.by_ref().map(Self::abort)).await;
                        return Err(error);
                    }
                }
                drop(guards.0.next());
            }
            Ok(joined)
        }
    }
}

impl<T: Send + 'static> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> Future for Handle<T>
where
    T: Send + 'static,
{
    type Output = Result<T, Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.state {
            HandleState::Task { receiver, .. } => Pin::new(receiver)
                .poll(cx)
                .map(|result| result.map_err(|_| Error::Closed)),
            HandleState::Completion { future, .. } => Pin::new(future)
                .poll(cx)
                .map(|result| result.unwrap_or(Err(Error::Aborted))),
        }
    }
}

/// Tracks the metric state associated with a spawned task handle.
#[derive(Clone)]
pub(crate) struct MetricHandle {
    gauge: Gauge,
    finished: Arc<Once>,
}

impl MetricHandle {
    /// Increments the supplied gauge and returns a handle responsible for
    /// eventually decrementing it.
    pub(crate) fn new(gauge: Gauge) -> Self {
        gauge.inc();

        Self {
            gauge,
            finished: Arc::new(Once::new()),
        }
    }

    /// Marks the task handle as completed and decrements the gauge once.
    ///
    /// This method is idempotent, additional calls are ignored so completion
    /// and abort paths can invoke it independently.
    pub(crate) fn finish(&self) {
        let gauge = self.gauge.clone();
        self.finished.call_once(move || {
            gauge.dec();
        });
    }
}

/// Couples an [`AbortHandle`] with its metric handle so aborted tasks clean up gauges.
pub(crate) struct Aborter {
    inner: AbortHandle,
    metric: MetricHandle,
}

impl Aborter {
    /// Creates a new [`Aborter`] for the provided abort handle and metric handle.
    pub(crate) const fn new(inner: AbortHandle, metric: MetricHandle) -> Self {
        Self { inner, metric }
    }

    /// Aborts the task and records completion in the metric gauge.
    pub(crate) fn abort(self) {
        self.inner.abort();

        // We might never poll the future again after aborting it, so run the
        // metric cleanup right away
        self.metric.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::{AbortOnDrop, Handle, MetricHandle};
    use crate::{
        Error, Metrics as _, Runner, Spawner, Supervisor as _, deterministic,
        mocks::with_last_budget_unit,
        telemetry::metrics::raw::Gauge,
        utils::{abort::AbortHandle, reschedule, supervision::Tree},
    };
    use commonware_utils::{NZUsize, channel::oneshot, sync::Mutex};
    use futures::{FutureExt as _, future, poll};
    use rstest::rstest;
    use std::{
        future::poll_fn,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Wake, Waker},
    };

    const METRIC_PREFIX: &str = "runtime_tasks_running{";

    fn running_tasks_for_label(metrics: &str, label: &str) -> Option<u64> {
        let label_fragment = format!("name=\"{label}\"");
        metrics.lines().find_map(|line| {
            if line.starts_with(METRIC_PREFIX) && line.contains(&label_fragment) {
                line.rsplit_once(' ')
                    .and_then(|(_, value)| value.trim().parse::<u64>().ok())
            } else {
                None
            }
        })
    }

    #[test]
    fn tasks_running_decreased_after_completion() {
        const LABEL: &str = "tasks_running_after_completion";

        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let handle = context.child(LABEL).spawn(|_| async move { "done" });

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(1),
                "expected tasks_running gauge to be 1 before completion: {metrics}",
            );

            let output = handle.await.expect("task failed");
            assert_eq!(output, "done");

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(0),
                "expected tasks_running gauge to return to 0 after completion: {metrics}",
            );
        });
    }

    #[test]
    fn tasks_running_unchanged_when_handle_dropped() {
        const LABEL: &str = "tasks_running_unchanged";

        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let handle = context.child(LABEL).spawn(|_| async move {
                future::pending::<()>().await;
            });

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(1),
                "expected tasks_running gauge to be 1 before dropping handle: {metrics}",
            );

            drop(handle);

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(1),
                "dropping handle should not finish metrics: {metrics}",
            );
        });
    }

    #[test]
    fn tasks_running_decreased_immediately_on_abort_via_handle() {
        const LABEL: &str = "tasks_running_abort_via_handle";

        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let handle = context.child(LABEL).spawn(|_| async move {
                future::pending::<()>().await;
            });

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(1),
                "expected tasks_running gauge to be 1 before abort: {metrics}",
            );

            handle.abort();

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(0),
                "expected tasks_running gauge to return to 0 after abort: {metrics}",
            );
        });
    }

    #[test]
    fn select_aborts_remaining_tasks() {
        const LABEL: &str = "tasks_running_select_remaining";

        deterministic::Runner::default().start(|context| async move {
            let completed = context.child("select_completed").spawn(|_| async {});
            let pending = context.child(LABEL).spawn(|_| future::pending());

            Handle::select([completed, pending])
                .await
                .expect("task failed");

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(0),
                "select should abort remaining tasks: {metrics}",
            );
        });
    }

    #[test]
    fn select_empty_returns_closed() {
        deterministic::Runner::default().start(|_| async move {
            assert!(matches!(Handle::<()>::select([]).await, Err(Error::Closed)));
        });
    }

    #[test]
    fn dropping_select_aborts_tasks_before_polling() {
        const FIRST_LABEL: &str = "tasks_running_select_drop_first";
        const SECOND_LABEL: &str = "tasks_running_select_drop_second";

        deterministic::Runner::default().start(|context| async move {
            let first = context
                .child(FIRST_LABEL)
                .spawn(|_| future::pending::<()>());
            let second = context
                .child(SECOND_LABEL)
                .spawn(|_| future::pending::<()>());

            drop(Handle::select([first, second]));

            let metrics = context.encode();
            assert_eq!(running_tasks_for_label(&metrics, FIRST_LABEL), Some(0));
            assert_eq!(running_tasks_for_label(&metrics, SECOND_LABEL), Some(0));
        });
    }

    #[test]
    fn dropping_a_probe_wakes_the_waiter_that_found_it_busy() {
        #[derive(Default)]
        struct WakeFlag(AtomicBool);

        impl Wake for WakeFlag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // The caller registers after the worker's only wake.
        //
        // probe    poll --> Pending -------------------> return, drop
        // worker               +--> send, wake               |
        // caller                         poll -> busy <------+ wake
        let (send, mut receive) = oneshot::channel();
        let mut send = Some(send);
        let woke = Arc::new(WakeFlag::default());
        let waker = Waker::from(woke.clone());
        let waiting = Arc::new(Mutex::new(None::<Handle<()>>));
        let caller = waiting.clone();
        let write = Handle::from_future(poll_fn(move |cx| {
            let result = receive.poll_unpin(cx);
            if let Some(send) = send.take() {
                send.send(Ok(())).unwrap();
                let mut slot = caller.lock();
                let waiter = slot.as_mut().unwrap();
                assert!(
                    waiter
                        .poll_sync(&mut Context::from_waker(&waker))
                        .is_pending()
                );
            }
            result.map(Result::unwrap)
        }));

        // The worker has no further notifications to send.
        let probe = write.share_sync();
        *waiting.lock() = Some(probe.handle());
        assert!(probe.peek().is_none());
        drop(probe);
        let waiter = waiting.lock().take().unwrap();
        assert!(woke.0.load(Ordering::SeqCst));
        assert!(matches!(waiter.now_or_never(), Some(Ok(()))));
    }

    #[test]
    fn a_budget_yield_cannot_hide_a_failure_from_another_observer() {
        // One caller has no budget left when it first checks the completed write.
        with_last_budget_unit(async {
            let write = Handle::ready(Err(Error::WriteFailed)).share_sync();
            Handle::ready(Ok(())).await.unwrap();
            let _ = write.clone().now_or_never();
            assert!(matches!(write.peek(), Some(Err(Error::WriteFailed))));
        });
    }

    #[rstest]
    fn aborting_a_sync_observer_leaves_the_result_for_others(#[values(false, true)] fail: bool) {
        // Either caller can drive the wait, but each can abort only its own handle.
        let (send, receive) = oneshot::channel();
        let sync = Handle::from_receiver(receive).share_sync();
        let mut cancelled = sync.handle();
        let mut other = sync.handle();
        assert!((&mut cancelled).now_or_never().is_none());
        assert!((&mut other).now_or_never().is_none());
        cancelled.abort();
        assert!(matches!(
            cancelled.now_or_never(),
            Some(Err(Error::Aborted))
        ));
        assert!(sync.peek().is_none());

        // The writer, the other caller and a late observer see the same result.
        let outcome = if fail {
            Err(Error::WriteFailed)
        } else {
            Ok(())
        };
        send.send(outcome).unwrap();
        for result in [
            other.now_or_never(),
            sync.peek(),
            sync.handle().now_or_never(),
        ] {
            assert!(matches!(
                (fail, result),
                (true, Some(Err(Error::WriteFailed))) | (false, Some(Ok(())))
            ));
        }
    }

    #[test]
    fn completion_handle_abort_stops_waiting() {
        deterministic::Runner::default().start(|_| async move {
            let (sender, receiver) = oneshot::channel();
            let handle = Handle::from_receiver(receiver);

            handle.abort();

            assert!(sender.send(Ok(())).is_ok());
            assert!(matches!(handle.await, Err(Error::Aborted)));
        });
    }

    /// Aborting a task that has been polled (and so registered its waker) drops its future and
    /// closes its handle.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn abort_polled_task_drops_future() {
        deterministic::Runner::default().start(|context| async move {
            let (held, released) = oneshot::channel::<()>();
            let (started, polled) = oneshot::channel::<()>();
            let handle = context.child("pending").spawn(move |_| async move {
                let _held = held;
                started.send(()).unwrap();
                future::pending::<()>().await;
            });
            polled.await.unwrap();
            handle.abort();
            assert!(released.await.is_err());
            assert!(matches!(handle.await, Err(Error::Closed)));
        });
    }

    /// A cancelled parent's handle can wake a caller that immediately tries
    /// to spawn through a retained descendant. Its factory must not run.
    #[rstest]
    #[case::deterministic(deterministic::Runner::default())]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn cancellation_closes_descendants_before_waking_handle<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        struct SpawnOnWake<C>(Mutex<Option<(C, oneshot::Sender<()>)>>);

        impl<C: Spawner> Wake for SpawnOnWake<C> {
            fn wake(self: Arc<Self>) {
                let Some((child, invoked)) = self.0.lock().take() else {
                    return;
                };
                drop(child.spawn(move |_| {
                    let _ = invoked.send(());
                    async {}
                }));
            }
        }

        runner.start(|context| async move {
            for parent in [
                context.child("ordinary"),
                context.child("dedicated").dedicated(),
                context.child("blocking").shared(true),
            ] {
                let (started, ready) = oneshot::channel();
                let mut handle = parent.spawn(|ctx| async move {
                    assert!(started.send(ctx.child("retained")).is_ok());
                    future::pending::<()>().await;
                });
                let retained = ready.await.unwrap();

                // Spawn synchronously on the wake. Awaiting the handle first
                // would give the parent time to finish closing its subtree.
                let (invoked, observed) = oneshot::channel();
                let wake = SpawnOnWake(Mutex::new(Some((retained, invoked))));
                let waker = Waker::from(Arc::new(wake));
                assert!(
                    handle
                        .poll_unpin(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                handle.abort();

                assert!(observed.await.is_err());
                assert!(matches!(handle.await, Err(Error::Closed)));
            }
        });
    }

    /// Aborting a task after it completed leaves its output in the handle.
    #[commonware_macros::test_group("miri")]
    #[test]
    fn abort_after_completion_keeps_output() {
        deterministic::Runner::default().start(|context| async move {
            let (done, completed) = oneshot::channel::<()>();
            let handle = context.child("done").spawn(move |_| async move {
                done.send(()).unwrap();
                7
            });
            completed.await.unwrap();
            handle.abort();
            assert_eq!(handle.await.unwrap(), 7);
        });
    }

    /// Aborting an idle task that was polled more than once still wakes it, drops its future and
    /// closes its handle. Tokio and io_uring poll a task with one waker, so its later pending
    /// polls skipped registering it, while the deterministic runtime registers a new waker on
    /// every pending poll.
    #[rstest]
    #[case::deterministic(deterministic::Runner::default())]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn abort_idle_task_after_skipped_registration<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            let (held, released) = oneshot::channel::<()>();
            let (started, polled) = oneshot::channel::<()>();
            let handle = context.child("pending").spawn(move |_| async move {
                let _held = held;
                // The first pending poll registers the task's waker. Its wake re-polls the
                // task, whose second pending poll finds that waker already registered on the
                // runtimes that reuse it.
                reschedule().await;
                started.send(()).unwrap();
                future::pending::<()>().await;
            });
            polled.await.unwrap();
            handle.abort();
            assert!(released.await.is_err());
            assert!(matches!(handle.await, Err(Error::Closed)));
        });
    }

    /// Aborts race polls of tasks that keep rescheduling themselves on other workers, every
    /// task still observes its abort, drops its future and closes its handle.
    #[rstest]
    #[case::tokio(crate::tokio::Runner::new(
        crate::tokio::Config::default().with_worker_threads(NZUsize!(4))
    ))]
    #[cfg_attr(
        target_os = "linux",
        case::iouring(crate::iouring::Runner::new(
            crate::iouring::Config::default().with_worker_threads(NZUsize!(4))
        ))
    )]
    fn abort_races_polls<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            for _ in 0..50 {
                let polls = Arc::new(AtomicUsize::new(0));
                let mut handles = Vec::new();
                let mut releases = Vec::new();
                for _ in 0..16 {
                    let (held, released) = oneshot::channel::<()>();
                    let polls = polls.clone();
                    handles.push(context.child("spinner").spawn(move |_| async move {
                        let _held = held;
                        loop {
                            polls.fetch_add(1, Ordering::Relaxed);
                            reschedule().await;
                        }
                    }));
                    releases.push(released);
                }
                while polls.load(Ordering::Relaxed) < 64 {
                    reschedule().await;
                }
                for handle in &handles {
                    handle.abort();
                }
                for handle in handles {
                    assert!(matches!(handle.await, Err(Error::Closed)));
                }
                for released in releases {
                    assert!(released.await.is_err());
                }
            }
        });
    }

    #[test]
    fn abort_on_drop_cancels_pending_join() {
        for poll_join in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                let (held, released) = oneshot::channel::<()>();
                let guard = context
                    .child("guarded")
                    .spawn(move |_| async move {
                        let _held = held;
                        future::pending::<()>().await;
                    })
                    .abort_on_drop();
                let mut join = Box::pin(guard.join());
                if poll_join {
                    assert!(poll!(&mut join).is_pending());
                }
                drop(join);
                assert!(released.await.is_err());
            });
        }
    }

    #[test]
    fn abort_on_drop_join_all_drains_pending_task() {
        deterministic::Runner::default().start(|context| async move {
            let (held, released) = oneshot::channel::<()>();
            let pending = context
                .child("pending")
                .spawn(move |_| async move {
                    let _held = held;
                    future::pending::<Result<(), Error>>().await
                })
                .abort_on_drop();
            let failed = Handle::ready(Ok(Err(Error::Closed))).abort_on_drop();
            let result = AbortOnDrop::join_all::<Error>(vec![failed, pending]).await;
            assert!(matches!(result, Err(Error::Closed)));
            assert!(
                released
                    .now_or_never()
                    .expect("task still owns sender")
                    .is_err()
            );
        });
    }

    struct AbortObservation {
        abort_handle: AbortHandle,
        observed: Arc<Mutex<Option<bool>>>,
    }

    impl Drop for AbortObservation {
        fn drop(&mut self) {
            *self.observed.lock() = Some(self.abort_handle.is_aborted());
        }
    }

    impl From<AbortObservation> for Error {
        fn from(_error: AbortObservation) -> Self {
            Self::Closed
        }
    }

    #[derive(Debug)]
    enum JoinCleanup {
        Unpolled,
        CollectedOutput,
        RemainingOutput,
        PendingCompletion,
        ErrorConversion,
    }

    #[rstest]
    #[case::unpolled(JoinCleanup::Unpolled)]
    #[case::collected_output(JoinCleanup::CollectedOutput)]
    #[case::remaining_output(JoinCleanup::RemainingOutput)]
    #[case::pending_completion(JoinCleanup::PendingCompletion)]
    #[case::error_conversion(JoinCleanup::ErrorConversion)]
    fn join_all_aborts_before_destruction(#[case] cleanup: JoinCleanup) {
        deterministic::Runner::default().start(|context| async move {
            let pending = context
                .child("pending")
                .spawn(|_| future::pending::<Result<Option<AbortObservation>, AbortObservation>>());
            let abort_handle = pending.aborter().unwrap().inner;
            assert!(!abort_handle.is_aborted());
            let observed = Arc::new(Mutex::new(None));
            let resource = AbortObservation {
                abort_handle,
                observed: observed.clone(),
            };
            let first = match cleanup {
                JoinCleanup::PendingCompletion => Handle::from_future(async move {
                    let _resource = resource;
                    future::pending().await
                }),
                JoinCleanup::ErrorConversion => Handle::ready(Ok(Err(resource))),
                _ => Handle::ready(Ok(Ok(Some(resource)))),
            };
            let mut handles = vec![first, pending];
            if matches!(cleanup, JoinCleanup::RemainingOutput) {
                handles.insert(0, Handle::from_future(future::pending()));
                handles.insert(0, Handle::ready(Ok(Ok(None))));
            }
            let mut joining = Box::pin(AbortOnDrop::join_all::<Error>(
                handles.into_iter().map(Handle::abort_on_drop).collect(),
            ));
            if matches!(cleanup, JoinCleanup::ErrorConversion) {
                assert!(matches!(joining.await, Err(Error::Closed)));
            } else {
                if !matches!(cleanup, JoinCleanup::Unpolled) {
                    assert!(poll!(&mut joining).is_pending());
                }
                drop(joining);
            }
            assert_eq!(*observed.lock(), Some(true));
        });
    }

    #[test]
    fn abort_on_drop_completion_leaves_producer_running() {
        deterministic::Runner::default().start(|context| async move {
            let (release, wait) = oneshot::channel::<()>();
            let (sender, receiver) = oneshot::channel();
            let mut producer = context.child("producer").spawn(move |_| async move {
                wait.await.unwrap();
                let _ = sender.send(Ok(()));
            });

            Handle::from_receiver(receiver)
                .abort_on_drop()
                .abort()
                .await;
            assert!(poll!(&mut producer).is_pending());
            release.send(()).unwrap();
            producer.await.unwrap();
        });
    }

    #[test]
    fn tasks_running_decreased_after_blocking_completion() {
        const LABEL: &str = "tasks_running_after_blocking_completion";

        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let blocking_handle = context.child(LABEL).shared(true).spawn(|_| async move {
                // Simulate some blocking work
                42
            });

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(1),
                "expected tasks_running gauge to be 1 while blocking task runs: {metrics}",
            );

            let result = blocking_handle.await.expect("blocking task failed");
            assert_eq!(result, 42);

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(0),
                "expected tasks_running gauge to return to 0 after blocking task completes: {metrics}",
            );
        });
    }

    #[test]
    fn tasks_running_decreased_immediately_on_abort_via_aborter() {
        const LABEL: &str = "tasks_running_abort_via_aborter";

        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let handle = context.child(LABEL).spawn(|_| async move {
                future::pending::<()>().await;
            });

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(1),
                "expected tasks_running gauge to be 1 before abort: {metrics}",
            );

            let aborter = handle.aborter().unwrap();
            aborter.abort();

            let metrics = context.encode();
            assert_eq!(
                running_tasks_for_label(&metrics, LABEL),
                Some(0),
                "expected tasks_running gauge to return to 0 after abort: {metrics}",
            );
        });
    }

    /// A task whose supervisor closed before initialization is cancelled before its future can
    /// be polled.
    #[test]
    fn init_registers_before_publication() {
        // Close the supervisor, as when it aborts while the task factory runs.
        let tree = Tree::root();
        tree.abort();

        // Initialization registers the task, which the closed supervisor cancels at once.
        let gauge = Gauge::default();
        let polled = Arc::new(AtomicBool::new(false));
        let observed = polled.clone();
        let (task, handle) = Handle::init(
            async move { observed.store(true, Ordering::SeqCst) },
            MetricHandle::new(gauge.clone()),
            tree,
        );
        assert_eq!(gauge.get(), 0);

        // The first poll completes without polling the user future.
        assert_eq!(task.now_or_never(), Some(()));
        assert!(!polled.load(Ordering::SeqCst));
        assert!(matches!(handle.now_or_never(), Some(Err(Error::Closed))));
    }

    /// A task can write through a borrow of its own state after suspending (checked by Miri).
    #[commonware_macros::test_group("miri")]
    #[test]
    fn task_keeps_self_borrow_across_suspension() {
        deterministic::Runner::default().start(|context| async move {
            let handle = context.child("task").spawn(|_| async move {
                let mut value = 0u8;
                let borrow = &mut value;
                *borrow += 1;
                reschedule().await;
                *borrow += 1;
                value
            });
            assert_eq!(handle.await.unwrap(), 2);
        });
    }
}
