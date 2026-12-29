//! Let a test observe a simulated host crash while its peers keep running.
//!
//! In unwind builds, [`Runner::test`](super::Runner::test) and
//! [`Runner::orchestrate`](super::Runner::orchestrate) catch panics that escape
//! a task or controller poll. By default the runner tears down the simulation
//! and resumes the panic on the caller, even if the task's handle was dropped.
//!
//! A controller can use [`World::expect_panic`] or [`World::watch_panic`] to
//! identify a failure it wants to simulate. When a host task panics with the
//! matching message, the executor crashes that incarnation before polling any
//! other task. The controller can then restart the host from its durable state.
//!
//! The executor catches panics only while polling the user future. Panics
//! escaping task construction, cancellation or destruction still abort the
//! process. [`crate::Runner::start`] also aborts on a poll panic.

use super::{Executor, Host, HostSlot, HostState, Label, World};
use crate::{
    Handle,
    utils::{MetricHandle, abort::Aborted, guard, handle::TaskGuard, supervision::Tree},
};
use commonware_utils::channel::oneshot;
use futures::FutureExt as _;
use pin_project::{pin_project, pinned_drop};
use std::{
    any::Any,
    future::Future,
    net::IpAddr,
    panic::{AssertUnwindSafe, resume_unwind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Keep the original panic payload, including non-string values from `panic_any`.
type Payload = Box<dyn Any + Send>;

/// A failure the runner carries through teardown before reporting it to the caller.
pub(super) enum Failure {
    /// The executor stalled, timed out or could not produce a checkpoint.
    Message(&'static str),
    /// A host retired before its required panic occurred.
    MissingPanic(IpAddr, &'static str),
    /// A controller panic or a task panic that no watch accepted.
    Panic(Payload),
}

impl From<&'static str> for Failure {
    fn from(reason: &'static str) -> Self {
        Self::Message(reason)
    }
}

impl Failure {
    /// Resume the original panic without running its hook a second time.
    /// Failures detected by the executor get a new diagnostic instead.
    pub(super) fn raise(self) -> ! {
        match self {
            Self::Message(reason) => panic!("{reason}"),
            Self::MissingPanic(ip, message) => {
                panic!("expected host panic did not occur on {ip}: {message}")
            }
            Self::Panic(payload) => resume_unwind(payload),
        }
    }
}

/// One watch belongs to one running incarnation of a host.
pub(super) struct Watch {
    /// Substring that the panic message must contain.
    pub(super) message: &'static str,
    /// If set, retiring the host with this watch still installed fails the run.
    pub(super) required: bool,
    /// Delivers the task label once the host has finished crashing.
    sender: oneshot::Sender<String>,
}

impl World {
    /// Require a panic containing `message` to escape a task poll on this host.
    /// The test fails if the controller crashes or restarts the host, or ends
    /// the run, before the expected panic occurs.
    ///
    /// In an unwind build, the receiver yields the task label once the host
    /// has crashed and can be restarted. Keep the receiver alive until then.
    /// See [Self::watch_panic] for the matching rules.
    ///
    /// ```
    /// use commonware_runtime::{Spawner, Supervisor, deterministic::Runner};
    ///
    /// Runner::default().orchestrate(|world| async move {
    ///     let node = world.host([10, 0, 0, 1].into());
    ///     let crashed = world.expect_panic(&node, "invalid state");
    ///
    ///     drop(node.context().child("worker").spawn(|_| async {
    ///         panic!("invalid state");
    ///     }));
    ///
    ///     assert_eq!(crashed.await.unwrap(), "worker");
    ///     let fresh = node.restart();
    ///     assert_eq!(fresh.ip(), node.ip());
    /// });
    /// ```
    ///
    /// # Panics
    ///
    /// Panics under the same conditions as [Self::watch_panic].
    pub fn expect_panic(&self, host: &Host, message: &'static str) -> oneshot::Receiver<String> {
        self.watch(host, message, true)
    }

    /// Watch for a panic that might never occur, such as a randomly injected
    /// storage fault. Use [Self::expect_panic] if the test requires a crash.
    ///
    /// In unwind builds, a panic matches if it escapes a task poll on this
    /// host and its string payload contains `message`. The world crashes the
    /// host before polling another task, then sends the task label. A future
    /// awaited directly by the controller cannot trigger a host watch.
    ///
    /// An explicit crash or restart closes the receiver and clears the watch.
    /// An unmatched panic fails the run. A matching panic also fails the run
    /// if the receiver was dropped or another thread already claimed the crash.
    ///
    /// # Panics
    ///
    /// Panics if the message is empty, the host is down, belongs to a different
    /// world or already has a watch, or the run is ending.
    pub fn watch_panic(&self, host: &Host, message: &'static str) -> oneshot::Receiver<String> {
        self.watch(host, message, false)
    }

    fn watch(
        &self,
        host: &Host,
        message: &'static str,
        required: bool,
    ) -> oneshot::Receiver<String> {
        assert!(
            !message.is_empty(),
            "expected panic message cannot be empty"
        );
        assert!(
            self.executor.ptr_eq(&host.executor),
            "host belongs to another world"
        );

        let executor = self.executor();
        let (sender, receiver) = oneshot::channel();

        // Keep the host table locked from lookup through installation so a
        // restart cannot move the watch to a different incarnation.
        let reason = {
            let hosts = executor.hosts_for_admission();
            if let Some(HostSlot::Running(state)) = hosts.get(&host.ip) {
                let mut watch = state.watch.lock();

                if !state.is_alive() {
                    "is crashing"
                } else if watch.is_some() {
                    "already has a panic watch"
                } else {
                    *watch = Some(Watch {
                        message,
                        required,
                        sender,
                    });
                    return receiver;
                }
            } else {
                "is down"
            }
        };

        // A panic hook may inspect the world and reacquire either lock.
        panic!("host {} {reason}", host.ip);
    }
}

impl HostState {
    /// Crash the host for an observed match or return the panic to the runner.
    pub(super) fn handle_panic(
        self: &Arc<Self>,
        executor: &Executor,
        label: &Label,
        payload: Payload,
    ) -> Result<(), Failure> {
        // Take the watch before crashing. Teardown treats a required watch
        // still on the host as an unmet expectation.
        let watch = self.watch.lock().take();

        // Borrow the message so an unexpected panic keeps its original payload.
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied());

        // The receiver can close during the crash. If the controller cannot
        // observe the crash, fail the run with the original panic.
        if let Some(watch) = watch
            && message.is_some_and(|text| text.contains(watch.message))
            && !watch.sender.is_closed()
            && Host::crash_incarnation(executor, self)
            && watch.sender.send(label.name().to_owned()).is_ok()
        {
            return Ok(());
        }

        Err(Failure::Panic(payload))
    }
}

/// Send successful results to the task handle and panics to the executor.
///
/// An owning `await` would drop the future as soon as it reported a panic.
/// Keep it pinned so the executor can revoke the host before the task's
/// remaining captures are destroyed. Locals inside the poll can still unwind.
#[pin_project(PinnedDrop)]
struct WorldTask<F, T> {
    // Field order closes supervision first if the task was never polled.
    _guard: TaskGuard,
    #[pin]
    future: Option<F>,
    sender: Option<oneshot::Sender<T>>,
    // After the first poll, the future may need its subtree during cleanup.
    polled: bool,
}

#[pinned_drop]
impl<F, T> PinnedDrop for WorldTask<F, T> {
    fn drop(self: Pin<&mut Self>) {
        let mut this = self.project();

        // A host crash can cancel a suspended task without polling it again.
        // Drop its future in place while the supervision guard is still live.
        if *this.polled {
            this.future.set(None);
        }
    }
}

impl<F, T> Future for WorldTask<F, T>
where
    F: Future<Output = Result<std::thread::Result<T>, Aborted>>,
{
    type Output = std::thread::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        *this.polled = true;
        let future = this.future.as_mut().as_pin_mut().unwrap();

        // The outer Result reports cancellation, which yields no output.
        // The inner Result carries a panic. Return it with the future still
        // in place so the executor can revoke the host first.
        let result = std::task::ready!(future.poll(cx)).ok().transpose()?;

        // Destroy the future before delivering its output. If destruction
        // panics, abort before unwinding can drop that output.
        guard::run(|| this.future.set(None));
        if let Some(output) = result {
            let _ = this.sender.take().unwrap().send(output);
        }

        Poll::Ready(Ok(()))
    }
}

/// Register a host task with the same supervision and cancellation as a
/// regular task, but let the executor inspect a panic from the user poll.
pub(super) fn task<F, T>(
    future: F,
    metric: MetricHandle,
    tree: Arc<Tree>,
) -> (impl Future<Output = std::thread::Result<()>>, Handle<T>)
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    // A panicking future is never polled again. Install the catch inside
    // cancellation and result delivery so neither can satisfy a watch.
    let future = AssertUnwindSafe(future).catch_unwind();
    let (guard, future, sender, handle) = Handle::register(future, metric, tree);

    let task = WorldTask {
        _guard: guard,
        future: Some(future),
        sender: Some(sender),
        polled: false,
    };

    (task, handle)
}

#[cfg(test)]
mod tests {
    use crate::{
        Blob as _, Error, ReadOptions, Spawner as _, Storage as _, Supervisor as _, WriteOptions,
        deterministic::{Config, FaultConfig, Runner},
        signal::Signal,
        telemetry::metrics::raw::Gauge,
        utils::{MetricHandle, supervision::Tree},
    };
    use futures::FutureExt as _;
    use std::{
        future::{pending, poll_fn},
        net::Ipv4Addr,
        panic::{catch_unwind, panic_any},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Poll,
        time::Duration,
    };

    /// An unpolled task closes supervision before releasing its captures. Once polled,
    /// its destructor must still be able to use the subtree, including on cancellation.
    #[rstest::rstest]
    #[case::unpolled(false, false)]
    #[case::suspended(true, false)]
    #[case::cancelled(true, true)]
    fn world_task_drop_order(#[case] polled: bool, #[case] cancel: bool) {
        struct Probe(Arc<Tree>, Arc<AtomicBool>);

        impl Drop for Probe {
            fn drop(&mut self) {
                self.1.store(Tree::child(&self.0).1, Ordering::Relaxed);
            }
        }

        let tree = Tree::root();
        let closed = Arc::new(AtomicBool::new(polled));
        let probe = Probe(tree.clone(), closed.clone());
        let (task, handle) = super::task(
            async move {
                let _probe = probe;
                pending::<()>().await;
            },
            MetricHandle::new(Gauge::default()),
            tree.clone(),
        );
        let mut task = Box::pin(task);

        // Leave the task unpolled, suspend it, or let it observe cancellation.
        if polled {
            assert!(task.as_mut().now_or_never().is_none());
        }
        if cancel {
            handle.abort();
            task.as_mut().now_or_never().unwrap().unwrap();
        }
        drop(task);

        // The probe records whether supervision had closed when it ran.
        assert_eq!(closed.load(Ordering::Relaxed), !polled);
        assert!(Tree::child(&tree).1);
    }

    #[test]
    fn detached_panic_fails_the_test_with_its_original_payload() {
        let error = catch_unwind(|| {
            Runner::default().test(|ctx| async move {
                drop(ctx.child("worker").spawn(|_| async { panic_any(42u32) }));
                pending::<()>().await;
            });
        });

        assert_eq!(error.unwrap_err().downcast_ref::<u32>(), Some(&42));
    }

    #[test]
    #[should_panic(expected = "controller failed")]
    fn controller_panics_fail_the_test() {
        Runner::default().orchestrate(|world| async move {
            // An unmet expectation must not hide the controller's panic.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let _watch = world.expect_panic(&host, "missing");
            panic!("controller failed");
        });
    }

    #[test]
    #[should_panic(expected = "runtime timeout")]
    fn deadline_fails_the_test() {
        Runner::timed(Duration::ZERO).test(|_| async {});
    }

    #[test]
    #[should_panic(expected = "expected host panic did not occur on 127.0.0.1: missing")]
    fn missing_panic_fails_the_test_even_after_restart() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let failure = world.expect_panic(&host, "missing");

            // Restart closes the receiver but cannot erase the failed expectation.
            host.restart();
            assert!(failure.await.is_err());
        });
    }

    #[test]
    #[should_panic(expected = "expected host panic did not occur on 127.0.0.1: absent")]
    fn waiting_for_an_unmet_expectation_identifies_the_host() {
        Runner::timed(Duration::from_millis(1)).orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let _ = world.expect_panic(&host, "absent").await;
        });
    }

    #[test]
    #[should_panic(expected = "host 127.0.0.1 already has a panic watch")]
    fn duplicate_watch_fails_the_test() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let _watch = world.watch_panic(&host, "first");
            drop(world.watch_panic(&host, "second"));
        });
    }

    #[test]
    #[should_panic(expected = "host 127.0.0.1 is down")]
    fn watching_a_crashed_host_fails_the_test() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            host.crash();
            drop(world.watch_panic(&host, "after crash"));
        });
    }

    #[test]
    fn optional_watch_allows_clean_completion() {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let mut watch = world.watch_panic(&host, "optional");

            host.context()
                .child("worker")
                .spawn(|_| async {})
                .await
                .unwrap();

            // A clean task exit leaves the watch active until the host retires.
            assert!((&mut watch).now_or_never().is_none());
            host.crash();
            assert!(watch.await.is_err());
        });
    }

    #[test]
    #[should_panic(expected = "executor still has weak references")]
    fn escaping_context_fails_the_test() {
        drop(Runner::default().test(|ctx| async move { ctx }));
    }

    #[rstest::rstest]
    #[case::wrong_message("other")]
    #[case::wrong_host("peer")]
    #[case::restarted("restart")]
    #[case::dropped_receiver("dropped")]
    #[should_panic(expected = "unexpected bug")]
    fn watch_cannot_mask_an_unexpected_panic(#[case] scenario: &str) {
        Runner::default().orchestrate(|world| async move {
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let message = if scenario == "other" {
                "wrong"
            } else {
                "unexpected bug"
            };
            let watch = world.watch_panic(&host, message);

            // Only a live receiver for this incarnation can accept the panic.
            let ctx = match scenario {
                "peer" => world.host([10, 0, 0, 1].into()).context(),
                "restart" => host.restart(),
                "dropped" => {
                    drop(watch);
                    host.context()
                }
                _ => host.context(),
            };

            let task = ctx
                .child("worker")
                .spawn(|_| async { panic!("unexpected bug") });
            let _ = task.await;
        });
    }

    #[test]
    #[should_panic(expected = "last poll failed")]
    fn explicit_crash_takes_precedence_over_a_watch() {
        std::thread::scope(|scope| {
            Runner::default().orchestrate(|world| async move {
                let host = world.host(Ipv4Addr::LOCALHOST.into());
                let _watch = world.expect_panic(&host, "last poll failed");
                let ctx = host.context();

                // Wait until the task is inside its poll before claiming the crash.
                let (start, ready) = commonware_utils::channel::oneshot::channel();
                scope.spawn(move || {
                    ready.blocking_recv().unwrap();
                    host.crash();
                });

                // Shutdown wakes this poll before the crashing thread can drop
                // the task. The watch cannot claim the same crash a second time.
                drop(ctx.child("worker").spawn(move |ctx| async move {
                    let stopped = ctx.stopped();
                    start.send(()).unwrap();
                    let _ = futures::executor::block_on(stopped);
                    panic!("last poll failed");
                }));
                pending::<()>().await;
            });
        });
    }

    #[test]
    fn expected_panic_crashes_only_its_host_before_another_poll() {
        // Observe revocation from the failed future's destructor, without
        // panicking during cleanup if the ordering regresses.
        struct Probe(Signal, Arc<AtomicBool>);

        impl Drop for Probe {
            fn drop(&mut self) {
                self.1
                    .store((&mut self.0).now_or_never().is_some(), Ordering::Relaxed);
            }
        }

        let run = |seed| {
            let cfg = Config::new()
                .with_seed(seed)
                .with_storage_fault_config(FaultConfig::in_call_order());
            let (_, checkpoint) = Runner::new(cfg).orchestrate_and_recover(|world| async move {
                let host = world.host(Ipv4Addr::LOCALHOST.into());
                let peer = world.host([10, 0, 0, 1].into());
                let ctx = host.context();

                // Only the first write should survive the crash.
                let (blob, _) = ctx.open("data", b"key").await.unwrap();
                blob.write_at(0, b"saved", WriteOptions::SYNC)
                    .await
                    .unwrap();
                blob.write_at(0, b"dirty", WriteOptions::default())
                    .await
                    .unwrap();

                let failure = world.expect_panic(&host, "fault");

                // Keep a sibling ready so even one extra poll after the panic fails.
                let failed = Arc::new(AtomicBool::new(false));
                let seen = failed.clone();
                let sibling = ctx.child("sibling").spawn(move |_| {
                    poll_fn(move |cx| {
                        assert!(!seen.load(Ordering::Relaxed), "polled after failure");
                        cx.waker().wake_by_ref();
                        Poll::<()>::Pending
                    })
                });

                // Keep the probe in the future so it runs when the executor
                // drops the failed task, after the panicking poll has returned.
                let revoked = Arc::new(AtomicBool::new(false));
                let probe = Probe(ctx.stopped(), revoked.clone());
                drop(ctx.child("victim").spawn(move |_| {
                    poll_fn(move |_| -> Poll<()> {
                        let _ = &probe;
                        failed.store(true, Ordering::Relaxed);
                        panic!("injected fault")
                    })
                }));

                // The notification identifies the failed task and follows revocation.
                assert_eq!(failure.await.unwrap(), "victim");
                assert!(revoked.load(Ordering::Relaxed));
                assert!(matches!(sibling.await, Err(Error::Closed)));
                assert!(matches!(
                    blob.read_at(0, 5, ReadOptions::default()).await,
                    Err(Error::Closed)
                ));

                // The peer can still run while the failed host is down.
                assert_eq!(
                    peer.context()
                        .child("peer")
                        .spawn(|_| async { 7 })
                        .await
                        .unwrap(),
                    7
                );

                let fresh = host.restart();
                let (reopened, _) = fresh.open("data", b"key").await.unwrap();
                assert_eq!(
                    reopened
                        .read_at(0, 5, ReadOptions::default())
                        .await
                        .unwrap()
                        .coalesce(),
                    b"saved"
                );
            });
            checkpoint.auditor().state()
        };

        // Changing the poll order must still give a repeatable run for each seed.
        for seed in 0..4 {
            assert_eq!(run(seed), run(seed));
        }
    }
}
