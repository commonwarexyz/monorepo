//! Abort the process when a panic escapes a runtime task or worker.
//!
//! Tokio catches panics while polling or dropping a task and reports them
//! through its join handle. Commonware detaches that task and returns its own
//! [handle](crate::Handle). Without a guard, the task could die while the rest
//! of the runtime kept running. A native worker that unwinds out of its thread
//! could leave peers waiting for it at shutdown.
//!
//! In unwind builds, [run] installs a drop guard that aborts unless the call
//! returns normally. Put it inside the executor's catch boundary so it runs
//! before the executor can intercept the panic. Application code can still
//! catch a panic inside the call.
//!
//! [task] guards each poll and the future's destruction separately. This covers
//! cancellation even before the first poll. `job` guards both running a blocking
//! closure and dropping it without running it.
//!
//! A callback invoked outside a guarded call, such as a custom waker run by
//! Tokio's timer driver, can still unwind into Tokio. See the [panic policy](crate#panics)
//! for when to build the application with `panic = "abort"`.

/// Guard one synchronous call. Never hold a guard across a suspension point,
/// where cancellation is normal.
#[inline(always)]
pub(crate) fn run<T>(f: impl FnOnce() -> T) -> T {
    struct Abort;

    impl Drop for Abort {
        fn drop(&mut self) {
            std::process::abort();
        }
    }

    let guard = Abort;
    let output = f();
    std::mem::forget(guard);
    output
}

#[cfg(panic = "unwind")]
mod unwind {
    use pin_project::{pin_project, pinned_drop};
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    #[pin_project(PinnedDrop)]
    pub(super) struct Guarded<T>(#[pin] pub(super) Option<T>);

    #[pinned_drop]
    impl<T> PinnedDrop for Guarded<T> {
        fn drop(self: Pin<&mut Self>) {
            // Destroy the pinned value in place, including on cancellation.
            super::run(|| self.project().0.set(None));
        }
    }

    impl<F: Future> Future for Guarded<F> {
        type Output = F::Output;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            super::run(|| self.project().0.as_pin_mut().unwrap().poll(cx))
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<F> Guarded<F> {
        pub(super) fn invoke<T>(mut self) -> T
        where
            F: FnOnce() -> T,
        {
            super::run(self.0.take().unwrap())
        }
    }
}

/// Guard the future before handing it to an executor that may catch unwinds.
#[inline]
pub(crate) fn task<F: Future>(future: F) -> impl Future<Output = F::Output> {
    #[cfg(panic = "unwind")]
    {
        unwind::Guarded(Some(future))
    }
    #[cfg(panic = "abort")]
    {
        future
    }
}

/// A blocking job can also be discarded without running during shutdown.
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn job<T>(f: impl FnOnce() -> T) -> impl FnOnce() -> T {
    #[cfg(panic = "unwind")]
    {
        let guarded = unwind::Guarded(Some(f));
        move || guarded.invoke()
    }
    #[cfg(panic = "abort")]
    {
        f
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn spawn_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::task::spawn_blocking(job(f))
}

#[cfg(all(test, unix))]
mod tests {
    use crate::{
        Clock, Execution, Runner, Spawner, Strategizer as _, Supervisor as _, deterministic,
        reschedule, tokio,
    };
    use commonware_invariants::assert_aborts;
    use commonware_parallel::{Sequential, Strategy as _, mocks, rayon::ThreadPoolBuilder};
    use commonware_utils::{NZUsize, channel::oneshot};
    use futures::FutureExt as _;
    use std::{
        future::{Ready, pending, poll_fn},
        panic::{AssertUnwindSafe, catch_unwind},
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
        thread,
        time::Duration,
    };

    // A task poll must abort before an owning await drops the failed future.
    // Exit with a distinct status in place of a destructor that could block.
    struct FailedPoll;

    impl Future for FailedPoll {
        type Output = ();

        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<()> {
            panic!("escaped raw poll")
        }
    }

    impl Drop for FailedPoll {
        fn drop(&mut self) {
            std::process::exit(86);
        }
    }

    struct FailOnDrop;

    impl Drop for FailOnDrop {
        fn drop(&mut self) {
            panic!("escaped destructor panic");
        }
    }

    // Stand in for a sibling or undelivered output whose destructor could
    // block the failing thread before it reaches the abort guard.
    struct ExitOnUnwind;

    impl Drop for ExitOnUnwind {
        fn drop(&mut self) {
            if thread::panicking() {
                std::process::exit(86);
            }
        }
    }

    fn failing_factory(ctx: impl Spawner) -> Ready<()> {
        let sibling = ExitOnUnwind;
        drop(ctx.child("sibling").spawn(move |_| async move {
            let _sibling = sibling;
            pending::<()>().await;
        }));
        panic!("escaped root factory")
    }

    fn failing_destructor() -> impl Future<Output = ExitOnUnwind> {
        let guard = FailOnDrop;
        poll_fn(move |_| {
            let _ = &guard;
            Poll::Ready(ExitOnUnwind)
        })
    }

    fn placed<C: Spawner>(context: C, execution: Execution) -> C {
        let child = context.child("child");
        match execution {
            Execution::Shared(blocking) => child.shared(blocking),
            Execution::Dedicated => child.dedicated(),
        }
    }

    const PLACEMENTS: [Execution; 3] = [
        Execution::Shared(false),
        Execution::Shared(true),
        Execution::Dedicated,
    ];

    fn local_catch<R: Runner + Default>()
    where
        R::Context: Spawner,
    {
        R::default().start(|context| async move {
            for execution in PLACEMENTS {
                let job = placed(context.child("plugin"), execution).spawn(|_| async {
                    async {
                        reschedule().await;
                        panic!("isolated plugin failure");
                    }
                    .catch_unwind()
                    .await
                    .map_err(|_| "plugin error")
                });
                assert_eq!(job.await.unwrap(), Err("plugin error"));
                assert_eq!(
                    context.child("next").spawn(|_| async { 42 }).await.unwrap(),
                    42
                );
            }
        });
    }

    /// A destructor can reenter a runner during an application-local unwind.
    /// A successful nested call must not abort just because the thread is panicking.
    fn reentry<R: Runner + Default>()
    where
        R::Context: Spawner,
    {
        struct Reenter<C: Spawner>(Option<C>);
        impl<C: Spawner> Drop for Reenter<C> {
            fn drop(&mut self) {
                drop(self.0.take().unwrap().spawn(|_| async {}));
            }
        }

        R::default().start(|context| async move {
            let child = context.child("nested");
            let result = catch_unwind(AssertUnwindSafe(|| {
                let _guard = Reenter(Some(child));
                panic!("application failure");
            }));
            assert!(result.is_err());
            context.child("next").spawn(|_| async {}).await.unwrap();
        });
    }

    fn panics<R: Runner + Default>()
    where
        R::Context: Spawner + Clock,
    {
        assert_aborts("root_factory", "escaped root factory", || {
            R::default().start(failing_factory);
        });
        assert_aborts("root_poll", "escaped root poll", || {
            R::default().start(|_| async { panic!("escaped root poll") });
        });
        assert_aborts("raw_root", "escaped raw poll", || {
            R::default().start(|_| FailedPoll);
        });
        assert_aborts("root_drop", "escaped destructor panic", || {
            R::default().start(|_| failing_destructor());
        });
        for execution in PLACEMENTS {
            let run = |case: &str, marker: &str, f: fn(R::Context)| {
                assert_aborts(&format!("{execution:?}-{case}"), marker, || {
                    R::default().start(|context| async move {
                        // A later deterministic stall must not count as the expected abort.
                        let deadline = context.sleep(Duration::from_secs(30));
                        f(placed(context, execution));
                        deadline.await;
                        std::process::exit(86);
                    });
                });
            };
            run("factory", "escaped child factory", |child| {
                // Even a catch surrounding spawn cannot intercept an admitted factory.
                thread::spawn(move || {
                    let _ = catch_unwind(AssertUnwindSafe(|| {
                        child.spawn(|_| -> Ready<()> { panic!("escaped child factory") })
                    }));
                    // A later runtime stall must not satisfy the factory assertion.
                    std::process::exit(86);
                })
                .join()
                .unwrap();
            });
            run("raw_child", "escaped raw poll", |child| {
                drop(child.spawn(|_| FailedPoll));
            });
            run("detached", "escaped detached poll", |child| {
                drop(child.spawn(|_| async { panic!("escaped detached poll") }));
            });
            run("ready", "escaped destructor panic", |child| {
                drop(child.spawn(|_| failing_destructor()));
            });

            for case in ["cancel", "shutdown", "output"] {
                assert_aborts(
                    &format!("{execution:?}-{case}"),
                    "escaped destructor panic",
                    || {
                        R::default().start(|context| async move {
                            let child = placed(context.child("task"), execution);
                            let (started, live) = oneshot::channel();
                            let (release, wait) = oneshot::channel();
                            let job = child.spawn(move |_| async move {
                                let guard = FailOnDrop;
                                started.send(()).unwrap();
                                wait.await.unwrap();
                                guard
                            });
                            live.await.unwrap();
                            match case {
                                "output" => {
                                    drop(job);
                                    release.send(()).unwrap();
                                    context.sleep(Duration::from_secs(30)).await;
                                    std::process::exit(86);
                                }
                                "cancel" => {
                                    job.abort();
                                    let _ = job.await;
                                }
                                // Keep the sender alive past cancellation. Dropping it in
                                // the root would instead wake the child with a closed channel.
                                _ => return Some(release),
                            }
                            None
                        });
                    },
                );
            }
        }
    }

    // Occupy the only blocking worker until the second task is cancelled. Its
    // factory runs, but the user future must be destroyed without being polled.
    fn queued_drop<R: Runner>(runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|ctx| async move {
            let (started, ready) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let first = ctx.child("busy").shared(true).spawn(move |_| async move {
                started.send(()).unwrap();
                wait.await.unwrap();
            });
            ready.await.unwrap();
            let queued = ctx.child("queued").shared(true).spawn(|_| {
                let guard = FailOnDrop;
                async move {
                    let _guard = guard;
                    std::process::exit(86);
                }
            });
            queued.abort();
            release.send(()).unwrap();
            first.await.unwrap();
            let _ = queued.await;
        });
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn tokio_panics() {
        panics::<tokio::Runner>();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore)]
    fn iouring_panics() {
        panics::<crate::iouring::Runner>();
        assert_aborts("iouring_queued", "escaped destructor panic", || {
            queued_drop(crate::iouring::Runner::new(
                crate::iouring::Config::new().with_max_blocking_threads(std::num::NonZeroU32::MIN),
            ));
        });
    }

    #[test]
    fn tokio_local_catch() {
        local_catch::<tokio::Runner>();
        reentry::<tokio::Runner>();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn iouring_local_catch() {
        local_catch::<crate::iouring::Runner>();
        reentry::<crate::iouring::Runner>();
    }

    #[test]
    fn deterministic_local_catch() {
        local_catch::<deterministic::Runner>();
        reentry::<deterministic::Runner>();
    }

    /// A strategy job has its own panic boundary, even inside a World poll.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn strategy_job_panics_abort() {
        assert_aborts("sequential", "sequential job failed", || {
            drop(Sequential.spawn(1, |_| panic!("sequential job failed")));
        });
        assert_aborts("inline", "inline job failed", || {
            deterministic::Runner::default().orchestrate(|world| async move {
                let host = world.host([127, 0, 0, 1].into());
                let crashed = world.expect_panic(&host, "inline job failed");
                drop(host.context().spawn(|context| async move {
                    context
                        .strategy(NZUsize!(1))
                        .spawn(1, |_| panic!("inline job failed"))
                        .await
                }));

                // Reaching the watch would mean the panic escaped the job.
                crashed.await.unwrap();
            });
        });
        assert_aborts("try_spawn", "fallible job failed", || {
            mocks::explore(|strategy| {
                // The first run is serial, so the closure runs during submission.
                drop(strategy.try_spawn::<_, (), ()>(1, |_| panic!("fallible job failed")));
            });
        });
        assert_aborts("pool", "pooled job failed", || {
            // Unwinding past the result sender would wake its waiter before aborting.
            struct Waiter;

            impl Wake for Waiter {
                fn wake(self: Arc<Self>) {
                    std::process::exit(86);
                }
            }

            let strategy = mocks::Explorer::parallel(&mocks::pooled(NZUsize!(2), NZUsize!(2)));
            let (release, wait) = std::sync::mpsc::channel();
            let mut job = std::pin::pin!(strategy.spawn(1, move |_| {
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                panic!("pooled job failed")
            }));

            let waker = Waker::from(Arc::new(Waiter));
            assert!(
                job.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            release.send(()).unwrap();
            thread::sleep(Duration::from_secs(5));
        });
        assert_aborts("detached", "detached job failed", || {
            let strategy = mocks::Explorer::parallel(&mocks::pooled(NZUsize!(2), NZUsize!(2)));
            let (release, wait) = std::sync::mpsc::channel();

            // Drop the receiver before the job fails. No waiter can propagate its panic.
            drop(strategy.spawn(1, move |_| {
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                panic!("detached job failed")
            }));
            release.send(()).unwrap();
            thread::sleep(Duration::from_secs(5));
        });
    }

    /// A detached job must abort even when a scoped caller runs it while yielding.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn detached_pool_jobs_abort_inside_install() {
        let run = |broadcast| {
            let pool = ThreadPoolBuilder::new(NZUsize!(1)).build().unwrap();
            pool.install(|| {
                if broadcast {
                    pool.spawn_broadcast(|_| panic!("broadcast failed"));
                } else {
                    pool.spawn(|| panic!("detached job failed"));
                }
                let _ = pool.yield_now();
            });
        };

        assert_aborts("spawn", "detached job failed", || run(false));
        assert_aborts("broadcast", "broadcast failed", || run(true));
    }

    /// A panic during pool startup cannot silently leave a missing worker.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn pool_start_handler_panic_aborts() {
        assert_aborts("start", "worker startup failed", || {
            let _pool = ThreadPoolBuilder::new(NZUsize!(1))
                .start_handler(|_| panic!("worker startup failed"))
                .build()
                .unwrap();
            thread::sleep(Duration::from_secs(5));
        });
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn deterministic_panics() {
        panics::<deterministic::Runner>();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn world_aborts_outside_user_polls() {
        assert_aborts("controller", "escaped root factory", || {
            deterministic::Runner::default().test(failing_factory);
        });
        assert_aborts("ready", "escaped destructor panic", || {
            deterministic::Runner::default().test(|ctx| async move {
                let _ = ctx.child("worker").spawn(|_| failing_destructor()).await;
            });
        });
        assert_aborts("factory", "escaped child factory", || {
            deterministic::Runner::default().test(|ctx| async move {
                drop(
                    ctx.child("worker")
                        .spawn(|_| -> Ready<()> { panic!("escaped child factory") }),
                );
            });
        });
        assert_aborts("output", "escaped destructor panic", || {
            deterministic::Runner::default().test(|ctx| async move {
                drop(ctx.child("worker").spawn(|_| async { FailOnDrop }));
                pending::<()>().await;
            });
        });
        assert_aborts("cancel", "escaped destructor panic", || {
            deterministic::Runner::default().test(|ctx| async move {
                let (started, live) = oneshot::channel();
                let job = ctx.child("worker").spawn(move |_| async move {
                    let _guard = FailOnDrop;
                    started.send(()).unwrap();
                    pending::<()>().await;
                });
                live.await.unwrap();
                job.abort();
                let _ = job.await;
            });
        });
        assert_aborts("shutdown", "escaped destructor panic", || {
            deterministic::Runner::default().test(|ctx| async move {
                let (started, live) = oneshot::channel();
                drop(ctx.child("worker").spawn(move |_| async move {
                    let _guard = FailOnDrop;
                    started.send(()).unwrap();
                    pending::<()>().await;
                }));
                live.await.unwrap();

                // The first destructor must abort before the sweep drops the rest.
                let sibling = ExitOnUnwind;
                drop(ctx.child("sibling").spawn(move |_| async move {
                    let _sibling = sibling;
                    pending::<()>().await;
                }));
            });
        });
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn unpolled_task_drop_aborts() {
        assert_aborts("discarded_job", "escaped destructor panic", || {
            let guard = FailOnDrop;
            drop(super::job(move || {
                let _guard = guard;
                std::process::exit(86);
            }));
        });
        assert_aborts("tokio_queued", "escaped destructor panic", || {
            queued_drop(tokio::Runner::new(
                tokio::Config::new().with_max_blocking_threads(std::num::NonZeroUsize::MIN),
            ));
        });
        assert_aborts("deterministic_queued", "escaped destructor panic", || {
            deterministic::Runner::default().orchestrate(|world| async move {
                let host = world.host(std::net::Ipv4Addr::LOCALHOST.into());
                drop(host.context().spawn(|_| {
                    let guard = FailOnDrop;
                    async move {
                        let _guard = guard;
                        std::process::exit(86);
                    }
                }));
                // A caller can catch around a synchronous crash. The unpolled
                // task must abort before a destructor panic reaches that catch.
                let _ = catch_unwind(AssertUnwindSafe(|| host.crash()));
            });
        });
    }
}
