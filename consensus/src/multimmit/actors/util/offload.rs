//! Offloads CPU-bound work to a strategy's worker pool and catches worker panics.

use super::Tether;
use commonware_parallel::Strategy;
use futures::FutureExt as _;
use std::{
    future::Future,
    panic::{AssertUnwindSafe, catch_unwind},
};
use tracing::{Instrument as _, Span};

/// Offloaded work panicked while it was submitted or while it ran.
#[derive(Debug)]
pub(crate) struct WorkerPanicked;

/// Submits `op` to `strategy` with `weight` and returns a future that resolves to its result.
///
/// The job keeps `tether` until `op` and its result are dropped, even when nobody waits for it.
///
/// Submission happens before this returns, so an inline strategy runs `op` immediately. Call it
/// from an `async` block to defer submission until the future is first polled. `op` runs inside
/// `span`, and the returned future is instrumented with `span` and hands it back. A panic during
/// submission or inside `op` resolves to [`WorkerPanicked`].
#[track_caller]
pub(crate) fn offload<S, T, O>(
    tether: Tether,
    strategy: S,
    weight: usize,
    span: Span,
    op: O,
) -> impl Future<Output = (Span, Result<T, WorkerPanicked>)> + Send
where
    S: Strategy,
    O: FnOnce(S) -> T + Send + 'static,
    T: Send + 'static,
{
    let worker = span.clone();

    // Tuple fields drop in order, so the tether goes last wherever the job or its result is
    // dropped.
    let held = (op, tether);
    let submitted = catch_unwind(AssertUnwindSafe(|| {
        strategy.spawn(weight, move |strategy| {
            let (op, tether) = held;
            (worker.in_scope(|| op(strategy)), tether)
        })
    }));
    async move {
        let outcome = match submitted {
            Ok(running) => AssertUnwindSafe(running)
                .catch_unwind()
                .instrument(span.clone())
                .await
                .map(|(output, _tether)| output)
                .map_err(|_| WorkerPanicked),
            Err(_) => Err(WorkerPanicked),
        };
        (span, outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, tokio};
    use commonware_utils::sync::{Condvar, Mutex};
    use std::{num::NonZeroUsize, sync::Arc, thread};

    fn rayon() -> Rayon {
        Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap()))
            .expect("compute pool must start")
    }

    #[derive(Default)]
    struct ServiceState {
        cpu_started: bool,
        async_serviced: bool,
        cpu_released: bool,
    }

    /// Holds a worker on the CPU until the async executor has serviced another task.
    #[derive(Default)]
    struct ServiceProbe {
        state: Mutex<ServiceState>,
        changed: Condvar,
    }

    impl ServiceProbe {
        fn block_cpu(&self) {
            let mut state = self.state.lock();
            state.cpu_started = true;
            self.changed.notify_all();
            while !state.cpu_released {
                self.changed.wait(&mut state);
            }
        }

        fn service_async(&self) {
            let mut state = self.state.lock();
            state.async_serviced = true;
            self.changed.notify_all();
        }

        fn release_after_service(&self) {
            let mut state = self.state.lock();
            while !state.cpu_started || !state.async_serviced {
                self.changed.wait(&mut state);
            }
            state.cpu_released = true;
            self.changed.notify_all();
        }
    }

    // The tokio runner lets rayon complete the work on its own threads. The deterministic runtime
    // would report a stall while its only task waits on a rayon thread.
    #[test]
    fn work_runs_on_the_strategy_pool() {
        tokio::Runner::default().start(|_| async move {
            let pool = Arc::new(
                ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap())
                    .build()
                    .expect("compute pool must start"),
            );
            let strategy = Rayon::with_pool(pool.clone());
            let (_, on_strategy) =
                offload(Tether::default(), strategy, 1, Span::none(), move |_| {
                    pool.current_thread_index().is_some()
                })
                .await;
            assert!(on_strategy.expect("worker must complete"));
        });
    }

    // Blocked rayon work must leave the only executor thread of a one-worker tokio runner free.
    // The deterministic runtime would report a stall while its only task waits on rayon.
    #[test]
    fn blocked_work_keeps_the_async_executor_serviceable() {
        let runner =
            tokio::Runner::new(tokio::Config::default().with_worker_threads(NonZeroUsize::MIN));
        runner.start(|context| async move {
            let probe = Arc::new(ServiceProbe::default());
            let observer = {
                let probe = Arc::clone(&probe);
                thread::spawn(move || probe.release_after_service())
            };
            let work = {
                let probe = Arc::clone(&probe);
                context.child("work").spawn(move |_| {
                    offload(Tether::default(), rayon(), 1, Span::none(), move |_| {
                        probe.block_cpu()
                    })
                })
            };
            let service = context.child("service").spawn(move |_| async move {
                probe.service_async();
            });

            work.await
                .expect("work task must complete")
                .1
                .expect("worker must complete");
            service.await.expect("async service must complete");
            observer.join().expect("observer must complete");
        });
    }

    // The tokio runner lets the rayon cases panic on their own threads. The deterministic runtime
    // would report a stall while its only task waits on a rayon thread.
    #[rstest::rstest]
    #[case(Sequential)]
    #[case(Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::MIN)).unwrap())]
    #[case(Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(2).unwrap())).unwrap())]
    fn worker_panic_is_reconciled(#[case] strategy: impl Strategy) {
        tokio::Runner::default().start(|_| async move {
            let (_, outcome) = offload(Tether::default(), strategy, 1, Span::none(), |_| -> () {
                panic!("worker panic")
            })
            .await;
            assert!(matches!(outcome, Err(WorkerPanicked)));
        });
    }
}
