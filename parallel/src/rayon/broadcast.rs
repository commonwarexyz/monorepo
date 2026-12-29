use super::{
    job::{ArcJob, StackJob},
    latch::{CountLatch, LatchRef},
    meter::Context,
    registry::{Registry, WorkerThread},
};
use std::{fmt, marker::PhantomData, mem::ManuallyDrop, sync::Arc};

#[cfg(test)]
mod test;

/// Provides context to a closure called by `broadcast`.
pub struct BroadcastContext<'a> {
    worker: &'a WorkerThread,

    /// Make sure to prevent auto-traits like `Send` and `Sync`.
    _marker: PhantomData<&'a mut dyn Fn()>,
}

impl BroadcastContext<'_> {
    pub(super) fn with<R>(f: impl FnOnce(BroadcastContext<'_>) -> R) -> R {
        let worker_thread = WorkerThread::current();
        assert!(!worker_thread.is_null());
        f(BroadcastContext {
            // SAFETY: a broadcast runs on a worker, whose state outlives the call.
            worker: unsafe { &*worker_thread },
            _marker: PhantomData,
        })
    }

    /// Our index amongst the broadcast threads (ranges from `0..self.num_threads()`).
    #[inline]
    pub const fn index(&self) -> usize {
        self.worker.index()
    }

    /// The number of threads receiving the broadcast in the thread pool.
    #[inline]
    pub fn num_threads(&self) -> usize {
        self.worker.registry().num_threads()
    }
}

impl fmt::Debug for BroadcastContext<'_> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("BroadcastContext")
            .field("index", &self.index())
            .field("num_threads", &self.num_threads())
            .field("pool_id", &self.worker.registry().id())
            .finish()
    }
}

/// Execute `op` on every thread in the pool. It will be executed on each
/// thread when they have nothing else to do locally, before they try to
/// steal work from other threads. This function will not return until all
/// threads have completed the `op`.
///
/// Unsafe because `registry` must not yet have terminated.
pub(super) unsafe fn broadcast_in<OP, R>(op: OP, registry: &Arc<Registry>) -> Vec<R>
where
    OP: Fn(BroadcastContext<'_>) -> R + Sync,
    R: Send,
{
    let f = move |injected: bool| {
        debug_assert!(injected);
        BroadcastContext::with(&op)
    };

    let n_threads = registry.num_threads();
    // SAFETY: a non-null pointer is this thread's worker state, which outlives the call.
    let current_thread = unsafe { WorkerThread::current().as_ref() };
    let latch = CountLatch::with_count(n_threads, current_thread);
    let jobs: Vec<_> = (0..n_threads)
        .map(|_| StackJob::new(&f, LatchRef::new(&latch)))
        .collect();
    // SAFETY: the jobs stay on this stack frame until the latch counts every one of them as
    // executed.
    let job_refs = jobs.iter().map(|job| unsafe { job.as_job_ref() });

    // The hand-off and the wait run in no context, so the run is charged for the jobs alone.
    Context::suspend(|| {
        registry.inject_broadcast(job_refs);
        latch.wait(current_thread);
    });

    // Collect the results, maybe propagating a panic.
    // SAFETY: every job has executed, so each holds its result.
    jobs.into_iter()
        .map(|job| unsafe { job.into_result() })
        .collect()
}

/// Queues `op` once per worker and returns without waiting for the calls to finish.
/// Each worker runs broadcasts after its local jobs and before stealing.
///
/// # Safety
///
/// The caller must keep `registry` running until the broadcast acquires its reference.
pub(super) unsafe fn spawn_broadcast_in<OP>(op: OP, registry: &Arc<Registry>)
where
    OP: Fn(BroadcastContext<'_>) + Send + Sync + 'static,
{
    // All workers share one callback. Its last owner releases the registry reference.
    registry.increment_terminate_count();
    let guard = SpawnBroadcast {
        registry: Arc::clone(registry),
        op: ManuallyDrop::new(op),
    };
    let job = ArcJob::new(move || {
        let op = &*guard.op;
        guard.registry.catch_unwind(|| BroadcastContext::with(op));
    });

    // Each worker receives a reference to the same job.
    let job_refs = (0..registry.num_threads()).map(|_| ArcJob::as_static_job_ref(&job));
    registry.inject_broadcast(job_refs);
}

/// Keeps the pool running while the detached callback and its captures are dropped.
struct SpawnBroadcast<OP> {
    registry: Arc<Registry>,
    op: ManuallyDrop<OP>,
}

impl<OP> Drop for SpawnBroadcast<OP> {
    fn drop(&mut self) {
        self.registry.catch_unwind(|| {
            // SAFETY: the last job reference owns the callback exclusively and drops it once.
            unsafe { ManuallyDrop::drop(&mut self.op) };
        });
        self.registry.terminate();
    }
}
