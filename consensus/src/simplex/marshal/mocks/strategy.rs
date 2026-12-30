use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{Spawner, Supervisor, deterministic};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    sync::Mutex,
};
use std::{
    cmp::Ordering,
    fmt,
    future::Future,
    sync::{
        Arc,
        atomic::{self, AtomicUsize},
    },
};

/// Controls one submitted job independently of the future waiting for its result.
pub struct Gate {
    pub started: oneshot::Receiver<()>,
    pub release: oneshot::Sender<()>,
}

struct Pending {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

/// Runs jobs on the deterministic runtime and gates the next submission when armed.
#[derive(Clone)]
pub struct GatedStrategy {
    context: Arc<deterministic::Context>,
    pending: Arc<Mutex<Option<Pending>>>,
    failures: Arc<AtomicUsize>,
    forks: Arc<AtomicUsize>,
}

impl fmt::Debug for GatedStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatedStrategy").finish_non_exhaustive()
    }
}

impl GatedStrategy {
    /// Uses a context whose owning task outlives the callers waiting on jobs.
    pub fn new(context: deterministic::Context) -> Self {
        Self {
            context: Arc::new(context),
            pending: Arc::new(Mutex::new(None)),
            failures: Arc::default(),
            forks: Arc::default(),
        }
    }

    /// Returns how many `try_spawn` jobs returned an error.
    pub fn failures(&self) -> usize {
        self.failures.load(atomic::Ordering::Relaxed)
    }

    /// Returns how many times this strategy or a clone of it was forked.
    pub fn forks(&self) -> usize {
        self.forks.load(atomic::Ordering::Relaxed)
    }

    /// Holds the next submitted job before it starts.
    pub fn arm(&self) -> Gate {
        let (started_tx, started) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let mut pending = self.pending.lock();
        assert!(pending.is_none(), "a job is already armed");
        *pending = Some(Pending {
            started: started_tx,
            release: release_rx,
        });
        Gate { started, release }
    }

    // Detached jobs continue after their caller leaves. A queued fallible job
    // belongs only to the future waiting for it.
    fn submit<F, T>(
        &self,
        f: F,
        cancel: bool,
    ) -> impl Future<Output = T> + Send + 'static + use<F, T>
    where
        F: FnOnce(Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        let pending = self.pending.lock().take();
        let strategy = self.clone();
        let (mut result_tx, result_rx) = oneshot::channel();
        self.context
            .child("job")
            .shared(true)
            .spawn(move |_| async move {
                if let Some(pending) = pending {
                    pending.started.send_lossy(());
                    if cancel {
                        commonware_macros::select! {
                            _ = result_tx.closed() => return,
                            released = pending.release => released.expect("job release dropped"),
                        }
                    } else {
                        pending.release.await.expect("job release dropped");
                    }
                }
                if cancel && result_tx.is_closed() {
                    return;
                }
                let result = f(strategy);
                result_tx.send_lossy(result);
            });
        async move { result_rx.await.expect("job result dropped") }
    }
}

impl Strategy for GatedStrategy {
    fn spawn<F, T>(&self, _len: usize, f: F) -> impl Future<Output = T> + Send + 'static + use<F, T>
    where
        F: FnOnce(Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.submit(f, false)
    }

    fn try_spawn<F, R, E>(
        &self,
        _len: usize,
        f: F,
    ) -> impl Future<Output = Result<R, E>> + Send + 'static + use<F, R, E>
    where
        F: FnOnce(Self) -> Result<R, E> + Send + 'static,
        R: Send + 'static,
        E: Send + 'static,
    {
        let failures = self.failures.clone();
        self.submit(
            move |strategy| {
                f(strategy).inspect_err(|_| {
                    failures.fetch_add(1, atomic::Ordering::Relaxed);
                })
            },
            true,
        )
    }

    fn fork(&self) -> Self {
        self.forks.fetch_add(1, atomic::Ordering::Relaxed);
        self.clone()
    }

    fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
    where
        R: Send,
        SEQ: FnOnce() -> R + Send,
        PAR: FnOnce() -> R + Send,
    {
        Sequential.run(len, serial, parallel)
    }

    fn try_run<R, E, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> Result<R, E>
    where
        R: Send,
        E: Send,
        SEQ: FnOnce() -> Result<R, E> + Send,
        PAR: FnOnce() -> Result<R, E> + Send,
    {
        Sequential.try_run(len, serial, parallel)
    }

    fn fold_init<I, INIT, T, R, ID, F, RD>(
        &self,
        iter: I,
        init: INIT,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> R
    where
        I: IntoIterator<Item: Send>,
        INIT: Fn() -> T + Send + Sync,
        T: Send,
        R: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
    }

    fn try_fold<I, R, E, ID, F, RD>(
        &self,
        iter: I,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> Result<R, E>
    where
        I: IntoIterator<Item: Send>,
        R: Send,
        E: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.try_fold(iter, identity, fold_op, reduce_op)
    }

    fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        Sequential.join(a, b)
    }

    fn sort_by<T, F>(&self, items: &mut [T], compare: F)
    where
        T: Send,
        F: Fn(&T, &T) -> Ordering + Send + Sync,
    {
        Sequential.sort_by(items, compare)
    }
}
