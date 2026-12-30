//! A [Strategy] that shows what each of its threads leaves on the stack.

use crate::scan::watched;
use commonware_parallel::{Sequential, Strategy};
use std::{
    cmp::Ordering,
    fmt,
    panic::resume_unwind,
    sync::{Arc, Mutex},
    thread,
};

/// Runs each item of a map on a thread of its own and keeps what the item left on the stack of that
/// thread.
#[derive(Clone)]
pub struct Workers {
    pub left: Arc<Mutex<Vec<u8>>>,
    unwinds: bool,
}

impl fmt::Debug for Workers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Workers")
    }
}

impl Workers {
    /// Stack of a worker that a scan reads, which covers every key derivation of WOTS+C.
    pub const WINDOW: usize = 64 << 10;

    pub fn new() -> Self {
        Self {
            left: Arc::default(),
            unwinds: false,
        }
    }

    /// Returns a strategy that unwinds instead of running a map.
    pub fn unwinding() -> Self {
        Self {
            unwinds: true,
            ..Self::new()
        }
    }
}

impl Strategy for Workers {
    fn spawn<F, T>(&self, _: usize, f: F) -> impl Future<Output = T> + Send + 'static + use<F, T>
    where
        F: FnOnce(Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        std::future::ready(f(self.clone()))
    }

    fn try_spawn<F, R, E>(
        &self,
        len: usize,
        f: F,
    ) -> impl Future<Output = Result<R, E>> + Send + 'static + use<F, R, E>
    where
        F: FnOnce(Self) -> Result<R, E> + Send + 'static,
        R: Send + 'static,
        E: Send + 'static,
    {
        self.spawn(len, f)
    }

    fn fork(&self) -> Self {
        self.clone()
    }

    fn run<R, SEQ, PAR>(&self, _: usize, serial: SEQ, _: PAR) -> R
    where
        R: Send,
        SEQ: FnOnce() -> R + Send,
        PAR: FnOnce() -> R + Send,
    {
        serial()
    }

    fn try_run<R, E, SEQ, PAR>(&self, _: usize, serial: SEQ, _: PAR) -> Result<R, E>
    where
        R: Send,
        E: Send,
        SEQ: FnOnce() -> Result<R, E> + Send,
        PAR: FnOnce() -> Result<R, E> + Send,
    {
        serial()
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

    fn map_collect_vec<I, F, T>(&self, iter: I, map_op: F) -> Vec<T>
    where
        I: IntoIterator<Item: Send>,
        F: Fn(I::Item) -> T + Send + Sync,
        T: Send,
    {
        if self.unwinds {
            resume_unwind(Box::new(()));
        }
        let run = |item| {
            thread::scope(|scope| {
                let map_op = &map_op;
                scope
                    .spawn(move || {
                        let mut item = Some(item);
                        let mut output = None;
                        let left = watched(Self::WINDOW, &mut || {
                            output = Some(map_op(item.take().unwrap()));
                        });
                        self.left.lock().unwrap().extend(left);
                        output.unwrap()
                    })
                    .join()
                    .unwrap()
            })
        };
        iter.into_iter().map(run).collect()
    }

    fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        (a(), b())
    }

    fn sort_by<T, C>(&self, items: &mut [T], compare: C)
    where
        T: Send,
        C: Fn(&T, &T) -> Ordering + Send + Sync,
    {
        items.sort_by(compare);
    }
}
