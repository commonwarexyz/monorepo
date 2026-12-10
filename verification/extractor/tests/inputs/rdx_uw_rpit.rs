// Awaits of the future of a trait method declared with impl Future, at a type parameter. The
// impl is not known where the await is, so every impl that rustc knows decides what the future
// owes once its poll panicked (drops_gen.rs rpitit_owes_nothing): an async fn, an async block, a
// provided method's async block, a provided method that awaits another at Self, and a forward to
// the same method at a type parameter. Each future is a coroutine, which runs its own drops
// inside its poll at a panic and whose drop after that runs nothing, as the model's computation.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub trait Store: Sync {
    /// Holds a value of its own while it may panic.
    fn put(&self, log: &'static AtomicUsize, fail: bool) -> impl Future<Output = ()> + Send;

    /// A provided method: an async block.
    fn put_default(
        &self,
        log: &'static AtomicUsize,
        fail: bool,
    ) -> impl Future<Output = ()> + Send {
        async move {
            let _e = D { log, id: 5 };
            if fail {
                panic!("default");
            }
        }
    }

    /// A provided method that awaits put at Self.
    fn put_twice(
        &self,
        log: &'static AtomicUsize,
        fail: bool,
    ) -> impl Future<Output = ()> + Send {
        async move {
            let _t = D { log, id: 7 };
            self.put(log, fail).await;
        }
    }
}

/// An async fn.
pub struct A;

impl Store for A {
    async fn put(&self, log: &'static AtomicUsize, fail: bool) {
        let _c = D { log, id: 3 };
        if fail {
            panic!("a");
        }
    }
}

/// An async block.
pub struct Blk;

impl Store for Blk {
    fn put(&self, log: &'static AtomicUsize, fail: bool) -> impl Future<Output = ()> + Send {
        async move {
            let _c = D { log, id: 4 };
            if fail {
                panic!("blk");
            }
        }
    }
}

/// The future of the same method of the type it wraps.
pub struct Wrap<S>(pub S);

impl<S: Store> Store for Wrap<S> {
    fn put(&self, log: &'static AtomicUsize, fail: bool) -> impl Future<Output = ()> + Send {
        self.0.put(log, fail)
    }
}

/// Awaits put at a type parameter between two values of its own.
async fn g<S: Store>(s: &S, log: &'static AtomicUsize, fail: bool) {
    let _a = D { log, id: 1 };
    s.put(log, fail).await;
    let _b = D { log, id: 2 };
}

/// Awaits the provided put_default at a type parameter.
async fn h<S: Store>(s: &S, log: &'static AtomicUsize, fail: bool) {
    let _a = D { log, id: 1 };
    s.put_default(log, fail).await;
}

/// Awaits the provided put_twice at a type parameter.
async fn k<S: Store>(s: &S, log: &'static AtomicUsize, fail: bool) {
    let _a = D { log, id: 1 };
    s.put_twice(log, fail).await;
}

/// The async fn: P 31 at a panic, 321 at the end.
pub async fn f(log: &'static AtomicUsize, fail: bool) {
    g(&A, log, fail).await
}

/// The async block: P 41, 421.
pub async fn f_block(log: &'static AtomicUsize, fail: bool) {
    g(&Blk, log, fail).await
}

/// Two forwards to the async fn: P 31, 321.
pub async fn f_wrap(log: &'static AtomicUsize, fail: bool) {
    g(&Wrap(Wrap(A)), log, fail).await
}

/// The provided method: P 51, 51.
pub async fn f_default(log: &'static AtomicUsize, fail: bool) {
    h(&A, log, fail).await
}

/// The provided method that awaits put at Self, over the async block: P 471, 471.
pub async fn f_self(log: &'static AtomicUsize, fail: bool) {
    k(&Blk, log, fail).await
}
