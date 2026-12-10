// The future of a trait method at a type parameter, where an impl names a data type whose drop
// runs code in its signature: refused (drops_gen.rs rpitit_owes_nothing), as rdx_uw_rpit_data.
// Rust drops that future on the unwind edge of the await as its poll left it: P 91
// (tests/droplogs refused_logs).
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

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

/// A future that holds a value and panics in its poll.
pub struct Fut {
    pub d: D,
    pub fail: bool,
}

impl Future for Fut {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.fail {
            panic!("fut");
        }
        Poll::Ready(())
    }
}

/// A data type named in the signature of the impl.
pub struct Named;

impl Store for Named {
    #[allow(refining_impl_trait)]
    fn put(&self, log: &'static AtomicUsize, fail: bool) -> Fut {
        Fut { d: D { log, id: 9 }, fail }
    }
}

/// Awaits put at a type parameter between two values of its own.
pub async fn g<S: Store>(s: &S, log: &'static AtomicUsize, fail: bool) {
    let _a = D { log, id: 1 };
    s.put(log, fail).await;
    let _b = D { log, id: 2 };
}

/// Awaits put only at the async fn.
pub async fn f(log: &'static AtomicUsize, fail: bool) {
    g(&A, log, fail).await
}
