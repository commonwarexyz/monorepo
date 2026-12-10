// A future that borrows a value by &mut changes it, then panics: its own frame drops first,
// then the lender's frame drops what it owns, the borrowed value as the future left it.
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

pub struct S {
    pub d: D,
}

fn boom() {
    panic!("boom");
}

async fn change<W: Future<Output = ()>>(s: &mut S, log: &'static AtomicUsize, w: W) {
    let _c = D { log, id: 3 };
    w.await;
    s.d = D { log, id: 2 };
    boom();
}

async fn bare<W: Future<Output = ()>>(s: &mut S, log: &'static AtomicUsize, w: W) {
    w.await;
    s.d = D { log, id: 2 };
    boom();
}

async fn relend<W: Future<Output = ()>>(s: &mut S, log: &'static AtomicUsize, w: W) {
    let _e = D { log, id: 6 };
    change(s, log, w).await;
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut s = S { d: D { log, id: 1 } };
    change(&mut s, log, w).await;
}

pub async fn g<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _a = D { log, id: 4 };
    let mut s = S { d: D { log, id: 1 } };
    let _b = D { log, id: 5 };
    change(&mut s, log, w).await;
}

pub async fn h<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut s = S { d: D { log, id: 1 } };
    relend(&mut s, log, w).await;
}

pub async fn k<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut s = S { d: D { log, id: 1 } };
    bare(&mut s, log, w).await;
}

pub async fn p<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W, give: bool) {
    let a = D { log, id: 4 };
    if give {
        drop(a);
    }
    let mut s = S { d: D { log, id: 1 } };
    change(&mut s, log, w).await;
}

/// The shape of the paged writer's sync state: a method borrows the state by &mut, waits for a
/// stored value and replaces the state, then awaits a future that may panic. The lender drops
/// the state as the method left it at the await that panicked.
pub enum St {
    Dirty(D),
    Pending(D),
}

impl St {
    async fn wait<W: Future<Output = ()>>(&mut self, log: &'static AtomicUsize, w: W) {
        if let St::Pending(_) = self {
            w.await;
            *self = St::Dirty(D { log, id: 3 });
        }
    }

    async fn write<W: Future<Output = ()>, X: Future<Output = ()>>(
        &mut self,
        log: &'static AtomicUsize,
        w: W,
        x: X,
    ) {
        self.wait(log, w).await;
        x.await;
    }
}

pub struct O {
    pub st: St,
    pub d: D,
}

pub async fn q<W: Future<Output = ()>, X: Future<Output = ()>>(
    log: &'static AtomicUsize,
    w: W,
    x: X,
) {
    let mut o = O { st: St::Pending(D { log, id: 1 }), d: D { log, id: 2 } };
    o.st.write(log, w, x).await;
}
