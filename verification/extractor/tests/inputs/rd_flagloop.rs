// A drop flag across a loop: a is initialised on one path before the loop, c inside the loop
// on one path. Both flags are live across the awaits after them.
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

pub async fn f<W: Future<Output = ()> + Copy>(log: &'static AtomicUsize, n: u32, w: W) {
    let a;
    if n % 2 == 1 {
        a = D { log, id: 1 };
    }
    let _b = D { log, id: 2 };
    let c;
    let mut i = 0u32;
    loop {
        if i == n {
            break;
        }
        if i == 1 {
            c = D { log, id: 3 };
            break;
        }
        w.await;
        i += 1;
    }
    w.await;
}

/// The same in a synchronous function: the flags decide the drops at the end of the body.
pub fn g(log: &'static AtomicUsize, n: u32) {
    let a;
    if n % 2 == 1 {
        a = D { log, id: 1 };
    }
    let _b = D { log, id: 2 };
    let c;
    let mut i = 0u32;
    loop {
        if i == n {
            break;
        }
        if i == 1 {
            c = D { log, id: 3 };
            break;
        }
        i += 1;
    }
}
