// A drop flag that changes inside a loop: at k == 1, a is moved, then waits, then is assigned
// again (an assignment to a moved place drops nothing). The loop waits at every k from start
// on, so a drop at the first wait sees the flag of that iteration.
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

fn sink(_d: D) {}

pub async fn f<W: Future<Output = ()> + Copy>(log: &'static AtomicUsize, start: usize, w: W) {
    let mut a = D { log, id: 1 };
    let mut k = 0;
    while k < 3 {
        if k == 1 {
            sink(a);
            if k >= start {
                w.await;
            }
            a = D { log, id: 2 };
        } else if k >= start {
            w.await;
        }
        k += 1;
    }
}
