// Temporaries: the temporary of a match scrutinee lives until the end of the match, also
// across an await in an arm. The temporary of a let-else scrutinee drops at the end of the
// let-else statement.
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

impl D {
    pub fn id(&self) -> usize {
        self.id
    }
}

fn mk(log: &'static AtomicUsize, id: usize) -> D {
    D { log, id }
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) -> usize {
    match mk(log, 1).id() {
        1 => {
            let _a = D { log, id: 2 };
            w.await;
        }
        _ => {}
    }
    let 3 = mk(log, 3).id() else {
        return 0;
    };
    let _d = D { log, id: 4 };
    5
}
