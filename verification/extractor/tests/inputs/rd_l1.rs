// A quiet field of a value with a Drop impl of its own is lent two levels
// down, and the leaf sets it before it waits. Outer logs 9 when its flag is set, else its id.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct Outer {
    pub log: &'static AtomicUsize,
    pub flag: bool,
    pub id: usize,
}

impl Drop for Outer {
    fn drop(&mut self) {
        let d = if self.flag { 9 } else { self.id };
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + d, Ordering::Relaxed);
    }
}

async fn leaf<W: Future<Output = ()>>(flag: &mut bool, w: W) {
    *flag = true;
    w.await;
}

async fn mid<W: Future<Output = ()>>(s: &mut Outer, w: W) {
    leaf(&mut s.flag, w).await;
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut s = Outer { log, flag: false, id: 1 };
    mid(&mut s, w).await;
}
