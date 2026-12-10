// A body lends a quiet field of a value that a write-back model lent out (BTreeMap::get_mut). The
// value has a Drop impl of its own that reads the field: the drop of the map sees the field as
// the lent future left it.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::BTreeMap;

/// A value whose drop appends its number to the log, plus 5 when its flag is set: the log v
/// becomes 10 v + id, or 10 v + id + 5.
pub struct Outer {
    pub log: &'static AtomicUsize,
    pub id: usize,
    pub flag: bool,
}

impl Drop for Outer {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        let d = if self.flag { self.id + 5 } else { self.id };
        self.log.fetch_add(v * 9 + d, Ordering::Relaxed);
    }
}

async fn leaf<W: Future<Output = ()>>(flag: &mut bool, w: W) {
    *flag = true;
    w.await;
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut m: BTreeMap<u64, Outer> = BTreeMap::new();
    m.insert(0, Outer { log, id: 1, flag: false });
    if let Some(v) = m.get_mut(&0) {
        leaf(&mut v.flag, w).await;
    }
}
