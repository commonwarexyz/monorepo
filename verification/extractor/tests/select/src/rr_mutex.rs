// A drop and replace through the reference of a lock_api MutexGuard whose old value panics when
// it drops: Rust moves the new value in through the guard's reference, then drops the guard,
// which unlocks the mutex with the new value in it.
use core::sync::atomic::{AtomicUsize, Ordering};
use parking_lot::Mutex;

/// A value whose drop appends its id to the log: the log v becomes 10 v + id. The one with id 9
/// panics after that.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom")
        }
    }
}

/// The part behind a MutexGuard. An old part that panics (9) leaves the new part in the mutex.
pub fn f(m: &Mutex<(bool, Option<D>)>, log: &'static AtomicUsize) {
    let mut g = m.lock();
    g.1 = Some(D { log, id: 2 });
}
