// A lock_api Mutex over a raw lock of its own: the model of the lock is parking_lot's
// RawMutex, so the raw lock's own lock and try_lock would not run.
use parking_lot::lock_api::{Mutex, RawMutex};
use std::sync::atomic::{AtomicBool, Ordering};

pub struct Spin(AtomicBool);

unsafe impl RawMutex for Spin {
    const INIT: Spin = Spin(AtomicBool::new(false));
    type Guard = ();
    fn lock(&self) {
        while self.try_lock().is_none() {}
    }
    fn try_lock(&self) -> Option<()> {
        self.0.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok().map(|_| ())
    }
    unsafe fn unlock(&self, _guard: ()) {
        self.0.store(false, Ordering::Release);
    }
    fn is_locked(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

pub fn f(m: &Mutex<Spin, u64>) -> u64 {
    *m.lock()
}
