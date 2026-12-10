//! The shape of utils thread_local.rs Cached::take: a guard that puts the cached value back if
//! take returns early or unwinds, and two callables, one of which take drops uncalled.
use std::{cell::RefCell, thread::LocalKey};

thread_local! {
    static SLOT: RefCell<(bool, Option<u64>)> = const { RefCell::new((false, None)) };
}

struct TakeCleanup<T: 'static> {
    cache: &'static LocalKey<RefCell<(bool, Option<T>)>>,
    cached: Option<T>,
    armed: bool,
}

impl<T: 'static> TakeCleanup<T> {
    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<T: 'static> Drop for TakeCleanup<T> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.cache.with(|cell| {
            let mut slot = cell.borrow_mut();
            assert!(slot.0, "cache expected to be held");
            slot.0 = false;
            slot.1 = self.cached.take();
        });
    }
}

pub fn take<T: 'static, E>(
    cache: &'static LocalKey<RefCell<(bool, Option<T>)>>,
    create: impl FnOnce() -> Result<T, E>,
    reset: impl FnOnce(&mut T) -> Result<(), E>,
) -> Result<T, E> {
    let cached = cache.with(|cell| {
        let mut slot = cell.borrow_mut();
        assert!(!slot.0, "cache already held on this thread");
        slot.0 = true;
        slot.1.take()
    });
    let mut cleanup = TakeCleanup { cache, cached, armed: true };
    let value = match cleanup.cached.take() {
        Some(mut v) => {
            if let Err(err) = reset(&mut v) {
                cleanup.cached = Some(v);
                return Err(err);
            }
            v
        }
        None => create()?,
    };
    cleanup.disarm();
    Ok(value)
}

pub fn f() -> u64 {
    match take(&SLOT, || Ok::<u64, ()>(3), |v| {
        *v += 1;
        Ok(())
    }) {
        Ok(v) => v,
        Err(()) => 0,
    }
}
