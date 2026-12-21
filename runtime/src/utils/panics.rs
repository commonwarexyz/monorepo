//! Contain callback failures until the rest of a notification or cleanup batch has run.

use std::{
    any::Any,
    cell::Cell,
    mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    task::Waker,
    thread,
};

type Panic = Box<dyn Any + Send>;

thread_local! {
    // Releasing a panic payload can drop the last signal or close a socket.
    static DISCARDING: Cell<bool> = const { Cell::new(false) };
}

/// A published event may have no later wake. Notify every remaining waiter
/// before propagating the first callback panic.
pub(crate) fn wake_all(wakers: impl IntoIterator<Item = Waker>) {
    let mut panics = Panics::default();
    for waker in wakers {
        panics.run(|| waker.wake());
    }

    // When a payload drops its last signal, the completion callback can panic.
    // Release that failure here so the outer discard cannot leak another signal.
    if panics.failed() && !DISCARDING.get() {
        panics.resume();
    }
}

/// Keep the first failure. A caller that catches it may keep using other hosts,
/// so later payloads must release any runtime handles they own.
#[derive(Default)]
pub(crate) struct Panics {
    first: Option<Panic>,
}

impl Panics {
    /// Keep the result on success and retain the first panic on failure.
    pub(crate) fn capture<T>(&mut self, f: impl FnOnce() -> T) -> Option<T> {
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(value) => Some(value),
            Err(panic) => {
                if self.first.is_none() {
                    self.first = Some(panic);
                } else {
                    discard(panic);
                }
                None
            }
        }
    }

    /// Run a callback without letting its panic interrupt cleanup.
    pub(crate) fn run(&mut self, f: impl FnOnce()) {
        let _ = self.capture(f);
    }

    /// Destructors can dispatch notifications while a task is already unwinding.
    /// Raising a second panic there would abort the process.
    pub(crate) fn resume(mut self) {
        if self.failed() && !thread::panicking() {
            resume_unwind(self.take().unwrap());
        }
    }

    pub(crate) const fn failed(&self) -> bool {
        self.first.is_some()
    }

    pub(crate) fn take(&mut self) -> Option<Panic> {
        self.first.take()
    }
}

impl Drop for Panics {
    fn drop(&mut self) {
        if let Some(panic) = self.take() {
            discard(panic);
        }
    }
}

fn discard(panic: Panic) {
    // Restore the enclosing scope even when the destructor panics.
    let previous = DISCARDING.replace(true);
    let result = catch_unwind(AssertUnwindSafe(|| drop(panic)));
    DISCARDING.set(previous);

    // A destructor that raises a new panic could recreate itself indefinitely.
    if let Err(nested) = result {
        mem::forget(nested);
    }
}
