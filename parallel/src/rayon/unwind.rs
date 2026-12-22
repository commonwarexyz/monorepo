//! Scoped jobs propagate panics after the borrowing work has finished.
//! Detached jobs have no waiting scope, so an escaping panic aborts.

use std::{
    any::Any,
    mem,
    panic::{self, AssertUnwindSafe},
    thread,
};

/// Save the panic for the thread waiting for this scoped job.
pub(super) fn halt_unwinding<F, R>(func: F) -> thread::Result<R>
where
    F: FnOnce() -> R,
{
    panic::catch_unwind(AssertUnwindSafe(func))
}

pub(super) fn resume_unwinding(payload: Box<dyn Any + Send>) -> ! {
    panic::resume_unwind(payload)
}

/// Run one independent job. An outer catch must never see its panic, even
/// when a worker runs this job on the stack of another job.
#[inline]
pub(crate) fn run_job<T>(job: impl FnOnce() -> T) -> T {
    let guard = AbortIfPanic;
    let result = job();
    mem::forget(guard);
    result
}

pub(super) struct AbortIfPanic;

impl Drop for AbortIfPanic {
    fn drop(&mut self) {
        std::process::abort();
    }
}
