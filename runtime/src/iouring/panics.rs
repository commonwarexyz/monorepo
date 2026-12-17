//! The panic boundary around task polls, destructors and callbacks, and the
//! accumulator that keeps a worker's first failure through its cleanup.
//!
//! [`Panics::contain`] confines a panic to the task whose poll or destructor
//! raised it. [`Panics::run`] and [`Panics::retain`] keep the first failure
//! that ends a worker, which the worker retains through its cleanup and then
//! reports, except that a resident worker reports a drive failure first, since
//! its cleanup may wait for worker zero. They leak later failures, since their
//! destructors may panic. The first failure can come from a callback of the
//! worker's batch ([`Deferred::run`]), from its root, or from its cleanup.
//!
//! Task polls, the worker's callback batch and the workers use this module, so
//! it is a leaf that imports nothing from `iouring`, like the slab and the
//! wheel.
//!
//! [`Deferred::run`]: crate::iouring::engine::deferred::Deferred::run

use std::{
    any::Any,
    mem,
    panic::{AssertUnwindSafe, catch_unwind},
};

/// Panic payload that a worker retains through its cleanup and reports to the
/// runner or the spawner's panicker.
pub type Panic = Box<dyn Any + Send + 'static>;

/// Retain the first panic while allowing the remaining cleanup to run.
///
/// Later payloads are leaked because their destructors may panic. An unclaimed
/// first payload is also leaked when this accumulator is dropped, including
/// during an existing unwind.
#[derive(Default)]
pub struct Panics {
    /// First failure, held until the worker can report it.
    first: Option<Panic>,
}

impl Panics {
    /// Run a task poll or destructor, returning `None` if it panics. Loom
    /// builds let the panic through instead, since Loom reports a violation by
    /// panicking.
    ///
    /// Cancellation can destroy the user future during polling, so both paths
    /// need this boundary. The caller must release worker borrows before
    /// invoking it.
    pub fn contain<T>(f: impl FnOnce() -> T) -> Option<T> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "loom")] {
                // Loom reports a violation by panicking, and containing that
                // panic would hide it, so loom builds let every panic through.
                let result: std::thread::Result<T> = Ok(f());
            } else {
                let result = catch_unwind(AssertUnwindSafe(f));
            }
        }

        match result {
            Ok(output) => Some(output),
            Err(panic) => {
                // Payload destruction can also run user code. A secondary panic
                // cannot escape this task boundary or replace a worker failure.
                if let Err(secondary) = catch_unwind(AssertUnwindSafe(|| drop(panic))) {
                    mem::forget(secondary);
                }
                None
            }
        }
    }

    /// Run a callback without letting its panic interrupt cleanup.
    pub fn run(&mut self, f: impl FnOnce()) {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(f)) {
            self.retain(panic);
        }
    }

    /// Retain the first payload and leak any later ones.
    pub fn retain(&mut self, panic: Panic) {
        if self.first.is_none() {
            self.first = Some(panic);
        } else {
            mem::forget(panic);
        }
    }

    /// Take the retained panic.
    pub fn take(&mut self) -> Option<Panic> {
        self.first.take()
    }

    /// Whether a failure is retained.
    #[inline]
    pub const fn failed(&self) -> bool {
        self.first.is_some()
    }
}

impl Drop for Panics {
    fn drop(&mut self) {
        mem::forget(self.first.take());
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::{
        panic::panic_any,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    /// Panic payload that can raise one further panic during destruction.
    pub struct PanicPayload {
        /// Number of payloads destroyed, including an incorrectly dropped
        /// secondary payload.
        pub drops: Arc<AtomicUsize>,
        /// Whether destruction should panic with a non-panicking replacement
        /// payload.
        pub panics: bool,
    }

    impl Drop for PanicPayload {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
            if self.panics {
                panic_any(Self {
                    drops: self.drops.clone(),
                    panics: false,
                });
            }
        }
    }

    /// [`Panics::contain`] returns the output of a call that does not panic.
    /// For one that does, it destroys the payload once and leaks the payload of
    /// any panic that destruction raises.
    #[test]
    fn test_contain_handles_panicking_payloads() {
        assert_eq!(Panics::contain(|| 7), Some(7));

        // On the second pass, destroying the payload panics again.
        for panics in [false, true] {
            let drops = Arc::new(AtomicUsize::new(0));
            let payload = PanicPayload {
                drops: drops.clone(),
                panics,
            };

            assert!(Panics::contain(|| panic_any(payload)).is_none());

            // Dispose of the original payload, but leave a secondary panic's
            // payload untouched so destruction cannot start another failure.
            assert_eq!(drops.load(Ordering::Relaxed), 1);
        }
    }

    /// [`Panics`] keeps the first payload it retains and leaks every later one,
    /// and dropping it leaks an unclaimed payload rather than destroying it.
    #[test]
    fn test_unreported_panic_payloads_are_not_destroyed() {
        /// Detect destruction of payloads that panic accumulation must leave
        /// untouched.
        struct Dangerous;

        impl Drop for Dangerous {
            fn drop(&mut self) {
                panic!("payload destructor must not run");
            }
        }

        // The second payload would panic if destroyed.
        let mut panics = Panics::default();
        panics.retain(Box::new("first"));
        panics.retain(Box::new(Dangerous));

        // A later failure must preserve the original payload without dropping
        // its own.
        assert_eq!(
            panics.take().unwrap().downcast_ref::<&str>(),
            Some(&"first")
        );

        // Dropping the accumulator must also leave an unclaimed payload alone.
        panics.retain(Box::new(Dangerous));
        drop(panics);
    }
}
