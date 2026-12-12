//! Closure-based access to the cell used by the run queue slots, task futures
//! and task set links. [`UnsafeCell`] uses loom's cell in loom builds and wraps
//! [`std::cell::UnsafeCell`] otherwise. Its `with` and `with_mut` methods let
//! loom track those accesses.

cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        pub use loom::cell::UnsafeCell;
    } else {
        /// Wrapper around [`std::cell::UnsafeCell`], replaced by loom's cell in
        /// loom builds.
        #[derive(Default)]
        #[repr(transparent)]
        pub struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

        impl<T> UnsafeCell<T> {
            /// Wrap `value`.
            pub const fn new(value: T) -> Self {
                Self(std::cell::UnsafeCell::new(value))
            }

            /// Run `f` with a pointer for reading the value.
            pub fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
                f(self.0.get())
            }

            /// Run `f` with a pointer for writing the value.
            pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
                f(self.0.get())
            }
        }
    }
}
