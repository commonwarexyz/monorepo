//! A wrapper type for secret values that prevents accidental leakage.
//!
//! `Secret<T>` provides the following guarantees:
//! - Debug and Display always show `[REDACTED]` instead of the actual value
//! - The inner value is zeroized on drop
//! - [Secret::expose] limits the borrow to a closure
//! - Comparisons use constant-time operations to prevent timing attacks
//!
//! # Type Constraints
//!
//! **Important**: `Secret<T>` is designed for flat data types without pointers
//! (e.g. `[u8; N]`). It does NOT provide full protection for types with
//! indirection. Types like `Vec<T>`, `String`, or `Box<T>` will only have their
//! metadata (pointer, length, capacity) zeroized, the referenced data remains
//! intact. Do not use `Secret` with types that contain pointers.

use core::{
    fmt::{Debug, Display, Formatter},
    mem::ManuallyDrop,
};
use ctutils::CtEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Zeroize memory at the given pointer using volatile writes.
///
/// # Safety
///
/// `ptr` must point to allocated, writable memory of at least `size_of::<T>()` bytes.
#[inline]
unsafe fn zeroize_ptr<T>(ptr: *mut T) {
    // SAFETY: The caller guarantees that `ptr` is valid for writes of `size_of::<T>()` bytes.
    unsafe {
        let slice = core::slice::from_raw_parts_mut(ptr as *mut u8, core::mem::size_of::<T>());
        slice.zeroize();
    }
}

/// A wrapper for secret values that prevents accidental leakage.
///
/// - Debug and Display show `[REDACTED]`
/// - Zeroized on drop
/// - Borrow the inner value with [Self::expose]
///
/// # Type Constraints
///
/// Only use with flat data types that have no pointers (e.g. `[u8; N]`).
/// See [module-level documentation](self) for details.
pub struct Secret<T>(ManuallyDrop<T>);

impl<T> Secret<T> {
    /// Creates a new `Secret` wrapping the given value.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(ManuallyDrop::new(value))
    }

    /// Exposes the secret value for read-only access within a closure.
    ///
    /// # Note
    ///
    /// The closure uses a higher-ranked trait bound (`for<'a>`) to prevent
    /// the returned value from containing references to the secret data.
    /// This ensures the reference cannot escape the closure scope. However,
    /// this does not prevent copying or cloning the secret value within
    /// the closure (e.g., `secret.expose(|s| s.clone())`). Callers should
    /// avoid leaking secrets through such patterns.
    ///
    /// Additionally, any temporaries derived from the secret (e.g.
    /// `s.as_slice()`) may leave secret data on the stack that will not be
    /// automatically zeroized. Callers should wrap such temporaries in
    /// [`zeroize::Zeroizing`] if they contain sensitive data.
    #[inline]
    pub fn expose<R>(&self, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        f(&self.0)
    }

    /// Mutate the secret in place without letting the borrow escape.
    #[inline]
    pub(crate) fn expose_mut<R>(&mut self, f: impl for<'a> FnOnce(&'a mut T) -> R) -> R {
        f(&mut self.0)
    }

    /// Consumes the [Secret] and returns the inner value, zeroizing the original
    /// memory location.
    ///
    /// Use this when you need to transfer ownership of the secret value (e.g.,
    /// for APIs that consume the value).
    #[inline]
    pub fn expose_unwrap(self) -> T {
        // Skip Secret::drop, which would drop the value a second time.
        let mut this = ManuallyDrop::new(self);
        let ptr: *mut T = &raw mut *this.0;
        // SAFETY: `this.0` is initialized and never used again. The value is read out and its
        // old location zeroed through `ptr` alone, so no later borrow invalidates `ptr`.
        unsafe {
            let value = ptr.read();
            zeroize_ptr(ptr);
            value
        }
    }
}

impl<T> Drop for Secret<T> {
    fn drop(&mut self) {
        let ptr: *mut T = &raw mut *self.0;
        // SAFETY: `self.0` is initialized and never used again. The value is dropped and its
        // location zeroed through `ptr` alone, so no later borrow invalidates `ptr`.
        unsafe {
            ptr.drop_in_place();
            zeroize_ptr(ptr);
        }
    }
}

impl<T> Debug for Secret<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<T> Display for Secret<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> ZeroizeOnDrop for Secret<T> {}

impl<T: Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        self.expose(|v| Self::new(v.clone()))
    }
}

impl<T: CtEq> PartialEq for Secret<T> {
    fn eq(&self, other: &Self) -> bool {
        self.expose(|a| other.expose(|b| a.ct_eq(b).into()))
    }
}

impl<T: CtEq> Eq for Secret<T> {}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use core::{cell::Cell, mem::MaybeUninit};

    /// Counts how many times it is dropped.
    struct CountsDrops<'a>(&'a Cell<u32>);

    impl Drop for CountsDrops<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn test_drop_runs_inner_destructor_once() {
        let drops = Cell::new(0);
        drop(Secret::new(CountsDrops(&drops)));
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn test_drop_zeroes_memory() {
        let mut slot = MaybeUninit::new(Secret::new([0xAAu8; 32]));
        // SAFETY: `slot` holds an initialized `Secret`, which is dropped only here.
        unsafe { slot.assume_init_drop() };
        // SAFETY: `slot` still owns its memory, and `Secret::drop` wrote every byte of it.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                slot.as_ptr().cast::<u8>(),
                core::mem::size_of::<Secret<[u8; 32]>>(),
            )
        };
        assert_eq!(bytes, [0u8; 32]);
    }

    #[test]
    fn test_expose_unwrap_does_not_drop_inner() {
        let drops = Cell::new(0);
        let value = Secret::new(CountsDrops(&drops)).expose_unwrap();
        assert_eq!(drops.get(), 0);
        drop(value);
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn test_debug_redacted() {
        let secret = Secret::new([1u8, 2, 3, 4]);
        assert_eq!(format!("{:?}", secret), "Secret([REDACTED])");
    }

    #[test]
    fn test_display_redacted() {
        let secret = Secret::new([1u8, 2, 3, 4]);
        assert_eq!(format!("{}", secret), "[REDACTED]");
    }

    #[test]
    fn test_expose() {
        let mut secret = Secret::new([1u8, 2, 3, 4]);
        secret.expose_mut(|v| v.reverse());
        secret.expose(|v| assert_eq!(v, &[4, 3, 2, 1]));
    }

    #[test]
    fn test_expose_unwrap() {
        let secret = Secret::new([1u8, 2, 3, 4]);
        let value = secret.expose_unwrap();
        assert_eq!(value, [1u8, 2, 3, 4]);
    }

    #[test]
    fn test_clone() {
        let secret = Secret::new([1u8, 2, 3, 4]);
        let cloned = secret.clone();
        secret.expose(|a| {
            cloned.expose(|b| {
                assert_eq!(a, b);
            });
        });
    }

    #[test]
    fn test_equality() {
        let s1 = Secret::new([1u8, 2, 3, 4]);
        let s2 = Secret::new([1u8, 2, 3, 4]);
        let s3 = Secret::new([5u8, 6, 7, 8]);
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
    }

    #[test]
    fn test_multiple_expose() {
        let secret = Secret::new([42u8; 32]);

        // First expose
        secret.expose(|v| {
            assert_eq!(v[0], 42);
        });

        // Second expose
        secret.expose(|v| {
            assert_eq!(v[31], 42);
        });
    }
}
