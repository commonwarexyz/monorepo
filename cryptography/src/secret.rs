//! A wrapper type for secret values that prevents accidental leakage.
//!
//! `Secret<T>` redacts `Debug` and `Display` output and wipes the value on drop.
//! [Secret::expose] limits borrows to a closure. Equality uses the inner type's
//! constant-time comparison.
//!
//! # Type Constraints
//!
//! **Important**: `Secret<T>` is designed for flat data types without pointers
//! (e.g. `[u8; N]`). It does NOT provide full protection for types with
//! indirection. Types like `Vec<T>`, `String`, or `Box<T>` will only have their
//! metadata (pointer, length, capacity) zeroized, the referenced data remains
//! intact. Do not use `Secret` with types that contain pointers.

#[cfg_attr(lawful, allow(unused_imports))]
use core::{
    fmt::{Debug, Display, Formatter},
    mem::MaybeUninit,
};
use ctutils::CtEq;
#[cfg_attr(lawful, allow(unused_imports))]
use zeroize::{Zeroize, ZeroizeOnDrop};

// Wipe the storage even if the inner destructor unwinds.
#[cfg(not(lawful))]
struct WipeOnDrop<T>(*mut T);

#[cfg(not(lawful))]
impl<T> Drop for WipeOnDrop<T> {
    fn drop(&mut self) {
        // SAFETY: The guard drops before the enclosing Secret releases its storage.
        // Only this pointer accesses the slot after the value is moved or dropped.
        // Padding and unused buffer bytes may be uninitialized.
        unsafe {
            core::slice::from_raw_parts_mut(self.0.cast::<MaybeUninit<u8>>(), size_of::<T>())
                .zeroize();
        }
    }
}

/// A secret that redacts formatted output and wipes its storage on drop.
///
/// Use [Self::expose] to borrow the value within a closure.
///
/// # Type Constraints
///
/// Only use with flat data types that have no pointers (e.g. `[u8; N]`).
/// See [module-level documentation](self) for details.
// After extraction the wiped bytes need not represent a valid T.
#[cfg(not(lawful))]
#[repr(transparent)]
pub struct Secret<T>(MaybeUninit<T>);

/// Trusted safe-Rust model of [Secret] for `cfg(lawful)` extraction.
///
/// Assumption: wiping memory on drop has no effect observable to safe Rust code,
/// and `Secret<T>` behaves as a transparent wrapper around `T`.
#[cfg(lawful)]
#[repr(transparent)]
pub struct Secret<T>(T);

#[cfg(lawful)]
impl<T> Secret<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[inline]
    pub fn expose<R>(&self, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        f(&self.0)
    }

    #[inline]
    pub(crate) fn expose_mut<R>(&mut self, f: impl for<'a> FnOnce(&'a mut T) -> R) -> R {
        f(&mut self.0)
    }

    #[inline]
    pub fn expose_unwrap(self) -> T {
        self.0
    }
}

#[cfg(not(lawful))]
impl<T> Secret<T> {
    /// Creates a new `Secret` wrapping the given value.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(MaybeUninit::new(value))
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
        // SAFETY: The value stays initialized until the wrapper is consumed or dropped.
        f(unsafe { self.0.assume_init_ref() })
    }

    /// Mutate the secret in place without letting the borrow escape.
    #[inline]
    pub(crate) fn expose_mut<R>(&mut self, f: impl for<'a> FnOnce(&'a mut T) -> R) -> R {
        // SAFETY: The value is initialized and the caller has exclusive access.
        f(unsafe { self.0.assume_init_mut() })
    }

    /// Returns the inner value and wipes the storage of the consumed [Secret].
    ///
    /// Moving the secret before this call or the returned value afterwards may leave copies.
    #[inline]
    pub fn expose_unwrap(mut self) -> T {
        let slot = WipeOnDrop(self.0.as_mut_ptr());
        // SAFETY: Read the initialized value once, then wipe through the same pointer.
        let value = unsafe { slot.0.read() };
        drop(slot);

        // The returned value now owns the destructor. The wiped slot is valid as MaybeUninit.
        core::mem::forget(self);
        value
    }
}

#[cfg(not(lawful))]
impl<T> Drop for Secret<T> {
    fn drop(&mut self) {
        let slot = WipeOnDrop(self.0.as_mut_ptr());
        // SAFETY: Drop the initialized value once, then wipe through the same pointer.
        unsafe { slot.0.drop_in_place() };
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
    use crate::{Hasher as _, SecretHasher as _, Sha3_256};
    use core::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};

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

    struct Panics;

    impl Drop for Panics {
        fn drop(&mut self) {
            panic!("test destructor must unwind");
        }
    }

    fn assert_wiped<T>(value: T, panics: bool) {
        let mut slot = MaybeUninit::new(Secret::new(value));
        let result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `slot` holds an initialized `Secret`. This is its only drop.
            unsafe { slot.assume_init_drop() };
        }));
        assert_eq!(result.is_err(), panics);

        // SAFETY: The slot still owns the storage. The guard initialized every byte of
        // the inner field, including padding, before control returned here.
        let bytes = unsafe {
            let inner = &raw const (*slot.as_ptr()).0;
            core::slice::from_raw_parts(inner.cast::<u8>(), size_of::<T>())
        };
        assert!(bytes.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn test_drop_zeroes_memory() {
        assert_wiped([0xAAu8; 32], false);
        assert_wiped((0xAAu8, u32::MAX), false);
        assert_wiped(([0xAAu8; 32], Panics), true);
    }

    #[test]
    fn test_partial_block() {
        // A short message leaves part of the SHA3 input buffer uninitialized.
        let mut hasher = Sha3_256::default();
        hasher.update(b"secret");
        let state = Secret::new(hasher).expose_unwrap();
        assert_eq!(state.snapshot(), Sha3_256::hash(&[b"secret"]));
        assert_wiped(state, false);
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
