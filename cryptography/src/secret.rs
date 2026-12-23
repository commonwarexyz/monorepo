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

use core::{
    fmt::{Debug, Display, Formatter},
    mem::MaybeUninit,
};
use ctutils::CtEq;
use zeroize::{Zeroize, ZeroizeOnDrop, optimization_barrier, zeroize_stack};

/// Wipes a borrowed value on drop. Moving the value into a guard would leave a copy behind.
pub struct WipeOnDrop<'a, T: Zeroize>(pub &'a mut T);

impl<T: Zeroize> Drop for WipeOnDrop<'_, T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// Wipe the storage even if the inner destructor unwinds.
struct WipeStorage<T>(*mut T);

impl<T> Drop for WipeStorage<T> {
    fn drop(&mut self) {
        // SAFETY: The guard drops before the enclosing Secret releases its storage, so the pointer
        // is valid for a write of `size_of::<T>()` bytes. Only this pointer accesses the slot after
        // the value is moved or dropped. The slot is then read as [MaybeUninit], which any bytes
        // satisfy.
        unsafe {
            self.0.write_bytes(0, 1);
            optimization_barrier(&*self.0.cast::<MaybeUninit<T>>());
        }
    }
}

/// Largest update that a secret operation may pass to a hasher. Use [updates] to apply it.
///
/// Some hashers recurse once for every doubling of an update. The limit bounds the stack that they
/// use for a message of any length.
pub const MAX_UPDATE: usize = 1 << 20;

/// Splits the parts of a secret message into updates of at most [MAX_UPDATE] bytes.
#[inline]
pub fn updates<'a>(parts: &[&'a [u8]]) -> impl Iterator<Item = &'a [u8]> {
    parts.iter().flat_map(|part| part.chunks(MAX_UPDATE))
}

/// The amount of stack that a secret operation may use.
#[derive(Clone, Copy)]
pub struct Stack {
    size: usize,
    clear: fn(),
}

impl Stack {
    /// Covers operations that use less than `N` bytes of stack.
    pub const fn bytes<const N: usize>() -> Self {
        Self {
            size: N,
            clear: zeroize_stack::<N>,
        }
    }

    /// Returns the number of bytes that a scrub clears.
    pub const fn size(self) -> usize {
        self.size
    }
}

/// Clears the stack below the frame that owns it, even if the operation unwinds.
struct ScrubOnDrop(Stack);

impl Drop for ScrubOnDrop {
    #[inline(always)]
    fn drop(&mut self) {
        (self.0.clear)();

        // Without a use of the guard after the clear, the compiler can release the frame of the
        // caller first and jump to the clear. It would then start higher and miss the lowest bytes.
        optimization_barrier(&self.0.size);
    }
}

/// Runs a secret operation, then clears the stack that it used.
///
/// Nothing that the operation left on the stack remains when this function returns or unwinds. This
/// includes copies that the compiler made. The caller owns the captures and the returned value, and
/// wipes them itself.
///
/// ```text
///             during      after
///     high    caller      caller      captures and returned value
///             operation   zeros   \
///             unused      zeros   /   `stack`
///     low     unused      unused
/// ```
///
/// `stack` must cover the deepest frame of `operation` on every SIMD backend, or the bytes below it
/// remain. Unoptimized builds use far more stack, so this holds for `opt-level` 1 and above.
///
/// The caller needs `stack` bytes of free stack, even if the operation uses less. The scrub
/// overflows the stack of a thread that has less left, which aborts the process.
///
/// Capture secrets by reference, because a moved capture leaves a copy with the caller. Return the
/// result directly for the same reason. Write a secret of a few words to a place that the caller
/// wipes, because the compiler can save such a result in the frame of the caller during the scrub.
#[inline(always)]
pub fn scrubbed<R>(stack: Stack, operation: impl FnOnce() -> R) -> R {
    // An inlined operation would keep its values in the frame of the caller, above the scrub.
    #[inline(never)]
    fn run<R>(operation: impl FnOnce() -> R) -> R {
        operation()
    }

    let _scrub = ScrubOnDrop(stack);
    run(operation)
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
#[repr(transparent)]
pub struct Secret<T>(MaybeUninit<T>);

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
        let slot = WipeStorage(self.0.as_mut_ptr());
        // SAFETY: Read the initialized value once, then wipe through the same pointer.
        let value = unsafe { slot.0.read() };
        drop(slot);

        // The returned value now owns the destructor. The wiped slot is valid as MaybeUninit.
        core::mem::forget(self);
        value
    }
}

impl<T> Drop for Secret<T> {
    fn drop(&mut self) {
        let slot = WipeStorage(self.0.as_mut_ptr());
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
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    #[test]
    fn scrubbed_returns_and_unwinds() {
        let secret = [7u8; 32];
        let stack = Stack::bytes::<{ 4 << 10 }>();
        assert_eq!(scrubbed(stack, || secret.map(|byte| byte + 1)), [8; 32]);
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            scrubbed(stack, || resume_unwind(Box::new(secret[0])))
        }));
        assert_eq!(*unwound.unwrap_err().downcast::<u8>().unwrap(), 7);
    }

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
