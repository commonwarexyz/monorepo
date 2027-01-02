//! Containers that wipe secrets on drop.
//!
//! [Secret] owns a value that outlives a call. It redacts formatted output, stores the value in a
//! heap block and wipes every byte of the block before it frees it. A move copies the pointer to
//! the block and no part of the value. [WipeOnDrop] borrows a working buffer and wipes it on drop.
//!
//! Copies that the compiler makes on the stack and registers are not wiped.
//!
//! # Type Constraints
//!
//! Use [Secret] with types that hold their data inline, such as `[u8; N]`. If the value owns
//! memory elsewhere, only its own destructor can wipe that memory. Those of `Vec`, `String` and
//! `Box` do not.

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use core::{
    fmt::{Debug, Display, Formatter},
    mem::{ManuallyDrop, MaybeUninit},
    ops::{Deref, DerefMut},
};
use ctutils::CtEq;
use zeroize::{Zeroize, ZeroizeOnDrop, optimization_barrier};

/// Wipes a borrowed value on drop, so a named buffer is clear when its function returns or unwinds.
///
/// Borrowing leaves no second copy, while a move into [zeroize::Zeroizing] can leave one at the
/// source. Use it for a parameter or for a value that a callee returned:
///
/// ```
/// # use commonware_cryptography::secret::WipeOnDrop;
/// # fn derive(_: &[u8; 32]) -> [u8; 32] { [7; 32] }
/// fn first_byte(mut seed: [u8; 32]) -> u8 {
///     let seed = WipeOnDrop::new(&mut seed);
///     let mut derived = derive(&seed);
///     let derived = WipeOnDrop::new(&mut derived);
///     derived[0]
/// }
/// # assert_eq!(first_byte([1; 32]), 7);
/// ```
pub struct WipeOnDrop<'a, T: Zeroize + ?Sized> {
    value: &'a mut T,
}

impl<'a, T: Zeroize + ?Sized> WipeOnDrop<'a, T> {
    /// Guards `value` until the result drops.
    #[inline]
    pub const fn new(value: &'a mut T) -> Self {
        Self { value }
    }
}

impl<T: Zeroize + ?Sized> Deref for WipeOnDrop<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value
    }
}

impl<T: Zeroize + ?Sized> DerefMut for WipeOnDrop<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value
    }
}

impl<T: Zeroize + ?Sized> Drop for WipeOnDrop<'_, T> {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl<T: Zeroize + ?Sized> ZeroizeOnDrop for WipeOnDrop<'_, T> {}

/// Wipes the storage of a value when it drops, which includes unwinding.
struct WipeStorage<T>(*mut T);

impl<T> Drop for WipeStorage<T> {
    fn drop(&mut self) {
        // SAFETY: The guard drops before its owner releases the storage, so the pointer is valid
        // for a write of `size_of::<T>()` bytes. Only this pointer accesses the storage after the
        // value is moved or dropped. The barrier reads it as [MaybeUninit], which any bytes
        // satisfy.
        unsafe {
            self.0.write_bytes(0, 1);
            optimization_barrier(&*self.0.cast::<MaybeUninit<T>>());
        }
    }
}

/// Runs the destructor of a value and then wipes its storage, even if the destructor unwinds.
///
/// # Safety
///
/// `slot` must be valid for writes and hold an initialized value that nothing uses again.
unsafe fn drop_and_wipe<T>(slot: *mut T) {
    let slot = WipeStorage(slot);
    // SAFETY: The caller provides an initialized value and does not use it again.
    unsafe { slot.0.drop_in_place() };
}

/// A secret on the heap that redacts formatted output and wipes its storage on drop.
///
/// Use [Self::expose] to borrow the value within a closure.
///
/// # Type Constraints
///
/// Only use with types that hold their data inline, such as `[u8; N]`. See the
/// [module documentation](self).
// The bytes need not represent a valid `T` after the wipe.
pub struct Secret<T>(Box<MaybeUninit<T>>);

impl<T> Secret<T> {
    /// Moves `value` to the heap.
    ///
    /// The place that `value` comes from keeps its bytes. To leave no copy, start from zeros and
    /// fill them with [Self::expose_mut]:
    ///
    /// ```
    /// # use commonware_cryptography::Secret;
    /// # fn fill(key: &mut [u8; 32]) { key[0] = 1; }
    /// let mut key = Secret::new([0u8; 32]);
    /// key.expose_mut(fill);
    /// ```
    #[inline]
    pub fn new(value: T) -> Self {
        Self(Box::new(MaybeUninit::new(value)))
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
    /// A named temporary that holds part of the secret needs a guard of its
    /// own, such as [WipeOnDrop] or [`zeroize::Zeroizing`].
    #[inline]
    pub fn expose<R>(&self, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        // SAFETY: The value stays initialized until the wrapper is consumed or dropped.
        f(unsafe { self.0.assume_init_ref() })
    }

    /// Lends the value to a closure that changes it in its block. The borrow cannot escape.
    #[inline]
    pub fn expose_mut<R>(&mut self, f: impl for<'a> FnOnce(&'a mut T) -> R) -> R {
        // SAFETY: The value is initialized and the caller has exclusive access.
        f(unsafe { self.0.assume_init_mut() })
    }

    /// Returns the inner value, then wipes and frees the storage of the consumed [Secret].
    ///
    /// The caller owns the returned value. Unless it wipes itself on drop, guard it with
    /// [WipeOnDrop].
    #[inline]
    pub fn expose_unwrap(self) -> T {
        let secret = ManuallyDrop::new(self);
        // SAFETY: `secret` never drops, so this is the only owner of the box.
        let mut storage = unsafe { (&raw const secret.0).read() };
        let slot = WipeStorage(storage.as_mut_ptr());
        // SAFETY: The value is initialized. The returned value now owns the destructor, since a box
        // of [MaybeUninit] frees its memory without running one.
        let value = unsafe { slot.0.read() };
        drop(slot);
        value
    }
}

impl<T> Drop for Secret<T> {
    fn drop(&mut self) {
        // SAFETY: The value is initialized and this is its only drop. The box frees the storage
        // when this function returns or unwinds.
        unsafe { drop_and_wipe(self.0.as_mut_ptr()) };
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
    // [Clone] can only return the new value.
    #[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]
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

    /// Checks what [Secret] does to its block before it frees it.
    fn assert_wiped<T>(value: T, panics: bool) {
        let mut slot = MaybeUninit::new(value);
        let result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: The slot holds an initialized value. This is its only drop.
            unsafe { drop_and_wipe(slot.as_mut_ptr()) };
        }));
        assert_eq!(result.is_err(), panics);

        // SAFETY: The slot still owns the storage. The wipe initialized every byte, including
        // padding, before control returned here.
        let bytes =
            unsafe { core::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), size_of::<T>()) };
        assert!(bytes.iter().all(|&byte| byte == 0));
    }

    /// Miri reports the storage as leaked if the unwind skips it.
    #[test]
    fn test_drop_frees_when_the_destructor_unwinds() {
        let secret = Secret::new(([0xAAu8; 32], Panics));
        assert!(catch_unwind(AssertUnwindSafe(|| drop(secret))).is_err());
    }

    #[test]
    fn test_guard_wipes_on_return_and_unwind() {
        let mut buffer = [0u8; 32];
        {
            let mut guard = WipeOnDrop::new(&mut buffer);
            guard[0] = 7;
            assert_eq!(guard[0], 7);
        }
        assert_eq!(buffer, [0; 32]);

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            let mut guard = WipeOnDrop::new(&mut buffer[..16]);
            guard.fill(7);
            resume_unwind(Box::new(()));
        }));
        assert!(unwound.is_err());
        assert_eq!(buffer, [0; 32]);
    }

    #[test]
    fn test_moves_keep_the_address() {
        let address = |secret: &Secret<[u8; 32]>| secret.expose(|value| value.as_ptr() as usize);
        let secret = Secret::new([7u8; 32]);
        let before = address(&secret);
        let moved = Box::new(secret);
        assert_eq!(address(&moved), before);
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
        let value = Secret::new((Box::new(7u8), CountsDrops(&drops))).expose_unwrap();
        assert_eq!(drops.get(), 0);
        assert_eq!(*value.0, 7);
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
