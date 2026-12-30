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
    marker::PhantomData,
    mem::MaybeUninit,
};
use ctutils::CtEq;
use zeroize::{ZeroizeOnDrop, optimization_barrier, zeroize_stack};

// Wipe the storage even if the inner destructor unwinds.
struct WipeStorage<T>(*mut T);

impl<T> Drop for WipeStorage<T> {
    fn drop(&mut self) {
        // SAFETY: The guard drops before its owner releases the storage, so the pointer is valid
        // for a write of `size_of::<T>()` bytes. Only this pointer accesses the slot after the
        // value is moved or dropped. The slot is then read as [MaybeUninit], which any bytes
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
    ///
    /// A size of zero does not compile. A build, a test or a doctest reports the error, but
    /// `cargo check` does not report it for a call inside a function:
    ///
    /// ```compile_fail,E0080
    /// # use commonware_cryptography::secret::Stack;
    /// Stack::bytes::<0>();
    /// ```
    pub const fn bytes<const N: usize>() -> Self {
        const { assert!(N > 0, "a scrub must clear at least one byte") }
        Self {
            size: N,
            clear: zeroize_stack::<N>,
        }
    }

    /// Clears nothing, which shows what a scrub has to cover.
    #[cfg(feature = "fuzz")]
    pub const fn none() -> Self {
        Self {
            size: 0,
            clear: zeroize_stack::<0>,
        }
    }

    /// Returns the number of bytes that a scrub clears.
    pub const fn size(self) -> usize {
        self.size
    }
}

/// Hooks around the operation of a scrub, for tests that measure how much stack it uses.
///
/// Only builds with `--cfg commonware_scrub_probe` have them. A hook sees when an operation runs
/// and how much its scrub clears. It cannot turn the scrub off.
#[cfg(all(commonware_scrub_probe, feature = "std"))]
pub mod probe {
    use super::Stack;
    use core::cell::Cell;

    /// When a hook runs.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Phase {
        /// Right before the operation, whose frames start where those of the hook do.
        Before,
        /// Right after the operation and before the scrub, also when the operation unwinds.
        After,
    }

    std::thread_local! {
        static HOOK: Cell<Option<fn(Phase, Stack)>> = const { Cell::new(None) };
    }

    /// Aborts the process when dropped.
    struct AbortOnDrop;

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            std::process::abort();
        }
    }

    /// Sets or removes the hook of this thread.
    ///
    /// A hook must not unwind. The process aborts if it does, because the unwinding could skip the
    /// clear and leak the result of the operation.
    pub fn set(hook: Option<fn(Phase, Stack)>) {
        HOOK.set(hook);
    }

    #[inline(always)]
    pub(super) fn run(phase: Phase, stack: Stack) {
        if let Some(hook) = HOOK.get() {
            let unwinding = AbortOnDrop;
            hook(phase, stack);
            core::mem::forget(unwinding);
        }
    }
}

/// Clears the stack below the frame that owns it, even if the operation unwinds.
struct ScrubOnDrop(Stack);

impl ScrubOnDrop {
    /// Creates the guard right before the operation runs.
    #[cfg_attr(
        not(all(commonware_scrub_probe, feature = "std")),
        allow(
            clippy::missing_const_for_fn,
            reason = "the probe hook is not const"
        )
    )]
    #[inline(always)]
    fn new(stack: Stack) -> Self {
        #[cfg(all(commonware_scrub_probe, feature = "std"))]
        probe::run(probe::Phase::Before, stack);
        Self(stack)
    }
}

impl Drop for ScrubOnDrop {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(all(commonware_scrub_probe, feature = "std"))]
        probe::run(probe::Phase::After, self.0);
        (self.0.clear)();

        // Without a use of the guard after the clear, the compiler can release the frame of the
        // caller first and jump to the clear. It would then start higher and miss the lowest bytes.
        optimization_barrier(&self.0.size);
    }
}

/// Proof that the caller runs inside [scrubbed], on the thread that does.
///
/// Every function that works on a secret and leaves the clearing of the stack to its caller takes
/// this token, with two exceptions. [Hasher::update](crate::Hasher::update) takes none, because
/// public hashing shares it. Neither do calls that a caller repeats for each piece of data, such as
/// [Transcript::commit](crate::transcript::Transcript::commit). The docs of
/// [SecretHasher](crate::SecretHasher) and [Transcript](crate::transcript::Transcript) name the
/// scrub that the caller adds.
///
/// [scrubbed] is the only source of a token, so a function that takes one cannot run without a
/// scrub:
///
/// ```compile_fail,E0061
/// # use commonware_cryptography::{Blake3, Hasher, SecretHasher};
/// let mut hasher = Blake3::default();
/// hasher.update(b"secret");
/// hasher.snapshot();
/// ```
///
/// The token cannot leave the closure:
///
/// ```compile_fail,E0521
/// # use commonware_cryptography::secret::{Stack, scrubbed};
/// let mut kept = None;
/// scrubbed(Stack::bytes::<4096>(), |scrub| kept = Some(scrub));
/// ```
///
/// It cannot go to another thread either, because the scrub clears only the stack of this one. Work
/// on another thread calls [scrubbed] itself:
///
/// ```compile_fail,E0277
/// # use commonware_cryptography::{Blake3, Hasher, SecretHasher, secret::scrubbed};
/// # let mut hasher = Blake3::default();
/// # hasher.update(b"secret");
/// scrubbed(Blake3::stack(0), |scrub| {
///     std::thread::scope(|scope| {
///         scope.spawn(|| hasher.snapshot(scrub));
///     });
/// });
/// ```
///
/// ```
/// # use commonware_cryptography::{Blake3, Hasher, SecretHasher, secret::scrubbed};
/// # let mut hasher = Blake3::default();
/// # hasher.update(b"secret");
/// std::thread::scope(|scope| {
///     scope.spawn(|| scrubbed(Blake3::stack(0), |scrub| hasher.snapshot(scrub)));
/// });
/// ```
///
/// The token has no size in builds without debug assertions.
#[derive(Clone, Copy)]
pub struct Scrub<'s> {
    /// The scrub clears every byte from here up to the frame that called [scrubbed].
    #[cfg(all(debug_assertions, not(miri)))]
    floor: usize,
    #[cfg(debug_assertions)]
    size: usize,
    /// Invariant in `'s`, so no other lifetime fits.
    _scope: PhantomData<fn(&'s ()) -> &'s ()>,
    /// Neither [Send] nor [Sync].
    _thread: PhantomData<*const ()>,
}

#[cfg(not(debug_assertions))]
const _: () = assert!(size_of::<Scrub<'_>>() == 0);

impl Scrub<'_> {
    /// Describes a scrub of `stack` that starts below the frame of the caller.
    #[inline(always)]
    fn below(_stack: Stack) -> Self {
        Self {
            #[cfg(all(debug_assertions, not(miri)))]
            floor: position().saturating_sub(_stack.size),
            #[cfg(debug_assertions)]
            size: _stack.size,
            _scope: PhantomData,
            _thread: PhantomData,
        }
    }

    /// Asserts in debug builds that the scrub clears at least `bytes` of stack below the caller.
    ///
    /// The check is approximate. The scrub and this call sit in different frames, so the count can
    /// differ from what the scrub clears by the size of those frames.
    ///
    /// Call this before code of unknown depth, such as a callback, to check that it has the room
    /// that it may use.
    #[inline(always)]
    #[track_caller]
    pub fn reserve(self, _bytes: usize) {
        // Miri gives every local an address of its own, so it has no stack to measure.
        #[cfg(all(debug_assertions, not(miri)))]
        {
            let left = position().saturating_sub(self.floor);
            assert!(
                _bytes <= left,
                "the scrub clears {left} of {_bytes} bytes below this call"
            );
        }
    }

    /// Asserts in debug builds that the scrub clears at least `stack`.
    #[inline(always)]
    #[track_caller]
    pub fn covers(self, _stack: Stack) {
        #[cfg(debug_assertions)]
        assert!(
            _stack.size <= self.size,
            "the scrub clears {} of {} bytes",
            self.size,
            _stack.size
        );
    }
}

/// Returns an address right below the frame of the caller, where the next call starts.
#[cfg(all(debug_assertions, not(miri)))]
#[inline(never)]
fn position() -> usize {
    let local = 0u8;
    optimization_barrier(&local);
    &raw const local as usize
}

/// Runs a secret operation, then clears the stack that it used.
///
/// The operation receives a [Scrub], which it passes to the functions that need one.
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
/// `stack` must cover the deepest frame of `operation`. Use the size that the provider of the
/// operation returns, such as [SecretHasher::stack](crate::SecretHasher::stack), or measure the
/// operation. No size covers every operation.
///
/// Bytes that the operation leaves below `stack` remain, so a measured size must hold on every SIMD
/// backend. Unoptimized builds use far more stack, so sizes hold for `opt-level` 1 and above.
///
/// The caller needs `stack` bytes of free stack, even if the operation uses less. The scrub
/// overflows the stack of a thread that has less left, which aborts the process.
///
/// Capture secrets by reference, because a moved capture leaves a copy with the caller. Return the
/// result directly for the same reason. A result of any size leaves no other copy in the frame of
/// the caller.
#[inline(always)]
pub fn scrubbed<R>(stack: Stack, operation: impl for<'s> FnOnce(Scrub<'s>) -> R) -> R {
    // An inlined operation would keep its values in the frame of the caller, above the scrub.
    #[inline(never)]
    fn run<R>(scrub: Scrub<'_>, operation: impl for<'s> FnOnce(Scrub<'s>) -> R) -> R {
        operation(scrub)
    }

    // A larger result goes straight to the place where the caller keeps it. A smaller one comes
    // back in registers, which the compiler has to save in the frame of the caller while the scrub
    // runs. Keep it in a slot instead and wipe the slot.
    if size_of::<R>() == 0 || size_of::<R>() > IN_REGISTERS {
        let _scrub = ScrubOnDrop::new(stack);
        return run(Scrub::below(stack), operation);
    }
    let mut result = MaybeUninit::uninit();
    {
        let _scrub = ScrubOnDrop::new(stack);
        run(Scrub::below(stack), |scrub| {
            result.write(operation(scrub));
        });
    }
    let slot = WipeStorage(result.as_mut_ptr());

    // SAFETY: The operation returned, so the slot holds its result. This reads it once.
    unsafe { slot.0.read() }
}

/// Size of the largest result that a function returns in registers.
const IN_REGISTERS: usize = 2 * size_of::<usize>();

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
        assert_eq!(scrubbed(stack, |_| secret.map(|byte| byte + 1)), [8; 32]);
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            scrubbed(stack, |_| resume_unwind(Box::new(secret[0])))
        }));
        assert_eq!(*unwound.unwrap_err().downcast::<u8>().unwrap(), 7);
    }

    #[test]
    fn scrubbed_returns_results_of_every_size() {
        let stack = Stack::bytes::<{ 4 << 10 }>();
        scrubbed(stack, |_| ());
        assert!(scrubbed(stack, |_| true));
        assert_eq!(scrubbed(stack, |_| 7u64), 7);
        assert_eq!(scrubbed(stack, |_| (7u64, 8u8)), (7, 8));
        assert_eq!(scrubbed(stack, |_| [7u8; 17]), [7; 17]);

        // A small result keeps its destructor.
        let drops = Cell::new(0);
        let result = scrubbed(stack, |_| CountsDrops(&drops));
        assert_eq!(drops.get(), 0);
        drop(result);
        assert_eq!(drops.get(), 1);
    }

    #[test]
    #[cfg(all(debug_assertions, not(miri)))]
    fn scrub_reports_missing_room() {
        const SIZE: usize = 16 << 10;
        let stack = Stack::bytes::<SIZE>();
        scrubbed(stack, |scrub| {
            scrub.reserve(SIZE - 1024);
            scrub.covers(stack);
        });
        let panics = |operation: fn(Scrub<'_>)| {
            catch_unwind(AssertUnwindSafe(|| scrubbed(stack, operation))).is_err()
        };
        assert!(panics(|scrub| scrub.reserve(SIZE + 1024)));
        assert!(panics(|scrub| scrub.covers(Stack::bytes::<{ SIZE + 1 }>())));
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
        let digest = scrubbed(Sha3_256::stack(0), |scrub| state.snapshot(scrub));
        assert_eq!(digest, Sha3_256::hash(&[b"secret"]));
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
