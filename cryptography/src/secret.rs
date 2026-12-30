//! Keeps secret values on the heap and clears the stack that their users leave behind.
//!
//! [Secret] holds a value on the heap, so a move copies no part of it. It wipes the value on drop.
//! [scrubbed] runs an operation and then clears the stack that it used. Every read of a [Secret]
//! takes the [Scrub] of such an operation.

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
use core::{
    fmt::{Debug, Display, Formatter},
    marker::PhantomData,
    mem::{ManuallyDrop, MaybeUninit},
};
use ctutils::CtEq;
use zeroize::{ZeroizeOnDrop, optimization_barrier, zeroize_stack};

/// Clears storage on drop, even if the destructor of the value that it held unwinds.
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

/// Runs the destructor of a value and then wipes its storage, even if the destructor unwinds.
///
/// # Safety
///
/// `slot` must be valid for writes and hold an initialized value that nothing uses again.
pub(crate) unsafe fn drop_and_wipe<T>(slot: *mut T) {
    let slot = WipeStorage(slot);
    // SAFETY: The caller provides an initialized value and does not use it again.
    unsafe { slot.0.drop_in_place() };
}

/// Drops the value behind a pointer, but leaves its storage alone.
struct DropInPlace<T>(*mut T);

impl<T> Drop for DropInPlace<T> {
    fn drop(&mut self) {
        // SAFETY: Whoever creates this guard hands over an initialized value, which nothing uses or
        // drops afterwards. The storage outlives the guard.
        unsafe { self.0.drop_in_place() };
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

/// Stack that an entry point clears below a call to a random number generator of its caller, or to
/// the destructor of one that it owns.
///
/// A generator that uses more clears the rest itself. This table gives the most stack that a read
/// of 64 bytes used at `opt-level` 1 and 3 on x86_64 and AArch64, rounded up:
///
/// ```text
///   transcript noise, SHA3-256 and Keccak-256 of this workspace   8.5 KiB
///   transcript noise, BLAKE3 of this workspace                    3.3 KiB
///   system generator (SysRng)                                     2.0 KiB
///   transcript noise, SHA3-256 and Keccak-256 of the sha3 crate   1.3 KiB
///   ChaCha20Rng                                                   1.0 KiB
///   transcript noise, BLAKE3 of the blake3 crate                  0.6 KiB
///   context of the deterministic runtime                          0.5 KiB
///   TestRng                                                       0.3 KiB
/// ```
pub const GENERATOR_STACK: usize = 12 << 10;

/// Stack that an entry point clears below a call to a buffer of its caller.
///
/// A buffer that uses more, such as one that encrypts, clears the rest itself. This table gives the
/// most stack that a write of 32 bytes used at `opt-level` 1 and 3 on x86_64 and AArch64:
///
/// ```text
///   Vec<u8>, growing                 808 bytes
///   BytesMut, growing                568 bytes
///   &mut [u8]                         56 bytes
///   IoBufMut of commonware-runtime    32 bytes
/// ```
pub const BUFFER_STACK: usize = 2 << 10;

/// Clears the stack below the frame that owns it, even if the operation unwinds.
struct ScrubOnDrop(Stack);

impl ScrubOnDrop {
    /// Creates the guard right before the operation runs.
    #[cfg_attr(
        not(all(commonware_scrub_probe, feature = "std")),
        allow(clippy::missing_const_for_fn, reason = "the probe hook is not const")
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

/// Runs an operation in a frame of its own. An inlined operation would keep its values in the frame
/// of the caller, above the scrub.
#[inline(never)]
fn run<R>(scrub: Scrub<'_>, operation: impl for<'s> FnOnce(Scrub<'s>) -> R) -> R {
    operation(scrub)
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
/// whole operation with its callbacks. No size covers every operation.
///
/// Bytes that the operation leaves below `stack` remain, so a measured size must hold on every SIMD
/// backend. Unoptimized builds use far more stack, so sizes hold for `opt-level` 1 and above.
/// On WebAssembly, this clears only the stack in linear memory. The engine keeps other local
/// variables where no program can clear them.
///
/// The caller needs `stack` bytes of free stack, even if the operation uses less. The scrub
/// overflows the stack of a thread that has less left, which aborts the process.
///
/// Capture secrets by reference, because a moved capture leaves a copy with the caller. Return the
/// result directly for the same reason. A result of any size leaves no other copy in the frame of
/// the caller.
#[inline(always)]
pub fn scrubbed<R>(stack: Stack, operation: impl for<'s> FnOnce(Scrub<'s>) -> R) -> R {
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

/// Runs a secret operation on a value that the caller moved in. Then drops the value, wipes its
/// storage and clears the stack that both used.
///
/// This happens when the operation or the destructor returns or unwinds. Use it for a value such as
/// a random number generator, which can keep the secrets that it produced. The rules of [scrubbed]
/// apply to `stack` and to `operation`. `stack` must also cover the destructor.
///
/// ```text
///             during      then         after
///     high    value       value        zeros
///             operation   destructor   zeros   \
///     low     unused      unused       zeros   /   `stack`
/// ```
///
/// Memory that the value owns elsewhere stays the responsibility of its destructor. A copy that the
/// caller made before it handed the value over is the caller's. A mutable reference is a value of a
/// few bytes, and what it refers to is the caller's too.
#[inline(never)]
pub fn consume<T, R>(stack: Stack, mut value: T, operation: impl FnOnce(&mut T) -> R) -> R {
    // Locals drop in reverse order, so the scrub runs after the storage was wiped.
    let _scrub = ScrubOnDrop::new(stack);

    // The move can leave a copy in the argument. A plain move ends before the wipe, while a call
    // would hold the argument.
    let argument = &raw mut value;
    let moved = value;
    drop(WipeStorage(argument));

    // The destructor runs in the frames below, like the operation, so the scrub covers it.
    let mut value = MaybeUninit::new(moved);
    let storage = WipeStorage(value.as_mut_ptr());
    run(Scrub::below(stack), |_| {
        let value = DropInPlace(storage.0);

        // SAFETY: The storage holds an initialized value until the guard drops it. Nothing else
        // accesses the storage while this reference is live.
        let result = operation(unsafe { &mut *value.0 });

        // An unwinding destructor drops a local, but it would leak a value that was returned.
        drop(value);
        result
    })
}

/// A secret on the heap that redacts formatted output and wipes its storage on drop.
///
/// A move copies a pointer and no part of the value. A read or a write can leave copies on the
/// stack, so both take the [Scrub] of the operation that clears them:
///
/// ```
/// # use commonware_cryptography::{Hasher, Secret, SecretHasher, secret::scrubbed};
/// # use zeroize::Zeroizing;
/// fn tag<H: SecretHasher>(key: &Secret<[u8; 32]>) -> H::Digest {
///     scrubbed(H::stack(32), |scrub| {
///         key.expose(scrub, |key| {
///             let mut hasher = Zeroizing::new(H::default());
///             hasher.update(key);
///             hasher.snapshot(scrub)
///         })
///     })
/// }
/// ```
///
/// A read outside of a scrub does not compile:
///
/// ```compile_fail,E0061
/// # use commonware_cryptography::Secret;
/// fn first(key: &Secret<[u8; 32]>) -> u8 {
///     key.expose(|key: &[u8; 32]| key[0])
/// }
/// ```
///
/// Neither do `==` and `clone`, which have no place for the token. Use [Self::eq_in] and
/// [Self::clone_in]:
///
/// ```compile_fail,E0369
/// # use commonware_cryptography::Secret;
/// fn same(a: &Secret<[u8; 32]>, b: &Secret<[u8; 32]>) -> bool {
///     *a == *b
/// }
/// ```
///
/// # Destructors
///
/// Dropping a [Secret] runs the destructor of the value, wipes every byte of the storage and then
/// frees it. It does not clear the stack. The destructor of a `T` stored here must therefore only
/// overwrite its own storage and wipe the memory that it owns elsewhere, without copying the
/// secret. Memory that the value owns elsewhere stays as it is if the destructor does not wipe it,
/// so do not store a `Vec` or a `String`.
// After extraction the wiped bytes need not represent a valid T.
pub struct Secret<T>(Box<MaybeUninit<T>>);

impl<T> Secret<T> {
    /// Moves `value` to the heap.
    ///
    /// The scrub must clear the frame that `value` comes from.
    #[inline]
    pub fn new(_scrub: Scrub<'_>, value: T) -> Self {
        Self::new_unscrubbed(value)
    }

    /// Works like [Self::new] with the result of `init`, which the compiler can write straight to
    /// the heap. If `init` unwinds, this wipes the storage before it is freed.
    #[inline]
    pub(crate) fn init(_scrub: Scrub<'_>, init: impl FnOnce() -> T) -> Self {
        let mut storage = Box::<T>::new_uninit();
        let slot = WipeStorage(storage.as_mut_ptr());
        // SAFETY: The box is valid for a write and outlives the guard, which holds the only pointer
        // in use.
        unsafe { slot.0.write(init()) };
        core::mem::forget(slot);
        Self(storage)
    }

    /// Works like [Self::new], for code that does not run inside a scrub yet.
    #[doc(hidden)]
    #[inline]
    pub fn new_unscrubbed(value: T) -> Self {
        Self(Box::new(MaybeUninit::new(value)))
    }

    /// Lends the value to a closure.
    ///
    /// The result cannot borrow from the value. It can hold a copy, which the caller then wipes
    /// itself. The scrub clears what the closure leaves on the stack.
    #[inline]
    pub fn expose<R>(&self, _scrub: Scrub<'_>, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        self.expose_unscrubbed(f)
    }

    /// Works like [Self::expose], for code that does not run inside a scrub yet.
    #[doc(hidden)]
    #[inline]
    pub fn expose_unscrubbed<R>(&self, f: impl for<'a> FnOnce(&'a T) -> R) -> R {
        // SAFETY: The value stays initialized until the wrapper is consumed or dropped.
        f(unsafe { self.0.assume_init_ref() })
    }

    /// Lends the value for a change in its place.
    #[inline]
    pub(crate) fn expose_mut<R>(
        &mut self,
        _scrub: Scrub<'_>,
        f: impl for<'a> FnOnce(&'a mut T) -> R,
    ) -> R {
        self.expose_mut_unscrubbed(f)
    }

    /// Works like [Self::expose_mut] for a destructor, which must not copy the secret, and for a
    /// call whose docs leave the scrub to the caller.
    #[inline]
    pub(crate) fn expose_mut_unscrubbed<R>(&mut self, f: impl for<'a> FnOnce(&'a mut T) -> R) -> R {
        // SAFETY: The value is initialized and the caller has exclusive access.
        f(unsafe { self.0.assume_init_mut() })
    }

    /// Returns the value, then wipes and frees the storage.
    ///
    /// The value is on the stack from here on. Use it up inside the scrub.
    #[inline]
    pub fn expose_unwrap(self, _scrub: Scrub<'_>) -> T {
        self.expose_unwrap_unscrubbed()
    }

    /// Works like [Self::expose_unwrap], for code that does not run inside a scrub yet.
    #[doc(hidden)]
    #[inline]
    pub fn expose_unwrap_unscrubbed(self) -> T {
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

    /// Clones the value into another [Secret].
    #[inline]
    pub fn clone_in(&self, scrub: Scrub<'_>) -> Self
    where
        T: Clone,
    {
        self.expose(scrub, |value| Self::new(scrub, value.clone()))
    }

    /// Compares two values in constant time.
    #[inline]
    pub fn eq_in(&self, _scrub: Scrub<'_>, other: &Self) -> bool
    where
        T: CtEq,
    {
        self.eq_unscrubbed(other)
    }

    /// Works like [Self::eq_in], for code that does not run inside a scrub yet.
    #[doc(hidden)]
    #[inline]
    pub fn eq_unscrubbed(&self, other: &Self) -> bool
    where
        T: CtEq,
    {
        self.expose_unscrubbed(|a| other.expose_unscrubbed(|b| a.ct_eq(b).into()))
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

    #[test]
    fn consume_drops_once() {
        let drops = Cell::new(0);
        let result = consume(SMALL, (CountsDrops(&drops), 7u8), |value| {
            assert_eq!(drops.get(), 0);
            value.1 += 1;
            value.1
        });
        assert_eq!((result, drops.get()), (8, 1));

        let unwound = catch_unwind(AssertUnwindSafe(|| {
            consume(SMALL, CountsDrops(&drops), |_| resume_unwind(Box::new(())))
        }));
        assert!(unwound.is_err());
        assert_eq!(drops.get(), 2);
    }

    /// Counts how many times it is dropped.
    struct CountsDrops<'a>(&'a Cell<u32>);

    impl Drop for CountsDrops<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    /// A scrub for the values of these tests.
    const SMALL: Stack = Stack::bytes::<{ 4 << 10 }>();

    #[test]
    fn test_drop_runs_inner_destructor_once() {
        let drops = Cell::new(0);
        let secret = scrubbed(SMALL, |scrub| Secret::new(scrub, CountsDrops(&drops)));
        assert_eq!(drops.get(), 0);
        drop(secret);
        assert_eq!(drops.get(), 1);
    }

    struct Panics;

    impl Drop for Panics {
        fn drop(&mut self) {
            panic!("test destructor must unwind");
        }
    }

    /// Miri reports the storage as leaked if the unwind skips it.
    #[test]
    fn test_drop_frees_when_the_destructor_unwinds() {
        let secret = Secret::new_unscrubbed(([0xAAu8; 32], Panics));
        assert!(catch_unwind(AssertUnwindSafe(|| drop(secret))).is_err());
    }

    /// Miri reports the storage as leaked if the unwind skips it.
    #[test]
    fn test_init_writes_or_unwinds() {
        scrubbed(SMALL, |scrub| {
            let secret = Secret::init(scrub, || [7u8; 32]);
            secret.expose(scrub, |value| assert_eq!(value, &[7; 32]));
        });
        let unwound = catch_unwind(|| {
            scrubbed(SMALL, |scrub| {
                Secret::<[u8; 32]>::init(scrub, || resume_unwind(Box::new(())))
            })
        });
        assert!(unwound.is_err());
    }

    #[test]
    fn test_partial_block() {
        // A short message leaves part of the SHA3 input buffer uninitialized.
        let mut hasher = Sha3_256::default();
        hasher.update(b"secret");
        let digest = scrubbed(Sha3_256::stack(0), |scrub| {
            let state = Secret::new(scrub, hasher).expose_unwrap(scrub);
            let digest = state.snapshot(scrub);
            drop(Secret::new(scrub, state));
            digest
        });
        assert_eq!(digest, Sha3_256::hash(&[b"secret"]));
    }

    /// Miri reports storage that this leaks or frees twice.
    #[test]
    fn test_expose_unwrap_does_not_drop_inner() {
        let drops = Cell::new(0);
        let value = scrubbed(SMALL, |scrub| {
            Secret::new(scrub, (Box::new(7u8), CountsDrops(&drops))).expose_unwrap(scrub)
        });
        assert_eq!(drops.get(), 0);
        assert_eq!(*value.0, 7);
        drop(value);
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn test_formats_redacted() {
        let secret = Secret::new_unscrubbed([1u8, 2, 3, 4]);
        assert_eq!(format!("{secret:?}"), "Secret([REDACTED])");
        assert_eq!(format!("{secret}"), "[REDACTED]");
    }

    #[test]
    fn test_expose() {
        scrubbed(SMALL, |scrub| {
            let mut secret = Secret::new(scrub, [1u8, 2, 3, 4]);
            secret.expose_mut(scrub, |value| value.reverse());
            secret.expose_mut_unscrubbed(|value| value[0] = 5);
            secret.expose(scrub, |value| assert_eq!(value, &[5, 3, 2, 1]));
            secret.expose_unscrubbed(|value| assert_eq!(value, &[5, 3, 2, 1]));
            assert_eq!(secret.expose_unwrap(scrub), [5, 3, 2, 1]);
        });
    }

    #[test]
    fn test_clone_and_equality() {
        scrubbed(SMALL, |scrub| {
            let secret = Secret::new(scrub, [1u8, 2, 3, 4]);
            let mut other = secret.clone_in(scrub);
            assert!(secret.eq_in(scrub, &other));
            other.expose_mut(scrub, |value| value[3] = 5);
            assert!(!secret.eq_in(scrub, &other));
        });
    }

    #[test]
    fn test_moves_keep_the_address() {
        let address = |secret: &Secret<[u8; 32]>| secret.expose_unscrubbed(|value| value.as_ptr());
        let secret = Secret::new_unscrubbed([7u8; 32]);
        let before = address(&secret);
        let moved = Box::new(secret);
        assert_eq!(address(&moved), before);
    }
}
