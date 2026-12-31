//! A vector that wipes its block.

use super::circuit::Context;
use std::ops::{Deref, DerefMut};
use zeroize::optimization_barrier;

/// A vector for the variables of a circuit, or for values that a prover computes from its witness.
///
/// If the [`Context`] that it is made with records values, it wipes its whole block when it drops
/// and when it grows. Otherwise it is a plain vector, so a verifier that runs the same code pays
/// nothing for the wipe.
///
/// A vector of [`Var`]s needs this although a variable only refers to its value. The compiler can
/// copy a value into the bytes that the variable leaves unused.
///
/// The destructor of each element still runs. If an element owns memory elsewhere, only that
/// destructor can wipe it.
///
/// Only the block of this vector is wiped. An element that a caller takes out through the mutable
/// slice, for example with [`std::mem::replace`], is the caller's to wipe.
///
/// [`Var`]: super::circuit::Var
///
/// # Example
///
/// ```
/// use commonware_cryptography::zk::circuit::{build_with_values, Var, WipedVec};
/// use commonware_math::test::F;
///
/// let (valued, committed) = build_with_values(|ctx| {
///     let mut vars = WipedVec::with_capacity(ctx, 3);
///     for i in 1..=3u64 {
///         vars.push(Var::witness(ctx, |_| F::from(i)));
///     }
///     let mut sum = vars[0].clone();
///     for var in &vars[1..] {
///         sum += var;
///     }
///     sum.assert_eq(&Var::constant(ctx, F::from(6u64)));
///     vars
/// });
/// assert!(valued.is_satisfied());
/// assert_eq!(committed.len(), 3);
/// ```
#[commonware_macros::stability(ALPHA)]
pub struct WipedVec<T> {
    items: Vec<T>,
    wipe: bool,
}

impl<T> WipedVec<T> {
    /// Creates an empty vector with space for `capacity` elements.
    ///
    /// It wipes its blocks if `ctx` records values. Use the context of the circuit that the elements
    /// belong to. A gadget that gets only variables should take the context as an argument.
    pub fn with_capacity<F>(ctx: Context<'_, F>, capacity: usize) -> Self {
        Self::reserved(capacity, ctx.has_values())
    }

    /// Appends an element.
    pub fn push(&mut self, item: T) {
        if self.wipe && self.items.len() == self.items.capacity() {
            // The old block wipes itself in the assignment.
            let mut grown = Self::reserved((2 * self.items.len()).max(4), true);
            grown.items.append(&mut self.items);
            *self = grown;
        }
        self.items.push(item);
    }

    /// Returns an empty vector that wipes its blocks if `wipe` is set.
    pub(crate) const fn new(wipe: bool) -> Self {
        Self {
            items: Vec::new(),
            wipe,
        }
    }

    /// Like [`Self::new`], with space for `capacity` elements.
    fn reserved(capacity: usize, wipe: bool) -> Self {
        Self {
            items: Vec::with_capacity(capacity),
            wipe,
        }
    }

    /// Returns a vector of `len` copies of `item`, which wipes its blocks if `ctx` records values.
    pub(crate) fn filled<F>(ctx: Context<'_, F>, item: T, len: usize) -> Self
    where
        T: Clone,
    {
        let mut filled = Self::with_capacity(ctx, len);
        filled.items.resize(len, item);
        filled
    }
}

impl<'a, T> IntoIterator for &'a WipedVec<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

impl<T> Deref for WipedVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

impl<T> DerefMut for WipedVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.items
    }
}

impl<T> Drop for WipedVec<T> {
    fn drop(&mut self) {
        // Elements that wipe themselves are wiped twice. A vector of any type cannot skip their
        // destructors, and those do not reach the unused bytes and the rest of the block.
        if self.wipe {
            clear_and_wipe(&mut self.items);
        }
    }
}

/// Drops the elements of a vector and wipes every byte of its block, even if a destructor unwinds.
fn clear_and_wipe<T>(items: &mut Vec<T>) {
    struct Wipe<'a, T>(&'a mut Vec<T>);

    impl<T> Drop for Wipe<'_, T> {
        fn drop(&mut self) {
            // SAFETY: No length is shorter. Elements that are still there are leaked.
            unsafe { self.0.set_len(0) };
            let block = self.0.spare_capacity_mut();
            // SAFETY: The slice is valid for writes of its length, and `MaybeUninit` accepts any
            // bytes.
            unsafe { block.as_mut_ptr().write_bytes(0, block.len()) };
            optimization_barrier(block);
        }
    }

    Wipe(items).0.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_macros::test_group;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    /// Checks that the block of a vector without elements is zero, with the padding.
    fn assert_wiped<T>(items: &Vec<T>) {
        assert!(items.is_empty());
        // SAFETY: The vector owns the block, and the wipe initialized all of it.
        let block = unsafe {
            core::slice::from_raw_parts(
                items.as_ptr().cast::<u8>(),
                size_of::<T>() * items.capacity(),
            )
        };
        assert!(block.iter().all(|&byte| byte == 0));
    }

    #[test_group("miri")]
    #[test]
    fn clear_and_wipe_reaches_every_byte() {
        let mut items = Vec::with_capacity(5);
        items.extend([(u8::MAX, u64::MAX); 4]);
        clear_and_wipe(&mut items);
        assert_wiped(&items);
    }

    #[test_group("miri")]
    #[test]
    fn unwinding_destructor_does_not_stop_the_wipe() {
        struct Unwinds(#[allow(dead_code)] u64);

        impl Drop for Unwinds {
            fn drop(&mut self) {
                resume_unwind(Box::new(()));
            }
        }

        let mut items = vec![Unwinds(u64::MAX)];
        assert!(catch_unwind(AssertUnwindSafe(|| clear_and_wipe(&mut items))).is_err());
        assert_wiped(&items);
    }

    #[test_group("miri")]
    #[test]
    fn elements_without_bytes() {
        let mut items = WipedVec::new(true);
        for _ in 0..10 {
            items.push(());
        }
        assert_eq!(items.len(), 10);
    }

    #[test_group("miri")]
    #[test]
    fn push_keeps_the_elements() {
        for wipe in [false, true] {
            let mut items = WipedVec::reserved(1, wipe);
            for item in 0..100u32 {
                items.push(Box::new(item));
            }
            assert!(items.iter().map(|item| **item).eq(0..100));
        }
    }
}
