//! Buffers for the secrets of a signer.

use alloc::{vec, vec::Vec};
use core::ops::{Deref, DerefMut};
use zeroize::optimization_barrier;

/// A buffer of a fixed size that wipes itself on drop.
///
/// It starts with zeros. One fill and one barrier wipe it, because a signature has megabytes of
/// seeds and a store for each byte is slow.
pub(crate) struct Buffer<T: Copy + Default>(Vec<T>);

impl<T: Copy + Default> Buffer<T> {
    pub(crate) fn new(len: usize) -> Self {
        Self(vec![T::default(); len])
    }

    /// Returns the vector once its contents are public.
    pub(crate) fn publish(mut self) -> Vec<T> {
        core::mem::take(&mut self.0)
    }
}

impl<T: Copy + Default> Deref for Buffer<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default> DerefMut for Buffer<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Copy + Default> Drop for Buffer<T> {
    fn drop(&mut self) {
        self.0.fill(T::default());
        optimization_barrier(self.0.as_slice());
        #[cfg(test)]
        tests::record(&self.0);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use core::cell::RefCell;
    use std::{mem, thread_local};

    thread_local! {
        /// Number of bytes of each buffer that the thread dropped.
        static DROPPED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record<T>(values: &[T]) {
        DROPPED.with_borrow_mut(|sizes| sizes.push(size_of_val(values)));
    }

    /// Returns the sizes of the buffers that `run` drops.
    pub(crate) fn dropped(run: impl FnOnce()) -> Vec<usize> {
        DROPPED.take();
        run();
        DROPPED.take()
    }

    #[test]
    fn buffers_keep_their_contents_until_they_are_dropped() {
        let sizes = dropped(|| {
            let mut secret = Buffer::new(4);
            secret.copy_from_slice(&[1u32, 2, 3, 4]);
            assert_eq!(secret[3], 4);

            // A published buffer leaves nothing to wipe.
            assert_eq!(mem::take(&mut secret.publish()), [1, 2, 3, 4]);
            drop(Buffer::<u8>::new(3));
        });
        assert_eq!(sizes, [0, 3]);
    }
}
