//! Checks every byte of the block that a [Secret] frees.

use crate::recorder::{FILL, freed};
use commonware_cryptography::Secret;
use std::{
    cell::UnsafeCell,
    hint::black_box,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
};

/// Has padding after its first field. `E` takes no space.
#[expect(dead_code)]
struct Padded<E>(u8, [u128; 6], E);

const SIZE: usize = size_of::<Padded<()>>();

impl<E> Padded<E> {
    /// Lets [paint] write to a value that its owner lends.
    const fn new(end: E) -> UnsafeCell<Self> {
        UnsafeCell::new(Self(0, [0; 6], end))
    }
}

/// Unwinds when it drops.
struct Unwinds;

impl Drop for Unwinds {
    fn drop(&mut self) {
        resume_unwind(Box::new(()));
    }
}

/// Fills the block that holds `value`, with its padding.
const fn paint<E>(value: &UnsafeCell<Padded<E>>) {
    const {
        assert!(
            size_of::<E>() == 0,
            "the write must not reach the last field"
        )
    }
    // SAFETY: The cell allows the write, and nothing else borrows the value. The integers accept
    // any bytes, and the last field has none.
    unsafe { value.get().write_bytes(FILL, 1) };
}

fn secret<E>(end: E) -> Secret<UnsafeCell<Padded<E>>> {
    let secret = Secret::new(Padded::new(end));
    secret.expose(paint);
    secret
}

/// Returns how many bytes of the only freed block of the size of the value are not zero.
fn unwiped(run: impl FnOnce() + Send) -> usize {
    let blocks = freed(run);
    let mut blocks = blocks.iter().filter(|block| block.len() == SIZE);
    let block = blocks.next().expect("the block must be freed");
    assert!(blocks.next().is_none(), "the block must be freed once");
    block.iter().filter(|&&byte| byte != 0).count()
}

#[test]
fn drop_wipes_the_block() {
    assert_eq!(unwiped(|| drop(secret(()))), 0);
}

#[test]
fn unwinding_drop_wipes_the_block() {
    let left = unwiped(|| {
        let secret = secret(Unwinds);
        assert!(catch_unwind(AssertUnwindSafe(|| drop(secret))).is_err());
    });
    assert_eq!(left, 0);
}

#[test]
fn expose_unwrap_wipes_the_block() {
    let left = unwiped(|| {
        black_box(secret(()).expose_unwrap());
    });
    assert_eq!(left, 0);
}

/// A plain box leaves every byte behind, which shows that the checks see all of them.
#[test]
fn check_finds_a_plain_box() {
    let left = unwiped(|| {
        let plain = Box::new(Padded::new(()));
        paint(&plain);
        drop(black_box(plain));
    });
    assert_eq!(left, SIZE);
}
