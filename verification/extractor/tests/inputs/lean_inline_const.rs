//! Inline const blocks. Rust evaluates each block once per instance at compile time. The Lean
//! constant is extracted from the block's own body over the generics of the item around it
//! (const_N), and each use runs it. Rust: f() = 1_217_171_258_200_010.

pub mod ext {
    /// A trait of another crate with an associated constant.
    pub trait Width {
        const SIZE: usize;
    }
}

use ext::Width;

pub struct Small;
pub struct Big;

impl Width for Small {
    const SIZE: usize = 8;
}

impl Width for Big {
    const SIZE: usize = 200;
}

/// The shape of journal::decode_sync: a branch on a block over an associated constant.
pub fn pick<T: Width>() -> u64 {
    if const { T::SIZE <= 128 } { 1 } else { 2 }
}

/// A block that computes a value.
pub fn twice<T: Width>(x: u64) -> u64 {
    x + const { T::SIZE * 2 } as u64
}

/// Two blocks in one function, one of them inside a closure.
pub fn both<T: Width>() -> u64 {
    let c = || const { T::SIZE + 1 };
    (c() + const { T::SIZE }) as u64
}

/// A block over a const parameter.
pub fn width<const N: usize>() -> u64 {
    (const { N * 3 }) as u64
}

/// A block of a data type, without generics around it.
pub fn nz() -> u64 {
    const { core::num::NonZeroU64::new(5).unwrap() }.get()
}

/// A block that only checks at compile time: it has no value and no Lean code. A block whose
/// value panics for an instance makes Rust reject that instance (nonzero).
pub fn checked<T: Width>() -> u64 {
    const { assert!(T::SIZE > 0) };
    T::SIZE as u64
}

/// A block whose evaluation panics for an instance of size 0, which Rust rejects at compile
/// time. The Lean constant panics when it runs at such an instance.
pub fn nonzero<T: Width>() -> u64 {
    const { core::num::NonZeroUsize::new(T::SIZE).unwrap() }.get() as u64
}

/// A block whose value has a destructor: each use makes a new vector, dropped as Rust drops it.
pub fn fresh<T: Width>(x: u8) -> u64 {
    let mut v: Vec<u8> = const { Vec::new() };
    v.push(x);
    v.push(x);
    v.len() as u64 + const { T::SIZE } as u64
}

pub fn f() -> u64 {
    pick::<Small>() * 1_000_000_000_000_000
        + pick::<Big>() * 100_000_000_000_000
        + twice::<Small>(1) * 1_000_000_000_000
        + both::<Small>() * 10_000_000_000
        + width::<4>() * 100_000_000
        + nz() * 10_000_000
        + checked::<Small>() * 1_000_000
        + nonzero::<Big>() * 1_000
        + fresh::<Small>(7)
}
