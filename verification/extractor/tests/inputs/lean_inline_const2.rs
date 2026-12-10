//! Inline const blocks in more places: a method of a generic impl, an async fn, a block with a
//! loop, a block inside a block, and a block whose value is a reference. Rust: f() = 1028028096.

pub mod ext {
    /// A trait of another crate with associated constants.
    pub trait Width {
        const SIZE: usize;
    }
}

use ext::Width;

pub struct Small;

impl Width for Small {
    const SIZE: usize = 8;
}

pub struct Holder<T> {
    pub t: T,
}

impl<T: Width> Holder<T> {
    /// A block over the parameter of the impl.
    pub fn get(&self) -> u64 {
        let v = const { T::SIZE + 2 };
        v as u64
    }
}

/// A block in an async fn.
pub async fn later<T: Width>() -> u64 {
    let v = const { T::SIZE * 3 + 4 };
    v as u64
}

/// A block with a loop: the sum of 0 .. SIZE.
pub fn sum<T: Width>() -> u64 {
    let v = const {
        let mut i = 0;
        let mut s = 0;
        while i < T::SIZE {
            s += i;
            i += 1;
        }
        s
    };
    v as u64
}

/// A block inside a block.
pub fn nested<T: Width>() -> u64 {
    let v = const { (const { T::SIZE }) + 1 };
    v as u64
}

/// A block whose value is a reference to an associated constant.
pub fn table<T: Width>() -> u64 {
    let t: &usize = const { &T::SIZE };
    (*t - 2) as u64
}

pub async fn f() -> u64 {
    let h = Holder { t: Small };
    let a = later::<Small>().await;
    h.get() * 100_000_000 + a * 1_000_000 + sum::<Small>() * 1_000 + nested::<Small>() * 10 + table::<Small>()
}
