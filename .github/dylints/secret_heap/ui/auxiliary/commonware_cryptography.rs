// aux-build:zeroize.rs
#![crate_type = "lib"]

extern crate zeroize;

/// The lint checks the callers of `new`, so this type stands for the one that holds a block.
pub struct Secret<T>(pub T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> zeroize::ZeroizeOnDrop for Secret<T> {}

pub struct Other<T>(pub T);

impl<T> Other<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }
}
