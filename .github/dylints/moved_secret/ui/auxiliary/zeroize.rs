#![crate_type = "lib"]

use std::ops::{Deref, DerefMut};

pub trait Zeroize {}

impl<T> Zeroize for T {}

pub struct Zeroizing<Z>(Z);

impl<Z> Zeroizing<Z> {
    pub fn new(value: Z) -> Self {
        Self(value)
    }
}

impl<Z> From<Z> for Zeroizing<Z> {
    fn from(value: Z) -> Self {
        Self(value)
    }
}

impl<Z> Deref for Zeroizing<Z> {
    type Target = Z;

    fn deref(&self) -> &Z {
        &self.0
    }
}

impl<Z> DerefMut for Zeroizing<Z> {
    fn deref_mut(&mut self) -> &mut Z {
        &mut self.0
    }
}
