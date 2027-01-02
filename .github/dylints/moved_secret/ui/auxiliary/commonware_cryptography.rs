#![crate_type = "lib"]

use std::ops::{Deref, DerefMut};

pub mod certificate {
    /// A scheme, which also holds the key of its signer.
    pub trait Verifier {}
}

pub trait Signer {}

pub struct Secret<T>(Box<T>);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(Box::new(value))
    }

    pub fn expose<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.0)
    }

    pub fn expose_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.0)
    }
}

pub struct WipeOnDrop<'a, T>(&'a mut T);

impl<'a, T> WipeOnDrop<'a, T> {
    pub fn new(value: &'a mut T) -> Self {
        Self(value)
    }
}

impl<T> Deref for WipeOnDrop<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0
    }
}

impl<T> DerefMut for WipeOnDrop<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0
    }
}

/// A type of this workspace.
#[derive(Clone, Copy)]
pub struct Point(pub [u64; 4]);

pub trait Verifier {}

/// A public key of this workspace.
#[derive(Clone, Copy)]
pub struct PublicKey(pub [u8; 32]);

impl Verifier for PublicKey {}
