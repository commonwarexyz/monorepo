#![crate_type = "lib"]

pub trait Hasher {}

/// A buffer whose destructor does nothing.
pub struct Buffer(pub [u8; 64]);

impl Drop for Buffer {
    fn drop(&mut self) {}
}

pub struct Wrapper<T>(pub T);
