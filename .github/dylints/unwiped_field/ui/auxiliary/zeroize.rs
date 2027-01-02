#![crate_type = "lib"]

pub trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8; 32] {
    fn zeroize(&mut self) {
        *self = [0; 32];
    }
}

pub trait ZeroizeOnDrop {}

pub struct Zeroizing<Z>(pub Z);

impl<Z> Drop for Zeroizing<Z> {
    fn drop(&mut self) {
        // The real one wipes the value here.
        let _ = &mut self.0;
    }
}

impl<Z> ZeroizeOnDrop for Zeroizing<Z> {}
