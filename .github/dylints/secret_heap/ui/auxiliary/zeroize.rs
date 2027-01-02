#![crate_type = "lib"]

pub trait ZeroizeOnDrop {}

pub struct Zeroizing<Z>(pub Z);

impl<Z> ZeroizeOnDrop for Zeroizing<Z> {}
