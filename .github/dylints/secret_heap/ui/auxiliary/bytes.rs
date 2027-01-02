#![crate_type = "lib"]

pub struct Bytes(pub &'static [u8]);

pub struct BytesMut(pub *mut u8);
