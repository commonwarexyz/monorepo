//! The shape of journal::decode_sync without its thread-local scratch: a branch on an inline const
//! block, a window of a stack array given to a closure with a &mut input, which calls a callable
//! parameter with a &mut input. Rust: f(0x01020304) = 0x01020304, f(7) = 7.

pub mod ext {
    /// A trait of another crate: a fixed-size item read from bytes.
    pub trait Item: Sized {
        const SIZE: usize;
        fn decode(buf: &[u8]) -> Option<Self>;
    }
}

use ext::Item;

pub struct Four(pub u32);

impl Item for Four {
    const SIZE: usize = 4;
    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() == 4 {
            Some(Four(b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16 | (b[3] as u32) << 24))
        } else {
            None
        }
    }
}

fn decode_sync<A: Item>(read_into: impl FnOnce(&mut [u8]) -> bool) -> Option<A> {
    let decode = |buf: &mut [u8]| {
        if read_into(buf) {
            A::decode(buf)
        } else {
            None
        }
    };
    if const { A::SIZE <= 128 } {
        decode(&mut [0u8; 128][..A::SIZE])
    } else {
        let mut scratch = Vec::new();
        while scratch.len() < A::SIZE {
            scratch.push(0u8);
        }
        decode(&mut scratch[..A::SIZE])
    }
}

pub fn f(x: u32) -> u32 {
    let src = [x as u8, (x >> 8) as u8, (x >> 16) as u8, (x >> 24) as u8];
    let got: Option<Four> = decode_sync(|buf| {
        buf.copy_from_slice(&src);
        true
    });
    got.map(|v| v.0).unwrap_or(0)
}
