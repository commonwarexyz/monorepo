//! BytesMut::put of a mutable reference: the reference enters through the type parameter of
//! put, and the model's put'lend takes a writer around references, so the call is refused.
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub struct Src {
    data: Vec<u8>,
    pos: usize,
}

impl Buf for Src {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn chunk(&self) -> &[u8] {
        &self.data[self.pos..]
    }

    fn advance(&mut self, cnt: usize) {
        self.pos += cnt;
    }
}

pub fn f(s: &mut Src) -> Bytes {
    let mut bytes = BytesMut::with_capacity(4);
    bytes.put(&mut *s);
    bytes.freeze()
}
