//! A buffer whose copy_to_bytes copies its next bytes through BytesMut::put of a Take of
//! itself, as ReplayBuf does for a field that spans pages. The method reaches itself through the
//! instance of its own impl, and put uses up a writer around a mutable reference to the buffer.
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

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        if len == 0 {
            return Bytes::new();
        }
        let mut bytes = BytesMut::with_capacity(len);
        bytes.put(self.take(len));
        bytes.freeze()
    }
}

pub fn f(s: &mut Src, len: usize) -> Bytes {
    s.copy_to_bytes(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    // What tests/lean/select_pos_put_take.lean states of the generated f.
    #[test]
    fn copies_the_next_bytes() {
        let mut s = Src { data: vec![1, 2, 3], pos: 0 };
        let b = f(&mut s, 2);
        assert_eq!(&b[..], &[1, 2]);
        assert_eq!(s.pos, 2);
        assert!(f(&mut s, 0).is_empty());
        assert_eq!(s.pos, 2);
        // The Take has one byte left: put stops when it has nothing left.
        assert_eq!(&f(&mut s, 2)[..], &[3]);
        assert_eq!(s.pos, 3);
    }

    // Src::remaining underflows inside BytesMut::put: overflow checks panic.
    #[test]
    #[should_panic]
    fn remaining_underflow_panics() {
        let mut s = Src { data: vec![1, 2, 3], pos: 4 };
        f(&mut s, 1);
    }
}
