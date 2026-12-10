//! put of a Take of a Take of the buffer: the buffer comes back from the inner field of the
//! inner Take.
use bytes::{Buf, BufMut, Bytes, BytesMut};

pub fn f(src: &mut &[u8]) -> Bytes {
    let mut bytes = BytesMut::with_capacity(4);
    bytes.put(src.take(3).take(2));
    bytes.freeze()
}

#[cfg(test)]
mod tests {
    #[test]
    fn takes_two() {
        let data = [1u8, 2, 3, 4];
        let mut s: &[u8] = &data;
        assert_eq!(&super::f(&mut s)[..], &[1, 2]);
        assert_eq!(s, &[3, 4]);
    }
}
