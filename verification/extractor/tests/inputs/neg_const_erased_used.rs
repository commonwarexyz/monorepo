//! A const parameter of an impl that only sizes an array, used as a value by the method:
//! no use of the Lean instance could give it.
pub struct W {
    n: usize,
}

impl<const N: usize> From<[u8; N]> for W {
    fn from(a: [u8; N]) -> Self {
        let _ = a;
        W { n: N }
    }
}

pub fn f(a: [u8; 4]) -> usize {
    W::from(a).n
}
