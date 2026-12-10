// Vec<u8> and &[u8] are both Array U8 in Lean once alloc.vec.Vec unfolds, so Lean cannot
// tell the two instances below apart. Each call names the instance of the impl rustc chose.
pub struct B {
    n: usize,
}

impl From<&[u8]> for B {
    fn from(s: &[u8]) -> B {
        B { n: s.len() }
    }
}

impl From<Vec<u8>> for B {
    fn from(v: Vec<u8>) -> B {
        B { n: v.len() + 1 }
    }
}

pub fn f(s: &[u8]) -> usize {
    B::from(s).n
}

pub fn g(v: Vec<u8>) -> usize {
    B::from(v).n
}
