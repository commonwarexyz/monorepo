// The bound of make is met by the impl for Vec<u8>, which Lean resolves on its own at the
// call: the impl for &[u8] has the same head once alloc.vec.Vec unfolds. The file checks that
// Lean takes the instance rustc chose, the one declared last.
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

fn make<X: From<Vec<u8>>>(v: Vec<u8>) -> X {
    X::from(v)
}

pub fn f(s: &[u8], v: Vec<u8>) -> usize {
    B::from(s).n + make::<B>(v).n
}
