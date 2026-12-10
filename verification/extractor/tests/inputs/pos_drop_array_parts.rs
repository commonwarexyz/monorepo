//! A match that moves every element out of an array inside a variant leaves nothing of the
//! matched value to drop on any path.
pub struct D(u64);

impl Drop for D {
    fn drop(&mut self) {}
}

pub enum Inner {
    Single(D),
    Pair([D; 2]),
}

pub fn f(x: Inner) -> Inner {
    match x {
        Inner::Single(a) => Inner::Single(a),
        Inner::Pair([a, b]) => Inner::Pair([b, a]),
    }
}
