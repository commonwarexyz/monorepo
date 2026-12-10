// An assignment to a place that holds a value whose drop runs code drops the old value first,
// as Rust does: a field behind a mutable reference, a local, the referent of a mutable
// reference and an element of an array.
pub struct D(pub u8);

impl Drop for D {
    fn drop(&mut self) {}
}

pub struct S {
    pub d: D,
    pub n: u8,
}

fn put(r: &mut D, x: u8) {
    *r = D(x);
}

pub fn f(s: &mut S, x: u8, mut a: [D; 2]) -> u8 {
    s.d = D(x);
    let mut e = D(x);
    e = D(s.n);
    put(&mut e, x);
    a[1] = D(x);
    e.0 + a[0].0
}
