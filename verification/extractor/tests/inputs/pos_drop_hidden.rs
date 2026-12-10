// The impl Trait result of a generated function has a hidden type that Lean infers from the
// body. Dropping the result runs the drop of that type: a range and a shared reference run no
// code, so the drop of the result is removed.
pub struct S {
    pub v: Vec<u8>,
}

fn make(s: &S) -> impl Sized + '_ {
    (0..s.v.len(), s)
}

pub fn f(s: &S) -> u8 {
    let _x = make(s);
    7
}
