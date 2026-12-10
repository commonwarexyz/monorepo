// Lean writes Box<S> as S. The drop glue of Box<S> drops S and frees the box, which is what
// Lean's destructor of S does, so the destructor of the binder is left to Lean's search.
pub struct S {
    pub v: Vec<u8>,
}

pub fn take<T>(x: T) {
    drop(x)
}

pub fn f(b: Box<S>) {
    take(b)
}
