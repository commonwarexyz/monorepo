// Local impls for Box<S> and &S. Lean writes both as S, so no instance can stand for them
// apart from the impl for S, and a call that rustc resolves to one of them is refused.
pub struct S(pub u32);
pub trait Tag {
    fn tag(&self) -> u32;
}
impl Tag for S {
    fn tag(&self) -> u32 {
        self.0
    }
}
impl Tag for Box<S> {
    fn tag(&self) -> u32 {
        self.0 + 100
    }
}
pub fn f(b: Box<S>) -> u32 {
    b.tag()
}
