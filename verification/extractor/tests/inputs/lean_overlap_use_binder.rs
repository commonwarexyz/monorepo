// Vec<T> and &[T] are both Array T in Lean, so an instance of the impl for &[T] would match
// both uses of get just as the impl for Vec<T> does. The impl for &[T] is an impl of this
// crate for a reference, which Lean writes as its content: its use is refused.
pub trait Marker {
    fn mark(&self) -> u32;
}

pub trait Tag {
    fn tag(&self) -> u32;
}

impl<T> Tag for Vec<T> {
    fn tag(&self) -> u32 {
        1
    }
}

impl<T: Marker> Tag for &[T] {
    fn tag(&self) -> u32 {
        2
    }
}

fn get<X: Tag>(x: X) -> u32 {
    x.tag()
}

pub fn f<T: Marker>(v: Vec<T>, s: &[T]) -> u32 {
    get(v) + get(s)
}
