// Vec<T> and &[T] are both Array T in Lean. The impl for &[T] needs Marker T, which the caller
// call_vec has as a binder, so Lean alone could take it for the impl for Vec<T> that rustc
// chose. The call passes the instance of the impl for Vec<T> by name.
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
        self[0].mark() + 2
    }
}

pub fn call_vec<T: Marker>(v: Vec<T>, x: &T) -> u32 {
    let _ = x.mark();
    v.tag()
}
