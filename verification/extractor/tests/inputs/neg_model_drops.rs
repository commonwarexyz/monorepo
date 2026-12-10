// A hand model of a function that owns a value of T and takes no destructor of T: Rust drops the
// value where the function does not move it on, which the model cannot run.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub mod ext {
    pub fn keep<T>(_x: T) {}
}

pub fn f(l: Loud) {
    ext::keep(l)
}
