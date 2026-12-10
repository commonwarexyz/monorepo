// A function that takes &T owns no T: its model needs no destructor of T.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub mod ext {
    pub fn peek<T>(_x: &T) {}
}

pub fn f(l: Loud) -> u8 {
    ext::peek(&l);
    l.0
}
