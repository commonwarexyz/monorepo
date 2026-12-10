// A value whose drop runs no code needs no destructor.
pub mod ext {
    pub fn keep<T>(_x: T) {}
}

pub fn f(x: u8) {
    ext::keep(x)
}
