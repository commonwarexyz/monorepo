// The same, with the value of T inside a tuple the function owns.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub mod ext {
    pub fn keep_pair<T>(_x: (T, u8)) {}
}

pub fn f(l: Loud) {
    ext::keep_pair((l, 1))
}
