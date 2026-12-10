// A hand model that takes the destructor of the T it owns.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub mod ext {
    pub fn keep_drops<T>(_x: T) {}
}

pub fn f(l: Loud) {
    ext::keep_drops(l)
}
