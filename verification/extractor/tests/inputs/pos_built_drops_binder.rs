// The same function of another crate, whose model takes the destructor of T: accepted.
pub mod ext {
    pub fn make_two<T: Default>() -> (T, T) {
        (T::default(), T::default())
    }
}

pub struct Loud(pub u8);

impl Default for Loud {
    fn default() -> Self {
        Loud(0)
    }
}

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub fn f() -> (Loud, Loud) {
    ext::make_two()
}
