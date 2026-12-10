// A function of another crate that makes two values of T by T::default, at a type parameter of
// a generic caller: the rule decides for every instantiation, so it is refused there.
pub mod ext {
    pub fn make_two<T: Default>() -> (T, T) {
        (T::default(), T::default())
    }
}

pub fn g<T: Default>() -> (T, T) {
    ext::make_two()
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
    g()
}
