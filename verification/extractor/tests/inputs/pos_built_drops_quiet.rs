// The same function without the destructor in its model, at a type whose drop runs no code:
// accepted.
pub mod ext {
    pub fn make_two<T: Default>() -> (T, T) {
        (T::default(), T::default())
    }
}

pub fn f() -> (u8, u8) {
    ext::make_two()
}
