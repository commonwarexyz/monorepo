// Option::unwrap_or drops the default when the option holds a value. A Copy bound says the
// drop runs no code, but the model still takes the destructor of T, so the binder is there.
pub fn f<T: Copy>(o: Option<T>, d: T) -> T {
    o.unwrap_or(d)
}
