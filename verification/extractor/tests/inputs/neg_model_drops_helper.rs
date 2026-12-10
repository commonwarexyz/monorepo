// A generic helper of this crate hands the value it owns to a hand model that takes no destructor
// of it: the rule holds at the helper, whatever its callers give it.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub mod ext {
    pub fn keep<T>(_x: T) {}
}

pub fn hand<T>(x: T) {
    ext::keep(x)
}

pub fn f(l: Loud) {
    hand(l)
}
