// A provided method of a hand class that a hand model defines as a function of its own owns a
// value of a type parameter: Iterator::fold owns its accumulator, and Rust drops it when next
// panics before the operation takes it. The model takes no destructor of B.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub struct Boom;

impl Iterator for Boom {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        panic!("next")
    }
}

pub fn f(l: Loud) -> Loud {
    Boom.fold(l, |acc, _| acc)
}
