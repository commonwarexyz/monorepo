// The provided method inside the body of a closure: the closure's body is a function of its own,
// whose calls the rule checks as those of any other body.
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
    let g = |x: Loud| Boom.fold(x, |acc, _| acc);
    g(l)
}
