// A provided method of a hand class in a generic helper: the accumulator is a type parameter of
// the helper, whose drop may run code, so the rule holds at the helper's own call.
pub struct Boom;

impl Iterator for Boom {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        panic!("next")
    }
}

pub fn g<B>(b: B) -> B {
    Boom.fold(b, |acc, _| acc)
}

pub fn f(n: u8) -> u8 {
    g(n)
}
