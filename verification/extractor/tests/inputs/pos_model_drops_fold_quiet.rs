// The same provided method at an accumulator whose drop runs no code: accepted.
pub struct Boom;

impl Iterator for Boom {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        panic!("next")
    }
}

pub fn f(n: u8) -> u8 {
    Boom.fold(n, |acc, x| acc.wrapping_add(x))
}
