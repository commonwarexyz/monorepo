// The accumulator hidden behind an opaque type: the rule looks through impl Trait to the type
// that Rust drops.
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

pub fn mk() -> impl Sized {
    Loud(1)
}

pub fn f() {
    let _x = Boom.fold(mk(), |acc, _| acc);
}
