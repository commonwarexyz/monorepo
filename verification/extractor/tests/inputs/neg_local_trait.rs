// A local trait with methods. Extracting it as a class is not implemented, so its use must
// be reported until the trait is listed under opaque.
pub trait Size {
    fn size(&self) -> u64;
}

pub struct One;

impl Size for One {
    fn size(&self) -> u64 {
        1
    }
}

pub fn f(x: &One) -> u64 {
    x.size()
}
