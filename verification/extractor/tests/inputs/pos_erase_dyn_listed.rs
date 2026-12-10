// The erased trait is listed under erased_objects with the reason that its impls have no
// effect: the trait object may go to the erased call.
pub trait Describe {
    fn describe(&self) -> u32;
}

pub struct Plain(pub u32);

impl Describe for Plain {
    fn describe(&self) -> u32 {
        self.0
    }
}

pub fn erased_sink(x: &dyn Describe) {
    let _ = x.describe();
}

pub fn f(p: &Plain) {
    erased_sink(p);
}
