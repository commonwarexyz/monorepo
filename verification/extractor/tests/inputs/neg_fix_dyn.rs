// A method that reaches itself through a trait object of its own impl: the unsizing to dyn is
// refused where it is made, so no recursion goes through a trait object.
pub trait Step {
    fn step(&self, n: u64) -> u64;
}

pub struct Down;

impl Step for Down {
    fn step(&self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            let d: &dyn Step = self;
            d.step(n - 1) + 1
        }
    }
}

pub fn f(n: u64) -> u64 {
    Down.step(n)
}
