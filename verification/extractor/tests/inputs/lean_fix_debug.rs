// A Debug impl that formats a smaller value of its own type: the method reaches itself through
// the instance of its own impl, which the format machinery keeps in an Argument value. The
// tactic does not prove a body monotone when the function of its fixed point is kept in data,
// so the Lean build fails at the body's monotonicity theorem, whose doc names this function.
use core::fmt;

pub struct Count(pub u64);

impl fmt::Debug for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            write!(f, "0")
        } else {
            write!(f, "{} {:?}", self.0, Count(self.0 - 1))
        }
    }
}

pub fn f(n: u64) -> String {
    format!("{:?}", Count(n))
}
