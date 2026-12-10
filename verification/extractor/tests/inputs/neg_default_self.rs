// The default body of a calls a through its trait. X replaces a, so Y's instance would set a
// from a body that needs the instance being defined: refused.
pub trait T {
    fn a(&self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.a(n - 1) + 1 }
    }
}

pub struct X;

pub struct Y;

impl T for X {
    fn a(&self, n: u64) -> u64 {
        n
    }
}

impl T for Y {}

pub fn f() -> u64 {
    Y.a(2) + X.a(1)
}
