// The default body of a calls b, which the trait declares after it. X replaces a, so a is a
// field whose default body would be a function of the fields before it: refused.
pub trait T {
    fn a(&self) -> u64 {
        self.b() + 1
    }

    fn b(&self) -> u64;
}

pub struct X;

pub struct Y;

impl T for X {
    fn a(&self) -> u64 {
        0
    }

    fn b(&self) -> u64 {
        1
    }
}

impl T for Y {
    fn b(&self) -> u64 {
        2
    }
}

pub fn f() -> u64 {
    Y.a() + X.a()
}
