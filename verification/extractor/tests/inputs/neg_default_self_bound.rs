// The default body of a clones Self under a bound of the method, which is no supertrait of
// the class. X replaces a, so Y's instance would set a from a body that needs the instance of
// Clone at Y, which no instance names: refused.
pub trait T {
    fn b(&self) -> u64;

    fn a(&self) -> u64
    where
        Self: Clone,
    {
        let c = self.clone();
        c.b() + 1
    }
}

#[derive(Clone)]
pub struct X;

#[derive(Clone)]
pub struct Y;

impl T for X {
    fn b(&self) -> u64 {
        1
    }

    fn a(&self) -> u64 {
        0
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
