//! Two hidden result types in one signature, and a hidden type that borrows self. Rust:
//! f() = 6181.

pub trait Pair {
    fn two(&self) -> (impl Iterator<Item = u64>, impl Iterator<Item = u64>);
    fn view(&self) -> impl Iterator<Item = u64> + '_;
}

pub struct P(pub Vec<u64>);

impl Pair for P {
    fn two(&self) -> (impl Iterator<Item = u64>, impl Iterator<Item = u64>) {
        (0..2, 5..8)
    }

    fn view(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().copied()
    }
}

pub fn f() -> u64 {
    let mut v = Vec::new();
    v.push(10);
    v.push(20);
    v.push(30);
    let p = P(v);
    let (a, b) = p.two();
    let mut t = 0;
    for x in a {
        t += x;
    }
    for x in b {
        t += x * 10;
    }
    for x in p.view() {
        t += x * 100;
    }
    t
}
