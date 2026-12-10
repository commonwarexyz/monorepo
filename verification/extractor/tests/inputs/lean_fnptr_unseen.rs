//! A function made into a pointer in a function that the extraction does not generate (set
//! is no root and nothing generated calls it). Rust code can still store it, so the Lean type
//! of the pointer lists it, and the call through the field can run it. Rust: f() = 3.

struct Table {
    op: fn(u64) -> u64,
}

impl Table {
    fn new() -> Table {
        Table { op: inc }
    }

    fn set(&mut self) {
        self.op = triple;
    }
}

fn inc(x: u64) -> u64 {
    x + 1
}

fn triple(x: u64) -> u64 {
    x * 3
}

pub fn f() -> u64 {
    let t = Table::new();
    (t.op)(2)
}

pub fn g() -> u64 {
    let mut t = Table::new();
    t.set();
    (t.op)(2)
}
