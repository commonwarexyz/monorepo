//! A struct field that holds a function pointer, called through the field. Rust: f() = 210.

struct Op {
    apply: fn(u64) -> u64,
    arg: u64,
}

fn inc(x: u64) -> u64 {
    x + 1
}

fn dbl(x: u64) -> u64 {
    x * 2
}

fn run(op: &Op) -> u64 {
    (op.apply)(op.arg)
}

pub fn f() -> u64 {
    let a = Op { apply: inc, arg: 1 };
    let b = Op { apply: dbl, arg: 5 };
    run(&a) * 100 + run(&b)
}
