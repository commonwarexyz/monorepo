// A closure that captures two mutable references. Its state would be two places.
fn visit(mut g: impl FnMut(u64)) {
    g(1);
}

pub fn f() -> u64 {
    let mut total = 0u64;
    let mut n = 0u64;
    visit(|v| {
        total += v;
        n += 1;
    });
    total + n
}
