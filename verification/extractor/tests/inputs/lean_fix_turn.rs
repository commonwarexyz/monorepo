// A function that calls itself with its two mutable arguments swapped, and reads one of them
// after the nested call wrote it. Rust: f() = 4231423142042031.
pub fn turn(a: &mut u64, b: &mut u64, n: u64) -> u64 {
    if n == 0 {
        return *a;
    }
    *a = *a * 10 + n;
    let r = turn(b, a, n - 1);
    r * 100 + *a
}

pub fn f() -> u64 {
    let mut x = 0;
    let mut y = 0;
    let r = turn(&mut x, &mut y, 4);
    r * 1000000 + x * 1000 + y
}
