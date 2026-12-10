// A control: this input must extract. It guards the harness against rejecting everything.
pub fn f(x: &mut u64, n: u64) -> u64 {
    let mut i = 0;
    while i < n {
        *x += i;
        i += 1;
    }
    *x
}
