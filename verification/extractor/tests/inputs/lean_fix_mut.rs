// A function that calls itself with a mutable reference: each nested call returns the new value
// of the referent, which the caller keeps.
pub fn sum(acc: &mut u64, n: u64) {
    if n > 0 {
        *acc += n;
        sum(acc, n - 1);
    }
}

pub fn f(n: u64) -> u64 {
    let mut acc = 0;
    sum(&mut acc, n);
    acc
}
