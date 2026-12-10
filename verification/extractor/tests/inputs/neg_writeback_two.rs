// The callee returns two mutable references into one argument. One write-back function
// cannot serve both.
pub fn f(v: &mut [u64]) {
    let (a, b) = v.split_at_mut(1);
    a[0] = 1;
    b[0] = 2;
}
