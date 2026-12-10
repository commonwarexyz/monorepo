// rustc chose the impl of IntoIterator for &VecDeque<u64>, whose iterator borrows. The test models
// declare no instance of IntoIterator.Ref for it, so no instance can stand for that impl.
pub fn f(v: &std::collections::VecDeque<u64>) -> u64 {
    let mut s = 0;
    for x in v {
        s += *x;
    }
    s
}
