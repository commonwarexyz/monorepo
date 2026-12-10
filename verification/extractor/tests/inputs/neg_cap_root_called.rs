// The root f reads the capacity once. The root g calls f twice, so one run of g would draw
// two answers.
pub fn f(v: &Vec<u64>) -> usize {
    v.capacity()
}

pub fn g(v: &Vec<u64>) -> bool {
    f(v) == f(v)
}
