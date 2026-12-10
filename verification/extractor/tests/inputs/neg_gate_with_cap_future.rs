// Every future with one output type is one Lean type, Future T, whatever it captures. The
// model would give futures of different sizes one panic condition.
pub fn f(n: usize) -> usize {
    let mut v = Vec::with_capacity(n);
    v.push(async { 1u8 });
    v.len()
}
