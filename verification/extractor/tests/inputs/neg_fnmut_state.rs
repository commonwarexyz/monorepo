// The closure adds to a counter that it holds by value, and it is called once per element.
// A closure value is its body applied to the captures as they were, so the count would
// start again at every call.
pub fn f(v: &[u64]) -> Vec<u64> {
    let mut acc = 0u64;
    v.iter().map(move |x| { acc += *x; acc }).collect()
}
