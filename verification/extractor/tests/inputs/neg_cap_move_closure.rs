// A closure that owns the vector it captured reads it at every call: two calls read one
// vector twice.
pub fn f(v: Vec<u64>) -> bool {
    let c = move || v.capacity();
    c() == c()
}
