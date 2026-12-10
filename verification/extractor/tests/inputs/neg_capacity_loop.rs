// One capacity read inside a loop is a read per iteration. The model would draw a new
// answer each time, where Rust's answers agree for an unchanged vector.
pub fn f(v: Vec<u64>) -> bool {
    let mut i = 0;
    let mut c = 0;
    while i < 2 {
        c = v.capacity();
        i += 1;
    }
    c >= v.len()
}
