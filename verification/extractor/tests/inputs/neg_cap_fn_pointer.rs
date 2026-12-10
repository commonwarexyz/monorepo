// The root f reads the capacity. The root g takes f as a function pointer and calls it twice.
pub fn f(v: &Vec<u64>) -> usize {
    v.capacity()
}

pub fn g(v: &Vec<u64>) -> bool {
    let h: fn(&Vec<u64>) -> usize = f;
    h(v) == h(v)
}
