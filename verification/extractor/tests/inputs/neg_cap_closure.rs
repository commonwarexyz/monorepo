// A closure that reads the capacity, called twice.
pub fn f(v: &Vec<u64>) -> bool {
    let c = || v.capacity();
    c() == c()
}
