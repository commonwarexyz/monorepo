// Vec::with_capacity of a pair: the head binds MemSize to the 16 bytes rustc lays (u64, u8) out
// with, so the model panics where Rust does.
pub fn f(n: usize) -> usize {
    let v: Vec<(u64, u8)> = Vec::with_capacity(n);
    v.len()
}
