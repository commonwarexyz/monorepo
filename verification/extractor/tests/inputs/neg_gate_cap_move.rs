// Two reads of the capacity of one vector, the second after a move to another local. Rust
// gives one answer, so two draws would let the model differ from Rust.
pub fn f(v: Vec<u64>) -> (usize, usize) {
    let c1 = v.capacity();
    let t = v;
    let c2 = t.capacity();
    (c1, c2)
}
