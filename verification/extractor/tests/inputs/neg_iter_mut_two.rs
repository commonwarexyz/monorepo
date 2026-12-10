// Two items of one mutable iterator are live at once. The first goes back into a state of the
// iterator that the second next replaced, so the write through it is rejected.
pub fn f(v: &mut [u64; 2]) {
    let mut it = v.iter_mut();
    let a = it.next().unwrap();
    let b = it.next().unwrap();
    *b = 2;
    *a = 1;
}
