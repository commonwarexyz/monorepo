// The iterator is used up by a loop while an item it lent before is live. The loop changes the
// collection through the later items, so the write through the first one is rejected.
pub fn f(v: &mut [u64; 3]) {
    let mut it = v.iter_mut();
    let a = it.next().unwrap();
    for x in it {
        *x = 0;
    }
    *a = 1;
}
