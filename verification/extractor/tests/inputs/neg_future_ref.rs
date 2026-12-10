// Each future holds a mutable borrow. The swap goes through references to the futures and
// exchanges them, so each await would write the place of the other.
async fn set(x: &mut u64, v: u64) {
    *x = v;
}

pub async fn f(a: &mut u64, b: &mut u64) {
    let mut fa = set(a, 1);
    let mut fb = set(b, 2);
    std::mem::swap(&mut fa, &mut fb);
    fa.await;
    fb.await;
}
