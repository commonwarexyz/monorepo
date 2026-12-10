// Each option carries a reference into one argument. The swap exchanges the references, so
// the write would go back into the wrong argument.
pub fn f(a: &mut Option<u64>, b: &mut Option<u64>) {
    let mut oa = a.as_mut();
    let mut ob = b.as_mut();
    std::mem::swap(&mut oa, &mut ob);
    if let Some(x) = oa {
        *x = 7;
    }
}
