// The reference leaves the Option that carries it through expect. Its variable holds the
// referent and keeps the write-back, which runs after the write.
pub fn f(a: &mut Option<u64>) {
    let x = a.as_mut().expect("present");
    *x += 1;
}
