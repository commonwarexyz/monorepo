// Each drain borrows one vector. The swap exchanges the two handles, so each vector would
// be read back from the handle of the other.
pub fn f(a: &mut Vec<u64>, b: &mut Vec<u64>) -> usize {
    let mut da = a.drain(..);
    let mut db = b.drain(..);
    std::mem::swap(&mut da, &mut db);
    da.count()
}
