// The returned reference can point into either parameter. One write-back function cannot
// say which argument the new referent goes to.
pub fn f<'a>(a: &'a mut u64, b: &'a mut u64, first: bool) -> &'a mut u64 {
    if first {
        a
    } else {
        b
    }
}
