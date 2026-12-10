// process::abort is M.abort, a crash.
pub fn f(n: usize) -> usize {
    if n > 10 {
        std::process::abort();
    }
    n
}
