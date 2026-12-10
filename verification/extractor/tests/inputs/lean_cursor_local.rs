// A function moves its mutable slice parameter into a local and re-points the local at its own
// tail. The local is the cursor, and the caller's slice comes back through it.
pub fn f(buf: &mut [u8]) -> usize {
    let mut rest = buf;
    let mut n = 0;
    while rest.len() >= 2 {
        rest[0] = 9;
        rest = &mut rest[2..];
        n += 1;
    }
    n
}
