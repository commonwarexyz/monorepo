// Panics whose messages format integers and a str only are plain panics: std's Display and
// Debug of those types write the message, end and never panic.
pub fn f(n: u64, s: &str) -> u64 {
    assert_eq!(n, 3, "n {} s {}", n, s);
    if n > 7 {
        panic!("{n} {s:?}");
    }
    n
}
