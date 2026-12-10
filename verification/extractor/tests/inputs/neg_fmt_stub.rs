// unwrap runs the Debug of the error on its panic path: ParseIntError's Debug has no hand model,
// and a declared instance would leave it uninterpreted.
pub fn f(s: &str) -> u32 {
    s.parse::<u32>().unwrap()
}
