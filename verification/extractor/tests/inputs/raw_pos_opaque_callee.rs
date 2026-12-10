// A function the configuration makes opaque is declared, also when the caller is analysed
// for raw memory. Its body is never translated.
pub fn f(x: &u64) -> u64 {
    ext::g(x)
}
pub mod ext {
    pub fn g(x: &u64) -> u64 {
        *x + 1
    }
}
