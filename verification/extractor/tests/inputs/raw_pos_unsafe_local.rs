// An unsafe function of the crate is generated like any other.
unsafe fn twice(n: u64) -> u64 {
    n * 2
}
pub fn f(n: u64) -> u64 {
    unsafe { twice(n) }
}
