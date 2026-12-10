// A root whose callable has state, for the cases xlend_b_* that import this crate (tests/run.sh,
// two crates). Its reqs.txt lists it with the index of that parameter ("lend" line).
pub fn fill<F: FnMut() -> u8>(mut make: F) -> u8 {
    make().wrapping_add(make())
}
