// A root that calls its FnMut parameter once: no later call could see a changed state.
pub fn f<F: FnMut() -> u64>(mut g: F) -> u64 {
    g()
}
