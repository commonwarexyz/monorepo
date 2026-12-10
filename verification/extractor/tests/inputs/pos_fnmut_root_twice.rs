// A root that calls its FnMut parameter twice. Its caller may pass a callable with state, so the
// parameter is an FnSt over a state type the caller picks, and each call threads the state.
pub fn f<F: FnMut() -> u64>(mut g: F) -> (u64, u64) {
    (g(), g())
}
