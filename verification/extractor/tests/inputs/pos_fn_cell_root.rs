// A root that calls an Fn twice. The caller can pass a closure that counts its calls in a cell,
// so the second call can answer differently: the parameter is an FnSt whose state and effects
// go through both calls.
pub fn f<F: Fn() -> u64>(g: F) -> bool {
    g() == g()
}
