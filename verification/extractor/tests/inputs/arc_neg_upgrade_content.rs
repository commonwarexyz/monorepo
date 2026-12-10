// Weak::upgrade of an Arc over u64, which does not count (memory switch arc, u64 not listed): its
// answer, whether a strong reference is left, is the sharing the content model cannot see.
pub fn f(w: &std::sync::Weak<u64>) -> bool {
    w.upgrade().is_some()
}
