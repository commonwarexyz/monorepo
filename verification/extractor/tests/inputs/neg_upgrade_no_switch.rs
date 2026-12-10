// Weak::upgrade in a crate without the memory switch arc, where no Arc counts.
pub fn f(w: &std::sync::Weak<u64>) -> bool {
    w.upgrade().is_some()
}
