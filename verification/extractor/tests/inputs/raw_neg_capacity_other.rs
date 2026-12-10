// The reached shape of Subscription::select (cache.rs): a capacity read through a mutable
// reference steers a prune. The caller keeps the vector, and its next call reads it again.
pub fn f(v: &mut Vec<(usize, usize)>, x: (usize, usize)) {
    if v.len() == v.capacity() {
        v.retain(|&(_, r)| r != 0);
        v.reserve(v.len());
    }
    v.push(x);
}
