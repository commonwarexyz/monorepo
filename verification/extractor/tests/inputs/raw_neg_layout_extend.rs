// Layout::extend has no row.
use std::alloc::Layout;
pub fn f(a: Layout, b: Layout) -> usize {
    a.extend(b).map(|(l, _)| l.size()).unwrap_or(0)
}
