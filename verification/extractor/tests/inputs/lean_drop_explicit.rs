// Values the model cannot look into drop through instances the generated files state: a
// trait object and an external type whose drop can run code drop with the uninterpreted
// destructor, an external type whose drop runs nothing drops with pure (). The fallback
// destructor is not visible, so a drop that has no instance does not build.
pub struct Holder<T> {
    pub err: Box<dyn std::error::Error>,
    pub heap: std::collections::BinaryHeap<T>,
    pub path: std::path::PathBuf,
}

pub fn f(h: Holder<String>) -> u64 {
    drop(h);
    1
}
