// Conversions into a wrapper that move or copy bytes: the identity in Lean is right.
use std::sync::Arc;
pub fn f(v: Vec<u32>, s: &[u32], t: String) -> (Arc<[u32]>, Arc<[u32]>, Box<str>) {
    (Arc::from(v), Arc::from(s), Box::from(t))
}
