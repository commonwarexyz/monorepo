// uncounted_arc_drops names f: its Arc over a content whose drop runs code is accepted.
use std::sync::Arc;

pub struct Holder(pub Vec<u8>);

impl Drop for Holder {
    fn drop(&mut self) {}
}

pub fn f(a: Arc<Holder>) -> usize {
    a.0.len()
}
