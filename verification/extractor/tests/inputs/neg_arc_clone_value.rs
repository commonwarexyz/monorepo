// The clone of an Arc taken as a function item: the calls on an Arc follow arcs.rs, which a
// call through the value would skip.
use std::sync::Arc;

pub fn f(a: &Arc<u8>) -> Arc<u8> {
    let clone = Arc::<u8>::clone;
    clone(a)
}
