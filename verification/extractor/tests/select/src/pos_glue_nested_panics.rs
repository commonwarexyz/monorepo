// A struct whose first field is a struct whose two fields panic when they drop. The inner drop
// glue drops a, which panics, then b, which panics while that panic unwinds: the process aborts
// inside the inner glue, before the outer glue drops y. The log at the abort is 12, in Rust
// (lib.rs) and in the model (tests/lean/select_pos_glue_nested_panics.lean).
use crate::common::Loud;
use core::sync::atomic::AtomicUsize;

pub struct Inner<'a> {
    pub a: Loud<'a>,
    pub b: Loud<'a>,
}

pub struct Outer<'a> {
    pub x: Inner<'a>,
    pub y: Loud<'a>,
}

pub fn f(log: &AtomicUsize) {
    let a = Loud { log, id: 1, boom: true };
    let b = Loud { log, id: 2, boom: true };
    let y = Loud { log, id: 3, boom: false };
    drop(Outer { x: Inner { a, b }, y });
}
