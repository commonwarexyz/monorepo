// A struct whose fields log when they drop, the first two then panic. Its drop glue drops each
// field with a drop call of its own: the drop of a panics, the drop of b panics while that panic
// unwinds, and the process aborts before c drops. The log at the abort is 12, in Rust (lib.rs)
// and in the model (tests/lean/select_pos_glue_panics.lean).
use crate::common::Loud;
use core::sync::atomic::AtomicUsize;

pub struct Three<'a> {
    pub a: Loud<'a>,
    pub b: Loud<'a>,
    pub c: Loud<'a>,
}

pub fn f(log: &AtomicUsize) {
    let a = Loud { log, id: 1, boom: true };
    let b = Loud { log, id: 2, boom: true };
    let c = Loud { log, id: 3, boom: false };
    drop(Three { a, b, c });
}
