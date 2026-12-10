// A struct with a Drop impl whose drop method panics. Rust's drop glue still drops the fields
// after the method, each with a drop call of its own: a logs, b logs and panics while the panic
// of the method unwinds, and the process aborts before c drops. The log at the abort is 12, in
// Rust (lib.rs) and in the model (tests/lean/select_pos_glue_wired_panics.lean).
use crate::common::Loud;
use core::sync::atomic::AtomicUsize;

pub struct Wired<'a> {
    pub count: usize,
    pub a: Loud<'a>,
    pub b: Loud<'a>,
    pub c: Loud<'a>,
}

impl Drop for Wired<'_> {
    // The method changes only count, which has no destructor.
    fn drop(&mut self) {
        self.count += 1;
        panic!("the drop method panics");
    }
}

pub fn f(log: &AtomicUsize) {
    let a = Loud { log, id: 1, boom: false };
    let b = Loud { log, id: 2, boom: true };
    let c = Loud { log, id: 3, boom: false };
    drop(Wired { count: 0, a, b, c });
}
