// The cell changes behind the shared reference r. A shared reference is a copy of the value,
// so the read through r would not see the change.
use std::cell::Cell;

pub fn f() -> u64 {
    let c = Cell::new(1u64);
    let r = &c;
    c.set(2);
    r.get()
}
