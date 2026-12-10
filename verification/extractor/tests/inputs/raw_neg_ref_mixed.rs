// One local filled with a reference from a raw pointer on one path and an ordinary reference
// on the other has no single Lean type.
pub struct Record { pub n: u64 }
pub fn f(c: bool, p: *const Record, local: &Record) -> u64 {
    let x = if c { unsafe { &*p } } else { local };
    x.n
}
