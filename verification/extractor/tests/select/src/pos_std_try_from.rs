//! TryFrom<usize> for u16 (Std/CoreOps.lean): the value when it fits, else 7. The match is
//! generated code, so the run reaches no std function without a model.
pub fn f(x: usize) -> u16 {
    match u16::try_from(x) {
        Ok(v) => v,
        Err(_) => 7,
    }
}
