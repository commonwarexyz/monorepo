//! Default for (U, T): the call binds the hand model of NAMED (Std/CoreInst.lean instDefaultProd),
//! not an uninterpreted stub, so a run returns the pair of defaults.
pub fn f() -> (u64, u64) {
    Default::default()
}
