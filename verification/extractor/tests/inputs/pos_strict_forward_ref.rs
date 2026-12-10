// rustc chooses impl BitOrAssign for u32 for the bound of or. Core's impl BitOrAssign<&u32> for
// u32 has the same Lean head, and its bitor_assign calls the impl for u32
// (forward_ref_op_assign): it is no rival.
fn or<T: core::ops::BitOrAssign>(mut x: T, y: T) -> T {
    x |= y;
    x
}

pub fn f(x: u32) -> u32 {
    or(x, 3)
}
