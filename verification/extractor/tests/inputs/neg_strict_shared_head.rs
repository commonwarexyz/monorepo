// rustc chooses impl Default for [u8; 4], four zeros. Lean's goal Default (Array U8) meets the hand
// model of impl Default for Vec<T>, an empty array (models SharedHeadModel.lean): no model of the
// array impl exists, and Lean's search would take the Vec model.
pub fn f() -> [u8; 4] {
    Default::default()
}
