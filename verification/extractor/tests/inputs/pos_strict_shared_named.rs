// rustc chooses impl Default for Vec<T>. Its hand model meets the goal Default (Array U8), where the
// impls for [T; N] would meet too: the table NAMED binds the model by name.
pub fn f() -> Vec<u8> {
    Default::default()
}
