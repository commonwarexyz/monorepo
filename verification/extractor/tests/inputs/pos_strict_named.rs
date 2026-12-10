// rustc chose impl From<&str> for String, whose Lean goal From String String the hand model of
// impl<T> From<T> for T meets too: the conversion binds the hand model by name.
pub fn f(s: &str) -> String {
    s.into()
}
