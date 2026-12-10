// The conversion of the &str binds the hand model of impl From<&str> for String by name, at
// the Lean goal From String String. The conversion of the String asks for impl<T> From<T> for
// T at the same goal, where that binding would stand for it.
pub fn both<A: Into<String>, B: Into<String>>(a: A, b: B) -> (String, String) {
    (a.into(), b.into())
}

pub fn f(s: &str, t: String) -> (String, String) {
    both(s, t)
}
