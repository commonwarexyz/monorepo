// The impls of NAMED bound by name elaborate against the hand models: From<&str> for String and
// IntoIterator for Option<u8>.
pub fn f(s: &str, o: Option<u8>) -> (String, u8) {
    let mut n = 0u8;
    for x in o {
        n = x;
    }
    (s.into(), n)
}
