//! PartialOrd for Option<T>, an impl of core that no hand instance models: its stub leaves the
//! comparisons uninterpreted. Refused at the use (overlap.rs resolve).
pub fn f(a: u8, b: u8) -> bool {
    Some(a) < Some(b)
}
