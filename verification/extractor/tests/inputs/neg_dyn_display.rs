// Only an unsizing to &dyn Debug has a model: a reference unsized to any other trait object
// is refused where it is made.
use std::fmt::Display;

pub fn f(x: &u8) -> String {
    let d: &dyn Display = x;
    format!("{}", d)
}
