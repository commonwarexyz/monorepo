// rustc chooses impl Clone for Box<str>, which has no hand model. Box<str> is String in Lean, where
// the hand model of impl Clone for String applies (models SharedHeadModel.lean). The impl for
// String is a rival even where this crate names String for the first time: the hand models
// declare it.
pub fn f(b: Box<str>) -> Box<str> {
    b.clone()
}
