//! Iterator::skip, a provided method of Iterator that no hand model defines, and Skip, whose
//! impl of Iterator replaces the trait's size_hint, (2, Some(2)) here, where the trait's default
//! is (0, None). The call of skip is refused first (stubgen.rs no_model).
pub fn f() -> (usize, Option<usize>) {
    [1u8, 2, 3].iter().skip(1).size_hint()
}
