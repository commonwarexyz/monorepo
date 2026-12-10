//! Result::unwrap_or_default, a function of core that no hand model defines. A declaration in its
//! place would be uninterpreted: refused at the call (stubgen.rs no_model).
pub fn f(x: usize) -> u16 {
    u16::try_from(x).unwrap_or_default()
}
