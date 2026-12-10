//! Option::xor, a function of core that no hand model defines: refused at the call (stubgen.rs
//! no_model).
pub fn f(a: Option<u8>, b: Option<u8>) -> Option<u8> {
    a.xor(b)
}
