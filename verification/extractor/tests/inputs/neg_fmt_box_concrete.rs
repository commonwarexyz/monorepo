// A Box of a concrete type of another crate formats that type: its impl is fixed and has no
// hand instance.
pub fn f(r: Result<u8, Box<core::num::ParseIntError>>) -> u8 {
    r.unwrap()
}
