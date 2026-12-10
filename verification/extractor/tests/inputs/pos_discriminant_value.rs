// The derived PartialEq of an enum compares discriminants through the intrinsic
// discriminant_value: a read of the discriminant rustc gives each variant, here with explicit
// and negative values.
#[derive(Clone, Copy, PartialEq)]
pub enum Location {
    Free,
    Small = -3,
    Main = 7,
}

pub fn f(a: Location, b: Location) -> bool {
    a == b
}
