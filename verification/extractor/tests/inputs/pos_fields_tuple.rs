// A tuple struct listed with its fields in the other order (pos_fields_tuple.fields.toml): the
// structure has _1 before _0, and both a constructor expression (T.mk t4 t3, the copies of y and
// x) and the constructor passed as a function take their arguments in that order.
pub struct T(pub u8, pub u16);

pub fn f(x: u8, y: u16) -> T {
    T(x, y)
}

fn apply<F: Fn(u8, u16) -> T>(f: F) -> T {
    f(7, 9)
}

pub fn via_ctor() -> T {
    apply(T)
}
