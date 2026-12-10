// A struct listed with other proof-side names and in another order (pos_fields_order.fields.toml):
// the structure has the fields of the section in its order, a constructor takes its arguments
// in that order (S.mk t6 t4 t5, the copies of z, x and y), and a method named like a proof-side
// name takes a prime.
pub struct S {
    a: u8,
    b: u8,
    c: u16,
}

impl S {
    pub fn first(&self) -> u8 {
        self.a
    }
}

pub fn f(x: u8, y: u8, z: u16) -> S {
    S { a: x, b: y, c: z }
}
