//! A struct that carries a mutable reference, passed whole to another call. Refused: the
//! carrier is taken apart where the call returns it.

pub struct Slot<'a> {
    pub value: &'a mut u64,
}

struct One {
    x: u64,
}

impl One {
    fn slot(&mut self) -> Slot<'_> {
        Slot { value: &mut self.x }
    }
}

fn set(s: Slot<'_>) {
    *s.value = 7;
}

pub fn f() -> u64 {
    let mut o = One { x: 1 };
    set(o.slot());
    o.x
}
