//! A struct that carries two mutable references out of a call. Refused: a result holds exactly
//! one, into exactly one argument.

pub struct Pair<'a> {
    pub a: &'a mut u64,
    pub b: &'a mut u64,
}

struct Two {
    x: u64,
    y: u64,
}

impl Two {
    fn both(&mut self) -> Pair<'_> {
        Pair {
            a: &mut self.x,
            b: &mut self.y,
        }
    }
}

pub fn f() -> u64 {
    let mut t = Two { x: 1, y: 2 };
    let Pair { a, b } = t.both();
    *a = 5;
    *b = 6;
    t.x + t.y
}
