// An enum whose variants hold nothing with a destructor drops with pure (), and a QuietDrop
// instance says so.
pub enum Kind {
    A,
    B(u8),
}

pub fn f(k: Kind) -> u8 {
    match k {
        Kind::A => 0,
        Kind::B(x) => x,
    }
}
