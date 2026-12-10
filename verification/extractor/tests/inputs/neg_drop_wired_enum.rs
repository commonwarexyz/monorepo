// An enum with a Drop impl whose drop method writes through self. Every field of a variant drops
// after the method, so any write through self is refused.
pub struct Loud(pub u8);

impl Drop for Loud {
    fn drop(&mut self) {}
}

pub enum Slot {
    Empty,
    Full(Loud),
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Slot::Full(l) = self {
            l.0 = 0;
        }
    }
}

pub fn f(s: Slot) -> bool {
    matches!(s, Slot::Empty)
}
