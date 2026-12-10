// rustc's effective visibility of the generated types and of the classes of the crate's traits
// (visibility.txt): rustc reaches an impl when its trait and its self type are reachable, so the
// interface guard reads these lines for the generated instances.
pub struct Shown(pub u8);

struct Kept(u8);

pub enum Choice {
    A,
    B(u8),
}

pub trait Open {
    fn open(&self) -> u8;
}

trait Closed {
    fn closed(&self) -> u8;
}

pub trait Source {
    type Out;
    fn get(&self) -> Self::Out;
}

impl Open for Shown {
    fn open(&self) -> u8 {
        self.0
    }
}

impl Closed for Kept {
    fn closed(&self) -> u8 {
        self.0
    }
}

impl Source for Shown {
    type Out = u8;
    fn get(&self) -> u8 {
        self.0
    }
}

// The bound fixes the associated type: its class Source.Out_U8 has the visibility of Source.
pub fn pick<T: Source<Out = u8>>(t: &T) -> u8 {
    t.get()
}

pub fn f(s: &Shown, c: Choice) -> u8 {
    let k = Kept(1);
    let b = match c {
        Choice::A => 0,
        Choice::B(x) => x,
    };
    s.open() + k.closed() + b + pick(s)
}
