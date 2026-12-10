// A method of a trait without a default body is a field of the class, which takes no Cell
// instance. The trait alone is opaque here, as in a crate whose classes are generated, so the
// method itself is not, and it has no body to read.
pub trait Read: Sized {
    type Cfg;

    fn read_cfg(buf: &[u8], cfg: &Self::Cfg) -> Option<Self>;
}

pub fn f<T: Read>(buf: &[u8], cfg: &T::Cfg) -> Option<T> {
    T::read_cfg(buf, cfg)
}
