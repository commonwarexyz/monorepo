// derive(Debug) hands each field to the formatter's builders as &dyn Debug, the record of
// the fmt of the impl rustc chose at the field, bound by name. lean/lean_debug_derive.lean
// states the texts that format!("{:?}") gives in the Rust program.
#[derive(Debug)]
pub struct Marker;

#[derive(Debug)]
pub struct Tup(pub u8, pub &'static str);

#[derive(Debug)]
pub struct Named {
    pub a: u64,
    pub b: Option<u8>,
}

#[derive(Debug)]
pub enum E {
    A,
    B(usize),
    C { x: u8 },
    D(&'static str, &'static str),
}

#[derive(Debug)]
pub struct Six {
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub d: u8,
    pub e: u8,
    pub f: u16,
}

#[derive(Debug)]
pub struct Wrap<T>(pub T);

#[derive(Debug)]
pub struct List(pub Vec<u16>, pub bool);

pub fn f() -> String {
    format!("{:?}", Marker)
}

pub fn tup(t: &Tup) -> String {
    format!("{:?}", t)
}

pub fn named(n: &Named) -> String {
    format!("{:?}", n)
}

pub fn e(x: &E) -> String {
    format!("{:?}", x)
}

pub fn six(s: &Six) -> String {
    format!("{:?}", s)
}

pub fn wrap(w: &Wrap<Option<E>>) -> String {
    format!("{:?}", w)
}

pub fn list(l: &List) -> String {
    format!("{:?}", l)
}
