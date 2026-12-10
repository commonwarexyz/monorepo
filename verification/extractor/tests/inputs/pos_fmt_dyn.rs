// The derived Debug of an error that holds a boxed trait object formats it through std's impls
// for &T and Box<T>, which format the pointee, and then through the vtable: the impl of the type
// behind it, chosen at run time. Its model is the uninterpreted fmt of the class.
#[derive(Debug)]
pub enum E {
    Plain(u8),
    Wrapped(&'static str, Box<dyn core::error::Error + Send + Sync>),
}

pub fn f(r: Result<u8, E>) -> u8 {
    r.unwrap()
}
