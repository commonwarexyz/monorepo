// A derived Debug over a boxed trait object: the impl Debug of Box<T> formats the trait object
// through its vtable, whose fmt belongs to a type the object does not name. The generated
// instance with the trait object's type keeps the uninterpreted class default.
#[derive(Debug)]
pub enum Error {
    Plain(u8),
    Wrapped(&'static str, Box<dyn std::error::Error + Send + Sync>),
}

pub fn f(e: &Error) -> String {
    format!("{:?}", e)
}
