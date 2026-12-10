//! A Shared of another crate that is no ticket and has no hand model is a declared type. Its
//! drop is the uninterpreted unknown_drop, which skips no destructor. So the owner is accepted
//! although the drop of its content runs code.
use futures_util::future::{BoxFuture, Shared};

pub struct Fetch(pub Shared<BoxFuture<'static, u64>>, pub u64);

pub fn f(x: &Fetch) -> u64 {
    x.1
}
