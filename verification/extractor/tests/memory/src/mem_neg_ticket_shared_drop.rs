//! The same Shared when the configuration does not say its drop runs nothing: its content's
//! drop runs code, so it stays hard error 16.
use futures_util::future::{BoxFuture, Shared};

pub struct Completion(pub Shared<BoxFuture<'static, Result<(), ()>>>);

pub async fn f(c: &Completion) -> Result<(), ()> {
    c.0.clone().await
}
