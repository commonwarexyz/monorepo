//! A Shared over a boxed future made from a ticket, as Completion (runtime buffer/mod.rs):
//! the owner is a ticket whose drop runs nothing observable, so no destructor is skipped.
use futures_util::future::{BoxFuture, Shared};

pub struct Completion(pub Shared<BoxFuture<'static, Result<(), ()>>>);

pub async fn f(c: &Completion) -> Result<(), ()> {
    c.0.clone().await
}
