// A Pin over a pointer whose target is itself and whose DerefMut panics: Rust panics before
// any poll, the Lean goals of the impl at the Pin and of its target agree. Refused.
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct MyPtr(pub u32);
impl Deref for MyPtr {
    type Target = MyPtr;
    fn deref(&self) -> &MyPtr { self }
}
impl DerefMut for MyPtr {
    fn deref_mut(&mut self) -> &mut MyPtr { panic!() }
}
impl Future for MyPtr {
    type Output = u32;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> { Poll::Ready(self.0) }
}
pub async fn f(x: MyPtr) -> u32 {
    let p: Pin<MyPtr> = Pin::new(x);
    p.await
}
