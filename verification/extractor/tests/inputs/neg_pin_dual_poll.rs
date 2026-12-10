// A Pin over a pointer that is a future itself and derefs to another future: Rust polls the
// target (200) through DerefMut, the pointer's own poll (100) never runs. Refused: Lean writes
// the Pin as its pointer and would poll the pointer.
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct OtherFut;
impl Future for OtherFut {
    type Output = u32;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> { Poll::Ready(200) }
}
pub struct DualPtr { pub inner: OtherFut }
impl Deref for DualPtr {
    type Target = OtherFut;
    fn deref(&self) -> &OtherFut { &self.inner }
}
impl DerefMut for DualPtr {
    fn deref_mut(&mut self) -> &mut OtherFut { &mut self.inner }
}
impl Future for DualPtr {
    type Output = u32;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> { Poll::Ready(100) }
}
pub async fn f() -> u32 {
    let p: Pin<DualPtr> = Pin::new(DualPtr { inner: OtherFut });
    p.await
}
