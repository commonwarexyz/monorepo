// A Pin over another pointer as the type argument of a Future bound: rustc picks core's impl
// Future for Pin<P>, which polls the target of P through its DerefMut (here a panic). The Lean
// goals of that impl and of its target agree, since the target is the pointer itself. Refused.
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

pub struct Wrap<F: Future<Output = u32>>(pub F);

fn keep<F: Future<Output = u32>>(w: Wrap<F>) -> Wrap<F> {
    w
}

pub fn f(x: MyPtr) -> u32 {
    let w = keep(Wrap(Pin::new(x)));
    Pin::into_inner(w.0).0
}
