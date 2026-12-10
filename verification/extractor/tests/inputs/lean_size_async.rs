//! A size binder in the body of an async fn and of a closure: Vec::with_capacity of a type
//! parameter's type, which the maker of the body binds. Rust: f() = 3_002_004.

pub struct Item<A>(pub A, pub u8);

/// The body of an async fn takes the size of Item<A> from fill.
pub async fn fill<A: Clone>(a: A, n: usize) -> Vec<Item<A>> {
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        v.push(Item(a.clone(), i as u8));
    }
    v
}

/// A closure takes the size of A from make.
pub fn make<A>(n: usize) -> usize {
    let build = |k: usize| {
        let v: Vec<A> = Vec::with_capacity(k);
        v.len() + 1
    };
    build(n) + build(n + 1)
}

/// An async block in a generic fn, awaited by its maker.
pub async fn twice<A: Clone>(a: A) -> usize {
    let inner = async move {
        let mut v: Vec<A> = Vec::with_capacity(2);
        v.push(a.clone());
        v.push(a);
        v.len()
    };
    inner.await
}

pub async fn f() -> usize {
    let v = fill(7u64, 3).await;
    let w = fill((1u16, 2u32), 2).await;
    v.len() * 1_000_000 + w.len() * 1000 + make::<u8>(1) + twice(9u32).await
}
