// A stored body that awaits a stored future of its own output type: the table of that type
// would name itself, so it is refused.
use core::future::Future;
use core::pin::Pin;

pub type Stored = Pin<Box<dyn Future<Output = u64>>>;

pub fn leaf() -> Stored {
    Box::pin(async { 1 })
}

pub fn f() -> Stored {
    Box::pin(async {
        let inner = leaf();
        inner.await + 1
    })
}
