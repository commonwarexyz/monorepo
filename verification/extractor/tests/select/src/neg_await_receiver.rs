// An await of a future whose model panics with its state as left: tokio's oneshot Receiver, whose
// model polls through PollFn.ofRust and whose drop runs code (it closes the channel and drops a
// value sent). The await model is not on AWAIT_HANDS_BACK, so in a body that unwind_edges
// selects the await is refused: Rust drops the receiver as it left it on the unwind edge of the
// await, and the model would drop it nowhere.
use crate::common::Loud;
use core::sync::atomic::AtomicUsize;

pub async fn f(log: &AtomicUsize) -> u64 {
    let _x = Loud { log, id: 9, boom: false };
    let (tx, rx) = tokio::sync::oneshot::channel::<u64>();
    let _ = tx.send(5);
    rx.await.unwrap_or(0)
}
