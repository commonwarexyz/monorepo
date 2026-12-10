// A future shared through a lock by its awaiters: the first awaiter takes it out and runs it,
// and stores the output for the later ones. The future captures a Noisy, which logs when its
// body ends: once, whatever the number of awaiters.
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use futures::future::{join, BoxFuture};
use parking_lot::Mutex;

/// Where a shared future stands.
pub enum Stage<'a> {
    Idle(BoxFuture<'a, u64>),
    Running,
    Done(u64),
}

/// A shared future that returns 2 x + id.
pub fn idle<'a>(log: &'a AtomicUsize, id: usize, x: u64) -> Stage<'a> {
    let noisy = Noisy { log, id };
    Stage::Idle(Box::pin(async move {
        let noisy = noisy;
        x * 2 + noisy.id as u64
    }))
}

/// One awaiter. It runs the future if nobody did, else it returns the stored output. An awaiter
/// that finds the future running returns 0.
pub async fn get(stage: &Mutex<Stage<'_>>) -> u64 {
    let taken = core::mem::replace(&mut *stage.lock(), Stage::Running);
    match taken {
        Stage::Idle(fut) => {
            let v = fut.await;
            *stage.lock() = Stage::Done(v);
            v
        }
        Stage::Done(v) => {
            *stage.lock() = Stage::Done(v);
            v
        }
        Stage::Running => 0,
    }
}

/// Two awaiters of one shared future, joined.
pub async fn f(stage: &Mutex<Stage<'_>>) -> (u64, u64) {
    join(get(stage), get(stage)).await
}
