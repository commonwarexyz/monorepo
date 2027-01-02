//! Keep one execution across a change of caller.
//!
//! ```text
//!   verify B     start [execute B ............]    cancel
//!   finalize B                resume -----------> seal on its own batches
//!   finalize C                start a separate execution
//! ```
//!
//! The worker runs under the actor so a canceled caller never leaves a
//! storage read suspended. A different fork gets its own slot immediately.

use commonware_cryptography::keccak256::Digest;
use commonware_utils::sync::{AsyncMutex, Mutex, OwnedAsyncMutexGuard};
use futures::future::{BoxFuture, MaybeDone, maybe_done};
use std::{pin::Pin, sync::Arc};

type Work<T> = MaybeDone<BoxFuture<'static, T>>;

struct Entry<T> {
    parent: Digest,
    block: Digest,
    work: Arc<AsyncMutex<Work<T>>>,
}

pub(super) struct Cache<T>(Mutex<Option<Entry<T>>>);

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<T: Send + 'static> Cache<T> {
    /// A concurrent consumer can claim the same output only once.
    /// A later caller without a result must use its own batches.
    pub(super) async fn run(
        &self,
        parent: Digest,
        block: Digest,
        start: impl FnOnce() -> BoxFuture<'static, T>,
    ) -> ResultSlot<T> {
        let work = {
            let mut slot = self.0.lock();
            if let Some(entry) = slot.as_ref()
                && entry.parent == parent
                && entry.block == block
            {
                Arc::clone(&entry.work)
            } else {
                let work = Arc::new(AsyncMutex::new(MaybeDone::Gone));
                *slot = Some(Entry {
                    parent,
                    block,
                    work: Arc::clone(&work),
                });
                work
            }
        };
        let mut guard = work.lock_owned().await;
        if matches!(*guard, MaybeDone::Gone) {
            *guard = maybe_done(start());
        }
        Pin::new(&mut *guard).await;
        ResultSlot(guard)
    }
}

pub(super) struct ResultSlot<T>(OwnedAsyncMutexGuard<Work<T>>);

impl<T> ResultSlot<T> {
    pub(super) fn get(&mut self) -> &mut T {
        Pin::new(&mut *self.0)
            .output_mut()
            .expect("worker finished")
    }

    pub(super) fn take(mut self) -> T {
        Pin::new(&mut *self.0)
            .take_output()
            .expect("worker finished")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::channel::oneshot;
    use futures::FutureExt as _;

    #[test]
    fn finalization_resumes_only_the_exact_execution() {
        deterministic::Runner::default().start(|_| async {
            let cache = Cache::default();
            let [a, b, c] = [1, 2, 3].map(|i| Digest::from([i; 32]));

            // Cancel verification after the worker starts but before it finishes.
            let (tx, rx) = oneshot::channel();
            let verify = cache.run(a, b, || async move { rx.await.unwrap() }.boxed());
            assert!(verify.now_or_never().is_none());
            tx.send(7).unwrap();

            // Lose the waiter once more while it is sealing the computed writes.
            let mut sealing = cache.run(a, b, || panic!("second execution")).await;
            assert_eq!(*sealing.get(), 7);
            drop(sealing);
            let finalization = cache.run(a, b, || panic!("second execution")).await;
            assert_eq!(finalization.take(), 7);

            // Neither the same height nor one matching digest suffices.
            let mut other = cache.run(a, c, || async { 9 }.boxed()).await;
            assert_eq!(*other.get(), 9);
            drop(other);
            assert_eq!(cache.run(b, c, || async { 10 }.boxed()).await.take(), 10);
        });
    }
}
