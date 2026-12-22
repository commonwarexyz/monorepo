//! The completion of removal batches.

use crate::Error;
use commonware_utils::futures::Shared;
use futures::{FutureExt as _, future::BoxFuture};
use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

/// The completion of removal batches submitted through [crate::Storage::start_remove_many].
///
/// A batch can wait on a [Removal] through its `after` argument. A batch waiting on a completion
/// that never resolves stalls the storage operations queued behind it. [Removal::ready] cannot
/// create one. [Removal::submitted] can, so it requires its caller to pass the completion of a
/// batch already submitted.
///
/// Clones observe the same completion, and dropping one does not cancel its batch. A finished
/// removal reports its result to every holder, however often it is polled, peeked, or cloned.
#[derive(Clone)]
#[must_use = "dropping a removal discards its batch's result"]
pub struct Removal {
    // Immediate success needs no future. A published result also lets a
    // holder drop its future and deregister its waker.
    completion: Option<Shared<BoxFuture<'static, Result<(), Error>>>>,
    // Both peek and poll can read a published result before the
    // producer wakes observers registered with the shared future.
    published: Option<Arc<OnceLock<Result<(), Error>>>>,
}

impl Removal {
    /// A removal that has already finished with `result`.
    pub fn ready(result: Result<(), Error>) -> Self {
        match result {
            Ok(()) => Self {
                completion: None,
                published: None,
            },
            Err(error) => Self::submitted(futures::future::ready(Err(error))),
        }
    }

    /// The completion of a batch, reported by `completion`.
    ///
    /// The caller must have already submitted the batch, so `completion` resolves without further
    /// action from it. This is meant for [crate::Storage] implementations. The type does not
    /// check it, and a `completion` that never resolves stalls every batch that follows it.
    pub fn submitted(completion: impl Future<Output = Result<(), Error>> + Send + 'static) -> Self {
        Self {
            completion: Some(Shared::new(completion.boxed())),
            published: None,
        }
    }

    /// Observe an independently published outcome. Dropping the sender
    /// without publishing abandons the batch during shutdown.
    #[cfg(target_os = "linux")]
    #[commonware_macros::stability(ALPHA)]
    pub(super) fn published(
        outcome: Arc<OnceLock<Result<(), Error>>>,
        notification: impl Future + Send + 'static,
    ) -> Self {
        let published = Some(outcome.clone());

        // Even if the sender was dropped, a result published before
        // notification still belongs to every observer.
        let mut removal = Self::submitted(async move {
            let _ = notification.await;
            outcome.get().cloned().unwrap_or(Err(Error::Closed))
        });

        removal.published = published;
        removal
    }

    /// The result, if available without waiting. While another holder polls the shared
    /// future, this can return `None` even if the removal has just finished.
    pub fn peek(&self) -> Option<Result<(), Error>> {
        if let Some(outcome) = self.published.as_ref().and_then(|slot| slot.get()) {
            return Some(outcome.clone());
        }

        // The shared future records its result only when polled, so poll a clone once without
        // waiting. A holder that finds the completion busy meanwhile is woken again when this
        // poll ends, so it never depends on this clone polling a second time.
        self.completion
            .clone()
            .map_or(Some(Ok(())), |completion| completion.now_or_never())
    }
}

impl Future for Removal {
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(outcome) = self.published.as_ref().and_then(|slot| slot.get()).cloned() {
            // Deregister any waker from an earlier pending poll. Keep the
            // published result for subsequent polls and clones.
            self.completion = None;
            return Poll::Ready(outcome);
        }

        let Some(completion) = self.completion.as_mut() else {
            return Poll::Ready(Ok(()));
        };

        completion.poll_unpin(cx)
    }
}

impl fmt::Debug for Removal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Reading the result polls the completion, which formatting must not do.
        f.debug_struct("Removal").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Handle, Storage as _, storage::memory::Storage as MemoryStorage};
    use commonware_utils::channel::oneshot;
    use futures::executor::block_on;
    use std::{
        future::poll_fn,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        task::{Wake, Waker},
    };

    /// Whether `result` is the outcome `expected` names, comparing a failure by its message.
    fn same(result: &Result<(), Error>, expected: &Result<(), Error>) -> bool {
        match (result, expected) {
            (Ok(()), Ok(())) => true,
            (Err(error), Err(expected)) => error.to_string() == expected.to_string(),
            _ => false,
        }
    }

    /// A removal awaited through a mutable reference stays readable and usable from every
    /// holder: peek, a clone, and a batch following it all observe its result.
    #[test]
    fn test_awaited_by_reference_stays_usable() {
        for expected in [Ok(()), Err(Error::ReadFailed)] {
            block_on(async {
                let (sender, receiver) = oneshot::channel();
                let mut removal = Removal::submitted(Handle::from_receiver(receiver));
                sender.send(expected.clone()).unwrap();
                assert!(same(&(&mut removal).await, &expected));

                // Every later use observes the same result.
                assert!(same(&removal.peek().unwrap(), &expected));
                assert!(same(&removal.clone().await, &expected));

                // A batch following it removes its blob only if it succeeded.
                let storage = MemoryStorage::new();
                drop(storage.open("partition", b"blob").await.unwrap());
                let batch = vec![("partition".to_string(), b"blob".to_vec())];
                let following = storage.start_remove_many(batch, Some(removal)).await;
                assert!(same(&following.await, &expected));
                let remaining = storage.scan("partition").await.unwrap();
                assert_eq!(remaining.is_empty(), expected.is_ok());
            });
        }
    }

    /// A holder that polls while a peek is polling, and after the batch has already finished,
    /// is woken when the peek ends, although the peek itself never polls again.
    #[test]
    fn test_peek_racing_completion_wakes_waiter() {
        struct Wakes(AtomicUsize);
        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        // The completion pauses once, after its receiver has returned pending and before the
        // peek polling it has observed that.
        let (sender, mut receiver) = oneshot::channel::<Result<(), Error>>();
        let (paused, pausing) = mpsc::channel::<()>();
        let (resume, resuming) = mpsc::channel::<()>();
        let mut gate = Some((paused, resuming));
        let removal = Removal::submitted(poll_fn(move |cx| {
            let polled = Pin::new(&mut receiver).poll(cx);
            if polled.is_pending()
                && let Some((paused, resuming)) = gate.take()
            {
                paused.send(()).unwrap();
                resuming.recv().unwrap();
            }
            polled.map(|result| result.unwrap_or(Err(Error::Closed)))
        }));

        // A peek on another thread pauses inside its poll, and the batch finishes meanwhile.
        let peeker = std::thread::spawn({
            let removal = removal.clone();
            move || removal.peek()
        });
        pausing.recv().unwrap();
        sender.send(Ok(())).unwrap();

        // A waiter that polls now finds the completion busy.
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut waiter = removal;
        assert!(
            waiter
                .poll_unpin(&mut Context::from_waker(&waker))
                .is_pending()
        );

        // The peek ends without the result, and the waiter is woken to collect it.
        resume.send(()).unwrap();
        assert!(peeker.join().unwrap().is_none());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert!(matches!(block_on(waiter), Ok(())));
    }

    #[test]
    fn test_ready_is_finished() {
        for expected in [Ok(()), Err(Error::Closed)] {
            let mut removal = Removal::ready(expected.clone());
            assert!(same(&removal.peek().unwrap(), &expected));
            assert!(same(&block_on(&mut removal), &expected));
            assert!(same(&block_on(removal.clone()), &expected));
            assert!(same(&block_on(removal), &expected));
        }
    }
}
