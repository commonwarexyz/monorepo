use crate::types::Height;
use commonware_utils::{Acknowledgement, futures::OptionFuture};
use futures::FutureExt;
use pin_project::pin_project;
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// A pending acknowledgement from the application for a block at the contained height.
#[pin_project]
pub(super) struct PendingAck<A: Acknowledgement> {
    pub(super) height: Height,
    #[pin]
    pub(super) receiver: A::Waiter,
}

impl<A: Acknowledgement> Future for PendingAck<A> {
    type Output = <A::Waiter as Future>::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.project().receiver.poll(cx)
    }
}

/// Tracks in-flight application acknowledgements with FIFO semantics.
pub(super) struct PendingAcks<A: Acknowledgement> {
    current: OptionFuture<PendingAck<A>>,
    queue: VecDeque<PendingAck<A>>,
    max: usize,
}

impl<A: Acknowledgement> PendingAcks<A> {
    /// Creates a new pending-ack tracker with a maximum in-flight capacity.
    pub(super) fn new(max: usize) -> Self {
        Self {
            current: None.into(),
            queue: VecDeque::with_capacity(max),
            max,
        }
    }

    /// Drops the current ack and all queued acks.
    pub(super) fn clear(&mut self) {
        self.current = None.into();
        self.queue.clear();
    }

    /// Drops pending acks at or below `height` while preserving queued acks strictly above it.
    pub(super) fn retain_above(&mut self, height: Height) {
        if self
            .current
            .as_ref()
            .is_some_and(|ack| ack.height <= height)
        {
            self.current = None.into();
        }
        while self.queue.front().is_some_and(|ack| ack.height <= height) {
            self.queue.pop_front();
        }
        if self.current.is_none()
            && let Some(next) = self.queue.pop_front()
        {
            self.current.replace(next);
        }
    }

    /// Returns the currently armed ack future (if any) for `select_loop!`.
    pub(super) const fn current(&mut self) -> &mut OptionFuture<PendingAck<A>> {
        &mut self.current
    }

    /// Returns whether we can dispatch another block without exceeding capacity.
    pub(super) fn has_capacity(&self) -> bool {
        let reserved = usize::from(self.current.is_some());
        self.queue.len() < self.max - reserved
    }

    /// Returns the next height to dispatch while preserving sequential order.
    pub(super) fn next_dispatch_height(&self, start_height: Height) -> Height {
        self.queue
            .back()
            .map(|ack| ack.height.next())
            .or_else(|| self.current.as_ref().map(|ack| ack.height.next()))
            .unwrap_or(start_height)
    }

    /// Enqueues a newly dispatched ack, arming it immediately when idle.
    pub(super) fn enqueue(&mut self, ack: PendingAck<A>) {
        if self.current.is_none() {
            self.current.replace(ack);
            return;
        }
        self.queue.push_back(ack);
    }

    /// Returns metadata for a completed current ack and arms the next queued ack.
    pub(super) fn complete_current(
        &mut self,
        result: <A::Waiter as Future>::Output,
    ) -> (Height, <A::Waiter as Future>::Output) {
        let PendingAck { height, .. } = self.current.take().expect("ack state must be present");
        if let Some(next) = self.queue.pop_front() {
            self.current.replace(next);
        }
        (height, result)
    }

    /// If the current ack is already resolved, takes it and arms the next ack.
    pub(super) fn pop_ready(&mut self) -> Option<(Height, <A::Waiter as Future>::Output)> {
        let pending = self.current.as_mut()?;
        let result = Pin::new(&mut pending.receiver).now_or_never()?;
        Some(self.complete_current(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Height;
    use commonware_utils::acknowledgement::Exact;

    fn pending_ack(height: u64) -> (PendingAck<Exact>, Exact) {
        let (ack, receiver) = Exact::handle();
        (
            PendingAck {
                height: Height::new(height),
                receiver,
            },
            ack,
        )
    }

    #[test]
    fn enqueue_tracks_capacity_and_fifo_ready_order() {
        let mut pending = PendingAcks::<Exact>::new(2);
        assert!(pending.has_capacity());
        assert_eq!(pending.next_dispatch_height(Height::new(8)), Height::new(8));

        let (first, first_ack) = pending_ack(8);
        pending.enqueue(first);
        assert!(pending.has_capacity());
        assert_eq!(pending.next_dispatch_height(Height::new(8)), Height::new(9));

        let (second, second_ack) = pending_ack(9);
        pending.enqueue(second);
        assert!(!pending.has_capacity());
        assert_eq!(
            pending.next_dispatch_height(Height::new(8)),
            Height::new(10)
        );

        second_ack.acknowledge();
        assert!(pending.pop_ready().is_none());

        first_ack.acknowledge();
        let (height, result) = pending.pop_ready().expect("first ack should be ready");
        assert_eq!(height, Height::new(8));
        assert!(result.is_ok());

        let (height, result) = pending
            .pop_ready()
            .expect("queued ready ack should be armed next");
        assert_eq!(height, Height::new(9));
        assert!(result.is_ok());
        assert!(pending.has_capacity());
    }

    #[test]
    fn clear_drops_all_pending_acks() {
        let mut pending = PendingAcks::<Exact>::new(2);
        let (first, first_ack) = pending_ack(3);
        let (second, second_ack) = pending_ack(4);
        pending.enqueue(first);
        pending.enqueue(second);
        assert!(!pending.has_capacity());

        pending.clear();
        first_ack.acknowledge();
        second_ack.acknowledge();

        assert!(pending.pop_ready().is_none());
        assert!(pending.has_capacity());
        assert_eq!(
            pending.next_dispatch_height(Height::new(10)),
            Height::new(10)
        );
    }

    #[test]
    fn retain_above_drops_acks_at_or_below_height() {
        let mut pending = PendingAcks::<Exact>::new(4);
        let (third, third_ack) = pending_ack(3);
        let (fourth, fourth_ack) = pending_ack(4);
        let (fifth, fifth_ack) = pending_ack(5);
        let (sixth, sixth_ack) = pending_ack(6);
        pending.enqueue(third);
        pending.enqueue(fourth);
        pending.enqueue(fifth);
        pending.enqueue(sixth);
        assert!(!pending.has_capacity());

        // Retaining above 4 drops the current ack at 3 and the queued ack at 4.
        pending.retain_above(Height::new(4));
        third_ack.acknowledge();
        fourth_ack.acknowledge();
        assert!(pending.pop_ready().is_none());
        assert!(pending.has_capacity());
        assert_eq!(pending.next_dispatch_height(Height::new(5)), Height::new(7));

        // The acks at 5 and 6 are kept in order, with 5 armed as the current ack.
        fifth_ack.acknowledge();
        let (height, result) = pending.pop_ready().expect("ack at 5 should be armed");
        assert_eq!(height, Height::new(5));
        assert!(result.is_ok());
        assert_eq!(pending.next_dispatch_height(Height::new(6)), Height::new(7));

        // Retaining above the highest ack drops everything.
        let (seventh, seventh_ack) = pending_ack(7);
        pending.enqueue(seventh);
        pending.retain_above(Height::new(7));
        sixth_ack.acknowledge();
        seventh_ack.acknowledge();
        assert!(pending.pop_ready().is_none());
        assert!(pending.has_capacity());
        assert_eq!(pending.next_dispatch_height(Height::new(8)), Height::new(8));
    }
}
