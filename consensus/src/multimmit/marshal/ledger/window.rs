//! The ordered window between application dispatch and acknowledgement.
//!
//! Only the oldest waiter can advance the cut. A later handle may already
//! have completed when it reaches the front. Metadata persists the cut separately.

use super::{
    Error, failed,
    order::{Boundary, Slot},
};
use crate::multimmit::{
    marshal::{store::meta::Ack, types::Cause},
    types::BlockRef,
};
use commonware_cryptography::Digest;
use commonware_utils::acknowledgement::{Acknowledgement as _, Exact, ExactWaiter};
use std::{collections::VecDeque, future::pending};

enum Owed<D: Digest> {
    Slot(Slot<D>),
    Boundary(Boundary<D>),
}

pub(super) struct DeliveryWindow<D: Digest> {
    delivered: Vec<BlockRef<D>>,
    acked: Ack<D>,
    pending: VecDeque<(Owed<D>, ExactWaiter)>,
}

impl<D: Digest> DeliveryWindow<D> {
    pub(super) fn new(acked: Ack<D>) -> Self {
        Self {
            delivered: acked.emitted.clone(),
            acked,
            pending: VecDeque::new(),
        }
    }

    pub(super) fn tips(&self) -> &[BlockRef<D>] {
        &self.delivered
    }

    pub(super) fn index(&self) -> u64 {
        self.delivered
            .iter()
            .map(|block| block.height().get())
            .sum()
    }

    pub(super) const fn acknowledged(&self) -> &Ack<D> {
        &self.acked
    }

    pub(super) fn outstanding(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn block(&mut self, slot: Slot<D>) -> Exact {
        self.delivered[slot.chain()] = slot.block.expect("dispatched positions are resolved");
        self.push(Owed::Slot(slot))
    }

    pub(super) fn boundary(&mut self, boundary: Boundary<D>) -> Exact {
        self.push(Owed::Boundary(boundary))
    }

    fn push(&mut self, owed: Owed<D>) -> Exact {
        let (ack, waiter) = Exact::handle();
        self.pending.push_back((owed, waiter));
        ack
    }

    /// Keeps the waiter in the queue until it completes, including across canceled selects.
    pub(super) async fn acknowledge(&mut self) -> Result<(), Error> {
        let Some((_, waiter)) = self.pending.front_mut() else {
            return pending().await;
        };
        waiter.await.map_err(|_| failed(Cause::Acknowledgement))?;
        let (owed, _) = self
            .pending
            .pop_front()
            .expect("the oldest acknowledgement is ready");
        match owed {
            Owed::Slot(slot) => {
                self.acked.emitted[slot.chain()] =
                    slot.block.expect("acknowledged positions are resolved");
                // Completing a record's opening leaves its boundary owed.
                if self.acked.history != slot.history {
                    self.acked.history = slot.history;
                    self.acked.closed = false;
                }
                if self.acked.ordered.as_slice() != &*slot.ordered {
                    self.acked.ordered = slot.ordered.to_vec();
                }
            }
            Owed::Boundary(boundary) => {
                self.acked.history = boundary.record;
                if self.acked.ordered.as_slice() != &*boundary.tips {
                    self.acked.ordered = boundary.tips.to_vec();
                }
                self.acked.closed = true;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_runtime::{Runner as _, deterministic};

    #[test]
    fn a_later_boundary_cannot_free_a_slot_before_the_first_ack() {
        deterministic::Runner::default().start(|_| async {
            let mut window = DeliveryWindow::new(Ack {
                history: Sha256::hash(&[b"base"]),
                emitted: vec![],
                ordered: vec![],
                closed: true,
            });
            let boundary = |name: &[u8]| Boundary {
                record: Sha256::hash(&[name]),
                tips: [].into(),
                through: 0,
            };
            let first = window.boundary(boundary(b"first"));
            let second = window.boundary(boundary(b"second"));
            second.acknowledge();
            assert!(futures::poll!(Box::pin(window.acknowledge())).is_pending());
            assert_eq!(window.outstanding(), 2);
            first.acknowledge();
            window.acknowledge().await.unwrap();
            assert_eq!(window.acknowledged().history, boundary(b"first").record);
            assert_eq!(window.outstanding(), 1);
            window.acknowledge().await.unwrap();
            assert_eq!(window.acknowledged().history, boundary(b"second").record);
            assert_eq!(window.outstanding(), 0);
        });
    }
}
