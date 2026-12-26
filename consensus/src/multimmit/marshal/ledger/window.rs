//! The ordered window between dispatch to the application and its acknowledgement.
//!
//! Acknowledgements advance the acknowledged cut in dispatch order, so only the oldest outstanding
//! one can advance it. A later one may complete first and is applied once it reaches the front.
//! The ledger persists the acknowledged cut in the progress record.

use super::{
    Fatal,
    order::{Boundary, Slot},
};
use crate::multimmit::{marshal::store::meta::Ack, types::BlockRef};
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
        self.delivered[slot.chain()] = slot.block.expect("a dispatched position must be resolved");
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

    /// Waits for the oldest outstanding acknowledgement and applies it to the acknowledged cut.
    /// While `fenced`, it applies none, so the acknowledged cut stands still.
    ///
    /// The waiter stays queued until it completes, so a canceled select loses nothing.
    pub(super) async fn acknowledge(&mut self, fenced: bool) -> Result<(), Fatal> {
        if fenced {
            return pending().await;
        }
        let Some((_, waiter)) = self.pending.front_mut() else {
            return pending().await;
        };
        waiter.await.map_err(|_| Fatal::Closed)?;
        let (owed, _) = self
            .pending
            .pop_front()
            .expect("the oldest acknowledgement must still be queued");
        match owed {
            Owed::Slot(slot) => {
                self.acked.emitted[slot.chain()] = slot
                    .block
                    .expect("an acknowledged position must be resolved");

                // A position of a newer history leaves that record's boundary unacknowledged.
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

            // Acknowledging the second boundary first frees no slot.
            let first = window.boundary(boundary(b"first"));
            let second = window.boundary(boundary(b"second"));
            second.acknowledge();
            assert!(futures::poll!(Box::pin(window.acknowledge(false))).is_pending());
            assert_eq!(window.outstanding(), 2);

            // The first acknowledgement lets both apply, in order.
            first.acknowledge();
            window.acknowledge(false).await.unwrap();
            assert_eq!(window.acknowledged().history, boundary(b"first").record);
            assert_eq!(window.outstanding(), 1);
            window.acknowledge(false).await.unwrap();
            assert_eq!(window.acknowledged().history, boundary(b"second").record);
            assert_eq!(window.outstanding(), 0);
        });
    }

    #[test]
    fn a_fence_holds_a_completed_acknowledgement_back() {
        deterministic::Runner::default().start(|_| async {
            let base = Sha256::hash(&[b"base"]);
            let mut window = DeliveryWindow::new(Ack {
                history: base,
                emitted: vec![],
                ordered: vec![],
                closed: true,
            });
            let record = Sha256::hash(&[b"first"]);
            let first = window.boundary(Boundary {
                record,
                tips: [].into(),
                through: 0,
            });
            first.acknowledge();

            // The acknowledged cut stands still behind the fence.
            assert!(futures::poll!(Box::pin(window.acknowledge(true))).is_pending());
            assert_eq!(window.acknowledged().history, base);
            assert_eq!(window.outstanding(), 1);

            // The acknowledgement applies once the fence is gone.
            window.acknowledge(false).await.unwrap();
            assert_eq!(window.acknowledged().history, record);
            assert_eq!(window.outstanding(), 0);
        });
    }
}
