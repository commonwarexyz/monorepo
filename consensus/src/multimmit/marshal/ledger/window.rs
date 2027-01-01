//! The ordered window between dispatch to the application and its acknowledgement.
//!
//! Acknowledgements advance the acknowledged cut in dispatch order, so only the oldest outstanding
//! one can advance it. A later one may complete first and is applied once it reaches the front.
//! The ledger persists the acknowledged cut in the progress record.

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
    delivered: Ack<D>,
    acked: Ack<D>,
    pending: VecDeque<(Owed<D>, ExactWaiter)>,
}

fn apply_slot<D: Digest>(cut: &mut Ack<D>, slot: &Slot<D>) {
    cut.emitted[slot.chain()] = slot.block.expect("a dispatched position must be resolved");

    // A position of a newer history leaves that record's boundary unacknowledged.
    if cut.history != slot.history {
        cut.history = slot.history;
        cut.closed = false;
    }
    if cut.ordered.as_slice() != &*slot.ordered {
        cut.ordered = slot.ordered.to_vec();
    }
}

fn apply_boundary<D: Digest>(cut: &mut Ack<D>, boundary: &Boundary<D>) {
    cut.history = boundary.record;
    if cut.ordered.as_slice() != &*boundary.tips {
        cut.ordered = boundary.tips.to_vec();
    }
    cut.closed = true;
}

impl<D: Digest> DeliveryWindow<D> {
    pub(super) fn new(acked: Ack<D>) -> Self {
        Self {
            delivered: acked.clone(),
            acked,
            pending: VecDeque::new(),
        }
    }

    pub(super) fn tips(&self) -> &[BlockRef<D>] {
        &self.delivered.emitted
    }

    pub(super) fn index(&self) -> u64 {
        self.delivered.index()
    }

    pub(super) const fn delivered(&self) -> &Ack<D> {
        &self.delivered
    }

    pub(super) const fn acknowledged(&self) -> &Ack<D> {
        &self.acked
    }

    pub(super) fn outstanding(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn block(&mut self, slot: Slot<D>) -> Exact {
        apply_slot(&mut self.delivered, &slot);
        self.push(Owed::Slot(slot))
    }

    pub(super) fn boundary(&mut self, boundary: Boundary<D>) -> Exact {
        apply_boundary(&mut self.delivered, &boundary);
        self.push(Owed::Boundary(boundary))
    }

    fn push(&mut self, owed: Owed<D>) -> Exact {
        let (ack, waiter) = Exact::handle();
        self.pending.push_back((owed, waiter));
        ack
    }

    /// Waits for the oldest outstanding acknowledgement and applies it to the acknowledged cut.
    ///
    /// The waiter stays queued until it completes, so a canceled select loses nothing.
    pub(super) async fn acknowledge(&mut self) -> Result<(), Error> {
        let Some((_, waiter)) = self.pending.front_mut() else {
            return pending().await;
        };
        waiter.await.map_err(|_| failed(Cause::Acknowledgement))?;
        let (owed, _) = self
            .pending
            .pop_front()
            .expect("the oldest acknowledgement must still be queued");
        match owed {
            Owed::Slot(slot) => apply_slot(&mut self.acked, &slot),
            Owed::Boundary(boundary) => apply_boundary(&mut self.acked, &boundary),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{order::Position, types::ChainId},
        types::Height,
    };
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
            assert!(futures::poll!(Box::pin(window.acknowledge())).is_pending());
            assert_eq!(window.outstanding(), 2);

            // The first acknowledgement lets both apply, in order.
            first.acknowledge();
            window.acknowledge().await.unwrap();
            assert_eq!(window.acknowledged().history, boundary(b"first").record);
            assert_eq!(window.outstanding(), 1);
            window.acknowledge().await.unwrap();
            assert_eq!(window.acknowledged().history, boundary(b"second").record);
            assert_eq!(window.outstanding(), 0);
        });
    }

    #[test]
    fn delivered_cut_tracks_dispatched_blocks_and_boundaries_ahead_of_acks() {
        deterministic::Runner::default().start(|_| async {
            let base = Sha256::hash(&[b"base"]);
            let next = Sha256::hash(&[b"next"]);
            let genesis = BlockRef::new(ChainId::new(0), Height::zero(), Sha256::hash(&[b"g0"]));
            let block1 = BlockRef::new(ChainId::new(0), Height::new(1), Sha256::hash(&[b"b1"]));
            let mut window = DeliveryWindow::new(Ack {
                history: base,
                ordered: vec![genesis],
                emitted: vec![genesis],
                closed: true,
            });

            // A dispatched block completing a newer record leaves delivered.closed false while
            // acknowledged stays at the base cut.
            let slot_ack = window.block(Slot {
                position: Position {
                    index: 1,
                    height: Height::new(1),
                    tip: block1,
                },
                history: next,
                ordered: vec![block1].into(),
                block: Some(block1),
            });
            assert_eq!(window.delivered().index(), 1);
            assert_eq!(window.delivered().history, next);
            assert!(!window.delivered().closed);
            assert_eq!(window.acknowledged().index(), 0);
            assert_eq!(window.acknowledged().history, base);
            assert!(window.acknowledged().closed);

            // Dispatching the closing boundary sets delivered.closed true without changing
            // acknowledged.
            let boundary_ack = window.boundary(Boundary {
                record: next,
                tips: vec![block1].into(),
                through: 1,
            });
            assert_eq!(window.delivered().index(), 1);
            assert_eq!(window.delivered().history, next);
            assert!(window.delivered().closed);
            assert_eq!(window.acknowledged().index(), 0);

            // Acknowledging each update advances acknowledged to match delivered.
            slot_ack.acknowledge();
            window.acknowledge().await.unwrap();
            assert_eq!(window.acknowledged().index(), 1);
            assert_eq!(window.acknowledged().history, next);
            assert!(!window.acknowledged().closed);
            boundary_ack.acknowledge();
            window.acknowledge().await.unwrap();
            assert_eq!(window.acknowledged(), window.delivered());
        });
    }
}
