//! The ledger of one honest node: its ring state, one delivery at a time.
//!
//! The ledger holds, for every height it has, the block it holds there and the
//! ring state after that block. A block delivered at the next height is
//! compared with the ring state of the ledger, applied, and checked; a block
//! delivered again must be the block held at its height and applies nothing.
//! The ledger compares with its own ring state, not with a state computed from
//! the parent that the block names, so a skipped block, a block applied twice
//! and a stale read fail at the delivery where they happen.

use super::{
    report::{Rule, Violation, compared_word},
    ring::{Ring, decode_word},
};
use std::{collections::BTreeMap, fmt};

/// A block delivered to a node: its height, round `(epoch, view)`, digest and
/// the word of its operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered<D> {
    /// The height of the block.
    pub height: u64,
    /// The round of the block.
    pub round: (u64, u64),
    /// The digest of the block.
    pub digest: D,
    /// The word of the operation the block carries.
    pub word: u64,
}

/// What a delivery that broke no rule did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The block was at the next height: its operation passed the comparison,
    /// was applied, and the ring is still one cycle.
    Applied,
    /// The block was the one the ledger already holds at its height: nothing
    /// was applied.
    Held,
}

/// The ring state of a node after one block that it holds, as a node that
/// starts from that block (its floor) takes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloorCopy<D> {
    /// The height of the floor block.
    pub height: u64,
    /// The round of the floor block.
    pub round: (u64, u64),
    /// The digest of the floor block.
    pub digest: D,
    /// The ring state after the floor block.
    pub ring: Ring,
}

#[derive(Clone, Copy, Debug)]
struct Held<D> {
    round: (u64, u64),
    digest: D,
    ring: Ring,
}

/// The ledger of one honest node.
#[derive(Clone, Debug)]
pub struct Ledger<D> {
    held: BTreeMap<u64, Held<D>>,
    floor: Option<u64>,
}

impl<D: Copy + Eq + fmt::Display> Ledger<D> {
    /// The ledger of a node that starts at genesis: it holds the genesis block
    /// `genesis` at height 0, round `(0, 0)`, with the first ring of `size`
    /// keys.
    ///
    /// # Panics
    ///
    /// Panics if `size` is not a ring size.
    pub fn new(size: usize, genesis: D) -> Self {
        Self::starting_from(FloorCopy {
            height: 0,
            round: (0, 0),
            digest: genesis,
            ring: Ring::first(size),
        })
        .at_genesis()
    }

    fn at_genesis(mut self) -> Self {
        self.floor = None;
        self
    }

    /// The ledger of a node that starts from its floor: it holds the floor
    /// block of `copy` with the ring state of `copy`, which it trusts as it
    /// is.
    pub fn from_floor(copy: FloorCopy<D>) -> Self {
        Self::starting_from(copy)
    }

    /// A ledger that holds the block of `copy` with any ring state, also one
    /// that is not one cycle. Only tests start a ledger this way.
    pub fn starting_from(copy: FloorCopy<D>) -> Self {
        let mut held = BTreeMap::new();
        held.insert(
            copy.height,
            Held {
                round: copy.round,
                digest: copy.digest,
                ring: copy.ring,
            },
        );
        Self {
            held,
            floor: Some(copy.height),
        }
    }

    /// The height of the floor, when the ledger started from one.
    pub const fn floor(&self) -> Option<u64> {
        self.floor
    }

    fn last(&self) -> (u64, &Held<D>) {
        self.held
            .iter()
            .next_back()
            .map(|(height, held)| (*height, held))
            .expect("a ledger always holds its first block")
    }

    /// The ring state of the ledger: the state after the last block it holds.
    pub fn ring(&self) -> Ring {
        self.last().1.ring
    }

    /// The height of the last block the ledger holds.
    pub fn height(&self) -> u64 {
        self.last().0
    }

    /// The ring state after the held block `digest`, as a floor copy; `None`
    /// when the ledger does not hold that block.
    pub fn floor_copy(&self, digest: &D) -> Option<FloorCopy<D>> {
        self.held
            .iter()
            .find(|(_, held)| held.digest == *digest)
            .map(|(height, held)| FloorCopy {
                height: *height,
                round: held.round,
                digest: held.digest,
                ring: held.ring,
            })
    }

    /// Every block the ledger holds, as its digest and the ring state after
    /// it, from the lowest height up.
    pub fn held_states(&self) -> Vec<(D, Ring)> {
        self.held
            .values()
            .map(|held| (held.digest, held.ring))
            .collect()
    }

    /// The rule at a delivery of `block`.
    ///
    /// A block at a height the ledger holds must be the block held there
    /// ([`Rule::Redelivery`], or [`Rule::DeliveryOrder`] at height 0) and
    /// applies nothing. A block at the next height must pass the comparison
    /// with the ring state of the ledger ([`Rule::Comparison`]); it is applied
    /// and the result must be one cycle ([`Rule::RingCheckAtDelivery`]). Any
    /// other height breaks [`Rule::DeliveryOrder`]. A delivery that breaks a
    /// rule changes nothing.
    pub fn deliver(&mut self, block: Delivered<D>) -> Result<Outcome, Violation> {
        let (last_height, last) = self.last();
        let before = last.ring;
        let violation = |rule, compared| Violation {
            rule,
            height: block.height,
            round: block.round,
            compared,
            ring: before,
        };
        if let Some(held) = self.held.get(&block.height) {
            if held.digest == block.digest {
                return Ok(Outcome::Held);
            }
            let rule = if block.height == 0 {
                Rule::DeliveryOrder
            } else {
                Rule::Redelivery
            };
            return Err(violation(
                rule,
                format!(
                    "held_digest={} delivered_digest={}",
                    held.digest, block.digest
                ),
            ));
        }
        if last_height.checked_add(1) != Some(block.height) {
            return Err(violation(
                Rule::DeliveryOrder,
                format!(
                    "delivered_height={} last_held_height={last_height}",
                    block.height
                ),
            ));
        }
        let Some(operation) =
            decode_word(block.word, before.size()).filter(|operation| before.matches(operation))
        else {
            return Err(violation(
                Rule::Comparison,
                compared_word(block.word, &before),
            ));
        };
        let after = before.apply(&operation);
        if !after.is_one_cycle() {
            return Err(violation(
                Rule::RingCheckAtDelivery,
                compared_word(block.word, &after),
            ));
        }
        self.held.insert(
            block.height,
            Held {
                round: block.round,
                digest: block.digest,
                ring: after,
            },
        );
        Ok(Outcome::Applied)
    }

    /// The end check: the ring check on the ring state of the ledger.
    pub fn check_end(&self) -> Result<(), Violation> {
        let (height, last) = self.last();
        if last.ring.is_one_cycle() {
            return Ok(());
        }
        Err(Violation {
            rule: Rule::RingCheckAtEnd,
            height,
            round: last.round,
            compared: format!("compared_ring={}", last.ring),
            ring: last.ring,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workloads::ring::{ByzantineOp, Operation, encode_word};

    fn block(height: u64, digest: u8, word: u64) -> Delivered<u8> {
        Delivered {
            height,
            round: (0, height),
            digest,
            word,
        }
    }

    fn honest(ledger: &Ledger<u8>, start: usize) -> u64 {
        encode_word(&Operation::honest(&ledger.ring(), start), 0)
    }

    #[test]
    fn deliveries_apply_in_order_and_redeliveries_apply_nothing() {
        let mut ledger = Ledger::new(6, 0u8);
        assert_eq!(ledger.floor(), None);
        let first = honest(&ledger, 2);
        assert_eq!(ledger.deliver(block(1, 1, first)), Ok(Outcome::Applied));
        let after_one = ledger.ring();
        assert_ne!(after_one, Ring::first(6));
        assert_eq!(ledger.deliver(block(1, 1, first)), Ok(Outcome::Held));
        assert_eq!(ledger.ring(), after_one);
        assert_eq!(ledger.deliver(block(0, 0, 0)), Ok(Outcome::Held));
        let second = honest(&ledger, 0);
        assert_eq!(ledger.deliver(block(2, 2, second)), Ok(Outcome::Applied));
        assert_eq!(ledger.height(), 2);
        assert!(ledger.check_end().is_ok());
        assert_eq!(ledger.floor_copy(&1).map(|copy| copy.ring), Some(after_one));
        assert_eq!(ledger.floor_copy(&9), None);
    }

    #[test]
    fn held_states_returns_genesis_and_applied_blocks_in_order() {
        let mut ledger = Ledger::new(6, 0u8);
        assert_eq!(ledger.held_states(), vec![(0, Ring::first(6))]);
        let mut expected = vec![(0, Ring::first(6))];
        for (height, start) in [(1u64, 4usize), (2, 1), (3, 5)] {
            let word = honest(&ledger, start);
            ledger
                .deliver(block(height, height as u8 * 10, word))
                .unwrap();
            expected.push((height as u8 * 10, ledger.ring()));
        }
        assert_eq!(ledger.deliver(block(2, 20, 0)), Ok(Outcome::Held));
        assert_eq!(ledger.held_states(), expected);
        let floor = Ledger::from_floor(ledger.floor_copy(&20).unwrap());
        assert_eq!(floor.held_states(), vec![expected[2]]);
    }

    #[test]
    fn a_stale_read_fails_the_comparison() {
        let mut ledger = Ledger::new(4, 0u8);
        let word = honest(&ledger, 0);
        ledger.deliver(block(1, 1, word)).unwrap();
        let violation = ledger.deliver(block(2, 2, word)).unwrap_err();
        assert_eq!(violation.rule, Rule::Comparison);
        assert_eq!(violation.ring, ledger.ring());
        assert_eq!(ledger.height(), 1);
    }

    #[test]
    fn a_malformed_word_fails_the_comparison() {
        let mut ledger = Ledger::new(4, 0u8);
        let violation = ledger.deliver(block(1, 1, 0x0402_0100)).unwrap_err();
        assert_eq!(violation.rule, Rule::Comparison);
        assert!(violation.compared.contains("malformed"));
    }

    #[test]
    fn a_forged_operation_fails_the_comparison() {
        let mut ledger = Ledger::new(9, 0u8);
        let forged = ByzantineOp::WrongReadSet.build(&ledger.ring(), 3);
        let violation = ledger
            .deliver(block(1, 1, encode_word(&forged, 1)))
            .unwrap_err();
        assert_eq!(violation.rule, Rule::Comparison);
    }

    #[test]
    fn a_skipped_height_breaks_the_delivery_order() {
        let mut ledger = Ledger::new(5, 0u8);
        let word = honest(&ledger, 1);
        let violation = ledger.deliver(block(2, 2, word)).unwrap_err();
        assert_eq!(violation.rule, Rule::DeliveryOrder);
        assert!(violation.compared.contains("delivered_height=2"));
    }

    #[test]
    fn another_block_at_a_held_height_breaks_a_rule() {
        let mut ledger = Ledger::new(5, 0u8);
        let word = honest(&ledger, 1);
        ledger.deliver(block(1, 1, word)).unwrap();
        assert_eq!(
            ledger.deliver(block(1, 7, word)).unwrap_err().rule,
            Rule::Redelivery
        );
        assert_eq!(
            ledger.deliver(block(0, 7, 0)).unwrap_err().rule,
            Rule::DeliveryOrder
        );
    }

    #[test]
    fn a_ring_that_is_not_one_cycle_fails_the_ring_checks() {
        // 0 -> 1 -> 2 -> 3 -> 4 -> 0 except key 4, which points at 3.
        let broken = Ring::for_test(&[1, 2, 3, 4, 3]).unwrap();
        let mut ledger = Ledger::starting_from(FloorCopy {
            height: 0,
            round: (0, 0),
            digest: 0u8,
            ring: broken,
        });
        assert_eq!(ledger.check_end().unwrap_err().rule, Rule::RingCheckAtEnd);
        let word = encode_word(&Operation::honest(&broken, 0), 0);
        let violation = ledger.deliver(block(1, 1, word)).unwrap_err();
        assert_eq!(violation.rule, Rule::RingCheckAtDelivery);
        assert_eq!(violation.ring, broken);
    }

    #[test]
    fn a_floor_ledger_applies_above_its_floor_only() {
        let mut source = Ledger::new(7, 0u8);
        for (height, start) in [(1u64, 3usize), (2, 5), (3, 0)] {
            let word = honest(&source, start);
            source.deliver(block(height, height as u8, word)).unwrap();
        }
        let copy = source.floor_copy(&2).unwrap();
        let mut floor = Ledger::from_floor(copy);
        assert_eq!(floor.floor(), Some(2));
        assert_eq!(floor.deliver(block(2, 2, 0)), Ok(Outcome::Held));
        assert_eq!(
            floor.deliver(block(1, 1, 0)).unwrap_err().rule,
            Rule::DeliveryOrder
        );
        let word = honest(&floor, 6);
        assert_eq!(floor.deliver(block(3, 30, word)), Ok(Outcome::Applied));
    }
}
