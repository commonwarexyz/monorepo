//! What the workload prints: the failure text of a broken rule and the start
//! line of a run.
//!
//! A failure text is one line with five parts, in this order: `workload:` and
//! the rule; `node=`, `height=` and `round=`; the values that were compared;
//! `n=` and `ring=`; and `byzantine=` with one entry for each Byzantine block
//! built before the failure.

use super::ring::{ByzantineKind, Ring, decode_word};
use std::fmt::{self, Write as _};

/// A rule of the workload that a delivery or the end of a run can break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The read set of a delivered block fails the comparison with the ring
    /// state of the ledger.
    Comparison,
    /// The ring is not one cycle after an apply.
    RingCheckAtDelivery,
    /// A block that is delivered again is not the block that the ledger holds
    /// at that height.
    Redelivery,
    /// A delivered block is at a height that the ledger does not hold and that
    /// is not the next height, or the block at height 0 is not genesis.
    DeliveryOrder,
    /// The ring is not one cycle at the end of a run.
    RingCheckAtEnd,
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Comparison => "comparison",
            Self::RingCheckAtDelivery => "ring check at delivery",
            Self::Redelivery => "redelivery",
            Self::DeliveryOrder => "delivery order",
            Self::RingCheckAtEnd => "ring check at end",
        })
    }
}

/// A broken rule, with the values the failure text prints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The rule that broke.
    pub rule: Rule,
    /// The height of the delivered block, or of the last block the ledger
    /// holds for [`Rule::RingCheckAtEnd`].
    pub height: u64,
    /// The round `(epoch, view)` of that block.
    pub round: (u64, u64),
    /// The values that were compared, in full, as text.
    pub compared: String,
    /// The ring state of the ledger before the delivery, or at the end.
    pub ring: Ring,
}

/// A Byzantine block of the run: its round `(epoch, view)`, how its
/// operation was made, and whether the block is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByzantineEntry {
    /// The round of the block.
    pub round: (u64, u64),
    /// How the operation was made.
    pub kind: ByzantineKind,
    /// Whether the block is valid: its read set passes the comparison with the
    /// ring state of its parent, and its parent is valid.
    pub valid: bool,
}

impl fmt::Display for ByzantineEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (epoch, view) = self.round;
        write!(
            formatter,
            "({epoch}, {view}) {} {}",
            self.kind,
            if self.valid { "valid" } else { "forged" }
        )
    }
}

/// The values a [`Rule::Comparison`] or [`Rule::RingCheckAtDelivery`] failure
/// compared: the word, its four keys or `malformed`, and `ring`.
pub fn compared_word(word: u64, ring: &Ring) -> String {
    let keys = decode_word(word, ring.size()).map_or_else(
        || "malformed".to_string(),
        |operation| operation.to_string(),
    );
    format!("word={word:#018x} keys={keys} compared_ring={ring}")
}

fn byzantine_list(byzantine: &[ByzantineEntry]) -> String {
    let mut list = String::from("[");
    for (index, entry) in byzantine.iter().enumerate() {
        if index > 0 {
            list.push_str("; ");
        }
        let _ = write!(list, "{entry}");
    }
    list.push(']');
    list
}

/// The failure text of `violation` on the ledger of `node`, with the
/// Byzantine blocks built so far.
pub fn failure_text(node: usize, violation: &Violation, byzantine: &[ByzantineEntry]) -> String {
    let (epoch, view) = violation.round;
    format!(
        "workload: {} node={node} height={} round=({epoch}, {view}) {} n={} ring={} byzantine={}",
        violation.rule,
        violation.height,
        violation.compared,
        violation.ring.size(),
        violation.ring,
        byzantine_list(byzantine),
    )
}

/// The start line of a run: the ring size, the first ring and the Byzantine
/// blocks that the input fixes before the run.
pub fn start_line(first: &Ring, byzantine: &[ByzantineEntry]) -> String {
    format!(
        "workload start: n={} ring={first} byzantine={}",
        first.size(),
        byzantine_list(byzantine),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workloads::ring::{Operation, encode_word};

    #[test]
    fn failure_text_has_its_five_parts_in_order() {
        let ring = Ring::first(4);
        let word = encode_word(&Operation::honest(&ring, 1), 0);
        let violation = Violation {
            rule: Rule::Comparison,
            height: 3,
            round: (0, 5),
            compared: compared_word(word, &ring),
            ring,
        };
        let byzantine = [
            ByzantineEntry {
                round: (0, 1),
                kind: ByzantineKind::Valid,
                valid: true,
            },
            ByzantineEntry {
                round: (0, 1),
                kind: ByzantineKind::WrongReadSet,
                valid: false,
            },
        ];
        let text = failure_text(2, &violation, &byzantine);
        assert_eq!(
            text,
            "workload: comparison node=2 height=3 round=(0, 5) word=0x0000000000030201 \
             keys=[1, 2, 3, 0] compared_ring=[1, 2, 3, 0] n=4 ring=[1, 2, 3, 0] \
             byzantine=[(0, 1) Valid valid; (0, 1) WrongReadSet forged]",
        );
        let positions = ["workload: ", "node=", "word=", "n=", "byzantine="]
            .map(|part| text.find(part).expect("part"));
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn malformed_word_is_named() {
        let ring = Ring::first(4);
        assert!(compared_word(0x0402_0100, &ring).contains("keys=malformed"));
    }

    #[test]
    fn start_line_lists_the_fixed_blocks() {
        let line = start_line(
            &Ring::first(5),
            &[ByzantineEntry {
                round: (0, 1),
                kind: ByzantineKind::Valid,
                valid: true,
            }],
        );
        assert_eq!(
            line,
            "workload start: n=5 ring=[1, 2, 3, 4, 0] byzantine=[(0, 1) Valid valid]"
        );
    }
}
