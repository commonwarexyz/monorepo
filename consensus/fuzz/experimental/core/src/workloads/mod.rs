//! Workloads: small programs inside a fuzz target that give the blocks of a
//! run a meaning and check it, after FoundationDB's Cycle workload.
//!
//! The only workload is the ring. Every block carries one operation on a
//! ring of 4 to 32 keys that is one cycle; every honest node keeps a
//! [`Ledger`] that checks each delivered operation against its own ring state
//! (the comparison), applies it, and checks that the ring is still one cycle
//! (the ring check). A block whose read set does not match the ring state of
//! its parent is not valid, so validity depends on the content of a block.
//!
//! The module is pure: no runtime, no input or output, and no type of
//! consensus, of the network or of the runtime. The spec is in `specs/`.
//!
//! - [`ring`]: the ring, an operation and its word, the start-key draw, the
//!   comparison, the apply, the ring check and the operations of a Byzantine
//!   block.
//! - [`ledger`]: the ledger of one honest node.
//! - [`report`]: the failure text and the start line.

pub mod ledger;
pub mod report;
pub mod ring;

pub use ledger::{Delivered, FloorCopy, Ledger, Outcome};
pub use report::{ByzantineEntry, Rule, Violation, failure_text, start_line};
pub use ring::{
    ByzantineKind, ByzantineOp, MAX_KEYS, MIN_KEYS, Operation, Ring, RingStream, decode_word,
    draw_word, encode_word, start_key,
};

/// Reach label: an honest ledger applied one operation.
pub const WORKLOAD_APPLIED: &str = "workload_applied";
/// Reach label: an honest node refused a block at verify because the block is
/// not valid.
pub const WORKLOAD_REFUSED: &str = "workload_refused";
/// Reach label: an honest node refused a block at certify because the block is
/// not valid.
pub const WORKLOAD_REFUSED_AT_CERTIFY: &str = "workload_refused_at_certify";
/// Reach label: the ledger of a node that started from a floor applied an
/// operation above its floor.
pub const WORKLOAD_FLOOR_APPLIED: &str = "workload_floor_applied";
/// Byzantine label: the Byzantine identity built a block that is not valid.
pub const RING_FORGED_INVALID: &str = "ring_forged_invalid";
/// Byzantine label: honest nodes verified two Byzantine blocks of one round
/// that differ in validity.
pub const RING_SPLIT_VALIDITY: &str = "ring_split_validity";
