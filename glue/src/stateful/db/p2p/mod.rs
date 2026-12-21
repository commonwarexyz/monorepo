//! P2P resolver for QMDB state sync.
//!
//! `p2p` implements [`commonware_storage::qmdb::sync::Source`] over
//! [`commonware_resolver::p2p::Engine`]. It fetches state from peers and serves the
//! latest published snapshot of a local database.
//!
//! - [`Mailbox`] is the [`Source`](commonware_storage::qmdb::sync::Source) a QMDB sync engine
//!   fetches from. Concurrent requests for the same key share one network fetch.
//! - [`Actor`] serves peer requests from the latest published snapshot and checks that peer
//!   responses decode and match their requests.
//!
//! A response that fails to decode, or that does not match its request, is reported invalid, and
//! the resolver blocks the sender and retries. Callers judge the validity of every other
//! response, and a rejection has the same effect.
//!
//! A full queue can drop a request before the actor reads a snapshot. The actor also declines
//! requests when no snapshot is published, the requested range is unavailable, or the request
//! exceeds [`Config::max_serve_ops`]. Each request uses at most one snapshot. A storage failure
//! is fatal.
//!
//! During an apply, the actor waits for the next publication before reading if the requested
//! size exceeds [`Source::snapshot_size`](commonware_storage::qmdb::sync::Source::snapshot_size).
//! If the source reports no size, the actor uses the current snapshot.
//!
//! # Message Sizes
//!
//! [`Actor`] fetches and serves through a resolver. The resolver frames each sync request and
//! response:
//!
//! ```text
//! On a Muxer subchannel, every message is prefixed by:
//! +---------------------------+
//! | subchannel (varint, 1-10) |
//! +---------------------------+
//!
//! Request (tag 0):
//! +--------+---------+--------------+
//! | id (8) | tag (1) | sync request |
//! +--------+---------+--------------+
//!
//! Response (tag 1):
//! +--------+---------+----------------------+---------------+
//! | id (8) | tag (1) | length (varint, 1-5) | sync response |
//! +--------+---------+----------------------+---------------+
//!
//! Error (tag 2):
//! +--------+---------+
//! | id (8) | tag (1) |
//! +--------+---------+
//!
//! Sync request for operations (tag 0):
//! +---------+---------------------+----------------------+-------------+
//! | tag (1) | size (varint, 1-10) | start (varint, 1-10) | max ops (8) |
//! +---------+---------------------+----------------------+-------------+
//!
//! Sync request for a boundary (tag 1):
//! +---------+---------------------+----------------------+
//! | tag (1) | size (varint, 1-10) | start (varint, 1-10) |
//! +---------+---------------------+----------------------+
//!
//! Sync response with operations (tag 0):
//! +---------+-------+---------------------+-------------------------+
//! | tag (1) | proof | count (varint, 1-5) | operations (count x op) |
//! +---------+-------+---------------------+-------------------------+
//!
//! Sync response with a boundary (tag 1):
//! +---------+-------+----------------+---------------------+--------------------------------+
//! | tag (1) | proof | operation (op) | count (varint, 1-5) | pinned nodes (count x D::SIZE) |
//! +---------+-------+----------------+---------------------+--------------------------------+
//!
//! Proof:
//! +-----------------------+--------------------------------+
//! | leaves (varint, 1-10) | inactive peaks (varint, 1-10)  |
//! +-----------------------+--------------------------------+
//! | count (varint, 1-5)   | digests (count x D::SIZE)      |
//! +-----------------------+--------------------------------+
//! ```
//!
//! An operations response carries at most [`Config::max_serve_ops`] operations, and a boundary
//! response carries one. `op` is the largest encoded operation and `D` is the database digest. A
//! peer decodes at most
//! [`MAX_PROOF_DIGESTS_PER_ELEMENT`](commonware_storage::merkle::MAX_PROOF_DIGESTS_PER_ELEMENT)
//! proof digests per operation and
//! [`MAX_PINNED_NODES`](commonware_storage::merkle::MAX_PINNED_NODES) pinned nodes.
//!
//! [`max_payload_size`] bounds every request and response above, with every count at these bounds
//! and every varint at its widest.

mod actor;
pub use actor::{Actor, Config};

mod limits;
pub use limits::max_payload_size;

mod mailbox;
pub use mailbox::{Mailbox, ResponseDropped};

mod handler;

mod metrics;
