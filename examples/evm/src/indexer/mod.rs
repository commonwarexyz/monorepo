//! Exoware Store secondary indexing pipeline (Constantinople pattern).
//!
//! A non-voting Secondary Indexer node participates in P2P block verification
//! and local QMDB execution without holding signing authority, then publishes
//! every finalized block, receipt, log, and coalesced state diff to an Exoware
//! Store endpoint via [`ExowarePublisher`]. The standalone Ethereum JSON-RPC
//! server reads exclusively from Exoware via [`ExowareReader`].

pub mod publisher;
pub mod reader;
pub mod schema;

pub use publisher::{ExowarePublisher, PublisherError};
pub use reader::{ExowareEvmDb, ExowareReader, ReaderError};
pub use schema::{
    ExowareNamespaces, IndexedAccessEntry, IndexedBlock, IndexedLog, IndexedReceipt, IndexedTx,
    digest_to_b256,
};
