//! Opt-in state expiry for ordered, variable-value Current on MMB.
//!
//! A validator indexes the current records in its retained operation log.
//! It keeps the activity bitmap and immutable proof roots from activation's
//! Current sync boundary onward. Earlier inactive history needs only tree pins.
//! The optional builder archive can disappear without preventing blocks that
//! touch only live state.
//!
//! Execute one batch per block, including empty blocks. Authenticate the entire
//! [Header] in consensus. Its root is the ordinary Current root, which alone does
//! not say when a record expires. The replay procedure and format notes are in
//! `storage/examples/expiry/README.md`.
//!
//! # Examples
//!
//! ```
//! use bytes::Bytes;
//! use commonware_cryptography::{Hasher as _, Sha256};
//! use commonware_storage::qmdb::current::ordered::expiry::{Action, Archive, Db, Policy, Transaction};
//!
//! let mut db = Db::<512>::new(Policy::default()).unwrap();
//! let mut archive = Archive::new(&db).unwrap();
//! let key = Sha256::hash(&[b"account"]);
//! let tx = Transaction {
//!     actions: vec![Action::Put(key, Bytes::from_static(b"value"))],
//!     revert: false,
//! };
//! let block = [tx];
//! let proofs = db.build(&block, &archive).unwrap();
//! let batch = db.prepare(&block, &proofs).unwrap();
//! let header = batch.header();
//! archive.apply(&batch).unwrap();
//! db.apply(batch).unwrap();
//! assert_eq!(db.header(), header);
//! ```

mod auth;
mod db;
mod durable;
mod execute;
mod format;
mod roots;
mod witness;

use super::variable;
use crate::{mmb, qmdb};
use bytes::Bytes;
use commonware_cryptography::sha256::Digest;
pub use db::{Batch, Db, Executed, Header, Policy, Snapshot};
pub use durable::Store;
pub use execute::{Action, Receipt, Transaction};
use thiserror::Error;
pub use witness::{Archive, Witness};

/// An ordered Current operation using 32-byte keys and bounded variable-length values.
pub type Operation = variable::Operation<mmb::Family, Digest, Bytes>;
/// The record authenticated by a witness, including its ordered successor.
pub type Record = variable::Update<Digest, Bytes>;

/// Larger objects must be stored externally and referenced by digest.
pub const MAX_VALUE: usize = 256;

/// A block, witness, or stored state failed validation.
#[derive(Debug, Error)]
pub enum Error {
    /// Invalid age thresholds or a short-witness policy incompatible with the chunk width.
    #[error("invalid expiry policy")]
    Policy,
    /// A transaction must not be included without the named key or its covering span.
    #[error("missing record or covering span for {0}")]
    Missing(Digest),
    /// Removing a parent key requires the record linked to it.
    #[error("missing predecessor for {0}")]
    Predecessor(Digest),
    /// A witness was malformed, stale, redundant, or unused.
    #[error("invalid block witness")]
    Witness,
    /// The distinct witnesses exceed the block's encoded byte limit.
    #[error("block witness budget exceeded")]
    WitnessBudget,
    /// The application must store this value by digest.
    #[error("inline value exceeds {MAX_VALUE} bytes")]
    Value,
    /// A prepared batch or builder archive is based on a different parent.
    #[error("stale parent")]
    Stale,
    /// The operation limit was reached.
    #[error("operation limit reached")]
    Size,
    /// The snapshot is incomplete, inconsistent, or does not match the trusted header.
    #[error("invalid expiry snapshot")]
    Snapshot,
    /// The requested recovery point predates a published checkpoint or a prune.
    #[error("requested commit no longer retained")]
    Pruned,
    /// A storage operation requires a different published or pending state.
    #[error("invalid storage state: {0}")]
    Storage(&'static str),
    /// A blob could not be read or written.
    #[error(transparent)]
    Runtime(#[from] commonware_runtime::Error),
    /// The journal failed.
    #[error(transparent)]
    Journal(#[from] crate::journal::Error),
    /// The publication record failed.
    #[error(transparent)]
    Metadata(#[from] crate::metadata::Error),
    /// A stored encoding is invalid.
    #[error(transparent)]
    Codec(#[from] commonware_codec::Error),
    /// An error in the underlying MMB.
    #[error(transparent)]
    Merkle(#[from] mmb::Error),
    /// An error computing the Current commitment.
    #[error(transparent)]
    Current(#[from] qmdb::Error<mmb::Family>),
}

impl crate::Error for Error {
    fn is_closed_or_aborted(&self) -> bool {
        match self {
            Self::Runtime(e) => e.is_closed_or_aborted(),
            Self::Journal(e) => e.is_closed_or_aborted(),
            Self::Metadata(e) => e.is_closed_or_aborted(),
            Self::Merkle(e) => e.is_closed_or_aborted(),
            Self::Current(e) => e.is_closed_or_aborted(),
            _ => false,
        }
    }
}
