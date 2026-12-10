//! Record storage traces from the deterministic runtime.
//!
//! A trace is a seeded random sequence of storage operations on a few blobs, split into runs.
//! Every run but the first starts from the checkpoint of an unclean shutdown. The Lean
//! executable `differential` replays each trace through `Commonware.Runtime` and checks that the
//! model allows every recorded result and state. See `README.md` for the line format.

use commonware_runtime::{
    Error,
    deterministic::{FaultConfig, PartialWriteMode, ResizeConfig, WriteConfig},
};
use commonware_utils::{Probability, TestRng};
use rand::RngExt as _;
use std::fmt::Write as _;

mod driver;
mod pure;
mod search;
mod stdcoll;
mod storefn;

pub use pure::{write_cases, write_forward_cases, write_raw_cases};
pub use search::{Finding, SearchReport, Stats, check_classes, crash_search, crash_search_at};
pub use stdcoll::write_std_cases;
pub use storefn::write_async_cases;

/// The completion type `durability.rs` imports from its crate root, as `storage/src/lib.rs`
/// defines it.
pub(crate) type SyncCompletion = futures::future::Shared<
    futures::future::BoxFuture<'static, Result<(), commonware_runtime::Error>>,
>;

/// The durability barrier of the journals, compiled from its production file.
#[path = "../../../storage/src/journal/durability.rs"]
mod durability;

/// Partitions the driver uses.
pub const PARTITIONS: [&str; 2] = ["p0", "p1"];

/// Blob names inside each partition.
pub const NAMES: [&[u8]; 3] = [b"a", b"b", b"c"];

/// Number of handle slots.
pub const SLOTS: usize = 3;

/// Which operations a trace may issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Every operation whose outcome the model is expected to predict.
    Main,
    /// Also offsets and lengths next to the representable limits and resizes of removed blobs,
    /// whose outcomes the model is known to mispredict. See `README.md`.
    Edges,
}

/// Record the trace for one seed. Each run issues at most `max_ops` operations.
pub fn trace(seed: u64, mode: Mode, max_ops: usize) -> String {
    driver::trace(seed, mode, max_ops)
}

/// The fixed trace of a failed resize of a removed blob after a SYNC write to it returned
/// `BlobMissing`.
pub fn removed_resize(seed: u64) -> String {
    driver::removed_resize(seed)
}

/// The fixed trace of empty reads and writes at the limits of the offsets a blob can have.
pub fn empty_limits(seed: u64) -> String {
    driver::empty_limits(seed)
}

/// Lowercase hex with an `x` prefix, so an empty byte string is one token.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(1 + 2 * bytes.len());
    s.push('x');
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The token for an error. The Lean replay decides which ones the model treats as injected.
pub(crate) fn kind(e: &Error) -> String {
    match e {
        Error::Io(_) => "injected".into(),
        Error::BlobAlreadyOpen(..) => "alreadyopen".into(),
        Error::BlobMissing(..) => "blobmissing".into(),
        Error::PartitionMissing(_) => "partitionmissing".into(),
        Error::PartitionNameInvalid(_) => "partitioninvalid".into(),
        Error::BlobInsufficientLength => "insufficient".into(),
        Error::OffsetOverflow => "overflow".into(),
        Error::BlobVersionMismatch { .. } => "versionmismatch".into(),
        other => format!("other:{}", format!("{other:?}").replace(' ', "_")),
    }
}

/// The result token of an operation that returns nothing.
pub(crate) fn unit(r: &Result<(), Error>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => format!("err {}", kind(e)),
    }
}

/// The probability `n / d`.
fn p(n: u64, d: u64) -> Probability {
    Probability::new(n, d).expect("valid probability")
}

/// One of the given probabilities, or none.
fn rate(rng: &mut TestRng, choices: &[(u64, u64)]) -> Option<Probability> {
    if rng.random_bool(0.5) {
        return None;
    }
    Some(pick(rng, choices))
}

/// One of the given probabilities.
fn pick(rng: &mut TestRng, choices: &[(u64, u64)]) -> Probability {
    let (n, d) = choices[rng.random_range(0..choices.len())];
    p(n, d)
}

/// A random fault configuration. Every field and both partial write modes occur. So do the
/// orders of mutations: reorder rates from zero (call order) to 3/4, and reopen flush rates of
/// zero (a reopen discards a dropped open's unsynced mutations), one half and one (it keeps them).
pub(crate) fn fault_config(rng: &mut TestRng) -> FaultConfig {
    let low = [(1, 20), (1, 8), (1, 3)];
    let write = (!rng.random_bool(0.25)).then(|| {
        let fail = [(0, 1), (1, 20), (1, 8), (1, 3)];
        let keep = [(0, 1), (1, 4), (1, 2), (3, 4), (1, 1)];
        let (fn_, fd) = fail[rng.random_range(0..fail.len())];
        let (kn, kd) = keep[rng.random_range(0..keep.len())];
        WriteConfig {
            failure_rate: p(fn_, fd),
            retention_rate: p(kn, kd),
            mode: if rng.random_bool(0.5) {
                PartialWriteMode::Prefix
            } else {
                PartialWriteMode::Subset
            },
        }
    });
    let resize = (!rng.random_bool(0.25)).then(|| {
        let fail = [(0, 1), (1, 8), (1, 3), (1, 2)];
        let partial = [(0, 1), (1, 2), (1, 1)];
        let (fn_, fd) = fail[rng.random_range(0..fail.len())];
        let (pn, pd) = partial[rng.random_range(0..partial.len())];
        ResizeConfig {
            failure_rate: p(fn_, fd),
            partial_rate: p(pn, pd),
        }
    });
    FaultConfig {
        open_rate: rate(rng, &low),
        read_rate: rate(rng, &low),
        write_rate: write,
        sync_rate: rate(rng, &low),
        resize_rate: resize,
        remove_rate: rate(rng, &low),
        scan_rate: rate(rng, &low),
        reorder_rate: pick(rng, &[(0, 1), (1, 4), (1, 2), (3, 4)]),
        reopen_flush_rate: pick(rng, &[(0, 1), (1, 2), (1, 1)]),
    }
}
