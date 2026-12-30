//! Immutable commitments on a selected parent branch.

use commonware_cryptography::Digest;
use std::sync::Arc;

/// Commitments consensus holds on a selected parent branch, in forward order.
///
/// Simplex supplies payload commitments, counting consecutive re-proposals once.
/// Multimmit supplies the producer chain's header digests, including prepared parents.
/// Equal bodies at different heights have distinct headers. A configured epoch
/// genesis tip can be a synthetic anchor with no corresponding block.
/// A nonempty history ends at the selected proposal parent. On a Simplex boundary
/// re-proposal, that parent can have the same payload as the candidate.
///
/// An anchored history begins at a finalized or genesis anchor, so
/// every block below its first commitment is canonical. A suffix holds only the newest
/// commitments, because consensus does not hold the links below them. Applications that need
/// older blocks of a suffix follow the parent links of the blocks it identifies.
///
/// An empty anchored history selects nothing above canonical history. An empty suffix carries no
/// commitment. In [`propose`](crate::Automaton::propose), [`verify`](crate::Automaton::verify)
/// and [`prepare`](crate::CertifiableAutomaton::prepare), the request's context still names the
/// parent when the engine's context carries one, as simplex's does.
/// [`certify`](crate::CertifiableAutomaton::certify) receives only a round and the candidate
/// payload. With an empty history, the proposal parent can be unknown.
///
/// A history never changes after it is built, and clones share its commitments.
#[derive(Clone, Debug)]
pub struct History<D: Digest> {
    commitments: Arc<[D]>,
    anchored: bool,
}

impl<D: Digest> History<D> {
    /// Creates a history whose first commitment is a finalized or genesis anchor.
    ///
    /// The caller asserts that every block below the first commitment is canonical. With no
    /// commitments, it asserts that every block the history is read against is canonical.
    pub fn anchored(commitments: impl Into<Arc<[D]>>) -> Self {
        Self {
            commitments: commitments.into(),
            anchored: true,
        }
    }

    /// Creates a history that holds only the newest commitments of its branch.
    pub fn suffix(commitments: impl Into<Arc<[D]>>) -> Self {
        Self {
            commitments: commitments.into(),
            anchored: false,
        }
    }

    /// Returns the commitments in forward order.
    pub const fn commitments(&self) -> &Arc<[D]> {
        &self.commitments
    }

    /// Returns whether the first commitment is a finalized or genesis anchor.
    pub const fn is_anchored(&self) -> bool {
        self.anchored
    }
}
