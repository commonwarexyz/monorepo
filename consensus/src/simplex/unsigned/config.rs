//! Configuration and starting floor for signature-free Simplex.

use crate::{
    CertifiableAutomaton, Epochable, Relay, Reporter, Viewable,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{Activity, Context},
        unsigned::{scheme::Scheme, types::Candidate},
    },
    types::{Epoch, TermLength, View},
};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as _};
use commonware_p2p::Blocker;
use commonware_runtime::buffer::paged::CacheRef;
use std::{num::NonZeroUsize, time::Duration};

/// Finalized root from which a signature-free Simplex instance starts.
///
/// The effective floor is the higher (by view) of this configured floor and the highest
/// `Finalized` or `Floor` record in the node's own journal.
///
/// A configured `Floor::Finalized` candidate is trusted by both this node and the network
/// because signature-free Simplex has no transferable quorum proofs and the node advertises its
/// floor in periodic `Finalized` statements. Honest nodes must agree on any configured floor
/// (mismatched floors break agreement). On startup, a configured floor above the journal's
/// highest finalized view is persisted as a `Record::Floor` entry before any other effect so a
/// later restart with a lower configured floor cannot roll back. A configured floor is never
/// reported as `Activity::Finalization`. Give Marshal the same trusted floor, and restore
/// application state through the preceding height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Floor<D: Digest> {
    /// Start from the epoch genesis payload at view 0.
    Genesis(D),
    /// Start from a trusted finalized candidate strictly above view 0.
    Finalized(Candidate<D>),
}

impl<D: Digest> Floor<D> {
    /// Returns the view of this floor (`View::zero()` for genesis).
    pub const fn view(&self) -> View {
        match self {
            Self::Genesis(_) => View::zero(),
            Self::Finalized(candidate) => candidate.round.view(),
        }
    }

    /// Converts this floor into its concrete [`Candidate`].
    pub fn candidate(&self, epoch: Epoch) -> Candidate<D> {
        match self {
            Self::Genesis(payload) => Candidate::genesis(epoch, *payload),
            Self::Finalized(candidate) => candidate.clone(),
        }
    }

    /// Validates floor invariants against `epoch`.
    pub fn assert(&self, epoch: Epoch) {
        if let Self::Finalized(candidate) = self {
            assert_eq!(
                candidate.epoch(),
                epoch,
                "floor candidate epoch must match engine epoch"
            );
            assert!(!candidate.view().is_zero(), "use Floor::Genesis for view 0");
            assert!(
                candidate.view().get() < u64::MAX,
                "floor view cannot be u64::MAX"
            );
            assert!(
                candidate.parent_view < candidate.view(),
                "floor parent view must be strictly less than floor view"
            );
        }
    }
}

/// Configuration for the signature-free Simplex consensus [`Engine`](super::Engine).
///
/// # Network Channel Sizing
///
/// The engine uses a single authenticated p2p channel carrying bounded [`Batch`](super::Batch)
/// messages of at most `MAX_BATCH_SIZE` statements:
///
/// - **Payload limit**: set the channel maximum payload size to at least
///   [`max_payload_size::<D>()`](super::max_payload_size) (wrapped with
///   `commonware_p2p::max_message_size`).
/// - **Rate limit**: live messages and summaries share each peer's single p2p rate-limiter bucket.
///   Live messages carry votes and the `Finalized` statement of a decision. Setting
///   `priority = true` on them orders queued frames ahead of summaries on the wire but does not
///   bypass the rate limiter. A periodic tick emits at most `B` =
///   [`MAX_SUMMARY_BATCHES_PER_TICK`](super::types::MAX_SUMMARY_BATCHES_PER_TICK) (4)
///   summary batches per [`summary_interval`](Self::summary_interval). In addition,
///   `leader_timeout` and `certification_timeout` each emit up to `B` summary batches while
///   pushing the next periodic deadline forward by one `summary_interval`. Because a periodic
///   tick can fire right before `leader_timeout` and `certification_timeout - leader_timeout` can
///   be shorter than `summary_interval`, one view can emit up to `3 * B` (12) summary batches
///   within less than one `summary_interval`, alongside live messages (4 per steady-state view:
///   three vote batches and the `Finalized` statement of a decision, up to 15 in an equivocated
///   view).
///
///   Operator recipe for the per-peer quota: for steady-state views, budget
///   `B / summary_interval` summary batches per second and four live messages per view. Add up to
///   `B` batches per view timeout and allow up to 15 live messages in an equivocated view. Allow
///   bursts of `3 * B + 15` (27) messages and extra capacity for decisions of older views.
///
/// # Timer Sizing Recipe
///
/// Define the deployment bounds in plain terms:
/// - `Delta`: post-GST one-way network message delay bound between honest participants.
/// - `P`: upper bound on application `propose` latency.
/// - `C`: upper bound on application `verify` or `certify` latency (including payload fetch).
/// - `t_s`: [`summary_interval`](Self::summary_interval), `t_l`:
///   [`leader_timeout`](Self::leader_timeout), `t_a`:
///   [`certification_timeout`](Self::certification_timeout).
///
/// Choose `t_s > 0` first (fast enough for prompt recovery without exceeding the p2p quota).
/// Set `t_l >= 3 * Delta + C + P + t_s` so it covers up to `2 * Delta` of view-entry spread,
/// `Delta` for the leader's proposal to arrive, `P` to propose, `C` to verify, and one `t_s`
/// summary tick. Set `t_a >= 4 * Delta + 3 * C + P + t_s` so an honest leader's view can
/// complete certification and finalization before `Nullify` fires. Configuration validation
/// enforces `0 < t_s < t_l < t_a`.
pub struct Config<P, L, B, D, A, R, F>
where
    P: PublicKey,
    L: elector::Config<Scheme<P>>,
    L::Elector: Elector<Scheme<P>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    F: Reporter<Activity = Activity<Scheme<P>, D>>,
{
    /// Unsigned scheme carrying the ordered epoch participant set and local membership role.
    pub scheme: Scheme<P>,

    /// Scheduled leader election configuration with single-view rotating terms (`TermLength::ONE`).
    pub elector: L,

    /// Peer blocker used for non-participants, malformed wire batches, and local voting faults.
    pub blocker: B,

    /// Application automaton for proposal building, verification, and certification.
    ///
    /// `verify` and `certify` must answer from the payload and from blocks that the application
    /// fetches by commitment from any peer that holds them. They must not wait for this engine to
    /// report an ancestor as notarized or finalized at this node. Payload digests must commit to
    /// their parent payload so `verify` rejects forged parent links.
    pub automaton: A,

    /// Relay used to broadcast locally built proposal payloads.
    pub relay: R,

    /// Reporter receiving local quorum and certification activities.
    pub reporter: F,

    /// Storage partition for the consensus journal. Must be unique per validator and per epoch.
    ///
    /// A non-signer (`Scheme::member` or `Scheme::verifier`) fails to replay the own votes in a
    /// signer's journal, and a signer must not start from a non-signer's journal.
    pub partition: String,

    /// Epoch for this engine instance (statements from other epochs are ignored).
    pub epoch: Epoch,

    /// Starting finalized root for this engine.
    pub floor: Floor<D>,

    /// Number of bytes buffered per section when replaying the journal on startup.
    pub replay_buffer: NonZeroUsize,

    /// Write buffer size per journal section blob.
    pub write_buffer: NonZeroUsize,

    /// Page cache shared by the journal.
    pub page_cache: CacheRef,

    /// Leader timeout (`t_l`): time to wait in a view before a missing leader proposal triggers
    /// `Nullify` and an immediate summary.
    ///
    /// Must satisfy `t_l >= 3 * Delta + C + P + t_s` (where `Delta` is the post-GST one-way delay
    /// bound, `P` is application `propose` latency, and `C` is application `verify` or `certify`
    /// latency including payload fetch) and
    /// `summary_interval < leader_timeout < certification_timeout`.
    pub leader_timeout: Duration,

    /// Certification timeout (`t_a`): time to wait in a view before an unlocked participant sends
    /// `Nullify` and an immediate summary. Never cancelled by a proposal or `Finalize`.
    ///
    /// Must satisfy `t_a >= 4 * Delta + 3 * C + P + t_s` (with `Delta`, `C`, and `P` as defined on
    /// [`Self::leader_timeout`]) and `certification_timeout > leader_timeout`.
    pub certification_timeout: Duration,

    /// Periodic summary interval (`t_s`): cadence for stubborn re-broadcast of owned statements
    /// (at most `MAX_SUMMARY_BATCHES_PER_TICK` batches of `MAX_BATCH_SIZE` statements per tick).
    ///
    /// Set this interval above zero and below `leader_timeout`. After a view timeout, summaries
    /// also carry the node's current proposal and first-layer votes while it remains in the view.
    pub summary_interval: Duration,
}

impl<P, L, B, D, A, R, F> Config<P, L, B, D, A, R, F>
where
    P: PublicKey,
    L: elector::Config<Scheme<P>>,
    L::Elector: Elector<Scheme<P>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    F: Reporter<Activity = Activity<Scheme<P>, D>>,
{
    /// Validates all configuration invariants and panics on invalid settings.
    pub fn assert(&self) {
        assert!(
            !self.scheme.participants().is_empty(),
            "there must be at least one participant"
        );
        let elector = self.elector.clone().build(self.scheme.participants());
        assert_eq!(
            elector.terms().length(),
            TermLength::ONE,
            "unsigned simplex requires single-view rotating leaders (term length 1)"
        );
        assert!(
            self.summary_interval > Duration::ZERO,
            "summary interval must be greater than zero"
        );
        assert!(
            self.leader_timeout > self.summary_interval,
            "leader timeout must be greater than summary interval"
        );
        assert!(
            self.certification_timeout > self.leader_timeout,
            "certification timeout must be greater than leader timeout"
        );
        self.floor.assert(self.epoch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{simplex::unsigned::types::Id, types::Round};
    use commonware_cryptography::sha256::Digest as Sha256Digest;

    #[test]
    fn test_floor_validation_and_candidate() {
        let epoch = Epoch::new(7);
        let genesis_payload = Sha256Digest::from([1u8; 32]);
        let floor = Floor::Genesis(genesis_payload);
        floor.assert(epoch);
        assert_eq!(floor.view(), View::zero());
        assert_eq!(
            floor.candidate(epoch),
            Candidate::genesis(epoch, genesis_payload)
        );

        let cand = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([2u8; 32]),
        );
        let fin_floor = Floor::Finalized(cand.clone());
        fin_floor.assert(epoch);
        assert_eq!(fin_floor.view(), View::new(5));
        assert_eq!(fin_floor.candidate(epoch), cand);

        // A floor at the last real view is valid. Its node starts in the terminal view.
        let last_real = Candidate::new(
            Round::new(epoch, View::new(u64::MAX - 1)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([3u8; 32]),
        );
        Floor::Finalized(last_real).assert(epoch);
    }

    #[test]
    #[should_panic(expected = "floor candidate epoch must match engine epoch")]
    fn test_floor_rejects_wrong_epoch() {
        let cand = Candidate::new(
            Round::new(Epoch::new(2), View::new(5)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([2u8; 32]),
        );
        Floor::Finalized(cand).assert(Epoch::new(1));
    }

    #[test]
    #[should_panic(expected = "use Floor::Genesis for view 0")]
    fn test_floor_rejects_view_zero() {
        let cand = Candidate::genesis(Epoch::new(1), Sha256Digest::from([1u8; 32]));
        Floor::Finalized(cand).assert(Epoch::new(1));
    }

    #[test]
    #[should_panic(expected = "floor view cannot be u64::MAX")]
    fn test_floor_rejects_view_max() {
        let cand = Candidate::new(
            Round::new(Epoch::new(1), View::new(u64::MAX)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([2u8; 32]),
        );
        Floor::Finalized(cand).assert(Epoch::new(1));
    }

    #[test]
    #[should_panic(expected = "floor parent view must be strictly less than floor view")]
    fn test_floor_rejects_invalid_parent_view() {
        let cand = Candidate::new(
            Round::new(Epoch::new(1), View::new(3)),
            View::new(3),
            Id::ZERO,
            Sha256Digest::from([2u8; 32]),
        );
        Floor::Finalized(cand).assert(Epoch::new(1));
    }
}
