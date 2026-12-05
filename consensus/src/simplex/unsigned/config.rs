//! Configuration and starting floor for signature-free Simplex.

use crate::{
    CertifiableAutomaton, Epochable, Relay, Reporter, Viewable,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{Activity, Context},
        unsigned::{
            scheme::Scheme,
            types::{Candidate, MAX_BATCH_SIZE, MAX_SUMMARY_BATCHES_PER_TICK},
        },
    },
    types::{Epoch, TermLength, View},
};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as _};
use commonware_p2p::Blocker;
use commonware_runtime::buffer::paged::CacheRef;
use std::{num::NonZeroUsize, time::Duration};

/// Finalized root from which an unsigned Simplex instance starts.
///
/// The effective floor is the higher (by view) of this configured floor and the highest
/// `Finalized` or `Floor` record in the node's own journal.
///
/// A configured `Floor::Finalized` candidate is trusted by both this node and the network
/// because unsigned Simplex has no transferable quorum proofs and the node advertises its
/// floor in periodic `Finalized` statements. Honest nodes must agree on any configured floor
/// (mismatched floors break agreement). On startup, a configured floor above the journal's
/// highest finalized view is persisted as a `Record::Floor` entry before any other effect so a
/// later restart with a lower configured floor cannot roll back. A configured floor is never
/// reported as `Activity::Finalization`.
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
            assert!(
                !candidate.view().is_zero(),
                "use Floor::Genesis for view 0"
            );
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
/// - **Rate limit**: live votes and summaries share each peer's single p2p rate-limiter bucket.
///   Setting `priority = true` on live votes orders queued frames ahead of summaries on the wire
///   but does not bypass the rate limiter. A periodic tick emits at most `B` =
///   [`MAX_SUMMARY_BATCHES_PER_TICK`](super::MAX_SUMMARY_BATCHES_PER_TICK) (4) summary batches
///   per [`summary_interval`](Self::summary_interval). In addition, `leader_timeout` and
///   `certification_timeout` each emit up to `B` summary batches while pushing the next periodic
///   deadline forward by one `summary_interval`. Because a periodic tick can fire right before
///   `leader_timeout` and `certification_timeout - leader_timeout` can be shorter than
///   `summary_interval`, one view can emit up to `3 * B` (12) summary batches within less than
///   one `summary_interval`, alongside live vote batches (3 per steady-state view, up to 14 in an
///   equivocated view).
///
///   Operator recipe for the per-peer quota: set sustained rate above
///   `(B / summary_interval) + (3 / expected_view_time)` messages per second, and burst capacity
///   above `3 * B + 14` (26) messages so timeout summaries never starve priority live votes.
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
    /// The automaton must be able to fetch and certify a notarized payload without waiting for
    /// finality, and payload digests must commit to their parent payload so `verify` rejects
    /// forged parent links.
    pub automaton: A,

    /// Relay used to broadcast locally built proposal payloads.
    pub relay: R,

    /// Reporter receiving local quorum and certification activities.
    pub reporter: F,

    /// Storage partition for the consensus journal. Must be unique per validator and per epoch.
    ///
    /// A journal written by a signer cannot be reopened as an observer (`me = None`), and an
    /// observer journal must not be reused to start a signer.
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
    /// latency including payload fetch) and `summary_interval < leader_timeout < certification_timeout`.
    pub leader_timeout: Duration,

    /// Advance timeout (`t_a`): time to wait in a view before an unlocked participant sends
    /// `Nullify` and an immediate summary. Never cancelled by a proposal or `Finalize`.
    ///
    /// Must satisfy `t_a >= 4 * Delta + 3 * C + P + t_s` (with `Delta`, `C`, and `P` as defined on
    /// [`Self::leader_timeout`]) and `certification_timeout > leader_timeout`.
    pub certification_timeout: Duration,

    /// Periodic summary interval (`t_s`): cadence for stubborn re-broadcast of owned statements
    /// (at most `MAX_SUMMARY_BATCHES_PER_TICK` batches of `MAX_BATCH_SIZE` statements per tick).
    ///
    /// Must be greater than zero and strictly less than `leader_timeout` so dropped live
    /// proposals and votes are repaired by a summary before `leader_timeout` expires.
    pub summary_interval: Duration,
}

// Keep documentation constants referenced even when docs are not built.
const _: (usize, usize) = (MAX_BATCH_SIZE, MAX_SUMMARY_BATCHES_PER_TICK);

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
    use crate::{
        simplex::{
            elector::{Config as _, RoundRobin, RoundRobinElector},
            unsigned::{scheme::fixture, types::Id},
        },
        types::{Round, ViewDelta},
    };
    use commonware_cryptography::{
        Sha256, ed25519::PublicKey, sha256::Digest as Sha256Digest,
    };
    use commonware_utils::{NZU32, test_rng};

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

    #[test]
    #[should_panic(expected = "term length 1")]
    fn test_elector_term_length_validated() {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4);
        let elector = RoundRobin::<Sha256>::default().with_term(
            TermLength::new(NZU32!(2)),
            Duration::from_secs(10),
            ViewDelta::zero(),
        );
        let built: RoundRobinElector<Scheme<PublicKey>> = elector.build(fx.schemes[0].participants());
        assert_eq!(
            built.terms().length(),
            TermLength::ONE,
            "unsigned simplex requires single-view rotating leaders (term length 1)"
        );
    }
}
