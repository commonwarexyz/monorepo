//! Configuration and starting floor for signature-free Simplex.

pub use crate::simplex::unsigned::types::Floor;
use crate::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{Activity, Context},
        unsigned::{
            scheme::{Certificate, Finalizer, Scheme, Unsigned},
            types::Candidate,
        },
    },
    types::{Epoch, TermLength},
};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as _};
use commonware_p2p::Blocker;
use commonware_runtime::buffer::paged::CacheRef;
use std::{num::NonZeroUsize, time::Duration};

/// Configuration for the signature-free Simplex consensus [`Engine`](super::Engine).
///
/// The pure variant (`F = Unsigned`) and the signed-finalize variant (`F = Signed<I>`) encode
/// different messages and journal records, so each variant needs its own p2p channel and journal
/// partition.
///
/// # Network Channel Sizing
///
/// The engine uses a single authenticated p2p channel. Under `F = Unsigned` it carries bounded
/// [`Batch`](super::Batch) messages of at most `MAX_BATCH_SIZE` statements. Under
/// `F = Signed<I>` every message starts with a tag byte and is a batch, a `Have` round, or a
/// finalization certificate sent to one peer:
///
/// - **Payload limit**: set the channel maximum payload size to at least
///   [`max_payload_size::<D, F>(n)`](super::max_payload_size) for `n` participants
///   (wrapped with `commonware_p2p::max_message_size`). Under `F = Signed<I>` each `Finalize`
///   statement carries `I::Signature::SIZE` more bytes.
/// - **Summary bytes**: one summary emission is at most `B` =
///   [`MAX_SUMMARY_BATCHES_PER_TICK`](super::types::MAX_SUMMARY_BATCHES_PER_TICK) batches, each
///   within that payload limit, so it carries at most `B * max_payload_size::<D, F>(n)` bytes to
///   each peer. Under `F = Signed<I>`, only the node's own `Finalize` statements carry signature
///   bytes, at most one for each view, and summaries never carry certificates.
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
///   Under `F = Signed<I>`, each signer and keyless member also sends one `Have` per periodic tick
///   and answers each peer with at most one finalization certificate per tick: two more messages
///   per `summary_interval`. Around one tick a peer can receive one `Have` and two certificates,
///   one answer before the tick and one after it: three more messages of burst.
///
///   Operator recipe for the per-peer quota: for steady-state views, budget
///   `B / summary_interval` summary batches per second and four live messages per view. Add up to
///   `B` batches per view timeout and allow up to 15 live messages in an equivocated view. Allow
///   bursts of `3 * B + 15` (27) messages and extra capacity for decisions of older views.
///   Under `F = Signed<I>`, add `2 / summary_interval` messages per second and 3 to the burst (30
///   messages).
///
/// # Timer Sizing Recipe
///
/// Define the deployment bounds in plain terms:
/// - `Delta`: upper bound, after stabilization, on the time from a live send between honest
///   participants to its processing at the receiver, including the sender's journal sync before
///   it sends.
/// - `P`: upper bound on application `propose` latency.
/// - `C`: upper bound on application `verify` or `certify` latency (including payload fetch).
/// - `V`: upper bound on syncing the journal in one view, plus under `F = Signed<I>` signing one
///   `Finalize`, every quorum attempt that falls in the timed interval with its fallback checks,
///   and assembling the certificate. Up to `f` unsuccessful attempts of one run can fall in one
///   view. Installing a certificate that a peer hands over (one verification and one sync) is not
///   part of `V`.
/// - `t_s`: [`summary_interval`](Self::summary_interval), `t_l`:
///   [`leader_timeout`](Self::leader_timeout), `t_a`:
///   [`certification_timeout`](Self::certification_timeout).
///
/// Choose `t_s > 0` first (fast enough for prompt recovery without exceeding the p2p quota).
/// The values below are advice for a view `u + 1` with an honest leader, not bounds for every
/// run. They count one path of fresh evidence under these premises: stabilization; every honest
/// node up and in the previous view `u` when the first of them leaves it; every vote that ends
/// `u` or serves `u + 1` cast after stabilization and delivered within `Delta`; an
/// application that answers `certify` alike at every honest node; and honest followers that
/// hold the leader's parent as eligible, hold every view between that parent and `u + 1` as
/// nullified, and verify the proposal. With `f` faulty nodes that cast no `Notarize` in `u`, a
/// first exit on a quorum of `Notarize` votes needs the vote of every honest node, so every
/// honest node is then in `u`.
///
/// - Entry spread `S = 4 * Delta + C + V`, from the entry of the first honest node into `u + 1`
///   to that of the last. After a first exit on a quorum of `Notarize(c)` votes on the floor,
///   its `W` honest first votes reach every honest node in `u` within `Delta`, which then sends
///   `Echo(c)` unless it sent `Notarize(c)`. If all honest nodes send their first vote or `Echo`
///   before they leave, the nodes still in `u` hold `Q2(c)` within `2 * Delta` and send
///   `Notarized(c)`, hold `notarized(c)` within `3 * Delta`, and leave after `C` to certify and
///   `V` for their `Finalize` votes. If a public exit (a nullification, a notarized and
///   certified candidate, or a decision at or above `u`) interrupts this path before all send
///   `Notarized(c)`, the first such exit occurs within `2 * Delta`. From that exit the public
///   path takes another `2 * Delta + C + V`: its `W` honest votes reach the others within
///   `Delta`, and their own votes complete `Q` within `2 * Delta`.
/// - `t_l >= S + P + Delta + t_s = 5 * Delta + C + P + V + t_s`: the leader can enter `S` after
///   a follower, builds its proposal in `P`, and the proposal arrives within `Delta`. The leader
///   timer casts nothing once the proposal is held. It does not wait for verification.
/// - `t_a >= S + P + 2 * Delta + 2 * C + V + t_s = 6 * Delta + 3 * C + P + 2 * V + t_s`: after
///   the proposal arrives, verification takes `C`, the `Notarize` votes `Delta`,
///   certification `C`, and the own `Finalize` vote `V`. That vote locks the node, and R5
///   casts no `Nullify` after it.
/// - `t_s` adds one summary interval of margin. It does not bound the repair of evidence lost
///   before stabilization: that repair can take several summary intervals, and the timers of a
///   view that waits for it can fire first.
///
/// Configuration validation enforces `0 < t_s < t_l < t_a`.
pub struct Config<P, L, B, D, A, R, Rep, F = Unsigned>
where
    P: PublicKey,
    F: Finalizer,
    L: elector::Config<Scheme<P, F>>,
    L::Elector: Elector<Scheme<P, F>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = Activity<Scheme<P, F>, D>>,
{
    /// Consensus scheme carrying the ordered epoch participant set, the local membership role,
    /// and the finalizer ([`Unsigned`] or [`Signed`](super::Signed)).
    pub scheme: Scheme<P, F>,

    /// Scheduled leader election configuration with single-view rotating terms (`TermLength::ONE`).
    pub elector: L,

    /// Peer blocker used for non-participants, malformed wire messages, local voting faults,
    /// invalid `Finalize` signatures, and invalid finalization certificates.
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
    pub reporter: Rep,

    /// Storage partition for the consensus journal. Must be unique per application, variant,
    /// validator, and epoch.
    ///
    /// A non-signer (`Scheme::member` or `Scheme::verifier`) fails to replay the own votes in a
    /// signer's journal, and a signer must not start from a non-signer's journal.
    pub partition: String,

    /// Epoch for this engine instance (statements from other epochs are ignored).
    pub epoch: Epoch,

    /// Starting finalized root for this engine. Under `F = Signed<I>`, a non-genesis floor is a
    /// finalization whose certificate is verified at startup.
    pub floor: Floor<D, F::FloorAnchor<P, D>>,

    /// Number of bytes buffered per section when replaying the journal on startup.
    pub replay_buffer: NonZeroUsize,

    /// Write buffer size per journal section blob.
    pub write_buffer: NonZeroUsize,

    /// Page cache shared by the journal.
    pub page_cache: CacheRef,

    /// Leader timeout (`t_l`): time to wait in a view before a missing leader proposal triggers
    /// `Nullify` and an immediate summary.
    ///
    /// Advised: `t_l >= 5 * Delta + C + P + V + t_s` under the premises of the timer sizing
    /// recipe above. Must satisfy `summary_interval < leader_timeout < certification_timeout`.
    pub leader_timeout: Duration,

    /// Certification timeout (`t_a`): time to wait in a view before an unlocked participant sends
    /// `Nullify` and an immediate summary. Never cancelled by a proposal or `Finalize`.
    ///
    /// Advised: `t_a >= 6 * Delta + 3 * C + P + 2 * V + t_s` under the premises of the timer
    /// sizing recipe above. Must satisfy `certification_timeout > leader_timeout`.
    pub certification_timeout: Duration,

    /// Periodic summary interval (`t_s`): cadence for stubborn re-broadcast of owned statements
    /// (at most `MAX_SUMMARY_BATCHES_PER_TICK` batches of `MAX_BATCH_SIZE` statements per tick).
    ///
    /// Set this interval above zero and below `leader_timeout`. After a view timeout, summaries
    /// also carry the node's current proposal and first-layer votes while it remains in the view.
    pub summary_interval: Duration,
}

impl<P, L, B, D, A, R, Rep, F> Config<P, L, B, D, A, R, Rep, F>
where
    P: PublicKey,
    F: Finalizer,
    L: elector::Config<Scheme<P, F>>,
    L::Elector: Elector<Scheme<P, F>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = Activity<Scheme<P, F>, D>>,
{
    /// Validates all configuration invariants and panics on invalid settings.
    pub fn assert(&self) {
        let _ = self.validate();
    }

    /// Validates all configuration invariants and panics on invalid settings. Returns the built
    /// elector, the floor candidate and, under signed finalize, the verified floor certificate, so
    /// that the engine builds the elector and verifies the floor once.
    pub(super) fn validate(
        &self,
    ) -> (
        L::Elector,
        Candidate<D>,
        Option<Certificate<F::Certificate>>,
    ) {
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
        let (floor, floor_cert) = self
            .floor
            .resolve::<P, F>(self.epoch, self.scheme.finalizer());
        (elector, floor, floor_cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::unsigned::{
            scheme::Unsigned,
            types::{Candidate, Id},
        },
        types::{Round, View},
    };
    use commonware_cryptography::{ed25519::PublicKey as Ed25519, sha256::Digest as Sha256Digest};

    /// Validates a pure floor and returns its candidate, as [`Config::assert`] does.
    fn resolve(floor: Floor<Sha256Digest>, epoch: Epoch) -> Candidate<Sha256Digest> {
        let (candidate, certificate) = floor.resolve::<Ed25519, Unsigned>(epoch, &Unsigned);
        assert!(certificate.is_none());
        candidate
    }

    #[test]
    fn test_floor_validation_and_candidate() {
        let epoch = Epoch::new(7);
        let genesis_payload = Sha256Digest::from([1u8; 32]);
        assert_eq!(
            resolve(Floor::Genesis(genesis_payload), epoch),
            Candidate::genesis(epoch, genesis_payload)
        );

        let cand = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([2u8; 32]),
        );
        assert_eq!(resolve(Floor::Finalized(cand.clone()), epoch), cand);

        // A floor at the last real view is valid. Its node starts in the terminal view.
        let last_real = Candidate::new(
            Round::new(epoch, View::new(u64::MAX - 1)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([3u8; 32]),
        );
        resolve(Floor::Finalized(last_real), epoch);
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
        resolve(Floor::Finalized(cand), Epoch::new(1));
    }

    #[test]
    #[should_panic(expected = "use Floor::Genesis for view 0")]
    fn test_floor_rejects_view_zero() {
        let cand = Candidate::genesis(Epoch::new(1), Sha256Digest::from([1u8; 32]));
        resolve(Floor::Finalized(cand), Epoch::new(1));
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
        resolve(Floor::Finalized(cand), Epoch::new(1));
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
        resolve(Floor::Finalized(cand), Epoch::new(1));
    }
}
