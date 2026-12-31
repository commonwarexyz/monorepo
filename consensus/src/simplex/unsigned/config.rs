//! Configuration and starting floor for signature-free Simplex.

pub use crate::simplex::unsigned::types::Floor;
use crate::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{CertificateActivity, Context},
        unsigned::{
            types::Candidate,
            verifier::{Certificate, Finalizer, Unsigned, Verifier},
        },
    },
    types::{Epoch, TermLength},
};
use commonware_actor::Feedback;
use commonware_cryptography::{Digest, PublicKey, certificate::Roster as _};
use commonware_p2p::Blocker;
use commonware_runtime::buffer::paged::CacheRef;
use rand_core::CryptoRng;
use std::{marker::PhantomData, num::NonZeroUsize, time::Duration};

/// Returns a [`Reporter`] that passes each activity of the engine to `report`.
///
/// See [`Config::reporter`] for the use with a Marshal application wrapper.
pub fn reporter<P, D, F>(
    report: impl FnMut(CertificateActivity<Verifier<P, F>, D>) -> Feedback + Clone + Send + 'static,
) -> impl Reporter<Activity = CertificateActivity<Verifier<P, F>, D>>
where
    P: PublicKey,
    D: Digest,
    F: Finalizer,
{
    Closure {
        report,
        _activity: PhantomData,
    }
}

/// The [`Reporter`] that [`reporter`] returns.
#[derive(Clone)]
struct Closure<F, A> {
    report: F,
    _activity: PhantomData<fn(A)>,
}

impl<F, A> Reporter for Closure<F, A>
where
    F: FnMut(A) -> Feedback + Clone + Send + 'static,
    A: Clone + 'static,
{
    type Activity = A;

    fn report(&mut self, activity: A) -> Feedback {
        (self.report)(activity)
    }
}

/// Configuration for the signature-free Simplex consensus [`Engine`](super::Engine).
///
/// # Network Channel Sizing
///
/// Use a separate authenticated p2p channel and journal for each variant. Both variants send
/// bounded [`Batch`](super::Batch) messages of at most `MAX_BATCH_SIZE` statements. With signed
/// `Finalize` votes, members also broadcast `Have` and send certificates to individual peers.
///
/// - **Payload limit**: set the channel maximum payload size to at least
///   [`max_payload_size::<D>()`](super::max_payload_size) for pure consensus or
///   [`signed_max_payload_size::<D, I>(n)`](super::signed_max_payload_size) for signed
///   `Finalize` votes with `n` participants. Apply `commonware_p2p::max_message_size` to the limit.
/// - **Summary bytes**: one summary emission is at most `B` =
///   [`MAX_SUMMARY_BATCHES_PER_TICK`](super::types::MAX_SUMMARY_BATCHES_PER_TICK) batches, each
///   within that payload limit. Summary batches carry only the node's own statements. They
///   never carry certificates.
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
///   within less than one `summary_interval`, alongside live messages (up to 15 in an
///   equivocated view).
///
///   In steady state, budget
///   `B / summary_interval` summary batches per second and four live messages per view, for the
///   three good-case votes and the decision. A follower can also send `Echo` before its
///   verification completes, and the actor can batch live statements. Add up to `B` batches per
///   view timeout and allow up to 15 live messages in an equivocated view. Allow bursts of
///   `3 * B + 15` (27) messages and extra capacity for decisions of older views.
///
///   With signed `Finalize` votes, each member also sends one `Have` per periodic tick and
///   answers each peer at most once per tick. Add `2 / summary_interval` messages per second
///   and allow three more messages in a burst, for a `Have` and replies on either side of a tick.
///   One holder can serve up to `n - 1` proofs per tick, including up to `f` for faulty
///   requesters. Reserve bandwidth for live votes under that load. To limit overlapping
///   replies, allow a round trip, queueing, verification and a journal sync between ticks.
///
/// # Timer Sizing Recipe
///
/// Use the following deployment bounds.
/// - `Delta`: post-GST one-way network message delay bound between honest participants.
/// - `P`: upper bound on application `propose` latency.
/// - `C`: upper bound on application `verify` or `certify` latency (including payload fetch).
/// - `S`: maximum time between the first and last honest voter entering this view.
/// - `V`: total processing and queueing time along the critical path, including journal syncs.
///   Include signing, quorum checks and certificate assembly for signed `Finalize` votes.
///   Allow for verification and a journal sync if a peer supplies a certificate.
/// - `t_s`: [`summary_interval`](Self::summary_interval), `t_l`:
///   [`leader_timeout`](Self::leader_timeout), `t_a`:
///   [`certification_timeout`](Self::certification_timeout).
///
/// Choose `t_s > 0` first (fast enough for prompt recovery without exceeding the p2p quota). In
/// lossless pure test runs with 32-byte digests, a periodic summary typically carried one `Finalized`
/// statement (about 71 bytes of payload before framing) when `t_s` was above about 1.5 view
/// times, and 133 to 143 bytes on average when `t_s` was below one view time, because it then
/// also carried own votes.
///
/// Budget for a fresh view with an honest leader. Assume all honest voters enter within `S`,
/// retain messages received before entry and stay until the view's exit condition holds or
/// they finalize this view or a later one. The leader's parent and intervening
/// nullifications must be ready on entry and remain usable. All application calls must
/// succeed within their bounds.
///
/// - Allow `t_l >= S + P + Delta + C + V + t_s` for proposal delivery and verification.
/// - Allow `t_a >= S + P + 3 * Delta + 2 * C + V + t_s` to cast `Finalize` before `Nullify`.
///   A voter can certify and leave before the leader's proposal arrives. Other voters can
///   then lack a quorum of initial votes. Allow two more message delays after the proposal
///   for voters to send and collect `Notarized`, and another `C` to certify the payload.
///
/// Both estimates include one summary interval of slack. Delivery of `Finalize` votes takes
/// another message delay. These estimates do not bound how often such views occur or how
/// long recovery takes. Configuration validation enforces `0 < t_s < t_l < t_a`.
pub struct Config<P, L, B, D, A, R, Rep, F = Unsigned>
where
    P: PublicKey,
    F: Finalizer,
    L: elector::Config<Verifier<P, F>>,
    L::Elector: Elector<Verifier<P, F>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P, F>, D>>,
{
    /// Certificate verifier carrying the ordered epoch participant set and the local membership
    /// role.
    pub verifier: Verifier<P, F>,

    /// Scheduled leader election configuration with single-view rotating terms (`TermLength::ONE`).
    pub elector: L,

    /// Blocks unknown peers and senders of malformed messages or conflicting votes.
    /// With signed `Finalize` votes, it also blocks peers that fail a signature or certificate check.
    pub blocker: B,

    /// Application automaton for proposal building, verification, and certification.
    ///
    /// `verify` and `certify` must answer from the payload and from blocks that the application
    /// fetches by commitment from any peer that holds them. They must not wait for this engine to
    /// report an ancestor as notarized or finalized at this node. Payload digests must commit to
    /// their parent payload so `verify` rejects forged parent links.
    ///
    /// Replay can use a recorded certification without calling `certify` again. If the application
    /// requires block delivery, return `true` from `certify` only if the application can recover
    /// the payload and its required ancestors after a crash.
    pub automaton: A,

    /// Broadcasts locally built proposal payloads.
    pub relay: R,

    /// Reporter receiving local quorum and certification activities.
    ///
    /// A Marshal application wrapper takes these activities through its `report_certificate`,
    /// which releases the wrapper's gates before it forwards to Marshal. The mailbox's
    /// `report_certificate` does not release them. With a wrapper `wrapper`, set
    /// `automaton: wrapper.clone()`, `relay: wrapper.clone()` and
    /// `reporter: unsigned::reporter(move |a| wrapper.report_certificate(a))` (see [`reporter`]).
    pub reporter: Rep,

    /// Storage partition for the consensus journal. Must be unique per application,
    /// variant, validator, and epoch.
    ///
    /// A non-voter (`Verifier::member` or `Verifier::observer`) fails to replay the own votes in a
    /// voter's journal, and a voter must not start from a non-voter's journal.
    pub partition: String,

    /// Epoch for this engine instance (statements from other epochs are ignored).
    pub epoch: Epoch,

    /// Starting finalized root for this engine.
    /// With signed `Finalize` votes, supply genesis or a finalization certificate. The engine
    /// verifies the certificate before it opens the journal.
    pub floor: Floor<D, F::FloorAnchor<P, D>>,

    /// Number of bytes buffered per section when replaying the journal on startup.
    pub replay_buffer: NonZeroUsize,

    /// Write buffer size per journal section blob.
    pub write_buffer: NonZeroUsize,

    /// Page cache shared by the journal.
    pub page_cache: CacheRef,

    /// The leader timeout (`t_l`) sets how long to wait for a proposal before sending
    /// `Nullify` and an immediate summary.
    ///
    /// Choose a value between `summary_interval` and `certification_timeout` using the
    /// timer sizing recipe above.
    pub leader_timeout: Duration,

    /// The certification timeout (`t_a`) sets how long an unlocked participant waits before sending
    /// `Nullify` and an immediate summary. Never cancelled by a proposal or `Finalize`.
    ///
    /// Choose a value above `leader_timeout` using the timer sizing recipe above.
    pub certification_timeout: Duration,

    /// The summary interval (`t_s`) sets how often a node repeats its own statements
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
    L: elector::Config<Verifier<P, F>>,
    L::Elector: Elector<Verifier<P, F>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P, F>, D>>,
{
    /// Checks the configuration and panics if it is invalid.
    /// The signed variant seeds a generator from `rng` to check the starting certificate.
    pub fn assert(&self, rng: &mut impl CryptoRng) {
        let _ = self.validate(&mut F::generator(rng));
    }

    /// Validates the configuration and builds the elector and starting floor once.
    pub(super) fn validate(
        &self,
        generator: &mut F::Generator,
    ) -> (
        L::Elector,
        Candidate<D>,
        Option<Certificate<F::Certificate>>,
    ) {
        assert!(
            !self.verifier.participants().is_empty(),
            "there must be at least one participant"
        );
        let elector = self.elector.clone().build(self.verifier.participants());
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
        let (floor, floor_cert) =
            self.floor
                .resolve::<P, F>(self.epoch, self.verifier.finalizer(), generator);
        (elector, floor, floor_cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::unsigned::{
            types::{Candidate, Id},
            verifier::Unsigned,
        },
        types::{Round, View},
    };
    use commonware_cryptography::{ed25519::PublicKey as Ed25519, sha256::Digest as Sha256Digest};

    /// Validates a pure floor and returns its candidate, as [`Config::assert`] does.
    fn resolve(floor: Floor<Sha256Digest>, epoch: Epoch) -> Candidate<Sha256Digest> {
        let (candidate, certificate) =
            floor.resolve::<Ed25519, Unsigned>(epoch, &Unsigned, &mut ());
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
