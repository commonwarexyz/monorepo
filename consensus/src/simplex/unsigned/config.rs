//! Configuration and starting floor for signature-free Simplex.

pub use crate::simplex::unsigned::types::Floor;
use crate::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{Activity, Context},
        unsigned::{
            scheme::{Finalizer, Scheme, Unsigned},
            types::{
                MAX_BATCH_SIZE, MAX_SUMMARY_BATCHES_PER_TICK, MAX_SUMMARY_REST_BYTES_PER_TICK,
            },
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
/// # Instance Separation
///
/// Each protocol instance is identified by `(application, variant, epoch, validator)` and must
/// use its own dedicated p2p channel and journal partition. The pure unsigned variant
/// (`F = Unsigned`) and signed-finalize variant (`F = Signed<I>`) have incompatible wire formats
/// on `Finalize` statements and must never share a channel or partition. The six unsigned
/// statement kinds carry no instance tag, so traffic from another instance must never reach the
/// engine.
///
/// # Network Channel Sizing
///
/// The engine uses a single authenticated p2p channel carrying [`Message`](super::Message) frames
/// (untagged [`Batch`](super::Batch) of at most `MAX_BATCH_SIZE` statements under `F = Unsigned`,
/// or a 1-byte tagged `Batch`, `Have(Round)`, or `Finalization` under `F = Signed<I>`):
///
/// - **Payload limit**: set the channel maximum payload size to at least
///   [`max_payload_size::<D, F>(participants)`](super::max_payload_size) (wrapped with
///   `commonware_p2p::max_message_size`). For `F = Unsigned` this is the untagged `Batch` bound
///   with 0-byte `Finalize` signatures. For `F = Signed<I>` it is `1` plus the maximum of the
///   signed `Batch` bound, the `Have` round bound (at most 20 bytes), and the `Finalization`
///   bound for `participants` validators.
/// - **Summary byte bounds**: every summary tick sends the bounded fixed priority prefix whole
///   (`Finalized(c*)`, newest `NullifiedBitmap`, and own votes of `w*`, stuck `cv`, and `cv - 1`
///   including `Notarize` and `Echo` while `cv - 1` is open on a fast exit, at most 37 statements
///   and at most 3 signed `Finalize` votes), followed by a rotating slice
///   of the remaining own statements. When `Finalize` carries non-zero signature bytes
///   (`F = Signed<I>`), the rotating slice is bounded in encoded bytes by
///   [`summary_rest_byte_budget`](super::summary_rest_byte_budget) (default
///   [`MAX_SUMMARY_REST_BYTES_PER_TICK`] = 32 KiB,
///   floored at one maximum-size [`Statement`](super::Statement)) and at most `B` =
///   [`MAX_SUMMARY_BATCHES_PER_TICK`] (4) batches total. For
///   `F = Unsigned`, only the `B = 4` batch count cap applies.
/// - **Signed-finalize delivery and bounds**: under `F = Signed<I>`, the reporter receives
///   `Activity::Finalization` whenever this node holds a verified certificate (from `Q` valid
///   `Finalize` votes, a peer `Finalization` hand-over, a verified certified floor, or upgrading a
///   statement-derived floor when `Q` valid `Finalize` votes arrive). At every periodic tick,
///   each identified participant emits one `Have` broadcast and permits at most one unicast
///   `Finalization` answer per peer. At
///   most `K = max(16, n)` future views are held per peer: a signed `Finalize` vote above `cv` is
///   verified only when it is admitted into one of that peer's slots without evicting (the view is
///   already held or a slot is free) and is dropped unverified otherwise. Each verification is
///   paid for by a message from that peer, so the p2p rate limit bounds the work. Voting
///   participants (`Membership::Signer`) must hold signing material, enforced by
///   [`Config::assert`].
/// - **Rate limit**: live votes, summaries, and (under `F = Signed<I>`) `Have` and unicast
///   `Finalization` hand-over frames share each peer's single p2p rate-limiter bucket. Setting
///   `priority = true` on live votes orders queued frames ahead of summaries on the wire but does
///   not bypass the rate limiter. A periodic tick emits at most `B` (4) summary batches per
///   [`summary_interval`](Self::summary_interval). In addition, `leader_timeout` and
///   `certification_timeout` each emit up to `B` summary batches while pushing the next periodic
///   deadline forward by one `summary_interval`. One view can emit up to `3 * B` (12) summary
///   batches within less than one `summary_interval`, alongside live vote batches (3 per
///   steady-state view, up to 14 in an equivocated view). Under `F = Signed<I>`, certificate
///   hand-over adds one `Have` broadcast and at most one unicast `Finalization` per peer per
///   `summary_interval` (at most `m` `Have` frames and `m + 1` certificates over `m` ticks,
///   adding 2 messages per `summary_interval`, 3 messages of burst per peer, and one maximum
///   `Finalization` plus one `Have` per `summary_interval` in bytes).
///
///   Operator recipe for the per-peer quota: under `F = Unsigned`, set sustained message rate
///   above `(B / summary_interval) + (3 / expected_view_time)` messages per second, burst
///   capacity above `3 * B + 14` (26) messages, and sustained per-peer bandwidth above
///   `(priority_bytes + summary_rest_byte_budget) / summary_interval` plus live vote bytes per
///   view. Under `F = Signed<I>`, add `2 / summary_interval` to the sustained message rate, `3`
///   to the burst capacity (`3 * B + 17` = 29 messages), and
///   `(max_finalization_bytes + max_have_bytes) / summary_interval` to sustained per-peer
///   bandwidth so timeout summaries and hand-over never starve priority live votes.
///
/// # Timer Sizing Recipe
///
/// Define the deployment bounds in plain terms:
/// - `Delta`: post-GST one-way network message delay bound between honest participants.
/// - `P`: upper bound on application `propose` latency.
/// - `C`: upper bound on application `verify` or `certify` latency (including payload fetch).
/// - `V`: upper bound on signing one `Finalize`, verifying up to `n` peer `Finalize` signatures
///   in a view, assembling the certificate, and syncing the journal (zero for `F = Unsigned`).
/// - `t_s`: [`summary_interval`](Self::summary_interval), `t_l`:
///   [`leader_timeout`](Self::leader_timeout), `t_a`:
///   [`certification_timeout`](Self::certification_timeout).
///
/// Choose `t_s > 0` first (fast enough for prompt recovery without exceeding the p2p quota).
/// Set `t_l >= 5 * Delta + 2 * C + P + V + t_s` and `t_a >= 6 * Delta + 4 * C + P + V + t_s` so
/// an honest leader's view absorbs fast-view entrance gaps and completes certification, signature
/// verification, and finalization before `Nullify` fires. Configuration validation enforces
/// `0 < t_s < t_l < t_a`.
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
    /// Consensus scheme carrying the ordered epoch participant set, local membership role, and
    /// finalizer (pure [`Unsigned`] or [`Signed`](super::Signed)).
    pub scheme: Scheme<P, F>,

    /// Scheduled leader election configuration with single-view rotating terms (`TermLength::ONE`).
    pub elector: L,

    /// Peer blocker used for non-participants, malformed wire messages, invalid `Finalize`
    /// signatures, invalid `Finalization` certificates, and local voting faults.
    pub blocker: B,

    /// Application automaton for proposal building, verification, and certification.
    ///
    /// The automaton must be able to fetch, verify, and certify a block whose ancestors it has
    /// not yet seen finalized. Under `Signed<I>`, local certification is required to cast an own
    /// `Finalize` vote, while a verified peer `Finalization` advances the floor and application
    /// finality without it, so the floor can move ahead of the application's finalized tip before
    /// Marshal has backfilled. Payload digests must commit to their parent payload so `verify`
    /// rejects forged parent links.
    pub automaton: A,

    /// Relay used to broadcast locally built proposal payloads.
    pub relay: R,

    /// Reporter receiving local quorum and certification activities.
    pub reporter: Rep,

    /// Storage partition for the consensus journal. Must be unique per application, variant,
    /// validator, and epoch.
    ///
    /// A journal written by a signer cannot be reopened as an observer (`me = None`), and an
    /// observer journal must not be reused to start a signer.
    pub partition: String,

    /// Epoch for this engine instance (statements from other epochs are ignored).
    pub epoch: Epoch,

    /// Starting finalized root for this engine.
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
    /// Must satisfy `t_l >= 5 * Delta + 2 * C + P + V + t_s` and
    /// `summary_interval < leader_timeout < certification_timeout`.
    pub leader_timeout: Duration,

    /// Advance timeout (`t_a`): time to wait in a view before an unlocked participant sends
    /// `Nullify` and an immediate summary. Never cancelled by a proposal or `Finalize`.
    ///
    /// Must satisfy `t_a >= 6 * Delta + 4 * C + P + V + t_s` and
    /// `certification_timeout > leader_timeout`.
    pub certification_timeout: Duration,

    /// Periodic summary interval (`t_s`): cadence for stubborn re-broadcast of owned statements.
    ///
    /// Must be greater than zero and strictly less than `leader_timeout` so dropped live
    /// proposals and votes are repaired by a summary before `leader_timeout` expires.
    pub summary_interval: Duration,
}

// Keep documentation constants referenced even when docs are not built.
const _: (usize, usize, usize) = (
    MAX_BATCH_SIZE,
    MAX_SUMMARY_BATCHES_PER_TICK,
    MAX_SUMMARY_REST_BYTES_PER_TICK,
);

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
        assert!(
            !self.scheme.participants().is_empty(),
            "there must be at least one participant"
        );
        if self.scheme.me().and_then(|m| m.signer()).is_some() {
            assert!(
                self.scheme.finalizer().can_sign(),
                "voting participant scheme must hold signing material"
            );
        }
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
        let _ = self
            .floor
            .resolve::<P, F>(self.epoch, self.scheme.finalizer());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Automaton,
        simplex::{
            elector::{Config as _, RoundRobin, RoundRobinElector},
            types::Finalization,
            unsigned::{
                scheme::{
                    Certificate, Signed, ed25519 as u_ed25519, fixture, signed_ed25519_fixture,
                },
                types::{Candidate, Id},
            },
        },
        types::{Round, View, ViewDelta},
    };
    use commonware_cryptography::{
        Sha256, certificate::Membership, ed25519::PublicKey, sha256::Digest as Sha256Digest,
    };
    use commonware_utils::{NZU16, NZU32, NZUsize, Participant, channel::oneshot, test_rng};

    #[derive(Clone)]
    struct StubBlocker;

    impl Blocker for StubBlocker {
        type PublicKey = PublicKey;

        fn block(&mut self, _peer: Self::PublicKey) -> commonware_actor::Feedback {
            unimplemented!()
        }

        fn blocked(
            &mut self,
        ) -> commonware_utils::channel::ring::Receiver<
            commonware_utils::ordered::Set<Self::PublicKey>,
        > {
            unimplemented!()
        }
    }

    #[derive(Clone)]
    struct StubAutomaton;

    impl Automaton for StubAutomaton {
        type Context = Context<Sha256Digest, PublicKey>;
        type Digest = Sha256Digest;

        async fn propose(&mut self, _context: Self::Context) -> oneshot::Receiver<Self::Digest> {
            let (_tx, rx) = oneshot::channel();
            rx
        }

        async fn verify(
            &mut self,
            _context: Self::Context,
            _payload: Self::Digest,
        ) -> oneshot::Receiver<bool> {
            let (_tx, rx) = oneshot::channel();
            rx
        }
    }

    impl CertifiableAutomaton for StubAutomaton {}

    #[derive(Clone)]
    struct StubRelay;

    impl Relay for StubRelay {
        type Digest = Sha256Digest;
        type PublicKey = PublicKey;
        type Plan = Plan<PublicKey>;

        fn broadcast(
            &mut self,
            _payload: Self::Digest,
            _plan: Self::Plan,
        ) -> commonware_actor::Feedback {
            unimplemented!()
        }
    }

    #[derive(Clone)]
    struct StubReporter<F: Finalizer>(core::marker::PhantomData<F>);

    impl<F: Finalizer> Reporter for StubReporter<F> {
        type Activity = Activity<Scheme<PublicKey, F>, Sha256Digest>;

        fn report(&mut self, _activity: Self::Activity) -> commonware_actor::Feedback {
            unimplemented!()
        }
    }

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
        let built: RoundRobinElector<Scheme<PublicKey>> =
            elector.build(fx.schemes[0].participants());
        assert_eq!(
            built.terms().length(),
            TermLength::ONE,
            "unsigned simplex requires single-view rotating leaders (term length 1)"
        );
    }

    #[test]
    fn test_signed_floor_builds_candidate_from_certificate() {
        let mut rng = test_rng();
        let fx = signed_ed25519_fixture(&mut rng, b"floor_test", 4);
        let epoch = Epoch::new(3);
        let parent_id = Id::new(Sha256Digest::from([11u8; 32]));
        let cand = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            parent_id,
            Sha256Digest::from([22u8; 32]),
        );
        let id = cand.id();
        let votes = fx
            .schemes
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()));
        let inner = fx.verifier.finalizer().assemble(votes).unwrap();
        let cert = Certificate::finalization(parent_id, inner);
        let fin: Finalization<Scheme<PublicKey, Signed<u_ed25519::Scheme>>, Sha256Digest> =
            Finalization {
                proposal: cand.proposal(),
                certificate: cert.clone(),
            };
        let floor = Floor::Finalized(fin);
        let (resolved, resolved_cert) =
            floor.resolve::<PublicKey, _>(epoch, fx.verifier.finalizer());
        assert_eq!(resolved, cand);
        assert_eq!(resolved_cert, Some(cert));
    }

    #[test]
    #[should_panic(expected = "floor finalization certificate must verify")]
    fn test_signed_floor_rejects_tampered_parent_id() {
        let mut rng = test_rng();
        let fx = signed_ed25519_fixture(&mut rng, b"floor_tamper_test", 4);
        let epoch = Epoch::new(3);
        let parent_id = Id::new(Sha256Digest::from([11u8; 32]));
        let cand = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            parent_id,
            Sha256Digest::from([22u8; 32]),
        );
        let id = cand.id();
        let votes = fx
            .schemes
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()));
        let inner = fx.verifier.finalizer().assemble(votes).unwrap();
        let tampered = Certificate::finalization(Id::new(Sha256Digest::from([99u8; 32])), inner);
        let fin: Finalization<Scheme<PublicKey, Signed<u_ed25519::Scheme>>, Sha256Digest> =
            Finalization {
                proposal: cand.proposal(),
                certificate: tampered,
            };
        let floor = Floor::Finalized(fin);
        let _ = floor.resolve::<PublicKey, _>(epoch, fx.verifier.finalizer());
    }

    #[test]
    #[should_panic(expected = "floor finalization must carry a cryptographic certificate")]
    fn test_signed_floor_rejects_receipt() {
        let mut rng = test_rng();
        let fx = signed_ed25519_fixture(&mut rng, b"floor_receipt_test", 4);
        let epoch = Epoch::new(3);
        let cand = Candidate::new(
            Round::new(epoch, View::new(5)),
            View::new(4),
            Id::ZERO,
            Sha256Digest::from([22u8; 32]),
        );
        let receipt = fx
            .verifier
            .receipt([0, 1, 2].map(Participant::new))
            .unwrap();
        let fin: Finalization<Scheme<PublicKey, Signed<u_ed25519::Scheme>>, Sha256Digest> =
            Finalization {
                proposal: cand.proposal(),
                certificate: receipt,
            };
        let floor = Floor::Finalized(fin);
        let _ = floor.resolve::<PublicKey, _>(epoch, fx.verifier.finalizer());
    }

    #[test]
    #[should_panic(expected = "voting participant scheme must hold signing material")]
    fn test_config_rejects_voting_participant_without_signing_material() {
        let mut rng = test_rng();
        let fx = signed_ed25519_fixture(&mut rng, b"cfg_no_sign_test", 4);
        let bad_scheme = Scheme::with_finalizer(
            fx.verifier.participants().clone(),
            Some(Membership::Signer(Participant::new(0))),
            fx.verifier.finalizer().clone(),
        );
        let cfg = Config {
            scheme: bad_scheme,
            elector: RoundRobin::<Sha256>::default(),
            blocker: StubBlocker,
            automaton: StubAutomaton,
            relay: StubRelay,
            reporter: StubReporter(core::marker::PhantomData),
            partition: "cfg-test".to_string(),
            epoch: Epoch::new(1),
            floor: Floor::Genesis(Sha256Digest::from([0u8; 32])),
            replay_buffer: NZUsize!(1024),
            write_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(4)),
            leader_timeout: Duration::from_secs(2),
            certification_timeout: Duration::from_secs(4),
            summary_interval: Duration::from_secs(1),
        };
        cfg.assert();
    }

    #[test]
    #[should_panic(expected = "there must be at least one participant")]
    fn test_config_rejects_certificate_only_verifier() {
        let mut rng = test_rng();
        let fx = u_ed25519::fixture(&mut rng, b"cfg_light_client_test", 4);
        let light = Scheme::certificate_verifier(fx.verifier);
        let cfg = Config {
            scheme: light,
            elector: RoundRobin::<Sha256>::default(),
            blocker: StubBlocker,
            automaton: StubAutomaton,
            relay: StubRelay,
            reporter: StubReporter(core::marker::PhantomData),
            partition: "cfg-light-test".to_string(),
            epoch: Epoch::new(1),
            floor: Floor::Genesis(Sha256Digest::from([0u8; 32])),
            replay_buffer: NZUsize!(1024),
            write_buffer: NZUsize!(1024),
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(4)),
            leader_timeout: Duration::from_secs(2),
            certification_timeout: Duration::from_secs(4),
            summary_interval: Duration::from_secs(1),
        };
        cfg.assert();
    }
}
