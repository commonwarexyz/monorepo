#[cfg(any(feature = "mocks", test))]
use crate::N4F1C3;
use crate::{BYZANTINE_IDX, Configuration};
#[cfg(any(feature = "mocks", test))]
use crate::{attributable_mock, simplex_certificate_mock as cert_mock};
use commonware_codec::Read;
#[cfg(any(feature = "mocks", test))]
use commonware_consensus::simplex::scheme::{ed25519, secp256r1};
use commonware_consensus::{
    simplex::{
        elector::{Config as ElectorConfig, Elector, Input, RoundRobin, Terms},
        scheme::Scheme,
    },
    types::{Participant, Round, TermLength, View, ViewDelta},
};
#[cfg(any(feature = "mocks", test))]
use commonware_cryptography::ed25519::PublicKey as Ed25519PublicKey;
use commonware_cryptography::{Sha256, certificate, sha256::Digest as Sha256Digest};
use commonware_runtime::deterministic;
use commonware_utils::NZDuration;
use std::time::Duration;

/// Returns a round-robin elector config for the fuzzed term length and
/// optimistic lookahead (ignored for single-view terms, where it is a no-op).
pub(crate) fn round_robin(term_length: TermLength, optimistic_views: ViewDelta) -> RoundRobin {
    if term_length.get() == 1 {
        RoundRobin::default()
    } else {
        RoundRobin::default().with_term(
            term_length,
            NZDuration!(Duration::from_secs(12)),
            optimistic_views,
        )
    }
}

#[derive(Clone)]
pub struct ByzantineFirstLeaderRoundRobin {
    term_length: TermLength,
    optimistic_views: ViewDelta,
}

impl Default for ByzantineFirstLeaderRoundRobin {
    fn default() -> Self {
        Self {
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
        }
    }
}

#[derive(Clone)]
pub struct ByzantineFirstLeaderElector<S: Scheme<Sha256Digest>> {
    fallback: <RoundRobin<Sha256> as ElectorConfig<S>>::Elector,
}

impl<S: Scheme<Sha256Digest>> ElectorConfig<S> for ByzantineFirstLeaderRoundRobin {
    type Elector = ByzantineFirstLeaderElector<S>;

    fn build(self, participants: &commonware_utils::ordered::Set<S::Name>) -> Self::Elector {
        Self::Elector {
            fallback: round_robin(self.term_length, self.optimistic_views).build(participants),
        }
    }
}

impl<S: Scheme<Sha256Digest>> Elector<S> for ByzantineFirstLeaderElector<S> {
    type Mode = <<RoundRobin<Sha256> as ElectorConfig<S>>::Elector as Elector<S>>::Mode;

    fn terms(&self) -> Terms {
        self.fallback.terms()
    }

    fn elect(&self, round: Round, input: Input<'_, S, Self>) -> Participant {
        if round.view().term_index(self.terms().length()) == 1 {
            return Participant::from_usize(BYZANTINE_IDX);
        }
        self.fallback.elect(round, input)
    }
}

#[derive(Clone)]
pub struct CustomRoundRobinShuffled {
    term_length: TermLength,
    optimistic_views: ViewDelta,
}

impl Default for CustomRoundRobinShuffled {
    fn default() -> Self {
        Self {
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
        }
    }
}

impl<S: Scheme<Sha256Digest>> ElectorConfig<S> for CustomRoundRobinShuffled {
    type Elector = <RoundRobin<Sha256> as ElectorConfig<S>>::Elector;

    fn build(self, participants: &commonware_utils::ordered::Set<S::Name>) -> Self::Elector {
        let config = RoundRobin::<Sha256>::shuffled(b"fuzz_shuffled_seed_round_robin");
        let config = if self.term_length.get() == 1 {
            config
        } else {
            config.with_term(
                self.term_length,
                NZDuration!(Duration::from_secs(12)),
                self.optimistic_views,
            )
        };
        config.build(participants)
    }
}

pub trait Simplex: 'static
where
    <<Self::Scheme as certificate::Verifier>::Certificate as Read>::Cfg: Default,
{
    type Scheme: Scheme<Sha256Digest> + certificate::UnboundedCodec;
    type Elector: ElectorConfig<Self::Scheme>;
    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector;

    /// Term length actually enforced by [`Self::elector`].
    ///
    /// Implementations that cannot enforce the requested term length can
    /// override this value for term-window invariants.
    fn effective_term_length(term_length: TermLength) -> TermLength {
        term_length
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    );

    /// A view whose leader is the configured Byzantine participant in the
    /// dedicated audit harness, if this instantiation has a statically known
    /// leader schedule. Returning `None` disables rejected-certification
    /// sampling for that instantiation.
    fn audit_rejection_view(_configuration: Configuration) -> Option<View> {
        None
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMock;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMock {
    type Scheme = cert_mock::Scheme<Ed25519PublicKey, false>;

    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }

    fn audit_rejection_view(configuration: Configuration) -> Option<View> {
        (configuration == N4F1C3).then(|| View::new(3))
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockAttributable;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockAttributable {
    type Scheme = attributable_mock::Scheme;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        attributable_mock::fixture(context, namespace, n)
    }

    fn audit_rejection_view(configuration: Configuration) -> Option<View> {
        (configuration == N4F1C3).then(|| View::new(3))
    }
}

/// The production ed25519 scheme: attributable, with real signatures.
#[cfg(any(feature = "mocks", test))]
pub struct SimplexEd25519;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexEd25519 {
    type Scheme = ed25519::Scheme<Ed25519PublicKey>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = ed25519::fixture(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }
}

/// The production secp256r1 scheme: attributable, with real signatures, and not
/// batchable, so the batcher verifies every vote as it arrives.
#[cfg(any(feature = "mocks", test))]
pub struct SimplexSecp256r1;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexSecp256r1 {
    type Scheme = secp256r1::Scheme<Ed25519PublicKey>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = secp256r1::fixture(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockCustomRoundRobin;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockCustomRoundRobin {
    type Scheme = cert_mock::Scheme<Ed25519PublicKey, false>;
    type Elector = CustomRoundRobinShuffled;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        CustomRoundRobinShuffled {
            term_length,
            optimistic_views,
        }
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockByzantineFirstLeader;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockByzantineFirstLeader {
    type Scheme = cert_mock::Scheme<Ed25519PublicKey, false>;

    type Elector = ByzantineFirstLeaderRoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        ByzantineFirstLeaderRoundRobin {
            term_length,
            optimistic_views,
        }
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }

    fn audit_rejection_view(configuration: Configuration) -> Option<View> {
        (configuration == N4F1C3).then(|| View::new(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BYZANTINE_IDX, CertifyChoice};
    use commonware_consensus::{
        simplex::mocks::application::Certifier,
        types::{Epoch, Round, TermLength, ViewDelta},
    };
    use commonware_utils::{NZU32, TryCollect, ordered::Set};

    #[test]
    fn certify_choice_single_cancel_targets_only_idx() {
        let c0 = CertifyChoice::SingleCancel { target_idx: 1 }.into_certifier(1);
        assert!(matches!(c0, Certifier::Cancel));
        let c1 = CertifyChoice::SingleCancel { target_idx: 1 }.into_certifier(0);
        assert!(matches!(c1, Certifier::Always));
    }

    #[test]
    fn certify_choice_single_pending_targets_only_idx() {
        let c0 = CertifyChoice::SinglePending { target_idx: 2 }.into_certifier(2);
        assert!(matches!(c0, Certifier::Pending));
        let c1 = CertifyChoice::SinglePending { target_idx: 2 }.into_certifier(3);
        assert!(matches!(c1, Certifier::Always));
    }

    #[test]
    fn certify_choice_reject_view_is_consistent_across_validators() {
        let choice = CertifyChoice::RejectView {
            view: commonware_consensus::types::View::new(5),
        };
        for validator_idx in [0, 3] {
            let Certifier::Custom(certify) = choice.into_certifier(validator_idx) else {
                panic!("RejectView must construct a custom certifier");
            };
            let result = |view| {
                certify(
                    commonware_consensus::types::Round::new(
                        commonware_consensus::types::Epoch::new(crate::EPOCH),
                        commonware_consensus::types::View::new(view),
                    ),
                    Sha256Digest([0; 32]),
                )
            };
            assert!(!result(5));
            assert!(result(6));
        }
    }

    #[test]
    fn byzantine_first_leader_round_robin_pins_first_stable_term() {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(
            &mut commonware_utils::test_rng(),
            b"byzantine-first-leader",
            4,
        );
        let participants = fixture
            .participants
            .into_iter()
            .try_collect::<Set<_>>()
            .expect("public keys are unique");
        let term_length = TermLength::new(NZU32!(2));
        let elector: ByzantineFirstLeaderElector<cert_mock::Scheme<Ed25519PublicKey, false>> =
            ByzantineFirstLeaderRoundRobin {
                term_length,
                optimistic_views: ViewDelta::zero(),
            }
            .build(&participants);

        assert_eq!(
            elector
                .elect(Round::new(Epoch::new(crate::EPOCH), View::new(1)), ())
                .get() as usize,
            BYZANTINE_IDX
        );
        assert_eq!(
            elector
                .elect(Round::new(Epoch::new(crate::EPOCH), View::new(2)), ())
                .get() as usize,
            BYZANTINE_IDX
        );
        assert_ne!(
            elector
                .elect(Round::new(Epoch::new(crate::EPOCH), View::new(3)), ())
                .get() as usize,
            BYZANTINE_IDX
        );
    }
}
