use crate::{
    simplex::{
        elector::{self, RoundRobin},
        scheme::{
            Scheme, bls12381_multisig, bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519,
            faest, fn_dsa, ml_dsa, secp256r1, slh_dsa, wots_c,
        },
    },
    types::{TermLength, ViewDelta},
};
use commonware_codec::Read;
use commonware_cryptography::{
    Signer as _,
    bls12381::primitives::variant::{MinPk, MinSig},
    certificate::{self, mocks::Fixture},
    ed25519::{PrivateKey as Ed25519PrivateKey, PublicKey as Ed25519PublicKey},
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_faest::FaestEm128f;
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_cryptography_ml_dsa::MlDsa44;
use commonware_cryptography_slh_dsa::SlhDsaBlake3_128f;
use commonware_cryptography_wots_c::{
    LABEL_LEN, SEED_LEN, TreeLayout, Variant, WotsCBlake3W16,
    consensus::{EpochConfig, EpochRoots, EpochTree},
};
use commonware_math::algebra::Random as _;
use commonware_runtime::deterministic;
use commonware_utils::{NZDuration, TestRng, ordered::BiMap, sync::Mutex};
use rand_core::Rng as _;
use std::{collections::BTreeMap, time::Duration};

/// Returns a round-robin elector config for the fuzzed term length and
/// optimistic lookahead (ignored for single-view terms, where it is a no-op).
fn round_robin(term_length: TermLength, optimistic_views: ViewDelta) -> RoundRobin {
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

pub trait Simplex: 'static
where
    <<Self::Scheme as certificate::Verifier>::Certificate as Read>::Cfg: Default,
{
    type Scheme: Scheme<Sha256Digest> + certificate::Roster<Name = Ed25519PublicKey>;
    type Elector: elector::Config<Self::Scheme>;
    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector;
    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme>;

    /// Returns the one-time slots a signer has left, or `None` for a scheme without them.
    fn slots_left(_scheme: &Self::Scheme) -> Option<u64> {
        None
    }
}

pub struct SimplexEd25519;

impl Simplex for SimplexEd25519 {
    type Scheme = ed25519::Scheme<Ed25519PublicKey>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        ed25519::fixture(context, namespace, n)
    }
}

pub struct SimplexBls12381MultisigMinPk;

impl Simplex for SimplexBls12381MultisigMinPk {
    type Scheme = bls12381_multisig::Scheme<Ed25519PublicKey, MinPk>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        bls12381_multisig::fixture::<MinPk, _>(context, namespace, n)
    }
}

pub struct SimplexBls12381MultisigMinSig;

impl Simplex for SimplexBls12381MultisigMinSig {
    type Scheme = bls12381_multisig::Scheme<Ed25519PublicKey, MinSig>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        bls12381_multisig::fixture::<MinSig, _>(context, namespace, n)
    }
}

pub struct SimplexBls12381MinPk;

impl Simplex for SimplexBls12381MinPk {
    type Scheme = bls12381_threshold_vrf::Scheme<Ed25519PublicKey, MinPk>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        bls12381_threshold_vrf::fixture::<MinPk, _>(context, namespace, n)
    }
}

pub struct SimplexBls12381MinSig;

impl Simplex for SimplexBls12381MinSig {
    type Scheme = bls12381_threshold_vrf::Scheme<Ed25519PublicKey, MinSig>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        bls12381_threshold_vrf::fixture::<MinSig, _>(context, namespace, n)
    }
}

pub struct SimplexSecp256r1;

impl Simplex for SimplexSecp256r1 {
    type Scheme = secp256r1::Scheme<Ed25519PublicKey>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        secp256r1::fixture(context, namespace, n)
    }
}

pub struct SimplexMlDsa;

impl Simplex for SimplexMlDsa {
    type Scheme = ml_dsa::Scheme<Ed25519PublicKey, MlDsa44>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn fixture(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        ml_dsa::fixture::<MlDsa44, _>(context, namespace, n)
    }
}

pub struct SimplexFnDsa;

impl Simplex for SimplexFnDsa {
    type Scheme = fn_dsa::Scheme<Ed25519PublicKey, FnDsa512>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    /// FN-DSA key generation dominates a short run, so the keys come from a seed fixed by the
    /// validator count, not from the input, and each fixture is made once per process. A replay
    /// of one input in a fresh process runs with the same keys.
    fn fixture(
        _context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        type Fixtures = BTreeMap<(Vec<u8>, u32), Fixture<<SimplexFnDsa as Simplex>::Scheme>>;
        static FIXTURES: Mutex<Fixtures> = Mutex::new(BTreeMap::new());
        FIXTURES
            .lock()
            .entry((namespace.to_vec(), n))
            .or_insert_with(|| {
                fn_dsa::fixture::<FnDsa512, _>(&mut TestRng::new(u64::from(n)), namespace, n)
            })
            .clone()
    }
}

pub struct SimplexSlhDsa;

impl Simplex for SimplexSlhDsa {
    type Scheme = slh_dsa::Scheme<Ed25519PublicKey, SlhDsaBlake3_128f>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    /// SLH-DSA keys come from a seed fixed by the validator count, not from the input, and each
    /// fixture is made once per process, as for FN-DSA. A replay of one input in a fresh process
    /// runs with the same keys.
    fn fixture(
        _context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        type Fixtures = BTreeMap<(Vec<u8>, u32), Fixture<<SimplexSlhDsa as Simplex>::Scheme>>;
        static FIXTURES: Mutex<Fixtures> = Mutex::new(BTreeMap::new());
        FIXTURES
            .lock()
            .entry((namespace.to_vec(), n))
            .or_insert_with(|| {
                slh_dsa::fixture::<SlhDsaBlake3_128f, _>(
                    &mut TestRng::new(u64::from(n)),
                    namespace,
                    n,
                )
            })
            .clone()
    }
}

pub struct SimplexFaest;

impl Simplex for SimplexFaest {
    type Scheme = faest::Scheme<Ed25519PublicKey, FaestEm128f>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    /// FAEST keys come from a seed fixed by the validator count, not from the input, and each
    /// fixture is made once per process, as for FN-DSA. A replay of one input in a fresh process
    /// runs with the same keys.
    fn fixture(
        _context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        type Fixtures = BTreeMap<(Vec<u8>, u32), Fixture<<SimplexFaest as Simplex>::Scheme>>;
        static FIXTURES: Mutex<Fixtures> = Mutex::new(BTreeMap::new());
        FIXTURES
            .lock()
            .entry((namespace.to_vec(), n))
            .or_insert_with(|| {
                faest::fixture::<FaestEm128f, _>(&mut TestRng::new(u64::from(n)), namespace, n)
            })
            .clone()
    }
}

/// The WOTS+C epoch tree of the fuzz committee.
type WotsCEpoch = TreeLayout<4, 8>;

/// What a WOTS+C committee keeps across runs, in participant order: identity keys, tree seeds
/// and registered roots. It holds no signer, so no slot is spent across runs.
#[derive(Clone)]
struct WotsCKeys {
    private_keys: Vec<Ed25519PrivateKey>,
    seeds: Vec<[u8; SEED_LEN]>,
    registrations: BiMap<Ed25519PublicKey, EpochRoots<WotsCBlake3W16, WotsCEpoch>>,
}

impl WotsCKeys {
    /// Builds every validator's whole epoch tree, from a seed fixed by the validator count.
    fn generate(n: u32) -> Self {
        let mut rng = TestRng::new(u64::from(n));
        let mut keys: Vec<_> = (0..n)
            .map(|_| {
                let private_key = Ed25519PrivateKey::random(&mut rng);
                let mut seed = [0u8; SEED_LEN];
                let mut label = [0u8; LABEL_LEN];
                rng.fill_bytes(&mut seed);
                rng.fill_bytes(&mut label);
                let roots = EpochTree::<WotsCBlake3W16, WotsCEpoch>::build(seed, label).roots();
                (private_key, seed, roots)
            })
            .collect();
        keys.sort_by_key(|(private_key, _, _)| private_key.public_key());
        let pairs: Vec<_> = keys
            .iter()
            .map(|(private_key, _, roots)| (private_key.public_key(), roots.clone()))
            .collect();
        Self {
            registrations: BiMap::try_from(pairs)
                .expect("identity keys and epoch roots must be distinct"),
            private_keys: keys.iter().map(|(key, _, _)| key.clone()).collect(),
            seeds: keys.iter().map(|(_, seed, _)| *seed).collect(),
        }
    }
}

/// WOTS+C with BLAKE3 and `W16`, the cheapest profile to build keys for, on an epoch tree of
/// 1,024 one-time slots in four subtrees.
///
/// Slot budget: a correct validator signs at most two votes per view (a notarize, then a
/// finalize or a nullify; a nullify retry resends the cached vote), so 1,024 slots last 512
/// views. A connected run that can finalize needs at most `MAX_REQUIRED_CONTAINERS` (50)
/// finalized views, well inside that budget, but the harness bounds its simulated time, not its
/// views: before GST and in the window after it, timeouts and Byzantine votes can spend views
/// that finalize nothing. Such a run ends as `Outcome::SlotsExhausted`, in either phase, when a
/// correct validator spends its last slot. Any other run ends
/// after `MAX_SLEEP_DURATION` (15 s) and waits for no progress, so exhaustion cannot fail it.
/// Byzantine identities may exhaust their slots (a twin's engine shares them with its
/// Disrupter); an exhausted signer stops voting, and in a run that can finalize the correct
/// validators alone are a quorum, so no run waits on a Byzantine vote.
pub struct SimplexWotsC;

impl SimplexWotsC {
    /// Keys from a seed fixed by the validator count, made once per process: the whole epoch
    /// trees take longer to build than a short run.
    fn keys(n: u32) -> WotsCKeys {
        static KEYS: Mutex<BTreeMap<u32, WotsCKeys>> = Mutex::new(BTreeMap::new());
        KEYS.lock()
            .entry(n)
            .or_insert_with(|| WotsCKeys::generate(n))
            .clone()
    }
}

impl Simplex for SimplexWotsC {
    type Scheme = wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, WotsCEpoch>;
    type Elector = RoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    /// Every call restores fresh signers from the cached seeds and roots, so each run starts at
    /// slot zero and a replay of one input in a fresh process signs with the same slots.
    fn fixture(
        _context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> Fixture<Self::Scheme> {
        let keys = Self::keys(n);
        let schemes = keys
            .seeds
            .iter()
            .zip(keys.registrations.values())
            .map(|(seed, roots)| {
                let tree =
                    EpochTree::from_roots(*seed, roots.clone()).expect("roots match their seed");
                Self::Scheme::signer(namespace, keys.registrations.clone(), tree)
                    .expect("tree roots must match participant")
            })
            .collect();
        Fixture {
            participants: keys.registrations.keys().iter().cloned().collect(),
            private_keys: keys.private_keys,
            schemes,
            verifier: Self::Scheme::verifier(namespace, keys.registrations),
        }
    }

    fn slots_left(scheme: &Self::Scheme) -> Option<u64> {
        wots_c_slots_left(scheme)
    }
}

/// Returns the slots a WOTS+C signer has left in its epoch tree.
fn wots_c_slots_left<V: Variant, E: EpochConfig>(
    scheme: &wots_c::Scheme<Ed25519PublicKey, V, E>,
) -> Option<u64> {
    let slots = u64::try_from(E::SLOTS).expect("slot count fits in u64");
    scheme.next_slot().map(|next| slots.saturating_sub(next))
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            FAULT_INJECTION_RATIO, FN_DSA_MAX_REQUIRED_CONTAINERS, FuzzInput, HANDOFF_DECISIONS,
            MAX_PRE_GST_DURATION, MAX_REQUIRED_CONTAINERS, MIN_NUMBER_OF_FAULTS,
            MIN_PRE_GST_DURATION, MIN_REQUIRED_CONTAINERS, Mode, NAMESPACE, Outcome,
            POST_GST_LIVENESS_WINDOW, Scheme,
            connected::{ConnectedPlan, TERM_LENGTH_BOUNDARIES, connected_input},
            planted::{self, Stall},
            post_gst_liveness_window, pre_gst_heal_after, run_simulation,
            strategy::StrategyChoice,
        },
        Ed25519PublicKey, FaestEm128f, FnDsa512, RoundRobin, Sha256Digest, Simplex, SimplexFaest,
        SimplexFnDsa, SimplexSlhDsa, SimplexWotsC, SlhDsaBlake3_128f, WotsCBlake3W16, WotsCEpoch,
        faest, fn_dsa, round_robin, slh_dsa, wots_c, wots_c_slots_left,
    };
    use crate::{
        Handoff,
        fuzz::Plan,
        simplex::types::Subject,
        types::{Epoch, Round, TermLength, View, ViewDelta},
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_cryptography::certificate::{
        Attestation, Attester as _, Signer as _, StatefulSigner as _, mocks::Fixture,
    };
    use commonware_cryptography_wots_c::TreeLayout;
    use commonware_invariants::minifuzz;
    use commonware_macros::{test_group, test_traced};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::{NZU32, TestRng, test_rng};
    use rand_core::Rng as _;
    use std::{collections::BTreeSet, time::Duration};

    const TEST_CONTAINERS: u64 = 1000;
    const SEED: u64 = 0;

    #[test_group("slow")]
    #[test_traced]
    fn test_ed25519_connected() {
        Scheme::Ed25519.run(
            connected_input(SEED, TEST_CONTAINERS, TermLength::ONE),
            Mode::Standard,
        );
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_ed25519_stable_leader_connected() {
        // Multi-view terms with a small optimistic-view budget exercise the
        // stable-leader path, unlike the TermLength::ONE tests above.
        let input = FuzzInput {
            optimistic_views: ViewDelta::new(2),
            ..connected_input(SEED, TEST_CONTAINERS, TermLength::new(NZU32!(5)))
        };
        Scheme::Ed25519.run(input, Mode::Standard);
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_secp256r1_connected() {
        Scheme::Secp256r1.run(
            connected_input(SEED, TEST_CONTAINERS, TermLength::ONE),
            Mode::Standard,
        );
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_bls12381_multisig_minpk_connected() {
        Scheme::MultisigMinPk.run(
            connected_input(SEED, TEST_CONTAINERS, TermLength::ONE),
            Mode::Standard,
        );
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_bls12381_multisig_minsig_connected() {
        Scheme::MultisigMinSig.run(
            connected_input(SEED, TEST_CONTAINERS, TermLength::ONE),
            Mode::Standard,
        );
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_bls12381_threshold_minpk_connected() {
        Scheme::ThresholdMinPk.run(
            connected_input(SEED, TEST_CONTAINERS, TermLength::ONE),
            Mode::Standard,
        );
    }

    #[test_group("slow")]
    #[test_traced]
    fn test_bls12381_threshold_minsig_connected() {
        Scheme::ThresholdMinSig.run(
            connected_input(SEED, TEST_CONTAINERS, TermLength::ONE),
            Mode::Standard,
        );
    }

    /// FN-DSA fixtures come from a seed fixed by the validator count, whatever the input's
    /// randomness and whether the fixture was cached, and draw nothing from the input's
    /// randomness, so a replay in a fresh process runs as in a long fuzzing process.
    #[test]
    fn test_fn_dsa_fixture_ignores_input() {
        const N: u32 = 4;
        let fresh = fn_dsa::fixture::<FnDsa512, _>(&mut TestRng::new(u64::from(N)), NAMESPACE, N);
        let subject = Subject::<Sha256Digest>::Nullify {
            round: Round::new(Epoch::new(0), View::new(1)),
        };
        let verifies =
            |verifier: &<SimplexFnDsa as Simplex>::Scheme,
             attestation: &Attestation<<SimplexFnDsa as Simplex>::Scheme>| {
                verifier.verify_attestation::<_, Sha256Digest>(
                    &mut test_rng(),
                    subject,
                    attestation,
                    &Sequential,
                )
            };

        // The first seed may make the fixture, the others take it from the cache
        for seed in [0, 1, 2] {
            let (fixture, next) =
                deterministic::Runner::seeded(seed).start(|mut context| async move {
                    let fixture = SimplexFnDsa::fixture(&mut context, NAMESPACE, N);
                    (fixture, context.next_u64())
                });
            let untouched = deterministic::Runner::seeded(seed)
                .start(|mut context| async move { context.next_u64() });
            assert_eq!(
                next, untouched,
                "the fixture drew from the input's randomness"
            );
            assert_eq!(fixture.participants, fresh.participants);
            assert_eq!(fixture.schemes.len(), fresh.schemes.len());
            for (scheme, expected) in fixture.schemes.iter().zip(&fresh.schemes) {
                let attestation = scheme
                    .sign::<Sha256Digest>(subject)
                    .expect("a signer signs");
                assert_eq!(
                    Some(&attestation),
                    expected.sign::<Sha256Digest>(subject).as_ref()
                );
                assert!(verifies(&fresh.verifier, &attestation));
                assert!(verifies(&fixture.verifier, &attestation));
            }
        }

        // Another namespace has its own fixture: its signatures do not verify under this one
        let other = deterministic::Runner::seeded(0)
            .start(|mut context| async move { SimplexFnDsa::fixture(&mut context, b"other", N) });
        let attestation = other.schemes[0]
            .sign::<Sha256Digest>(subject)
            .expect("a signer signs");
        assert!(!verifies(&fresh.verifier, &attestation));
        assert!(verifies(&other.verifier, &attestation));
    }

    /// SLH-DSA fixtures come from a seed fixed by the validator count, whatever the input's
    /// randomness and whether the fixture was cached, and draw nothing from the input's
    /// randomness.
    #[test]
    fn test_slh_dsa_fixture_ignores_input() {
        const N: u32 = 4;
        let fresh =
            slh_dsa::fixture::<SlhDsaBlake3_128f, _>(&mut TestRng::new(u64::from(N)), NAMESPACE, N);
        let subject = Subject::<Sha256Digest>::Nullify {
            round: Round::new(Epoch::new(0), View::new(1)),
        };
        for seed in [0, 1] {
            let (fixture, next) =
                deterministic::Runner::seeded(seed).start(|mut context| async move {
                    let fixture = SimplexSlhDsa::fixture(&mut context, NAMESPACE, N);
                    (fixture, context.next_u64())
                });
            let untouched = deterministic::Runner::seeded(seed)
                .start(|mut context| async move { context.next_u64() });
            assert_eq!(
                next, untouched,
                "the fixture drew from the input's randomness"
            );
            assert_eq!(fixture.participants, fresh.participants);
            let attestation = fixture.schemes[0]
                .sign::<Sha256Digest>(subject)
                .expect("a signer signs");
            assert!(fresh.verifier.verify_attestation::<_, Sha256Digest>(
                &mut test_rng(),
                subject,
                &attestation,
                &Sequential,
            ));
        }
    }

    /// FAEST fixtures come from a seed fixed by the validator count, whatever the input's
    /// randomness and whether the fixture was cached, and draw nothing from the input's
    /// randomness.
    #[test]
    fn test_faest_fixture_ignores_input() {
        const N: u32 = 4;
        let fresh = faest::fixture::<FaestEm128f, _>(&mut TestRng::new(u64::from(N)), NAMESPACE, N);
        let subject = Subject::<Sha256Digest>::Nullify {
            round: Round::new(Epoch::new(0), View::new(1)),
        };
        for seed in [0, 1] {
            let (fixture, next) =
                deterministic::Runner::seeded(seed).start(|mut context| async move {
                    let fixture = SimplexFaest::fixture(&mut context, NAMESPACE, N);
                    (fixture, context.next_u64())
                });
            let untouched = deterministic::Runner::seeded(seed)
                .start(|mut context| async move { context.next_u64() });
            assert_eq!(
                next, untouched,
                "the fixture drew from the input's randomness"
            );
            assert_eq!(fixture.participants, fresh.participants);
            let attestation = fixture.schemes[0]
                .sign::<Sha256Digest>(subject)
                .expect("a signer signs");
            assert!(fresh.verifier.verify_attestation::<_, Sha256Digest>(
                &mut test_rng(),
                subject,
                &attestation,
                &Sequential,
            ));
        }
    }

    /// WOTS+C fixtures come from a seed fixed by the validator count and draw nothing from the
    /// input's randomness. Every fixture starts its signers at slot zero, also after an earlier
    /// fixture spent slots, so a run signs as its replay in a fresh process does.
    #[test]
    fn test_wots_c_fixture_starts_fresh() {
        const N: u32 = 4;
        let slots = u64::try_from(WotsCEpoch::SLOTS).unwrap();
        let subject = Subject::<Sha256Digest>::Nullify {
            round: Round::new(Epoch::new(0), View::new(1)),
        };
        let mut first = Vec::new();
        for seed in [0, 1] {
            let (fixture, next) =
                deterministic::Runner::seeded(seed).start(|mut context| async move {
                    let fixture = SimplexWotsC::fixture(&mut context, NAMESPACE, N);
                    (fixture, context.next_u64())
                });
            let untouched = deterministic::Runner::seeded(seed)
                .start(|mut context| async move { context.next_u64() });
            assert_eq!(
                next, untouched,
                "the fixture drew from the input's randomness"
            );
            assert_eq!(SimplexWotsC::slots_left(&fixture.verifier), None);
            for (index, scheme) in fixture.schemes.iter().enumerate() {
                assert_eq!(SimplexWotsC::slots_left(scheme), Some(slots));
                let attestation = scheme
                    .sign_after::<Sha256Digest>(subject, 0)
                    .expect("a signer signs");
                assert_eq!(SimplexWotsC::slots_left(scheme), Some(slots - 1));
                assert!(fixture.verifier.verify_attestation::<_, Sha256Digest>(
                    &mut test_rng(),
                    subject,
                    &attestation,
                    &Sequential,
                ));
                match first.get(index) {
                    Some(earlier) => assert_eq!(&attestation, earlier),
                    None => first.push(attestation),
                }
            }
        }
    }

    /// A WOTS+C committee with 16 one-time slots per validator.
    struct SimplexWotsCSmall;

    impl Simplex for SimplexWotsCSmall {
        type Scheme = wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, TreeLayout<2, 3>>;
        type Elector = RoundRobin;

        fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
            round_robin(term_length, optimistic_views)
        }

        fn fixture(
            context: &mut deterministic::Context,
            namespace: &[u8],
            n: u32,
        ) -> Fixture<Self::Scheme> {
            wots_c::fixture::<WotsCBlake3W16, TreeLayout<2, 3>, _>(context, namespace, n)
        }

        fn slots_left(scheme: &Self::Scheme) -> Option<u64> {
            wots_c_slots_left(scheme)
        }
    }

    /// Planted fault: with too few slots to finalize the required containers, a connected run
    /// ends as `Outcome::SlotsExhausted` instead of waiting forever, and the same input with
    /// the fuzzing budget finalizes.
    #[test]
    fn test_wots_c_exhaustion_ends_run() {
        const CONTAINERS: u64 = 3 * TreeLayout::<2, 3>::SLOTS as u64;
        for mode in [Mode::Standard, Mode::Twin] {
            let input = connected_input(SEED, CONTAINERS, TermLength::ONE);
            assert_eq!(
                run_simulation::<SimplexWotsCSmall>(input.clone(), mode),
                Outcome::SlotsExhausted
            );
            assert_eq!(Scheme::WotsC.run(input, mode), Outcome::Finalized);
        }
    }

    /// Planted fault: a network cut until GST keeps every correct validator in its first view,
    /// where it signs at most two votes. Finalizing the required view takes at least two correct
    /// votes in every view up to it, more than the slots of all correct validators, so the run
    /// ends as `Outcome::SlotsExhausted` after GST.
    #[test]
    fn test_wots_c_exhaustion_after_gst_ends_run() {
        const CONTAINERS: u64 = 3 * TreeLayout::<2, 3>::SLOTS as u64;
        let _stall = planted::set(Stall::Cut);
        for mode in [Mode::Standard, Mode::Twin] {
            let input = connected_input(SEED, CONTAINERS, TermLength::ONE);
            assert_eq!(
                run_simulation::<SimplexWotsCSmall>(input, mode),
                Outcome::SlotsExhausted
            );
        }
    }

    /// The FN-DSA container bound maps drawn inputs into the bound and keeps the fault window
    /// inside the run, leaves inputs within the bound and the shared bound unchanged, and
    /// leaves the counts that tests and plans set themselves alone.
    #[test]
    fn test_with_max_containers() {
        const INPUTS: usize = 4096;
        let mut rng = test_rng();
        let mut seen = BTreeSet::new();
        let fault_bounds = |strategy: &StrategyChoice| match *strategy {
            StrategyChoice::Small {
                fault_rounds,
                fault_rounds_bound,
            }
            | StrategyChoice::Future {
                fault_rounds,
                fault_rounds_bound,
            } => Some((fault_rounds, fault_rounds_bound)),
            StrategyChoice::Any => None,
        };
        for _ in 0..INPUTS {
            let mut bytes = vec![0u8; 64];
            rng.fill_bytes(&mut bytes);
            let Ok(input) = FuzzInput::arbitrary(&mut Unstructured::new(&bytes)) else {
                continue;
            };
            let same = input.clone().with_max_containers(MAX_REQUIRED_CONTAINERS);
            assert_eq!(format!("{same:?}"), format!("{input:?}"));

            let bounded = input
                .clone()
                .with_max_containers(FN_DSA_MAX_REQUIRED_CONTAINERS);
            let required = bounded.required_containers;
            assert!((MIN_REQUIRED_CONTAINERS..=FN_DSA_MAX_REQUIRED_CONTAINERS).contains(&required));
            seen.insert(required);
            if input.required_containers <= FN_DSA_MAX_REQUIRED_CONTAINERS {
                assert_eq!(format!("{bounded:?}"), format!("{input:?}"));
            }
            if let Some((faults, bound)) = fault_bounds(&bounded.strategy) {
                assert!((1..=required).contains(&bound), "{bounded:?}");
                let min_faults = MIN_NUMBER_OF_FAULTS.min(bound);
                let max_faults = (bound / FAULT_INJECTION_RATIO).max(min_faults);
                assert!((min_faults..=max_faults).contains(&faults), "{bounded:?}");
            }
        }
        assert_eq!(
            seen,
            (MIN_REQUIRED_CONTAINERS..=FN_DSA_MAX_REQUIRED_CONTAINERS).collect(),
            "a container count is never drawn"
        );

        // Explicit counts are kept, also below the smallest drawn count
        let input = connected_input(SEED, TEST_CONTAINERS, TermLength::ONE);
        let kept = input.clone().with_max_containers(TEST_CONTAINERS);
        assert_eq!(kept.required_containers, TEST_CONTAINERS);
        let small = FuzzInput {
            required_containers: 1,
            ..input
        }
        .with_max_containers(FN_DSA_MAX_REQUIRED_CONTAINERS);
        assert_eq!(small.required_containers, 1);
    }

    /// The pre-GST phase lasts two seconds per required container, clamped to its bounds.
    #[test]
    fn test_pre_gst_heal_after() {
        assert_eq!(pre_gst_heal_after(0), MIN_PRE_GST_DURATION);
        assert_eq!(pre_gst_heal_after(5), Duration::from_secs(30));
        assert_eq!(pre_gst_heal_after(15), Duration::from_secs(30));
        assert_eq!(pre_gst_heal_after(16), Duration::from_secs(32));
        assert_eq!(pre_gst_heal_after(31), Duration::from_secs(62));
        assert_eq!(pre_gst_heal_after(50), Duration::from_secs(100));
        assert_eq!(pre_gst_heal_after(60), Duration::from_secs(120));
        assert_eq!(pre_gst_heal_after(61), MAX_PRE_GST_DURATION);
        assert_eq!(pre_gst_heal_after(u64::MAX), MAX_PRE_GST_DURATION);
        assert_eq!(MAX_PRE_GST_DURATION, Duration::from_secs(120));
    }

    /// The post-GST window gives one second per required container, at least 180 seconds.
    #[test]
    fn test_post_gst_liveness_window() {
        assert_eq!(POST_GST_LIVENESS_WINDOW, Duration::from_secs(180));
        assert_eq!(post_gst_liveness_window(0), POST_GST_LIVENESS_WINDOW);
        assert_eq!(
            post_gst_liveness_window(MAX_REQUIRED_CONTAINERS),
            POST_GST_LIVENESS_WINDOW
        );
        assert_eq!(post_gst_liveness_window(180), POST_GST_LIVENESS_WINDOW);
        assert_eq!(post_gst_liveness_window(181), Duration::from_secs(181));
        assert_eq!(post_gst_liveness_window(1000), Duration::from_secs(1000));
    }

    /// Decodes fuzzer bytes as the fuzz targets do.
    fn decode(bytes: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("input decodes")
    }

    /// Inputs of the ML-DSA and BLS12-381 multisignature twin targets: connected runs with
    /// multi-view terms and early votes, which can advance many views by nullification on the
    /// twin links before GST.
    const ML_DSA_TWIN_INPUT: [u8; 15] = [
        0x00, 0x00, 0x00, 0x76, 0x62, 0x01, 0xf1, 0x08, 0x00, 0x00, 0x00, 0x00, 0x76, 0x01, 0x04,
    ];
    const ML_DSA_TWIN_INPUT_MINIMIZED: [u8; 14] = [
        0x00, 0x00, 0x00, 0x76, 0x62, 0x01, 0xf1, 0x08, 0x00, 0x00, 0x76, 0x04, 0x01, 0x04,
    ];
    const MULTISIG_MINSIG_TWIN_INPUT: [u8; 16] = [
        0xfc, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xfe,
        0xf1,
    ];
    const MULTISIG_MINSIG_TWIN_DEGRADED_INPUT: [u8; 11] = [
        0x3b, 0xa5, 0x01, 0x7e, 0x44, 0x44, 0x44, 0x44, 0x01, 0x26, 0x3f,
    ];

    #[test]
    fn test_ml_dsa_twin_input_finalizes() {
        assert_eq!(
            Scheme::MlDsa.run(decode(&ML_DSA_TWIN_INPUT), Mode::Twin),
            Outcome::Finalized
        );
    }

    #[test]
    fn test_ml_dsa_twin_input_minimized_finalizes() {
        assert_eq!(
            Scheme::MlDsa.run(decode(&ML_DSA_TWIN_INPUT_MINIMIZED), Mode::Twin),
            Outcome::Finalized
        );
    }

    #[test]
    fn test_multisig_minsig_twin_input_finalizes() {
        assert_eq!(
            Scheme::MultisigMinSig.run(decode(&MULTISIG_MINSIG_TWIN_INPUT), Mode::Twin),
            Outcome::Finalized
        );
    }

    #[test]
    fn test_multisig_minsig_twin_degraded_input_finalizes() {
        assert_eq!(
            Scheme::MultisigMinSig.run(decode(&MULTISIG_MINSIG_TWIN_DEGRADED_INPUT), Mode::Twin),
            Outcome::Finalized
        );
    }

    /// A network that loses every message before GST finalizes after the heal, with one-view
    /// and multi-view terms.
    #[test]
    fn test_cut_until_gst_finalizes() {
        let _stall = planted::set(Stall::Cut);
        for mode in [Mode::Standard, Mode::Twin] {
            for term_length in TERM_LENGTH_BOUNDARIES {
                let input = connected_input(SEED, MIN_REQUIRED_CONTAINERS, term_length);
                assert_eq!(Scheme::Ed25519.run(input, mode), Outcome::Finalized);
            }
        }
    }

    /// Planted fault: a network that keeps losing every message after GST fails the
    /// post-GST liveness check.
    #[test]
    #[should_panic(expected = "Invariant violation: liveness failure after GST heal")]
    fn test_cut_through_gst_fails_liveness_standard() {
        let _stall = planted::set(Stall::CutThroughGst);
        let input = connected_input(SEED, MIN_REQUIRED_CONTAINERS, TermLength::ONE);
        Scheme::Ed25519.run(input, Mode::Standard);
    }

    /// Planted fault: as above, in twin mode.
    #[test]
    #[should_panic(expected = "Invariant violation: liveness failure after GST heal")]
    fn test_cut_through_gst_fails_liveness_twin() {
        let _stall = planted::set(Stall::CutThroughGst);
        let input = connected_input(SEED, MIN_REQUIRED_CONTAINERS, TermLength::ONE);
        Scheme::Ed25519.run(input, Mode::Twin);
    }

    const SMOKE_INPUTS: usize = 50;
    const SMOKE_INPUT_BYTES: usize = 64;

    /// Generated inputs end without a panic in both modes.
    fn smoke(mode: Mode) {
        let mut rng = test_rng();
        for _ in 0..SMOKE_INPUTS {
            let mut bytes = vec![0u8; SMOKE_INPUT_BYTES];
            rng.fill_bytes(&mut bytes);
            Scheme::Ed25519.run(decode(&bytes), mode);
        }
    }

    #[test]
    fn test_smoke_standard() {
        smoke(Mode::Standard);
    }

    #[test]
    fn test_smoke_twin() {
        smoke(Mode::Twin);
    }

    #[test_group("slow")]
    #[test]
    fn test_connected_boundaries() {
        let run_all = |plan: ConnectedPlan| {
            for scheme in Scheme::ALL {
                Plan::connected(scheme, plan)
                    .run(&mut Unstructured::new(&[]))
                    .unwrap();
            }
        };

        // Replay the historical failure at both single-view and multi-view term lengths.
        for term_length in TERM_LENGTH_BOUNDARIES {
            run_all(ConnectedPlan {
                seed: 11_990_182_099_415_019_554,
                term_length,
                handoff: Handoff::Wait,
            });
        }

        // The regression shrank to eight zero bytes. Exercise every term
        // length and handoff on that seed, including its original single-view case.
        for term_length in TERM_LENGTH_BOUNDARIES {
            for handoff in HANDOFF_DECISIONS {
                run_all(ConnectedPlan {
                    seed: SEED,
                    term_length,
                    handoff,
                });
            }
        }
    }

    const MINIFUZZ_CASES: u64 = 100;
    const MINIFUZZ_PARTITIONS: u32 = 4;

    fn minifuzz_connected(scheme: Scheme, partition: Option<(u32, u32)>) {
        let mut builder = minifuzz::Builder::default();
        builder = match partition {
            Some((part, total)) => builder
                .with_search_limit(MINIFUZZ_CASES / u64::from(total))
                .with_partition(part, total),
            None => builder.with_search_limit(MINIFUZZ_CASES),
        };
        builder.test(|u| Plan::connected(scheme, u.arbitrary()?).run(u));
    }

    macro_rules! minifuzz_connected_partitioned {
        ($name:ident, $scheme:expr) => {
            paste::paste! {
                #[test_group("slow")]
                #[test]
                fn [<$name _p0>]() {
                    minifuzz_connected($scheme, Some((0, MINIFUZZ_PARTITIONS)));
                }

                #[test_group("slow")]
                #[test]
                fn [<$name _p1>]() {
                    minifuzz_connected($scheme, Some((1, MINIFUZZ_PARTITIONS)));
                }

                #[test_group("slow")]
                #[test]
                fn [<$name _p2>]() {
                    minifuzz_connected($scheme, Some((2, MINIFUZZ_PARTITIONS)));
                }

                #[test_group("slow")]
                #[test]
                fn [<$name _p3>]() {
                    minifuzz_connected($scheme, Some((3, MINIFUZZ_PARTITIONS)));
                }
            }
        };
    }

    #[test_group("slow")]
    #[test]
    fn minifuzz_ed25519_connected() {
        minifuzz_connected(Scheme::Ed25519, None);
    }

    #[test_group("slow")]
    #[test]
    fn minifuzz_secp256r1_connected() {
        minifuzz_connected(Scheme::Secp256r1, None);
    }

    minifuzz_connected_partitioned!(
        minifuzz_bls12381_multisig_minpk_connected,
        Scheme::MultisigMinPk
    );
    minifuzz_connected_partitioned!(
        minifuzz_bls12381_multisig_minsig_connected,
        Scheme::MultisigMinSig
    );
    minifuzz_connected_partitioned!(
        minifuzz_bls12381_threshold_minpk_connected,
        Scheme::ThresholdMinPk
    );
    minifuzz_connected_partitioned!(
        minifuzz_bls12381_threshold_minsig_connected,
        Scheme::ThresholdMinSig
    );
}
