use crate::{
    simplex::{
        elector::{self, RoundRobin},
        scheme::{
            Scheme, bls12381_multisig, bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519,
            fn_dsa, ml_dsa, secp256r1,
        },
    },
    types::{TermLength, ViewDelta},
};
use commonware_codec::Read;
use commonware_cryptography::{
    bls12381::primitives::variant::{MinPk, MinSig},
    certificate::{self, mocks::Fixture},
    ed25519::PublicKey as Ed25519PublicKey,
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_cryptography_ml_dsa::MlDsa44;
use commonware_runtime::deterministic;
use commonware_utils::{NZDuration, TestRng, sync::Mutex};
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

#[cfg(test)]
mod tests {
    use super::{
        super::{
            FAULT_INJECTION_RATIO, FN_DSA_MAX_REQUIRED_CONTAINERS, FuzzInput, HANDOFF_DECISIONS,
            MAX_REQUIRED_CONTAINERS, MIN_NUMBER_OF_FAULTS, MIN_REQUIRED_CONTAINERS, Mode,
            NAMESPACE, Scheme,
            connected::{ConnectedPlan, TERM_LENGTH_BOUNDARIES, connected_input},
            strategy::StrategyChoice,
        },
        FnDsa512, Sha256Digest, Simplex, SimplexFnDsa, fn_dsa,
    };
    use crate::{
        Handoff,
        fuzz::Plan,
        simplex::types::Subject,
        types::{Epoch, Round, TermLength, View, ViewDelta},
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_cryptography::certificate::{Attestation, Scheme as _};
    use commonware_invariants::minifuzz;
    use commonware_macros::{test_group, test_traced};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::{NZU32, TestRng, test_rng};
    use rand_core::Rng as _;
    use std::collections::BTreeSet;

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
