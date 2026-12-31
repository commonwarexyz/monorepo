use commonware_bench::Inputs;
use commonware_cryptography::{
    Signer as _,
    bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{self, sharing::Mode, variant::MinSig},
    },
    ed25519::PrivateKey,
};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::{Faults, N3f1, NZU32, NZUsize, TryCollect, non_empty, test_rng};
use criterion::{BatchSize, Criterion, criterion_group};
use rand::seq::SliceRandom;
use std::hint::black_box;

fn bench_threshold_batch_verify_same_message_pre(c: &mut Criterion) {
    let namespace = b"benchmark";
    let msg = b"hello";
    for mode in [Mode::NonZeroCounter, Mode::RootsOfUnity] {
        let sizes: &[u32] = match Inputs::current() {
            Inputs::Smoke => &[5],
            _ => &[5, 10, 20, 50, 100, 250, 500],
        };

        for &n in sizes {
            let t = N3f1::quorum(NZU32!(n));
            let f = n - t;
            for invalid in [0, f] {
                for concurrency in [1, 8] {
                    let strategy =
                        Rayon::new(ThreadPoolBuilder::new(NZUsize!(concurrency))).unwrap();
                    c.bench_function(
                        &format!(
                            "{}/n={} t={} invalid={} conc={} mode={:?}",
                            module_path!(),
                            n,
                            t,
                            invalid,
                            concurrency,
                            mode
                        ),
                        |b| {
                            b.iter_batched(
                                || {
                                    let mut rng = test_rng();
                                    let players = (0..n)
                                        .map(|i| PrivateKey::from_seed(i as u64).public_key())
                                        .try_collect()
                                        .unwrap();
                                    let (output, shares) =
                                        deal::<MinSig, _, N3f1>(&mut rng, mode, players)
                                            .expect("deal should succeed");
                                    let polynomial = output.public().clone();
                                    polynomial.precompute_partial_publics();
                                    let signatures = shares
                                        .values()
                                        .iter()
                                        .enumerate()
                                        .map(|(idx, s)| {
                                            if idx < invalid as usize {
                                                primitives::ops::threshold::sign_message::<MinSig>(
                                                    s, b"wrong", msg,
                                                )
                                            } else {
                                                primitives::ops::threshold::sign_message::<MinSig>(
                                                    s, namespace, msg,
                                                )
                                            }
                                        })
                                        .collect::<Vec<_>>();
                                    (rng, polynomial, signatures)
                                },
                                |(mut rng, polynomial, mut signatures): (_, _, Vec<_>)| {
                                    if invalid > 0 {
                                        signatures.shuffle(&mut rng);
                                    }

                                    let result = if concurrency > 1 {
                                        black_box(
                                            primitives::ops::threshold::batch_verify_same_message::<
                                                _,
                                                MinSig,
                                                _,
                                            >(
                                                &mut rng,
                                                &polynomial,
                                                namespace,
                                                msg,
                                                non_empty![@signatures.iter()],
                                                &strategy,
                                            ),
                                        )
                                    } else {
                                        black_box(
                                            primitives::ops::threshold::batch_verify_same_message::<
                                                _,
                                                MinSig,
                                                _,
                                            >(
                                                &mut rng,
                                                &polynomial,
                                                namespace,
                                                msg,
                                                non_empty![@signatures.iter()],
                                                &Sequential,
                                            ),
                                        )
                                    };
                                    if invalid == 0 {
                                        assert!(result.is_ok());
                                    } else {
                                        assert!(result.is_err());
                                    }
                                },
                                BatchSize::SmallInput,
                            );
                        },
                    );
                }
            }
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_threshold_batch_verify_same_message_pre
}
