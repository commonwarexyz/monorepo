use commonware_allocator::mimalloc;
use commonware_cryptography::{
    BatchVerifier as _, Signer as _, Verifier as _,
    vinaigrette::{
        ExpandedPublicKey, ExpandedSecretKey, Mayo1, Mayo2, Mayo3, Mayo5, Params, QuorumSession,
        SecurityMode, ThresholdVariant, deal, dkg, mayo1, mayo2, mayo3, mayo5,
    },
};
use commonware_math::algebra::Random;
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_utils::{NZUsize, test_rng};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

const NS: &[u8] = b"bench_ns";
const MSG: &[u8] = b"commonware vinaigrette threshold mayo benchmark payload";

fn bench_mayo_single(c: &mut Criterion) {
    let mut rng = test_rng();

    macro_rules! bench_level {
        ($mod_name:ident, $param:ty, $label:literal) => {{
            c.bench_function(
                &format!("{}::mayo_keygen/param={}", module_path!(), $label),
                |b| {
                    b.iter(|| black_box($mod_name::PrivateKey::random(&mut rng)));
                },
            );

            let sk = $mod_name::PrivateKey::random(&mut rng);
            let pk = sk.public_key();
            let esk = sk.expand();
            let epk = pk.expand();
            let sig = sk.sign(NS, MSG);

            c.bench_function(
                &format!("{}::mayo_expand_pk/param={}", module_path!(), $label),
                |b| {
                    b.iter(|| {
                        black_box(ExpandedPublicKey::<$param>::from_compact(pk.as_ref()).unwrap())
                    });
                },
            );

            c.bench_function(
                &format!("{}::mayo_sign/param={} key=compact", module_path!(), $label),
                |b| {
                    b.iter(|| black_box(sk.sign(NS, MSG)));
                },
            );

            c.bench_function(
                &format!(
                    "{}::mayo_sign/param={} key=expanded",
                    module_path!(),
                    $label
                ),
                |b| {
                    b.iter(|| black_box(esk.sign_raw(MSG, None)));
                },
            );

            c.bench_function(
                &format!(
                    "{}::mayo_verify/param={} key=compact",
                    module_path!(),
                    $label
                ),
                |b| {
                    b.iter(|| black_box(pk.verify(NS, MSG, &sig)));
                },
            );

            let raw_sig = esk.sign_raw(MSG, None);
            c.bench_function(
                &format!(
                    "{}::mayo_verify/param={} key=expanded",
                    module_path!(),
                    $label
                ),
                |b| {
                    b.iter(|| black_box(epk.verify_raw(MSG, &raw_sig)));
                },
            );
        }};
    }

    bench_level!(mayo1, Mayo1, "mayo1");
    bench_level!(mayo2, Mayo2, "mayo2");
    bench_level!(mayo3, Mayo3, "mayo3");
    bench_level!(mayo5, Mayo5, "mayo5");
}

fn bench_mayo_batch_verify(c: &mut Criterion) {
    let mut rng = test_rng();
    let rayon8 = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();

    macro_rules! bench_batch {
        ($mod_name:ident, $param:ty, $label:literal) => {{
            let sk = $mod_name::PrivateKey::random(&mut rng);
            let pk = sk.public_key();
            let esk = ExpandedSecretKey::<$param>::from_seed(&[0x42u8; 24]);
            let epk = pk.expand();
            let _ = &esk;

            for &batch in &[16usize, 64, 256] {
                let msgs: Vec<Vec<u8>> = (0..batch)
                    .map(|i| format!("batch-msg-{i}").into_bytes())
                    .collect();
                let sigs: Vec<$mod_name::Signature> = msgs.iter().map(|m| sk.sign(NS, m)).collect();
                let raw_sigs: Vec<Vec<u8>> = sigs.iter().map(|s| s.as_ref().to_vec()).collect();
                let raw_msgs: Vec<Vec<u8>> = msgs
                    .iter()
                    .map(|m| commonware_utils::union_unique(NS, m))
                    .collect();
                let raw_pairs: Vec<(&[u8], &[u8])> = raw_msgs
                    .iter()
                    .zip(raw_sigs.iter())
                    .map(|(m, s)| (m.as_slice(), s.as_slice()))
                    .collect();

                for &(conc, use_rayon) in &[(1usize, false), (8usize, true)] {
                    c.bench_function(
                        &format!(
                            "{}::mayo_batch_verify/param={} key=compact batch={} conc={}",
                            module_path!(),
                            $label,
                            batch,
                            conc
                        ),
                        |b| {
                            b.iter(|| {
                                if use_rayon {
                                    black_box($mod_name::PublicKey::verify_batch(
                                        &mut rng,
                                        &msgs,
                                        |idx, m| commonware_cryptography::BatchEntry {
                                            namespace: NS,
                                            message: m,
                                            public_key: &pk,
                                            signature: &sigs[idx],
                                        },
                                        &rayon8,
                                    ))
                                } else {
                                    black_box($mod_name::PublicKey::verify_batch(
                                        &mut rng,
                                        &msgs,
                                        |idx, m| commonware_cryptography::BatchEntry {
                                            namespace: NS,
                                            message: m,
                                            public_key: &pk,
                                            signature: &sigs[idx],
                                        },
                                        &Sequential,
                                    ))
                                }
                            });
                        },
                    );

                    c.bench_function(
                        &format!(
                            "{}::mayo_batch_verify/param={} key=expanded batch={} conc={}",
                            module_path!(),
                            $label,
                            batch,
                            conc
                        ),
                        |b| {
                            b.iter(|| {
                                if use_rayon {
                                    black_box(epk.verify_batch_raw(
                                        &raw_pairs,
                                        |_, &(m, s)| (m, s),
                                        &rayon8,
                                    ))
                                } else {
                                    black_box(epk.verify_batch_raw(
                                        &raw_pairs,
                                        |_, &(m, s)| (m, s),
                                        &Sequential,
                                    ))
                                }
                            });
                        },
                    );
                }
            }
        }};
    }

    bench_batch!(mayo1, Mayo1, "mayo1");
    bench_batch!(mayo2, Mayo2, "mayo2");
}

fn run_threshold_benches<P: Params, S: Strategy>(
    c: &mut Criterion,
    label: &str,
    n: usize,
    t: usize,
    conc: usize,
    strategy: &S,
) {
    let mut rng = test_rng();
    let quorum: Vec<usize> = (0..t).collect();

    for &(mode, mode_str) in &[
        (SecurityMode::Passive, "passive"),
        (SecurityMode::Active, "active"),
    ] {
        c.bench_function(
            &format!(
                "{}::threshold_dkg/param={} mode={} n={} t={} conc={}",
                module_path!(),
                label,
                mode_str,
                n,
                t,
                conc
            ),
            |b| {
                b.iter(|| black_box(dkg::<P, _, _>(&mut rng, n, t, mode, strategy).unwrap()));
            },
        );

        let (cpk, shares) = deal::<P, _>(&mut rng, n, t, mode).unwrap();
        let quorum_shares: Vec<_> = quorum.iter().map(|&id| shares[id].clone()).collect();
        let session = QuorumSession::<P>::new(&cpk, &quorum_shares, strategy).unwrap();

        for &(variant, var_str) in &[
            (ThresholdVariant::ExplicitStandard, "explicit_std"),
            (ThresholdVariant::ExplicitDepthReduced, "explicit_dr"),
        ] {
            c.bench_function(
                &format!(
                    "{}::threshold_preprocess/param={} var={} mode={} n={} t={} conc={}",
                    module_path!(),
                    label,
                    var_str,
                    mode_str,
                    n,
                    t,
                    conc
                ),
                |b| {
                    b.iter(|| black_box(session.preprocess(&mut rng, variant, strategy).unwrap()));
                },
            );

            let (presig, _) = session.preprocess(&mut rng, variant, strategy).unwrap();

            if conc == 1 && n == 5 {
                c.bench_function(
                    &format!(
                        "{}::threshold_partial_sign/param={} var={} mode={}",
                        module_path!(),
                        label,
                        var_str,
                        mode_str
                    ),
                    |b| {
                        b.iter(|| black_box(session.partial_sign(&presig, 0, NS, MSG)));
                    },
                );
            }

            c.bench_function(
                &format!(
                    "{}::threshold_sign_online/param={} var={} mode={} n={} t={} conc={}",
                    module_path!(),
                    label,
                    var_str,
                    mode_str,
                    n,
                    t,
                    conc
                ),
                |b| {
                    b.iter_batched(
                        || presig.clone(),
                        |ps| black_box(session.sign_online(&ps, NS, MSG, strategy).unwrap()),
                        BatchSize::SmallInput,
                    );
                },
            );
        }
    }
}

fn bench_vinaigrette_threshold(c: &mut Criterion) {
    let rayon8 = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
    run_threshold_benches::<Mayo1, _>(c, "mayo1", 5, 4, 1, &Sequential);
    run_threshold_benches::<Mayo1, _>(c, "mayo1", 5, 4, 8, &rayon8);
    run_threshold_benches::<Mayo1, _>(c, "mayo1", 10, 7, 8, &rayon8);
    run_threshold_benches::<Mayo2, _>(c, "mayo2", 5, 4, 1, &Sequential);
    run_threshold_benches::<Mayo2, _>(c, "mayo2", 5, 4, 8, &rayon8);
    run_threshold_benches::<Mayo2, _>(c, "mayo2", 10, 7, 8, &rayon8);
}

criterion_group!(
    benches,
    bench_mayo_single,
    bench_mayo_batch_verify,
    bench_vinaigrette_threshold,
);
criterion_main!(benches);
