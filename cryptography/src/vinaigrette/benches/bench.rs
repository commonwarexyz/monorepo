use commonware_allocator::mimalloc;
use commonware_cryptography::{
    BatchEntry, BatchVerifier as _, Verifier as _,
    vinaigrette::{
        CommitteeSession, ExpandedPublicKey, MacTagConfig, Params, UovIII, UovIp, VerifierMacKey,
        combine_shamir_partials, deal, partial_sign_shamir_raw, uov_iii, uov_ip,
        verify_partial_mac_raw,
    },
};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::test_rng;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use std::num::NonZeroUsize;

fn bench_uov_single<C: commonware_cryptography::PrivateKey>(c: &mut Criterion, param: &str)
where
    C::PublicKey: commonware_cryptography::BatchVerifier,
{
    let mut rng = test_rng();
    let sk = C::random(&mut rng);
    let pk = sk.public_key();
    let ns = b"bench_uov";
    let msg = b"commonware simplex block digest 32 bytes";
    let sig = sk.sign(ns, msg);

    c.bench_function(
        &format!("{}::verify_single/param={param}", module_path!()),
        |b| b.iter(|| pk.verify(ns, msg, &sig)),
    );
}

fn bench_uov_expanded<P: Params>(c: &mut Criterion, param: &str) {
    let mut rng = test_rng();
    let (cpk, shares) = deal::<P, _>(&mut rng, 7, 5).unwrap();
    let epk = ExpandedPublicKey::<P>::from_compact(&cpk).unwrap();
    let mac_keys: Vec<_> = (0..7)
        .map(|_| VerifierMacKey::<P>::random(&mut rng))
        .collect();
    let session = CommitteeSession::<P>::new_with_mac_size(
        &cpk,
        &shares[..5],
        mac_keys.clone(),
        MacTagConfig::Compact64.key_size(),
    )
    .unwrap();
    let presigs = session.preprocess_one(&mut rng, &Sequential).unwrap();
    let msg = b"commonware simplex proposal payload";
    let partials: Vec<_> = presigs
        .iter()
        .map(|ps| partial_sign_shamir_raw(ps, msg, MacTagConfig::Compact64))
        .collect();
    let quorum: Vec<(usize, &[u8], &[u8])> = (0..5)
        .map(|j| (j, partials[j].0.as_slice(), presigs[j].salt.as_slice()))
        .collect();
    let cert = combine_shamir_partials::<P>(7, 5, &quorum).unwrap();
    assert!(epk.verify_raw(msg, &cert));

    c.bench_function(
        &format!("{}::partial_sign/param={param}", module_path!()),
        |b| b.iter(|| partial_sign_shamir_raw(&presigs[0], msg, MacTagConfig::Compact64)),
    );
    c.bench_function(
        &format!("{}::verify_mac/param={param}", module_path!()),
        |b| {
            b.iter(|| {
                verify_partial_mac_raw::<P>(
                    &mac_keys[0],
                    &presigs[0].verifier_pad_seeds[1],
                    &presigs[1].salt,
                    msg,
                    &partials[1].0,
                    &partials[1].1[0],
                    MacTagConfig::Compact64,
                )
            })
        },
    );
    c.bench_function(
        &format!("{}::combine_and_verify/param={param}", module_path!()),
        |b| {
            b.iter(|| {
                let sig = combine_shamir_partials::<P>(7, 5, &quorum).unwrap();
                epk.verify_raw(msg, &sig)
            })
        },
    );
    c.bench_function(
        &format!("{}::verify_warm/param={param}", module_path!()),
        |b| b.iter(|| epk.verify_raw(msg, &cert)),
    );
    c.bench_function(
        &format!("{}::verify_cold/param={param}", module_path!()),
        |b| {
            b.iter(|| {
                let e = ExpandedPublicKey::<P>::from_compact(&cpk).unwrap();
                e.verify_raw(msg, &cert)
            })
        },
    );

    let batch_items: Vec<(Vec<u8>, Vec<u8>)> =
        (0..64).map(|_| (msg.to_vec(), cert.clone())).collect();
    let rayon = Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(4).unwrap())).unwrap();
    c.bench_function(
        &format!(
            "{}::verify_batch/param={param} n=64 threads=1",
            module_path!()
        ),
        |b| {
            b.iter(|| {
                epk.verify_batch_raw(
                    &batch_items,
                    |_, (m, s)| (m.as_slice(), s.as_slice()),
                    &Sequential,
                )
            })
        },
    );
    c.bench_function(
        &format!(
            "{}::verify_batch/param={param} n=64 threads=4",
            module_path!()
        ),
        |b| {
            b.iter(|| {
                epk.verify_batch_raw(
                    &batch_items,
                    |_, (m, s)| (m.as_slice(), s.as_slice()),
                    &rayon,
                )
            })
        },
    );
}

fn bench_uov_multisig_verify<C: commonware_cryptography::PrivateKey>(
    c: &mut Criterion,
    param: &str,
    quorum: usize,
) where
    C::PublicKey: commonware_cryptography::BatchVerifier,
{
    let mut rng = test_rng();
    let ns = b"bench_uov_multisig";
    let msg = b"commonware simplex view 42";
    let items: Vec<(C::PublicKey, C::Signature)> = (0..quorum)
        .map(|_| {
            let sk = C::random(&mut rng);
            let pk = sk.public_key();
            let sig = sk.sign(ns, msg);
            (pk, sig)
        })
        .collect();
    let rayon = Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(4).unwrap())).unwrap();
    c.bench_function(
        &format!(
            "{}::multisig_verify/param={param} t={quorum} threads=4",
            module_path!()
        ),
        |b| {
            b.iter_batched(
                || &items,
                |it| {
                    C::PublicKey::verify_batch(
                        &mut test_rng(),
                        it,
                        |_, (pk, sig)| BatchEntry {
                            public_key: pk,
                            namespace: ns,
                            message: msg,
                            signature: sig,
                        },
                        &rayon,
                    )
                },
                BatchSize::SmallInput,
            )
        },
    );
}

fn benches(c: &mut Criterion) {
    bench_uov_single::<uov_ip::PrivateKey>(c, "uov_ip");
    bench_uov_single::<uov_iii::PrivateKey>(c, "uov_iii");
    bench_uov_expanded::<UovIp>(c, "uov_ip");
    bench_uov_expanded::<UovIII>(c, "uov_iii");
    bench_uov_multisig_verify::<uov_ip::PrivateKey>(c, "uov_ip", 34);
    bench_uov_multisig_verify::<uov_iii::PrivateKey>(c, "uov_iii", 34);
}

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_group!(vinaigrette_benches, benches);
criterion_main!(vinaigrette_benches);
