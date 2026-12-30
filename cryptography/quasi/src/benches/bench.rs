use commonware_allocator::mimalloc;
use commonware_cryptography_quasi::{
    BatchItem, PreparedKey, QuasiBlake3Q1, QuasiBlake3Q2, QuasiSha3Q1, QuasiSha256Q1, SEED_LEN,
    Variant, rs, verify_batch,
};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

fn bench_rs(c: &mut Criterion) {
    let digest = [0x5au8; 32];
    for &(n, d) in &[(100u32, 1usize), (46, 2), (256, 1)] {
        let mut out = vec![0u8; d * rs::domain_size(n)];
        c.bench_function(
            &format!("{}::rs_encode_all/n={} d={}", module_path!(), n, d),
            |b| {
                b.iter(|| {
                    rs::encode_all(black_box(&digest), n, d, black_box(&mut out));
                });
            },
        );
    }
    for &(n, d) in &[(100u32, 1usize), (46, 2)] {
        let mut out = vec![0u8; d];
        c.bench_function(
            &format!("{}::rs_encode_party/n={} d={}", module_path!(), n, d),
            |b| {
                b.iter(|| {
                    rs::encode_party(black_box(&digest), n, 37, d, black_box(&mut out));
                });
            },
        );
    }
}

fn bench_qots_variant<V: Variant>(c: &mut Criterion, family: &str, profile: &str, signers: usize) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; 16];
    let digest = [0x77u8; 32];
    let n = (signers * 3 / 2).max(100) as u32;
    let cw = rs::Codeword::encode(&digest, n, V::D);

    let mut sym0 = vec![0u8; V::D];
    cw.copy_participant(0, &mut sym0);
    c.bench_function(
        &format!(
            "{}::qots_sign_stateless/family={} profile={}",
            module_path!(),
            family,
            profile
        ),
        |b| {
            b.iter(|| {
                black_box(
                    PreparedKey::<V>::sign_stateless(&seed, label, 0, black_box(&sym0)).unwrap(),
                )
            });
        },
    );

    let pks = PreparedKey::<V>::public_keys_batch(&seed, label, 0, signers);
    let syms: Vec<Vec<u8>> = (0..signers)
        .map(|i| {
            let mut s = vec![0u8; V::D];
            cw.copy_participant(i as u32, &mut s);
            s
        })
        .collect();
    let sigs: Vec<_> = (0..signers)
        .map(|i| PreparedKey::<V>::sign_stateless(&seed, label, i as u64, &syms[i]).unwrap())
        .collect();
    let items: Vec<BatchItem<'_, V>> = (0..signers)
        .map(|i| BatchItem {
            label,
            counter: i as u64,
            symbols: &syms[i],
            public_key: &pks[i],
            signature: &sigs[i],
        })
        .collect();
    c.bench_function(
        &format!(
            "{}::qots_verify_batch/family={} profile={} signers={}",
            module_path!(),
            family,
            profile,
            signers
        ),
        |b| {
            b.iter(|| black_box(verify_batch(black_box(&items))));
        },
    );
}

fn bench_qots(c: &mut Criterion) {
    bench_qots_variant::<QuasiBlake3Q1>(c, "blake3", "Q1", 67);
    bench_qots_variant::<QuasiBlake3Q2>(c, "blake3", "Q2", 31);
    bench_qots_variant::<QuasiSha256Q1>(c, "sha256", "Q1", 67);
    bench_qots_variant::<QuasiSha3Q1>(c, "sha3", "Q1", 67);
}

criterion_group!(benches, bench_rs, bench_qots);
criterion_main!(benches);
