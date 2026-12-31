use commonware_allocator::mimalloc;
use commonware_cryptography_quasi::{
    BatchItem, PreparedKey, QuasiBlake3Q1, QuasiBlake3Q2, QuasiSha3Q1, QuasiSha256Q1, SEED_LEN,
    Variant, rs,
    sugar::{
        self, BatchItem as SugarBatchItem, PreparedKey as SugarPreparedKey,
        SugarBlake3S3W512UnstretchedCompact, SugarBlake3S3W1024, SugarSha3S3W1024,
        SugarSha256S3W1024, Variant as SugarVariant,
    },
    verify_batch,
};
use criterion::{Criterion, criterion_group, criterion_main};
use std::{
    hint::black_box,
    num::{NonZeroU32, NonZeroUsize},
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

fn bench_rs(c: &mut Criterion) {
    let digest = [0x5au8; 32];
    for &(n, d) in &[(100u32, 1usize), (46, 2), (256, 1)] {
        let n_nz = NonZeroU32::new(n).unwrap();
        let d_nz = NonZeroUsize::new(d).unwrap();
        let mut out = vec![0u8; d * rs::domain_size(n_nz).get()];
        c.bench_function(
            &format!("{}::rs_encode_all/n={} d={}", module_path!(), n, d),
            |b| {
                b.iter(|| {
                    rs::encode_all(black_box(&digest), n_nz, d_nz, black_box(&mut out));
                });
            },
        );
    }
    for &(n, d) in &[(100u32, 1usize), (46, 2)] {
        let n_nz = NonZeroU32::new(n).unwrap();
        let d_nz = NonZeroUsize::new(d).unwrap();
        let mut out = vec![0u8; d];
        c.bench_function(
            &format!("{}::rs_encode_party/n={} d={}", module_path!(), n, d),
            |b| {
                b.iter(|| {
                    rs::encode_party(black_box(&digest), n_nz, 37, d_nz, black_box(&mut out));
                });
            },
        );
    }
}

fn bench_qots_variant<V: Variant>(c: &mut Criterion, family: &str, profile: &str, signers: usize) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; 16];
    let digest = [0x77u8; 32];
    let n = NonZeroU32::new((signers * 3 / 2).max(100) as u32).unwrap();
    let d = NonZeroUsize::new(V::D).unwrap();
    let cw = rs::Codeword::encode(&digest, n, d);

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

fn bench_sugar_variant<V: SugarVariant>(
    c: &mut Criterion,
    family: &str,
    profile: &str,
    signers: usize,
) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; 16];
    let digest = [0x77u8; 32];
    let stretched = sugar::stretch_digest::<V>(&digest);

    c.bench_function(
        &format!(
            "{}::sugar_stretch/family={} profile={}",
            module_path!(),
            family,
            profile
        ),
        |b| {
            b.iter(|| black_box(sugar::stretch_digest::<V>(black_box(&digest))));
        },
    );

    c.bench_function(
        &format!(
            "{}::sugar_sign_stateless/family={} profile={}",
            module_path!(),
            family,
            profile
        ),
        |b| {
            b.iter(|| {
                black_box(SugarPreparedKey::<V>::sign_stateless(
                    &seed,
                    label,
                    0,
                    black_box(&stretched),
                ))
            });
        },
    );

    let pks = SugarPreparedKey::<V>::public_keys_batch(&seed, label, 0, signers);
    let sigs: Vec<_> = (0..signers)
        .map(|i| SugarPreparedKey::<V>::sign_stateless(&seed, label, i as u64, &stretched))
        .collect();
    let items: Vec<SugarBatchItem<'_, V>> = (0..signers)
        .map(|i| SugarBatchItem {
            label,
            counter: i as u64,
            stretched_digest: &stretched,
            public_key: &pks[i],
            signature: &sigs[i],
        })
        .collect();
    c.bench_function(
        &format!(
            "{}::sugar_verify_batch/family={} profile={} signers={}",
            module_path!(),
            family,
            profile,
            signers
        ),
        |b| {
            b.iter(|| black_box(sugar::verify_batch(black_box(&items))));
        },
    );
}

fn bench_sugar(c: &mut Criterion) {
    bench_sugar_variant::<SugarBlake3S3W1024>(c, "blake3", "S3W1024", 65);
    bench_sugar_variant::<SugarBlake3S3W512UnstretchedCompact>(
        c,
        "blake3",
        "S3W512UnstretchedCompact",
        65,
    );
    bench_sugar_variant::<SugarSha256S3W1024>(c, "sha256", "S3W1024", 65);
    bench_sugar_variant::<SugarSha3S3W1024>(c, "sha3", "S3W1024", 65);
}

criterion_group!(benches, bench_rs, bench_qots, bench_sugar);
criterion_main!(benches);
