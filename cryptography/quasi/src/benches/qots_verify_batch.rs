use commonware_bench::Inputs;
use commonware_cryptography_quasi::{
    BatchItem, LABEL_LEN, PreparedKey, QuasiBlake3Q1, QuasiBlake3Q2, QuasiSha3Q1, QuasiSha256Q1,
    SEED_LEN, Variant,
    rs::{self, DIGEST_LEN},
    verify_batch,
};
use commonware_utils::Widen;
use criterion::{Criterion, criterion_group};
use std::{
    hint::black_box,
    num::{NonZeroU32, NonZeroUsize},
};

/// Benchmarks SIMD batch QOTS verification for one variant and quorum size.
fn bench_variant<V: Variant>(c: &mut Criterion, family: &str, profile: &str, signers: usize) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; LABEL_LEN];
    let digest = [0x77u8; DIGEST_LEN];
    let n = NonZeroU32::new((signers * 3 / 2).max(100) as u32)
        .expect("committee size must be non-zero");
    let d = NonZeroUsize::new(V::D).expect("symbol count must be non-zero");
    let cw = rs::Codeword::encode(&digest, n, d);

    let pks = PreparedKey::<V>::public_keys_batch(&seed, label, 0, signers);
    let syms: Vec<Vec<u8>> = (0..signers)
        .map(|i| {
            let mut s = vec![0u8; V::D];
            cw.copy_participant(i as u32, &mut s);
            s
        })
        .collect();
    let sigs: Vec<_> = (0..signers)
        .map(|i| {
            PreparedKey::<V>::sign_stateless(&seed, label, Widen::widen(i), &syms[i])
                .expect("symbol length must match variant")
        })
        .collect();
    let items: Vec<BatchItem<'_, V>> = (0..signers)
        .map(|i| BatchItem {
            public_key: &pks[i],
            label,
            counter: Widen::widen(i),
            symbols: &syms[i],
            signature: &sigs[i],
        })
        .collect();

    c.bench_function(
        &format!(
            "{}/family={family} profile={profile} signers={signers}",
            module_path!()
        ),
        |b| {
            b.iter(|| black_box(verify_batch(black_box(&items))));
        },
    );
}

/// Registers QOTS batch verification benchmarks across the selected input profile.
fn bench_all(c: &mut Criterion) {
    bench_variant::<QuasiBlake3Q1>(c, "blake3", "Q1", 67);
    if !matches!(Inputs::current(), Inputs::Smoke) {
        bench_variant::<QuasiBlake3Q2>(c, "blake3", "Q2", 31);
        bench_variant::<QuasiSha256Q1>(c, "sha256", "Q1", 67);
        bench_variant::<QuasiSha3Q1>(c, "sha3", "Q1", 67);
    }
}

criterion_group!(benches, bench_all);
