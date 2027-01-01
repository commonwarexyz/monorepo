use commonware_bench::Inputs;
use commonware_cryptography_quasi::{
    LABEL_LEN, SEED_LEN, SugarBlake3S3W512K1Compact, SugarBlake3S3W1024, SugarSha3S3W1024,
    SugarSha256S3W1024,
    rs::DIGEST_LEN,
    sugar::{self, BatchItem, PreparedKey, Variant},
};
use commonware_utils::Widen;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

/// Benchmarks SIMD batch Salted Sugar-QUASI verification for one variant and quorum size.
fn bench_variant<V: Variant>(c: &mut Criterion, family: &str, profile: &str, signers: usize) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; LABEL_LEN];
    let digest = [0x77u8; DIGEST_LEN];
    let stretched = sugar::stretch::<V>(&digest);

    let pks = PreparedKey::<V>::public_keys_batch(&seed, label, 0, signers);
    let sigs: Vec<_> = (0..signers)
        .map(|i| PreparedKey::<V>::sign_stateless(&seed, label, Widen::widen(i), &stretched))
        .collect();
    let items: Vec<BatchItem<'_, V>> = (0..signers)
        .map(|i| BatchItem {
            public_key: &pks[i],
            label,
            counter: Widen::widen(i),
            stretched_digest: &stretched,
            signature: &sigs[i],
        })
        .collect();

    c.bench_function(
        &format!(
            "{}/family={family} profile={profile} signers={signers}",
            module_path!()
        ),
        |b| {
            b.iter(|| black_box(sugar::verify_batch(black_box(&items))));
        },
    );
}

/// Registers Sugar-QUASI batch verification benchmarks across the selected input profile.
fn bench_all(c: &mut Criterion) {
    bench_variant::<SugarBlake3S3W1024>(c, "blake3", "S3W1024", 65);
    if !matches!(Inputs::current(), Inputs::Smoke) {
        bench_variant::<SugarBlake3S3W512K1Compact>(c, "blake3", "S3W512K1Compact", 65);
        bench_variant::<SugarSha256S3W1024>(c, "sha256", "S3W1024", 65);
        bench_variant::<SugarSha3S3W1024>(c, "sha3", "S3W1024", 65);
    }
}

criterion_group!(benches, bench_all);
