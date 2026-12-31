use commonware_bench::Inputs;
use commonware_cryptography_quasi::{
    LABEL_LEN, SEED_LEN, SugarBlake3S3W512K1Compact, SugarBlake3S3W1024, SugarSha3S3W1024,
    SugarSha256S3W1024,
    rs::DIGEST_LEN,
    sugar::{self, PreparedKey, Variant},
};
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

/// Benchmarks stateless Salted Sugar-QUASI signing for one variant.
fn bench_variant<V: Variant>(c: &mut Criterion, family: &str, profile: &str) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; LABEL_LEN];
    let digest = [0x77u8; DIGEST_LEN];
    let stretched = sugar::stretch::<V>(&digest);

    c.bench_function(
        &format!("{}/family={family} profile={profile}", module_path!()),
        |b| {
            b.iter(|| {
                black_box(PreparedKey::<V>::sign_stateless(
                    &seed,
                    label,
                    0,
                    black_box(&stretched),
                ))
            });
        },
    );
}

/// Registers Sugar-QUASI signing benchmarks across the selected input profile.
fn bench_all(c: &mut Criterion) {
    bench_variant::<SugarBlake3S3W1024>(c, "blake3", "S3W1024");
    if !matches!(Inputs::current(), Inputs::Smoke) {
        bench_variant::<SugarBlake3S3W512K1Compact>(c, "blake3", "S3W512K1Compact");
        bench_variant::<SugarSha256S3W1024>(c, "sha256", "S3W1024");
        bench_variant::<SugarSha3S3W1024>(c, "sha3", "S3W1024");
    }
}

criterion_group!(benches, bench_all);
