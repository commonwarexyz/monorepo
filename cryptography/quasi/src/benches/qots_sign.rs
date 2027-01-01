use commonware_bench::Inputs;
use commonware_cryptography_quasi::{
    LABEL_LEN, PreparedKey, QuasiBlake3Q1, QuasiBlake3Q2, QuasiSha3Q1, QuasiSha256Q1, SEED_LEN,
    Variant,
    rs::{self, DIGEST_LEN},
};
use commonware_utils::NZU32;
use criterion::{Criterion, criterion_group};
use std::{hint::black_box, num::NonZeroUsize};

/// Benchmarks stateless QOTS signing for one variant.
fn bench_variant<V: Variant>(c: &mut Criterion, family: &str, profile: &str) {
    let seed = [0x42u8; SEED_LEN];
    let label = [0x24u8; LABEL_LEN];
    let digest = [0x77u8; DIGEST_LEN];
    let d = const { NonZeroUsize::new(V::D).expect("symbol count must be non-zero") };
    let cw = rs::Codeword::encode(&digest, NZU32!(100), d);
    let mut sym0 = V::Symbols::default();
    cw.copy_participant(0, sym0.as_mut());

    c.bench_function(
        &format!("{}/family={family} profile={profile}", module_path!()),
        |b| {
            b.iter(|| {
                black_box(PreparedKey::<V>::sign_stateless(
                    &seed,
                    label,
                    0,
                    black_box(&sym0),
                ))
            });
        },
    );
}

/// Registers stateless QOTS signing benchmarks across the selected input profile.
fn bench_all(c: &mut Criterion) {
    bench_variant::<QuasiBlake3Q1>(c, "blake3", "Q1");
    if !matches!(Inputs::current(), Inputs::Smoke) {
        bench_variant::<QuasiBlake3Q2>(c, "blake3", "Q2");
        bench_variant::<QuasiSha256Q1>(c, "sha256", "Q1");
        bench_variant::<QuasiSha3Q1>(c, "sha3", "Q1");
    }
}

criterion_group!(benches, bench_all);
