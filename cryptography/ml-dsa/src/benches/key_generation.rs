#[cfg(commonware_stability_WIP)]
use commonware_cryptography_ml_dsa::native;
use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, PrivateKey, Variant};
use commonware_math::algebra::Random as _;
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

/// Measures the expansion of a seed into a private key and its public key.
fn bench_key_generation<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter(|| black_box(PrivateKey::<V>::random(&mut rng)));
    });
}

fn bench_all(c: &mut Criterion) {
    bench_key_generation::<MlDsa44>("MlDsa44", c);
    bench_key_generation::<MlDsa65>("MlDsa65", c);
    bench_key_generation::<MlDsa87>("MlDsa87", c);
    #[cfg(commonware_stability_WIP)]
    {
        bench_key_generation::<native::MlDsa44>("native::MlDsa44", c);
        bench_key_generation::<native::MlDsa65>("native::MlDsa65", c);
        bench_key_generation::<native::MlDsa87>("native::MlDsa87", c);
    }
}

criterion_group!(benches, bench_all);
