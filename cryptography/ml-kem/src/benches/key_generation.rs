use commonware_cryptography_ml_kem::{MlKem512, MlKem768, MlKem1024, Variant};
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

/// Measures the generation of a key pair.
fn bench_key_generation<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter(|| black_box(V::generate(&mut rng)));
    });
}

fn bench_all(c: &mut Criterion) {
    bench_key_generation::<MlKem512>("MlKem512", c);
    bench_key_generation::<MlKem768>("MlKem768", c);
    bench_key_generation::<MlKem1024>("MlKem1024", c);
}

criterion_group!(benches, bench_all);
