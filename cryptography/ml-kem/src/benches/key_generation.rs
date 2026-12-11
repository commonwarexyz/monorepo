use commonware_cryptography_ml_kem::Variant;
#[cfg(commonware_stability_WIP)]
use commonware_cryptography_ml_kem::native;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use commonware_cryptography_ml_kem::{MlKem512, MlKem768, MlKem1024};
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
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        bench_key_generation::<MlKem512>("MlKem512", c);
        bench_key_generation::<MlKem768>("MlKem768", c);
        bench_key_generation::<MlKem1024>("MlKem1024", c);
    }
    #[cfg(commonware_stability_WIP)]
    {
        bench_key_generation::<native::MlKem512>("native::MlKem512", c);
        bench_key_generation::<native::MlKem768>("native::MlKem768", c);
        bench_key_generation::<native::MlKem1024>("native::MlKem1024", c);
    }
}

criterion_group!(benches, bench_all);
