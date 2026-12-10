use commonware_cryptography_ml_kem::Variant;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use commonware_cryptography_ml_kem::{MlKem512, MlKem768, MlKem1024};
#[cfg(commonware_stability_WIP)]
use commonware_cryptography_ml_kem::{MlKem512Simd, MlKem768Simd, MlKem1024Simd};
use commonware_utils::test_rng;
use criterion::{BatchSize, Criterion, criterion_group};
use std::hint::black_box;

/// Measures the decapsulation of a ciphertext.
///
/// Decapsulation consumes its key, so every iteration generates a key pair and a ciphertext
/// outside the measurement.
fn bench_decapsulation<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter_batched(
            || {
                let (dk, ek) = V::generate(&mut rng);
                let (ct, _) =
                    V::encapsulate(&mut rng, &ek).expect("a generated key must encapsulate");
                (dk, ct)
            },
            |(dk, ct)| black_box(V::decapsulate(dk, &ct)),
            BatchSize::SmallInput,
        );
    });
}

fn bench_all(c: &mut Criterion) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        bench_decapsulation::<MlKem512>("MlKem512", c);
        bench_decapsulation::<MlKem768>("MlKem768", c);
        bench_decapsulation::<MlKem1024>("MlKem1024", c);
    }
    #[cfg(commonware_stability_WIP)]
    {
        bench_decapsulation::<MlKem512Simd>("MlKem512Simd", c);
        bench_decapsulation::<MlKem768Simd>("MlKem768Simd", c);
        bench_decapsulation::<MlKem1024Simd>("MlKem1024Simd", c);
    }
}

criterion_group!(benches, bench_all);
