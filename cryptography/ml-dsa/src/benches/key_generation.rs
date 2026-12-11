use commonware_cryptography_ml_dsa::{PrivateKey, Variant};
use commonware_math::algebra::Random as _;
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

commonware_macros::stability_scope!(ALPHA, cfg(any(
    feature = "std",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
)) {
    use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
});
commonware_macros::stability_scope!(WIP {
    use commonware_cryptography_ml_dsa::native;
});

/// Measures the expansion of a seed into a private key and its public key.
fn bench_key_generation<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter(|| black_box(PrivateKey::<V>::random(&mut rng)));
    });
}

fn bench_all(c: &mut Criterion) {
    #[cfg(all(
        any(
            feature = "std",
            not(any(target_arch = "x86_64", target_arch = "aarch64"))
        ),
        not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED
        ))
    ))] // ALPHA
    {
        bench_key_generation::<MlDsa44>("MlDsa44", c);
        bench_key_generation::<MlDsa65>("MlDsa65", c);
        bench_key_generation::<MlDsa87>("MlDsa87", c);
    }
    #[cfg(all(
        commonware_stability_WIP,
        not(any(
            commonware_stability_ALPHA,
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED
        ))
    ))] // WIP
    {
        bench_key_generation::<native::MlDsa44>("native::MlDsa44", c);
        bench_key_generation::<native::MlDsa65>("native::MlDsa65", c);
        bench_key_generation::<native::MlDsa87>("native::MlDsa87", c);
    }
}

criterion_group!(benches, bench_all);
