use criterion::{Criterion, criterion_group};

// The variants that a build of the library has, as `lib.rs` gates them.
commonware_macros::stability_scope!(ALPHA, cfg(any(target_arch = "x86_64", target_arch = "aarch64")) {
    use commonware_cryptography_ml_kem::{MlKem512, MlKem768, MlKem1024};
});
commonware_macros::stability_scope!(WIP {
    use commonware_cryptography_ml_kem::native;
});
commonware_macros::stability_scope!(ALPHA, cfg(any(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    all(commonware_stability_WIP, not(commonware_stability_ALPHA))
)) {
    use commonware_cryptography_ml_kem::Variant;
    use commonware_utils::test_rng;
    use std::hint::black_box;
    use criterion::BatchSize;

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
});

fn bench_all(c: &mut Criterion) {
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED
        ))
    ))]
    {
        bench_decapsulation::<MlKem512>("MlKem512", c);
        bench_decapsulation::<MlKem768>("MlKem768", c);
        bench_decapsulation::<MlKem1024>("MlKem1024", c);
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
    ))]
    {
        bench_decapsulation::<native::MlKem512>("native::MlKem512", c);
        bench_decapsulation::<native::MlKem768>("native::MlKem768", c);
        bench_decapsulation::<native::MlKem1024>("native::MlKem1024", c);
    }
}

criterion_group!(benches, bench_all);
