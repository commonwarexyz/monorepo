use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_ml_dsa::{PrivateKey, Variant};
use commonware_math::algebra::Random as _;
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use rand_core::Rng as _;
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

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ML_DSA_BENCH";

/// Measures the verification of one signature over a 32-byte message.
fn bench_signature_verification<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    let signer = PrivateKey::<V>::random(&mut rng);
    let public_key = signer.public_key();
    let mut message = [0u8; 32];
    rng.fill_bytes(&mut message);
    let signature = signer.sign(NAMESPACE, &message);
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter(|| black_box(public_key.verify(NAMESPACE, &message, &signature)));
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
        bench_signature_verification::<MlDsa44>("MlDsa44", c);
        bench_signature_verification::<MlDsa65>("MlDsa65", c);
        bench_signature_verification::<MlDsa87>("MlDsa87", c);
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
        bench_signature_verification::<native::MlDsa44>("native::MlDsa44", c);
        bench_signature_verification::<native::MlDsa65>("native::MlDsa65", c);
        bench_signature_verification::<native::MlDsa87>("native::MlDsa87", c);
    }
}

criterion_group!(benches, bench_all);
