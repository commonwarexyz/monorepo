use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, PrivateKey, Variant};
#[cfg(commonware_stability_WIP)]
use commonware_cryptography_ml_dsa::{MlDsa44Simd, MlDsa65Simd, MlDsa87Simd};
use commonware_math::algebra::Random as _;
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use rand_core::Rng as _;
use std::hint::black_box;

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
    bench_signature_verification::<MlDsa44>("MlDsa44", c);
    bench_signature_verification::<MlDsa65>("MlDsa65", c);
    bench_signature_verification::<MlDsa87>("MlDsa87", c);
    #[cfg(commonware_stability_WIP)]
    {
        bench_signature_verification::<MlDsa44Simd>("MlDsa44Simd", c);
        bench_signature_verification::<MlDsa65Simd>("MlDsa65Simd", c);
        bench_signature_verification::<MlDsa87Simd>("MlDsa87Simd", c);
    }
}

criterion_group!(benches, bench_all);
