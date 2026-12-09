use commonware_cryptography::Signer as _;
use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, PrivateKey, Variant};
use commonware_math::algebra::Random as _;
use commonware_utils::test_rng;
use criterion::{BatchSize, Criterion, criterion_group};
use rand_core::Rng as _;
use std::hint::black_box;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ML_DSA_BENCH";

/// Measures signing with one key.
///
/// The number of masks a signature draws depends on the message, so each iteration signs a new
/// 32-byte message and the mean covers the distribution.
fn bench_signature_generation<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    let signer = PrivateKey::<V>::random(&mut rng);
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter_batched(
            || {
                let mut message = [0u8; 32];
                rng.fill_bytes(&mut message);
                message
            },
            |message| black_box(signer.sign(NAMESPACE, &message)),
            BatchSize::SmallInput,
        );
    });
}

fn bench_all(c: &mut Criterion) {
    bench_signature_generation::<MlDsa44>("MlDsa44", c);
    bench_signature_generation::<MlDsa65>("MlDsa65", c);
    bench_signature_generation::<MlDsa87>("MlDsa87", c);
}

criterion_group!(benches, bench_all);
