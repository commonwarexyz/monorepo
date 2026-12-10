use commonware_cryptography::Signer as _;
use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87, PrivateKey, Variant};
#[cfg(commonware_stability_WIP)]
use commonware_cryptography_ml_dsa::{MlDsa44Simd, MlDsa65Simd, MlDsa87Simd};
use commonware_math::algebra::Random as _;
use commonware_utils::test_rng;
use criterion::{Criterion, criterion_group};
use rand_core::Rng as _;
use std::hint::black_box;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ML_DSA_BENCH";

/// Number of messages that the benchmark signs in turn.
const MESSAGES: usize = 1024;

/// Measures signing with one key.
///
/// The number of masks that signing draws depends on the message, so the benchmark signs a fixed
/// list of 32-byte messages in a cycle. Every run then signs the same messages, except that a run
/// may end partway through the list.
fn bench_signature_generation<V: Variant>(variant: &str, c: &mut Criterion) {
    let mut rng = test_rng();
    let signer = PrivateKey::<V>::random(&mut rng);
    let messages: Vec<[u8; 32]> = (0..MESSAGES)
        .map(|_| {
            let mut message = [0u8; 32];
            rng.fill_bytes(&mut message);
            message
        })
        .collect();
    let mut cycle = messages.iter().cycle();
    c.bench_function(&format!("{}/variant={variant}", module_path!()), |b| {
        b.iter(|| {
            let message = cycle.next().expect("a cycle of messages must not end");
            black_box(signer.sign(NAMESPACE, message))
        });
    });
}

fn bench_all(c: &mut Criterion) {
    bench_signature_generation::<MlDsa44>("MlDsa44", c);
    bench_signature_generation::<MlDsa65>("MlDsa65", c);
    bench_signature_generation::<MlDsa87>("MlDsa87", c);
    #[cfg(commonware_stability_WIP)]
    {
        bench_signature_generation::<MlDsa44Simd>("MlDsa44Simd", c);
        bench_signature_generation::<MlDsa65Simd>("MlDsa65Simd", c);
        bench_signature_generation::<MlDsa87Simd>("MlDsa87Simd", c);
    }
}

criterion_group!(benches, bench_all);
