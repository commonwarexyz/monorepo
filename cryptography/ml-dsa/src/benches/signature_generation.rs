use commonware_cryptography::Signer as _;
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
        bench_signature_generation::<MlDsa44>("MlDsa44", c);
        bench_signature_generation::<MlDsa65>("MlDsa65", c);
        bench_signature_generation::<MlDsa87>("MlDsa87", c);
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
        bench_signature_generation::<native::MlDsa44>("native::MlDsa44", c);
        bench_signature_generation::<native::MlDsa65>("native::MlDsa65", c);
        bench_signature_generation::<native::MlDsa87>("native::MlDsa87", c);
    }
}

criterion_group!(benches, bench_all);
