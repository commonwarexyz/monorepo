//! Measures the cost of cloning a certificate to forward it while retaining the original.
//! Varying the committee size shows how that cost scales with the number of signatures.
//! Each ML-DSA parameter set is measured because its signatures differ in size.

use bytes::Bytes;
use commonware_bench::Inputs;
use commonware_cryptography::{
    Signer as _,
    certificate::{Scheme as _, Subject},
    ed25519,
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_ml_dsa::{PrivateKey, Variant, impl_certificate_ml_dsa};
use commonware_parallel::Sequential;
use commonware_utils::{Faults, N3f1, TryCollect, non_empty, ordered::BiMap};
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

commonware_macros::stability_scope!(ALPHA, cfg(any(
    feature = "std",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
)) {
    use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
});

/// Signing domain reserved for the certificate clone benchmark.
const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ML_DSA_CERTIFICATE_CLONE";

/// The quorum signs one fixed message so all votes attest to the same subject.
const MESSAGE: &[u8] = b"hello";

#[derive(Clone, Debug)]
pub struct BenchSubject;

impl Subject for BenchSubject {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::from_static(MESSAGE)
    }
}

impl_certificate_ml_dsa!(BenchSubject, Vec<u8>, N3f1);

/// For each committee of `3f + 1` participants, use the minimum quorum of `2f + 1` votes.
/// Smoke uses the smallest committee that tolerates one fault to limit key generation.
fn sizes() -> &'static [u32] {
    match Inputs::current() {
        Inputs::Smoke => &[4],
        Inputs::Standard => &[4, 25, 100, 298],
        Inputs::Full => &[4, 25, 100, 298, 1000],
    }
}

fn bench_variant<V: Variant>(variant: &str, c: &mut Criterion) {
    for &n in sizes() {
        // Assemble once at the quorum threshold for this committee size.
        let identity_keys: Vec<_> = (0..n)
            .map(|i| ed25519::PrivateKey::from_seed(u64::from(i)))
            .collect();
        let signing_keys: Vec<_> = (0..n)
            .map(|i| PrivateKey::<V>::from_seed(u64::from(i)))
            .collect();
        let participants: BiMap<_, _> = identity_keys
            .iter()
            .map(ed25519::PrivateKey::public_key)
            .zip(signing_keys.iter().map(PrivateKey::public_key))
            .try_collect()
            .unwrap();
        let quorum = N3f1::quorum(n) as usize;
        let attestations: Vec<_> = signing_keys
            .into_iter()
            .take(quorum)
            .map(|sk| {
                Scheme::<ed25519::PublicKey, V>::signer(NAMESPACE, participants.clone(), sk)
                    .expect("signer must be a participant")
                    .sign::<Sha256Digest>(BenchSubject)
                    .unwrap()
            })
            .collect();
        let verifier = Scheme::<ed25519::PublicKey, V>::verifier(NAMESPACE, participants);
        let certificate = verifier
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        // Each iteration times cloning and dropping one handle. The original keeps the
        // payload alive throughout the run.
        c.bench_function(
            &format!("{}/variant={variant} n={n}", module_path!()),
            |b| {
                b.iter(|| black_box(black_box(&certificate).clone()));
            },
        );
    }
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
        bench_variant::<MlDsa44>("MlDsa44", c);
        bench_variant::<MlDsa65>("MlDsa65", c);
        bench_variant::<MlDsa87>("MlDsa87", c);
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_all,
}
