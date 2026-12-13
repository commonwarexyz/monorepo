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
use commonware_utils::{Faults, N3f1, TestRng, TryCollect, non_empty, ordered::BiMap};
use criterion::{BatchSize, Criterion, criterion_group};
use rand::seq::SliceRandom as _;
use std::hint::black_box;

commonware_macros::stability_scope!(ALPHA, cfg(any(
    feature = "std",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
)) {
    use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
});

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ML_DSA_CERTIFICATE_ASSEMBLE";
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

fn sizes() -> &'static [u32] {
    match Inputs::current() {
        Inputs::Smoke => &[4],
        Inputs::Standard => &[4, 25, 100, 298],
        Inputs::Full => &[4, 25, 100, 298, 1000],
    }
}

fn bench_variant<V: Variant>(variant: &str, c: &mut Criterion) {
    for &n in sizes() {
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
        let mut attestations: Vec<_> = signing_keys
            .into_iter()
            .take(quorum)
            .map(|sk| {
                Scheme::<ed25519::PublicKey, V>::signer(NAMESPACE, participants.clone(), sk)
                    .expect("signer must be a participant")
                    .sign::<Sha256Digest>(BenchSubject)
                    .unwrap()
            })
            .collect();
        let mut rng = TestRng::new(u64::from(n));
        attestations.shuffle(&mut rng);
        let verifier = Scheme::<ed25519::PublicKey, V>::verifier(NAMESPACE, participants);

        c.bench_function(
            &format!("{}/variant={variant} n={n}", module_path!()),
            |b| {
                b.iter_batched(
                    || attestations.clone(),
                    |attestations| {
                        black_box(
                            verifier
                                .assemble(non_empty![@attestations], &Sequential)
                                .unwrap(),
                        )
                    },
                    BatchSize::LargeInput,
                );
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
