use bytes::Bytes;
use commonware_bench::Inputs;
use commonware_cryptography::{
    Signer as _,
    certificate::{Scheme as _, Subject},
    ed25519::PrivateKey,
    impl_certificate_ed25519,
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::Sequential;
use commonware_utils::{Faults, N3f1, TestRng, TryCollect, non_empty, ordered::Set};
use criterion::{BatchSize, Criterion, criterion_group};
use rand::seq::SliceRandom as _;
use std::hint::black_box;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_ED25519_CERTIFICATE_ASSEMBLE";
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

impl_certificate_ed25519!(BenchSubject, Vec<u8>, N3f1);

fn sizes() -> &'static [u32] {
    match Inputs::current() {
        Inputs::Smoke => &[4],
        Inputs::Standard => &[4, 25, 100, 298],
        Inputs::Full => &[4, 25, 100, 298, 1000],
    }
}

fn bench_certificate_assemble(c: &mut Criterion) {
    for &n in sizes() {
        let private_keys: Vec<_> = (0..n)
            .map(|i| PrivateKey::from_seed(u64::from(i)))
            .collect();
        let participants: Set<_> = private_keys
            .iter()
            .map(PrivateKey::public_key)
            .try_collect()
            .unwrap();
        let quorum = N3f1::quorum(n) as usize;
        let mut attestations: Vec<_> = private_keys
            .into_iter()
            .take(quorum)
            .map(|sk| {
                Scheme::signer(NAMESPACE, participants.clone(), sk)
                    .expect("signer must be a participant")
                    .sign::<Sha256Digest>(BenchSubject)
                    .unwrap()
            })
            .collect();
        let mut rng = TestRng::new(u64::from(n));
        attestations.shuffle(&mut rng);
        let verifier = Scheme::verifier(NAMESPACE, participants);

        c.bench_function(&format!("{}/n={n}", module_path!()), |b| {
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
        });
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_certificate_assemble,
}
