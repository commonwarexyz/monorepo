use bytes::Bytes;
use commonware_bench::Inputs;
use commonware_cryptography::{
    Signer as _,
    certificate::{Scheme as _, Subject},
    ed25519, impl_certificate_secp256r1,
    secp256r1::standard::PrivateKey,
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::Sequential;
use commonware_utils::{Faults, N3f1, TryCollect, non_empty, ordered::BiMap};
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SECP256R1_CERTIFICATE_CLONE";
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

impl_certificate_secp256r1!(BenchSubject, Vec<u8>, N3f1);

fn sizes() -> &'static [u32] {
    match Inputs::current() {
        Inputs::Smoke => &[4],
        Inputs::Standard => &[4, 25, 100, 298],
        Inputs::Full => &[4, 25, 100, 298, 1000],
    }
}

fn bench_certificate_clone(c: &mut Criterion) {
    for &n in sizes() {
        let identity_keys: Vec<_> = (0..n)
            .map(|i| ed25519::PrivateKey::from_seed(u64::from(i)))
            .collect();
        let signing_keys: Vec<_> = (0..n)
            .map(|i| PrivateKey::from_seed(u64::from(i)))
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
                Scheme::signer(NAMESPACE, participants.clone(), sk)
                    .expect("signer must be a participant")
                    .sign::<Sha256Digest>(BenchSubject)
                    .unwrap()
            })
            .collect();
        let verifier = Scheme::verifier(NAMESPACE, participants);
        let certificate = verifier
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();

        c.bench_function(&format!("{}/n={n}", module_path!()), |b| {
            b.iter(|| black_box(black_box(&certificate).clone()));
        });
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_certificate_clone,
}
