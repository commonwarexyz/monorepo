use commonware_cryptography::bls12381::primitives::{
    group::Scalar,
    ops::{
        self,
        batch::{Claim, Term},
    },
    variant::{MinPk, MinSig, Variant},
};
use commonware_math::algebra::{Additive, CryptoGroup, Random};
use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
use commonware_utils::{NZUsize, TestRng, test_rng};
use criterion::{Criterion, criterion_group};
use rand::RngExt as _;

const NAMESPACE: &[u8] = b"namespace";

struct Fixture<'a, V: Variant> {
    signatures: Vec<V::Signature>,
    terms: Vec<Term<'a, V>>,
    offsets: Vec<usize>,
}

impl<V: Variant> Fixture<'_, V> {
    fn claims(&self, invalid: &[usize], tweak: &V::Signature) -> Vec<Claim<'_, V>> {
        let count = self.signatures.len();
        (0..count)
            .map(|index| {
                let mut signature = self.signatures[index];
                if invalid.contains(&index) {
                    signature += tweak;
                }
                Claim {
                    signature,
                    terms: &self.terms[self.offsets[index]..self.offsets[index + 1]],
                }
            })
            .collect()
    }
}

/// Single-term claims from distinct signers over a few shared messages (grouped by message).
fn votes<'a>(count: usize, messages: &'a [[u8; 32]]) -> Fixture<'a, MinSig> {
    let mut rng = test_rng();
    let mut signatures = Vec::with_capacity(count);
    let mut terms = Vec::with_capacity(count);
    let mut offsets = Vec::with_capacity(count + 1);
    offsets.push(0);
    for index in 0..count {
        let (private, public) = ops::keypair::<_, MinSig>(&mut rng);
        let message = &messages[index % messages.len()];
        signatures.push(ops::sign_message::<MinSig>(&private, NAMESPACE, message));
        terms.push(Term {
            public,
            namespace: NAMESPACE,
            message,
        });
        offsets.push(terms.len());
    }
    Fixture {
        signatures,
        terms,
        offsets,
    }
}

/// Certificates from one key over distinct messages, then votes from distinct keys over one
/// message. The batch ties on keys and messages, but each half pairs cheaply its own way.
fn mixed<'a>(count: usize, messages: &'a [[u8; 32]]) -> Fixture<'a, MinSig> {
    // A seed other than the voters' keeps the certificate key distinct from theirs.
    let mut rng = TestRng::new(2);
    let (private, public) = ops::keypair::<_, MinSig>(&mut rng);
    let mut signatures = Vec::with_capacity(2 * count);
    let mut terms = Vec::with_capacity(2 * count);
    let mut offsets = Vec::with_capacity(2 * count + 1);
    offsets.push(0);
    for message in &messages[..count] {
        signatures.push(ops::sign_message::<MinSig>(&private, NAMESPACE, message));
        terms.push(Term {
            public,
            namespace: NAMESPACE,
            message,
        });
        offsets.push(terms.len());
    }
    let tail = votes(count, &messages[count..=count]);
    signatures.extend(tail.signatures);
    let base = terms.len();
    terms.extend(tail.terms);
    offsets.extend(tail.offsets.into_iter().skip(1).map(|o| base + o));
    Fixture {
        signatures,
        terms,
        offsets,
    }
}

/// Reuse the same signers across claims. With two signers per message, grouping by
/// public key shares the scaled hash between the two signers in each group.
fn aggregates<V: Variant>(
    count: usize,
    signers: usize,
    signers_per_message: usize,
    messages: &[[u8; 32]],
) -> Fixture<'_, V> {
    let mut rng = test_rng();
    let keys: Vec<_> = (0..signers)
        .map(|_| ops::keypair::<_, V>(&mut rng))
        .collect();
    let mut signatures = Vec::with_capacity(count);
    let mut terms = Vec::with_capacity(count * signers);
    let mut offsets = Vec::with_capacity(count + 1);
    offsets.push(0);
    for claim in 0..count {
        let mut signature = V::Signature::zero();
        for (signer, (private, public)) in keys.iter().enumerate() {
            let message = &messages[(claim * signers + signer) / signers_per_message];
            signature += &ops::sign_message::<V>(private, NAMESPACE, message);
            terms.push(Term {
                public: *public,
                namespace: NAMESPACE,
                message,
            });
        }
        signatures.push(signature);
        offsets.push(terms.len());
    }
    Fixture {
        signatures,
        terms,
        offsets,
    }
}

fn bench_case<V: Variant>(
    c: &mut Criterion,
    shape: &str,
    fixture: &Fixture<'_, V>,
    multiple: &[usize],
) {
    let tweak = V::Signature::generator() * &Scalar::random(test_rng());
    for concurrency in [1, 8] {
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(concurrency))).unwrap();
        let count = fixture.signatures.len();
        for expected in [&[][..], &[count - 1], multiple] {
            let invalid = expected.len();
            let claims = fixture.claims(expected, &tweak);
            let mut verify_rng = TestRng::new(1);
            c.bench_function(
                &format!(
                    "{}/shape={shape} claims={count} invalid={invalid} conc={concurrency}",
                    module_path!(),
                ),
                |b| {
                    b.iter(|| {
                        let failed = ops::batch::verify_claims(&mut verify_rng, &claims, &strategy);
                        assert_eq!(failed, expected);
                    });
                },
            );
        }
    }
}

fn bench_batch_verify_claims(c: &mut Criterion) {
    let mut rng = test_rng();
    let messages: Vec<[u8; 32]> = (0..512)
        .map(|_| {
            let mut message = [0u8; 32];
            rng.fill(&mut message);
            message
        })
        .collect();
    for count in [50, 200] {
        let tail: Vec<_> = (count - 5..count).collect();
        bench_case(c, "votes", &votes(count, &messages[..4]), &tail);
    }
    bench_case(
        c,
        "aggregates",
        &aggregates::<MinSig>(8, 34, 1, &messages),
        &[6, 7],
    );
    // Force a split into both the certificate and vote halves.
    bench_case(c, "mixed", &mixed(32, &messages), &[31, 63]);

    // 136 distinct messages and 34 keys force the shared-message ByPublic path.
    bench_case(
        c,
        "shared_minsig",
        &aggregates::<MinSig>(8, 34, 2, &messages),
        &[6, 7],
    );
    bench_case(
        c,
        "shared_minpk",
        &aggregates::<MinPk>(8, 34, 2, &messages),
        &[6, 7],
    );
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_batch_verify_claims
}
