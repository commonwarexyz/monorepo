//! Checks the construction of circuits with values and the proofs over them.

use crate::{
    recorder::{freed, read},
    residue::{Inconclusive, Residue, Seed, nothing, residue},
};
use commonware_codec::{
    Copying, Decode as _, DecodeExt as _, Encode as _, FixedSize as _, RangeCfg, Read as _,
};
use commonware_cryptography::{
    banderwagon::F,
    bls12381::{
        dkg::golden::{PrivateKey, fuzz},
        primitives::group::{G1, Scalar, ScalarReadCfg},
    },
    transcript::{Summary, Transcript, Version},
    zk::{
        bulletproofs::{circuit, ipa},
        circuit::{
            BoolVar, CircuitIdx, Context, ValuedCircuit, Var, WipedVec, build, build_with_values,
        },
        pedersen_to_plain,
    },
};
use commonware_math::{
    algebra::{
        Additive as _, CryptoGroup as _, Field as _, Random as _, SecretSpace as _, Space as _,
        powers,
    },
    test,
};
use commonware_parallel::Sequential;
use commonware_utils::TestRng;
use rand_core::{TryCryptoRng, TryRng};
use std::{
    convert::Infallible,
    hint::black_box,
    iter,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::LazyLock,
};

const CLEAN: Result<Vec<Residue>, Inconclusive> = Ok(Vec::new());

/// Generators whose relation does not matter here.
///
/// The top byte of a coordinate has few values. With this seed, each public one still has enough of
/// them for the check to recognize it.
static GENERATORS: LazyLock<Vec<G1>> = LazyLock::new(|| {
    let mut rng = TestRng::new(103);
    let mut generators = Vec::new();
    for _ in 0..19 {
        generators.push(G1::generator() * &Scalar::random(&mut rng));
    }
    generators
});

/// Returns a setup for vectors of eight elements.
fn ipa_setup() -> ipa::Setup<G1> {
    let pairs = GENERATORS[..16].as_chunks::<2>().0;
    ipa::Setup::new(GENERATORS[16], pairs.iter().map(|pair| (pair[0], pair[1])))
}

static IPA: LazyLock<ipa::Setup<G1>> = LazyLock::new(ipa_setup);

static SETUP: LazyLock<circuit::Setup<G1>> =
    LazyLock::new(|| circuit::Setup::new(ipa_setup(), GENERATORS[17], GENERATORS[18]));

fn transcript() -> Transcript {
    Transcript::new(b"wiping", Version::V1)
}

/// Records a circuit that multiplies, adds and selects two secret scalars, and commits to both.
fn valued(seed: &mut Seed) -> (ValuedCircuit<Scalar>, Vec<CircuitIdx>) {
    build_with_values(|ctx| {
        let mut committed = Vec::with_capacity(2);
        for _ in 0..2 {
            committed.push(Var::witness(ctx, |_| Scalar::random(&mut *seed)));
        }
        let bit = BoolVar::witness(ctx, |_| true);
        let mut product = committed[0].clone();
        for _ in 0..2 {
            product = product * &committed[1] + &committed[0];
        }
        let selected = bit.select(&product, &committed[0]);
        Var::witness(ctx, |values| selected.value(values)).assert_eq(&selected);
        committed
    })
}

/// The circuit of the Golden eVRF leaves nothing. The public keys, the message and with them all
/// constants are the same for every secret, so the recorded output does not match the key.
#[test]
fn evrf_circuit() {
    assert_eq!(residue(nothing, evrf), CLEAN);
}

/// The prover wipes each vector of variables.
///
/// A variable only refers to its value, so the bytes of these blocks depend on the secret in some
/// builds and not in others. Zeros hold in all of them.
#[test]
fn variables() {
    let blocks = freed(|| evrf(TestRng::new(0)));
    let var = size_of::<Var<'_, Scalar>>();
    for (name, size, count) in [
        ("output of the one receiver", var, 1),
        ("bits of the key", F::BITS * var, 1),
        ("bits of the shared coordinate", 255 * var, 1),
        // A point has two variables. There are two bases for the key and two for the coordinate.
        ("products", 2 * 2 * var, 2),
        // 253 bits in windows of 4 and 255 bits in windows of 3.
        ("selectors of the key", 16 * var, 63),
        ("selector of the last bit", 2 * var, 1),
        ("selectors of the coordinate", 8 * var, 85),
    ] {
        let zeros = blocks
            .iter()
            .filter(|block| block.len() == size && block.iter().all(|&byte| byte == 0));
        assert_eq!(zeros.count(), count, "{name}");
    }
}

/// A circuit outside of the crate keeps its variables in the same vector. The vector wipes the
/// block that it outgrows and the last one, and does neither for a verifier.
#[test]
fn outside_variables() {
    fn record<'ctx>(ctx: Context<'ctx, Scalar>) -> Vec<Var<'ctx, Scalar>> {
        let mut vars = WipedVec::with_capacity(ctx, 4);
        for _ in 0..5 {
            vars.push(Var::witness(ctx, |_| Scalar::from(7)));
        }
        Vec::new()
    }
    let blocks = |run: fn()| {
        let mut blocks = freed(run);
        blocks.retain(|block| {
            block.len() == 4 * size_of::<Var<'_, Scalar>>()
                || block.len() == 8 * size_of::<Var<'_, Scalar>>()
        });
        blocks
    };
    let wiped = |blocks: Vec<Vec<u8>>| {
        let zeros = |block: &Vec<u8>| block.iter().all(|&byte| byte == 0);
        blocks.iter().filter(|block| zeros(block)).count()
    };
    let prover = blocks(|| {
        black_box(build_with_values(record));
    });
    assert_eq!(wiped(prover), 2);
    let verifier = blocks(|| {
        black_box(build(record));
    });
    assert_eq!(wiped(verifier), 0);
}

fn evrf(mut seed: Seed) {
    let mut rng = TestRng::new(100);
    let sender = PrivateKey::random(&mut rng).public();
    let receiver = PrivateKey::random(&mut rng).public();
    let message = Summary::random(&mut rng);
    let key = PrivateKey::random(&mut seed);
    let output = Scalar::random(&mut seed);
    black_box(fuzz::circuit(&key, &sender, &receiver, &message, &output));
}

#[test]
fn conversion() {
    let found = residue(nothing, |mut seed| {
        let (valued, committed) = valued(&mut seed);
        black_box(circuit::zkc_to_circuit_and_witness(
            Some(&mut seed),
            valued,
            &committed,
        ));
    });
    assert_eq!(found, CLEAN);
}

/// A prover that unwinds while it computes a value wipes the earlier ones.
#[test]
fn interrupted_construction() {
    let found = residue(nothing, |mut seed| {
        let interrupted = catch_unwind(AssertUnwindSafe(|| {
            build_with_values(|ctx| {
                for _ in 0..10 {
                    Var::witness(ctx, |_| Scalar::random(&mut seed));
                }
                Var::<Scalar>::witness(ctx, |_| resume_unwind(Box::new(())));
                Vec::new()
            })
        }));
        assert!(interrupted.is_err());
    });
    assert_eq!(found, CLEAN);
}

/// Returns the bytes of a scalar in memory.
fn raw(scalar: &Scalar) -> Vec<u8> {
    read((&raw const *scalar).addr(), size_of::<Scalar>()).unwrap()
}

/// Frees what the prover of an inner product computes from the claim and the proof alone.
///
/// The prover folds the generators with the challenges in every round, and sums each half with
/// secret scalars. Such a sum keeps the points in affine form too.
fn fold(transcript: &mut Transcript, claim: &ipa::Claim<Scalar, G1>, encoded: &[u8]) {
    transcript.commit(claim.encode());
    transcript.noise(b"w challenge");
    let mut g: Vec<_> = GENERATORS[..16].iter().step_by(2).copied().collect();
    let mut h: Vec<_> = GENERATORS[..16]
        .iter()
        .skip(1)
        .step_by(2)
        .copied()
        .collect();
    for (point, weight) in h.iter_mut().zip(powers(Scalar::from(1), &claim.y)) {
        *point *= &weight;
    }
    let cfg = (RangeCfg::from(..=3), ((), ()));
    let rounds = Vec::<(G1, G1)>::read_cfg(&mut Copying(encoded), &cfg).unwrap();
    for (l, r) in rounds {
        transcript.commit(l.encode());
        transcript.commit(r.encode());
        let u = Scalar::random(transcript.noise(b"u challenge"));
        let weights = [u.clone(), u.inv()];
        let mid = g.len() / 2;
        for half in [&g[..mid], &g[mid..], &h[..mid], &h[mid..]] {
            G1::msm_secret(half, &vec![Scalar::from(1); mid], &Sequential);
        }
        let fold = |hi: &G1, lo: &G1| G1::msm(&[*hi, *lo], &weights, &Sequential);
        g = (0..mid).map(|i| fold(&g[mid + i], &g[i])).collect();
        h = (0..mid).map(|i| fold(&h[i], &h[mid + i])).collect();
    }
}

type InnerProduct = (ipa::Claim<Scalar, G1>, ipa::Proof<Scalar, G1>);

fn inner_product(mut seed: Seed) -> InnerProduct {
    let setup = &*IPA;
    let mut a = Vec::with_capacity(8);
    let mut b = Vec::with_capacity(8);
    for _ in 0..8 {
        a.push(Scalar::random(&mut seed));
        b.push(Scalar::random(&mut seed));
    }
    let elements = (0..8).map(|i| (a[i].clone(), b[i].clone()));
    let (witness, claim) = ipa::Witness::new_with_claim(setup, Scalar::from(3), elements).unwrap();
    let proof = ipa::prove(&mut transcript(), setup, &claim, witness, &Sequential).unwrap();
    (claim, proof)
}

/// Returns what anyone can compute from an inner product proof with an encoding of `encoded`.
fn inner_product_public(
    mut transcript: Transcript,
    claim: &ipa::Claim<Scalar, G1>,
    encoded: &[u8],
) -> Vec<Vec<u8>> {
    let mut public = freed(|| fold(&mut transcript, claim, encoded));
    public.extend([claim.encode().to_vec(), encoded.to_vec()]);

    // The proof ends with the two scalars that are left after the last round.
    for scalar in encoded[encoded.len() - 2 * Scalar::SIZE..].chunks(Scalar::SIZE) {
        let scalar = Scalar::decode_cfg(Copying(scalar), &ScalarReadCfg::AllowZero).unwrap();
        public.push(raw(&scalar));
    }
    public
}

#[test]
fn inner_products() {
    let found = residue(
        |seed| {
            let (claim, proof) = inner_product(seed);
            let mut public = inner_product_public(transcript(), &claim, &proof.encode());
            public.extend(freed(|| {
                let verify = |setup: &_| ipa::verify(&mut transcript(), setup, &claim, proof);
                assert_eq!(IPA.eval(verify, &Sequential), Some(G1::zero()));
            }));
            public
        },
        |seed| {
            black_box(inner_product(seed));
        },
    );
    assert_eq!(found, CLEAN);
}

/// A witness from an iterator that does not know its length, and a claim that does not fit it.
#[test]
fn rejected_inner_products() {
    let found = residue(nothing, |mut seed| {
        let pair = || (Scalar::random(&mut seed), Scalar::random(&mut seed));
        let elements = iter::repeat_with(pair).take_while(|_| true).take(8);
        let (witness, mut claim) =
            ipa::Witness::new_with_claim(&IPA, Scalar::from(3), elements).unwrap();
        claim.log_len = 2;
        assert!(ipa::prove(&mut transcript(), &IPA, &claim, witness, &Sequential).is_none());
        assert!(
            ipa::Witness::new((0..7).map(|_| (Scalar::random(&mut seed), Scalar::from(1))))
                .is_none()
        );
    });
    assert_eq!(found, CLEAN);
}

type Proven = (
    circuit::Circuit<Scalar>,
    circuit::Claim<G1>,
    circuit::Proof<Scalar, G1>,
);

/// Proves a circuit with secret values. `left` limits the draws of the prover, which unwinds after.
fn prove(mut seed: Seed, left: usize) -> Proven {
    let (valued, committed) = valued(&mut seed);
    let (circuit, witness) =
        circuit::zkc_to_circuit_and_witness(Some(&mut seed), valued, &committed);
    assert_eq!(circuit.internal_vars(), INTERNAL);
    let claim = witness.claim(&SETUP);
    let proof = circuit::prove(
        &mut Draws { seed, left },
        &mut transcript(),
        &SETUP,
        &circuit,
        &claim,
        &witness,
        &Sequential,
    )
    .unwrap();
    (circuit, claim, proof)
}

/// The wires of the circuit, which the prover pads to eight.
const INTERNAL: usize = 7;

/// A generator that unwinds once its draws are used up.
struct Draws {
    seed: Seed,
    left: usize,
}

impl TryRng for Draws {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.seed.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.seed.try_next_u64()
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
        if self.left == 0 {
            resume_unwind(Box::new(()));
        }
        self.left -= 1;
        self.seed.try_fill_bytes(bytes)
    }
}

impl TryCryptoRng for Draws {}

/// Returns what anyone can compute from the circuit, the claim and the proof.
fn proof_public(seed: Seed) -> Vec<Vec<u8>> {
    let (circuit, claim, proof) = prove(seed, usize::MAX);
    let encoded = proof.encode();

    // Follow the transcript to the inner product. The proof starts with eight points, the masked
    // scalar, the product, its blinding and the commitment to the vectors.
    let (commitments, rest) = encoded.split_at(8 * G1::SIZE);
    let (scalars, rest) = rest.split_at(3 * Scalar::SIZE);
    let (commitment, inner) = rest.split_at(G1::SIZE);
    let mut transcript = transcript();
    transcript.commit(circuit.encode());
    transcript.commit(claim.encode());
    let (masked, products) = commitments.split_at(3 * G1::SIZE);
    for commitment in masked.chunks(G1::SIZE) {
        transcript.commit(commitment);
    }
    let y = Scalar::random(transcript.noise(b"y"));
    for commitment in products.chunks(G1::SIZE) {
        transcript.commit(commitment);
    }
    let product = Copying(&scalars[Scalar::SIZE..][..Scalar::SIZE]);
    let inner_claim = ipa::Claim {
        commitment: G1::decode(Copying(commitment)).unwrap(),
        product: Scalar::decode_cfg(product, &ScalarReadCfg::AllowZero).unwrap(),
        y: y.inv(),
        log_len: 3,
    };
    let mut public = inner_product_public(transcript, &inner_claim, inner);
    public.extend([claim.encode().to_vec(), encoded.to_vec()]);

    // A verifier has only public inputs, so all that it frees is public.
    public.extend(freed(|| {
        let mut rng = TestRng::new(100);
        let verify = |setup: &_| {
            let mut transcript = self::transcript();
            circuit::verify(
                &mut rng,
                &mut transcript,
                setup,
                &circuit,
                &claim,
                proof,
                &Sequential,
            )
        };
        assert_eq!(SETUP.eval(verify, &Sequential), Some(G1::zero()));
    }));
    public
}

/// A proof leaves the packed scalars of its three public sums, and nothing else that anyone else
/// could not compute.
#[test]
fn proofs() {
    let found = residue(proof_public, |seed| {
        black_box(prove(seed, usize::MAX));
    })
    .unwrap();
    let mut found: Vec<_> = found
        .into_iter()
        .map(|block| (block.size / Scalar::SIZE, block.bytes / Scalar::SIZE))
        .collect();
    found.sort_unstable();

    // Each sum collects its scalars into a block that doubles. In the two blocks of eight,
    // four and seven of the scalars differ between the secrets.
    let mut expected = [1, 2, 4].map(|scalars| [(scalars, scalars); 3]).concat();
    expected.extend([(8, 4), (8, 7)]);
    assert_eq!(found, expected);
}

/// The prover draws two masks for each wire, three for the commitments and one before the last
/// that this lets it have. It holds every secret vector by then, and none of the public sums ran.
#[test]
fn interrupted_proofs() {
    let found = residue(proof_public, |seed| {
        let draws = 2 * INTERNAL + 3 + 1;
        assert!(catch_unwind(|| prove(seed, draws)).is_err());
    });
    assert_eq!(found, CLEAN);
}

#[test]
fn pedersen_to_plain_proofs() {
    fn prove(mut seed: Seed) -> [Vec<u8>; 2] {
        let setup = pedersen_to_plain::Setup {
            value_generator: GENERATORS[0],
            blinding_generator: GENERATORS[1],
        };
        let witness = pedersen_to_plain::Witness {
            value: Scalar::random(&mut seed),
            blinding: Scalar::random(&mut seed),
        };
        let claim = witness.claim(&setup);
        let proof =
            pedersen_to_plain::prove(&mut seed, &mut transcript(), &setup, &claim, &witness);
        [claim.encode().to_vec(), proof.encode().to_vec()]
    }
    let found = residue(
        |seed| prove(seed).into(),
        |seed| {
            black_box(prove(seed));
        },
    );
    assert_eq!(found, CLEAN);
}

/// The group that tests of the provers use.
#[test]
fn test_group_sums() {
    let found = residue(nothing, |mut seed| {
        let points = [test::G::generator(); 8];
        let scalars = [(); 8].map(|()| test::F::random(&mut seed));
        black_box(test::G::msm_secret(&points, &scalars, &Sequential));
    });
    assert_eq!(found, CLEAN);
}
