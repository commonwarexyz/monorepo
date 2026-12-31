//! Checks the construction of circuits with values and the proofs over them.

use crate::{
    recorder::{FILL, freed, read},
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
    collections::BTreeMap,
    convert::Infallible,
    hint::black_box,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::LazyLock,
};

const CLEAN: Result<Vec<Residue>, Inconclusive> = Ok(Vec::new());

/// Generators whose relation does not matter here.
///
/// The top byte of a coordinate has few values. With this seed, each public one still has enough of
/// them for the check to recognize it.
///
/// A change to the transcript or to an encoding changes all challenges, and can bring back a
/// residue of one byte in a block of public points. Pick another seed then. If the byte is the last
/// one of a coordinate and is gone with most seeds, it is this. A leak stays with every seed.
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
fn record<'ctx>(ctx: Context<'ctx, Scalar>, seed: &mut Seed) -> WipedVec<Var<'ctx, Scalar>> {
    let mut committed = WipedVec::with_capacity(ctx, 2);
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
}

fn valued(seed: &mut Seed) -> (ValuedCircuit<Scalar>, Vec<CircuitIdx>) {
    build_with_values(|ctx| record(ctx, seed))
}

/// What a case unwinds with on purpose.
struct Interrupted;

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
    fn record<'ctx>(ctx: Context<'ctx, Scalar>) -> WipedVec<Var<'ctx, Scalar>> {
        let mut vars = WipedVec::with_capacity(ctx, 4);
        for _ in 0..5 {
            vars.push(Var::witness(ctx, |_| Scalar::from(7)));
        }
        vars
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

fn convert(mut seed: Seed) {
    let (valued, committed) = valued(&mut seed);
    black_box(circuit::zkc_to_circuit_and_witness(
        Some(&mut seed),
        valued,
        &committed,
    ));
}

#[test]
fn conversion() {
    assert_eq!(residue(nothing, convert), CLEAN);
}

/// The prover wipes the vector of linear combinations.
///
/// The combinations are public, and only some builds copy a value into their unused bytes. Zeros
/// hold in all builds. A combination has 48 bytes, and the vector doubles from four of them.
#[test]
fn linear_combinations() {
    let blocks = freed(|| convert(TestRng::new(0)));
    for combinations in [4, 8, 16] {
        let zeros = blocks.iter().filter(|block| {
            block.len() == combinations * 48 && block.iter().all(|&byte| byte == 0)
        });
        assert_eq!(zeros.count(), 1, "{combinations}");
    }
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
                Var::<Scalar>::witness(ctx, |_| resume_unwind(Box::new(Interrupted)));
                WipedVec::with_capacity(ctx, 0)
            })
        }));
        assert!(interrupted.err().unwrap().is::<Interrupted>());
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

fn elements(seed: &mut Seed, n: usize) -> Vec<(Scalar, Scalar)> {
    let mut elements = Vec::with_capacity(n);
    for _ in 0..n {
        elements.push((Scalar::random(&mut *seed), Scalar::random(&mut *seed)));
    }
    elements
}

fn inner_product(seed: &mut Seed) -> InnerProduct {
    let setup = &*IPA;
    let (witness, claim) =
        ipa::Witness::new_with_claim(setup, Scalar::from(3), &elements(seed, 8)).unwrap();
    let proof = ipa::prove(&mut transcript(), setup, &claim, witness, &Sequential).unwrap();
    (claim, proof)
}

/// Limits for the decoder of a proof with three rounds.
const PROOF: (usize, ((), ScalarReadCfg)) = (8, ((), ScalarReadCfg::AllowZero));

/// The bytes of the block that holds the commitments of three rounds, which has space for a fourth.
///
/// They are the published points, but in projective form, as the secret sums left them. What this
/// form reveals is not analysed.
const ROUNDS: Residue = Residue {
    size: 4 * size_of::<(G1, G1)>(),
    bytes: 3 * size_of::<(G1, G1)>(),
};

/// Checks that the proof of `run` frees its commitments in one block with nothing behind them.
///
/// A clone has a block of the exact size, so it does not take over the bytes behind the points.
fn assert_rounds<P: Clone + Sync>(run: impl Fn() -> P + Send + Sync) {
    let proof = run();
    let points = freed(|| {
        black_box(proof.clone());
    });
    let [points] = &points[..] else {
        panic!("a proof has one block");
    };
    assert_eq!(points.len(), ROUNDS.bytes);
    let blocks = freed(|| {
        black_box(run());
    });
    let found: Vec<_> = blocks
        .iter()
        .filter(|block| block.starts_with(points))
        .collect();
    let mut expected = points.clone();
    expected.resize(ROUNDS.size, FILL);
    assert_eq!(found, [&expected]);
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

fn inner_product_replayed(mut seed: Seed) -> Vec<Vec<u8>> {
    let (claim, proof) = inner_product(&mut seed);
    let encoded = proof.encode();

    // A verifier has only public inputs, so all that it frees is public. The claim and the proof
    // are decoded. Those of the prover hold its projective points and bring its blocks with them.
    let claim = ipa::Claim::<Scalar, G1>::decode_cfg(
        Copying(&claim.encode()[..]),
        &((), ScalarReadCfg::AllowZero),
    )
    .unwrap();
    let mut public = inner_product_public(transcript(), &claim, &encoded);
    let proof = ipa::Proof::decode_cfg(Copying(&encoded[..]), &PROOF).unwrap();
    public.extend(freed(|| {
        let verify = |setup: &_| ipa::verify(&mut transcript(), setup, &claim, proof);
        assert_eq!(IPA.eval(verify, &Sequential), Some(G1::zero()));
    }));
    public
}

#[test]
fn inner_products() {
    let found = residue(inner_product_replayed, |mut seed| {
        black_box(inner_product(&mut seed));
    });
    assert_eq!(found, Ok(vec![ROUNDS]));
    assert_rounds(|| inner_product(&mut TestRng::new(0)).1);
}

/// A secret point behind the published ones does not pass as part of the proof.
#[test]
fn check_finds_a_point_behind_the_rounds() {
    let found = residue(inner_product_replayed, |mut seed| {
        let encoded = inner_product(&mut seed).1.encode();
        let cfg = (RangeCfg::from(..=3), ((), ()));
        let published = Vec::<(G1, G1)>::read_cfg(&mut Copying(&encoded[..]), &cfg).unwrap();
        let mut rounds = Vec::with_capacity(4);
        rounds.extend_from_slice(&published);
        let secret = G1::generator() * &Scalar::random(&mut seed);
        rounds.push((secret, secret));
        rounds.pop();
        black_box(rounds);
    });
    let behind = Residue {
        size: ROUNDS.size,
        bytes: size_of::<(G1, G1)>(),
    };
    assert_eq!(found, Ok(vec![ROUNDS, behind]));
}

/// The commitment of the prover is in projective form. A freed copy of it does not pass as the
/// commitment that a verifier decodes.
#[test]
fn check_finds_a_copy_of_the_claim() {
    let found = residue(inner_product_replayed, |mut seed| {
        let (claim, _proof) = inner_product(&mut seed);
        drop(black_box(vec![claim.commitment]));
    })
    .unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.contains(&ROUNDS));
    assert!(found.iter().any(|block| block.size == size_of::<G1>()));
}

/// The caller keeps the vector of elements, and it wipes itself whether they fit or not.
#[test]
fn elements_of_inner_products() {
    for (n, fits) in [(8, true), (7, false)] {
        let found = residue(nothing, |mut seed| {
            let elements = elements(&mut seed, n);
            let witness = ipa::Witness::new(&elements);
            assert_eq!(witness.is_some(), fits);
            black_box(witness);
        });
        assert_eq!(found, CLEAN, "{n}");
    }
}

/// A claim that does not fit the witness.
#[test]
fn rejected_inner_products() {
    let found = residue(nothing, |mut seed| {
        let elements = elements(&mut seed, 8);
        let (witness, mut claim) =
            ipa::Witness::new_with_claim(&IPA, Scalar::from(3), &elements).unwrap();
        claim.log_len = 2;
        assert!(ipa::prove(&mut transcript(), &IPA, &claim, witness, &Sequential).is_none());
    });
    assert_eq!(found, CLEAN);
}

type Proven = (
    circuit::Circuit<Scalar>,
    circuit::Claim<G1>,
    circuit::Proof<Scalar, G1>,
);

/// Proves a circuit with secret values. `left` limits the draws of the prover, which unwinds after.
fn prove(seed: &mut Seed, left: usize) -> Proven {
    let (valued, committed) = valued(seed);
    let (circuit, witness) =
        circuit::zkc_to_circuit_and_witness(Some(&mut *seed), valued, &committed);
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
struct Draws<'a> {
    seed: &'a mut Seed,
    left: usize,
}

impl TryRng for Draws<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.seed.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.seed.try_next_u64()
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Infallible> {
        if self.left == 0 {
            resume_unwind(Box::new(Interrupted));
        }
        self.left -= 1;
        self.seed.try_fill_bytes(bytes)
    }
}

impl TryCryptoRng for Draws<'_> {}

/// Frees what the prover computes for its three sums with public scalars.
///
/// The scalars follow from the weights of the circuit and the challenges `y` and `z`. A secret can
/// take the place of the second scalar of the first sum.
fn public_sums(encoded: &[u8], y: &Scalar, z: &Scalar, secret: Option<Scalar>) {
    let mut encoded = Copying(encoded);
    let any = RangeCfg::from(..);
    let committed = usize::read_cfg(&mut encoded, &any).unwrap();
    let internal = usize::read_cfg(&mut encoded, &any).unwrap();
    let _width = usize::read_cfg(&mut encoded, &any).unwrap();
    let height = usize::read_cfg(&mut encoded, &any).unwrap();
    let cfg = (any, ((any, any), ScalarReadCfg::AllowZero));
    let weights = BTreeMap::<(usize, usize), Scalar>::read_cfg(&mut encoded, &cfg).unwrap();

    // Add up the rows, each with its power of `z`. The columns are one, the committed values, and
    // the left, right and output wires.
    let powers_of_z: Vec<_> = powers(z.clone(), z).take(height).collect();
    let mut columns = vec![Scalar::zero(); 1 + committed + 3 * internal];
    for ((row, column), weight) in weights {
        columns[column] += &(weight * &powers_of_z[row]);
    }
    let wires = &columns[1 + committed..];
    let (left, wires) = wires.split_at(internal);
    let (right, output) = wires.split_at(internal);

    let padded = internal.next_power_of_two();
    let y_inv = y.inv();
    let powers_of_y: Vec<_> = powers(Scalar::from(1), y).take(padded).collect();
    let weigh = |column: Vec<Scalar>| -> Vec<Scalar> {
        powers(Scalar::from(1), &y_inv)
            .zip(column)
            .map(|(power, weight)| power * &weight)
            .collect()
    };
    let output = (0..padded).map(|i| {
        let weight = output.get(i).cloned().unwrap_or_else(Scalar::zero);
        weight - &powers_of_y[i]
    });
    let mut first = weigh(output.collect());
    if let Some(secret) = secret {
        first[1] = secret;
    }
    let g: Vec<_> = GENERATORS[..16].iter().step_by(2).copied().collect();
    let h: Vec<_> = GENERATORS[1..16].iter().step_by(2).copied().collect();
    G1::msm(&h[..padded], &first, &Sequential);
    G1::msm(&g[..internal], &weigh(right.to_vec()), &Sequential);
    G1::msm(&h[..internal], &weigh(left.to_vec()), &Sequential);
}

/// Returns the circuit as a verifier builds it.
fn verifier_circuit() -> circuit::Circuit<Scalar> {
    let (circuit, committed) = build(|ctx| record(ctx, &mut TestRng::new(0)));
    circuit::zkc_to_circuit(circuit, &committed)
}

/// Follows the transcript of a proof and returns the challenges `y` and `z` and the claim about the
/// inner product, with the transcript up to it and the encoding of its proof.
fn follow<'a>(
    circuit: &[u8],
    claim: &[u8],
    encoded: &'a [u8],
) -> ([Scalar; 2], Transcript, ipa::Claim<Scalar, G1>, &'a [u8]) {
    // The proof starts with eight points, the masked scalar, the product, its blinding and the
    // commitment to the vectors.
    let (commitments, rest) = encoded.split_at(8 * G1::SIZE);
    let (scalars, rest) = rest.split_at(3 * Scalar::SIZE);
    let (commitment, inner) = rest.split_at(G1::SIZE);
    let mut transcript = transcript();
    transcript.commit(circuit);
    transcript.commit(claim);
    let (masked, products) = commitments.split_at(3 * G1::SIZE);
    for commitment in masked.chunks(G1::SIZE) {
        transcript.commit(commitment);
    }
    let y = Scalar::random(transcript.noise(b"y"));
    let z = Scalar::random(transcript.noise(b"z"));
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
    ([y, z], transcript, inner_claim, inner)
}

/// Returns what anyone can compute from the circuit, the claim and the proof.
fn proof_public(mut seed: Seed) -> Vec<Vec<u8>> {
    let (circuit, claim, proof) = prove(&mut seed, usize::MAX);
    let (claim, encoded) = (claim.encode(), proof.encode());
    let published = circuit.encode();
    let circuit = verifier_circuit();
    assert_eq!(circuit.encode(), published);

    let ([y, z], transcript, inner_claim, inner) = follow(&published, &claim, &encoded);
    let mut public = inner_product_public(transcript, &inner_claim, inner);
    public.extend(freed(|| public_sums(&published, &y, &z, None)));
    public.extend([claim.to_vec(), encoded.to_vec()]);

    // The verifier gets decoded inputs, because those of the prover bring its blocks with them.
    let claim = circuit::Claim {
        commitments: Vec::read_cfg(&mut Copying(&claim[..]), &(RangeCfg::from(..=2), ())).unwrap(),
    };
    let proof = circuit::Proof::decode_cfg(Copying(&encoded[..]), &PROOF).unwrap();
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

/// The block of the two commitments in a claim. They are in projective form too.
const COMMITMENTS: Residue = Residue {
    size: 2 * size_of::<G1>(),
    bytes: 2 * size_of::<G1>(),
};

/// A proof leaves its commitments and those of its claim, and nothing else that anyone else could
/// not compute.
#[test]
fn proofs() {
    let found = residue(proof_public, |mut seed| {
        black_box(prove(&mut seed, usize::MAX));
    });
    assert_eq!(found, Ok(vec![COMMITMENTS, ROUNDS]));
    assert_rounds(|| prove(&mut TestRng::new(0), usize::MAX).2);

    let claim = prove(&mut TestRng::new(0), usize::MAX).1;
    let commitments = read(claim.commitments.as_ptr().addr(), COMMITMENTS.size).unwrap();
    let blocks = freed(|| {
        black_box(prove(&mut TestRng::new(0), usize::MAX));
    });
    let found = blocks.iter().filter(|block| **block == commitments);
    assert_eq!(found.count(), 1);
}

/// A secret in place of one public scalar leaves blocks of the same sizes, and does not pass.
#[test]
fn check_finds_a_secret_in_a_public_sum() {
    let sums = |mut seed: Seed, substitute: bool| {
        let (circuit, claim, proof) = prove(&mut seed, usize::MAX);
        let published = circuit.encode();
        let ([y, z], ..) = follow(&published, &claim.encode(), &proof.encode());
        let secret = substitute.then(|| Scalar::random(&mut seed));
        public_sums(&published, &y, &z, secret);
    };
    let found = residue(proof_public, |seed| sums(seed, false));
    assert_eq!(found, Ok(vec![ROUNDS, COMMITMENTS]));

    // The sum packs the scalar into a block of two, and copies it to blocks of four and eight.
    let scalar = |scalars| Residue {
        size: scalars * Scalar::SIZE,
        bytes: Scalar::SIZE,
    };
    let found = residue(proof_public, |seed| sums(seed, true));
    let expected = vec![scalar(2), scalar(4), scalar(8), ROUNDS, COMMITMENTS];
    assert_eq!(found, Ok(expected));
}

/// The prover unwinds at the second of its five draws for the blinding of the products. It has
/// drawn two masks for each wire and three for the commitments by then.
///
/// It holds the masks and the weighted wires at that point, but not yet the two vectors of the
/// inner product. No draw follows after it computes those, so unwinding with them is not covered.
#[test]
fn interrupted_proofs() {
    let found = residue(proof_public, |mut seed| {
        let draws = 2 * INTERNAL + 3 + 1;
        let interrupted = catch_unwind(AssertUnwindSafe(|| prove(&mut seed, draws)));
        assert!(interrupted.err().unwrap().is::<Interrupted>());
    });
    assert_eq!(found, Ok(vec![COMMITMENTS]));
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
