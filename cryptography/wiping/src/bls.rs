//! Checks BLS12-381 keys and shares, sums with secret scalars and secret polynomials.

use crate::{
    recorder::{freed, read},
    residue::{Inconclusive, Residue, Seed, nothing, residue},
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _, Read as _, Write as _};
use commonware_cryptography::{
    Signer as _,
    bls12381::{
        PrivateKey,
        primitives::{
            group::{G1, G2, PRIVATE_KEY_LENGTH, Private, Scalar, ScalarReadCfg, Share},
            ops,
            variant::{MinPk, MinSig},
        },
    },
};
use commonware_math::{
    algebra::{CryptoGroup, Random as _, SecretSpace},
    poly::{Interpolator, Poly},
};
use commonware_parallel::{
    Sequential, Strategy,
    mocks::{Explorer, inline},
};
use commonware_utils::{
    NZU32, NZUsize, Participant, TestRng, TryCollect as _,
    ordered::{Map, Set},
};
use rand_core::Rng as _;
use std::{borrow::Cow, hint::black_box};
use zeroize::Zeroizing;

const CLEAN: Result<Vec<Residue>, Inconclusive> = Ok(Vec::new());

#[test]
fn private() {
    let found = residue(nothing, |seed| {
        let key = Private::random(seed);
        let mut encoded = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
        key.write(&mut &mut encoded[..]);
        let decoded = Private::decode(Copying(&encoded[..])).unwrap();
        let scalar = decoded.clone().expose_unwrap();
        black_box([key, decoded, Private::new(scalar)]);
    });
    assert_eq!(found, CLEAN);
}

#[test]
fn private_key() {
    let found = residue(nothing, |seed| {
        let key = PrivateKey::random(seed);
        let mut encoded = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
        key.write(&mut &mut encoded[..]);
        let decoded = PrivateKey::decode(Copying(&encoded[..])).unwrap();
        black_box(decoded.sign(b"wiping", b"message"));
        black_box([key.clone(), key, decoded]);
    });
    assert_eq!(found, CLEAN);
}

#[test]
fn signing() {
    let found = residue(nothing, |seed| {
        let share = Share::new(Participant::new(1), Private::random(seed));
        black_box(ops::sign_message::<MinPk>(
            &share.private,
            b"wiping",
            b"message",
        ));
        black_box(ops::sign_message::<MinSig>(
            &share.private,
            b"wiping",
            b"message",
        ));
        black_box(ops::threshold::sign_message::<MinPk>(
            &share, b"wiping", b"message",
        ));
        black_box(share.public::<MinPk>());
    });
    assert_eq!(found, CLEAN);

    // The signed message is the public key.
    let found = residue(
        |seed| {
            let public = ops::compute_public::<MinPk>(&Private::random(seed));
            vec![public.encode().to_vec()]
        },
        |seed| {
            let key = Private::random(seed);
            black_box(ops::sign_proof_of_possession::<MinPk>(&key, b"wiping"));
        },
    );
    assert_eq!(found, CLEAN);
}

/// Returns `n` secret scalars.
fn scalars(mut seed: Seed, n: usize) -> Vec<Scalar> {
    let mut scalars = Vec::with_capacity(n);
    for _ in 0..n {
        scalars.push(Scalar::random(&mut seed));
    }
    scalars
}

/// Returns `n` secret scalars. The secret also decides which of them are zero.
fn scalars_with_zeros(mut seed: Seed, n: usize) -> Vec<Scalar> {
    let mut scalars = Vec::with_capacity(n);
    for _ in 0..n {
        scalars.push(if seed.next_u64().is_multiple_of(3) {
            Scalar::from(0)
        } else {
            Scalar::random(&mut seed)
        });
    }
    scalars
}

/// Returns what a sum of `n` public points with secret scalars leaves.
fn sum<G: CryptoGroup<Scalar = Scalar>, S: Strategy>(
    n: usize,
    scalars: fn(Seed, usize) -> Vec<Scalar>,
    strategy: &S,
    msm: fn(&[G], &[Scalar], &S) -> G,
) -> Result<Vec<Residue>, Inconclusive> {
    let mut rng = TestRng::new(100);
    let mut points = Vec::with_capacity(n);
    for _ in 0..n {
        points.push(G::generator() * &Scalar::random(&mut rng));
    }
    residue(nothing, |seed| {
        black_box(msm(&points, &scalars(seed, n), strategy));
    })
}

/// Returns a strategy that cuts tiles as for four workers.
///
/// Another thread computes them, and the calling thread frees the partial sums.
fn tiles() -> Explorer {
    Explorer::parallel(&inline(NZUsize!(4)))
}

/// blst multiplies one point through a table, a few through tables and 32 or more through buckets.
#[test]
fn secret_sums() {
    fn check<G: CryptoGroup<Scalar = Scalar> + SecretSpace<Scalar>>() {
        for n in [1, 5, 60] {
            assert_eq!(
                sum(n, scalars_with_zeros, &Sequential, G::msm_secret),
                CLEAN,
                "{n}"
            );
            assert_eq!(
                sum(n, scalars_with_zeros, &tiles(), G::msm_secret),
                CLEAN,
                "{n} in tiles"
            );
        }
    }
    check::<G1>();
    check::<G2>();
}

/// A sum for public scalars leaves the scalars, and its tiles leave partial sums as well.
#[test]
fn check_finds_a_public_sum() {
    fn check<G: CryptoGroup<Scalar = Scalar>>() {
        let packed = sum::<G, _>(5, scalars, &Sequential, G::msm).unwrap();
        assert!(!packed.is_empty());
        let partials = sum::<G, _>(5, scalars, &tiles(), G::msm).unwrap();
        assert!(partials.len() > packed.len());
    }
    check::<G1>();
    check::<G2>();
}

/// Degree of the secret polynomials.
const DEGREE: u32 = 6;

fn poly(seed: &mut Seed) -> Poly<Scalar> {
    Poly::new(seed, DEGREE)
}

#[test]
fn polynomials() {
    let clean = |name: &str, run: fn(Seed)| assert_eq!(residue(nothing, run), CLEAN, "{name}");
    clean("new_with_constant", |mut seed| {
        let constant = Scalar::random(&mut seed);
        black_box(Poly::new_with_constant(seed, DEGREE, constant));
    });
    clean("eval", |mut seed| {
        let poly = poly(&mut seed);
        black_box(poly.eval(&Scalar::from(7)));
        black_box(poly.eval_msm(&Scalar::from(7), &Sequential));
    });
    clean("eval at a secret point", |mut seed| {
        let poly = poly(&mut seed);
        let at = Scalar::random(&mut seed);
        black_box(poly.eval(&at));
        black_box(poly.eval_msm(&at, &Sequential));
    });
    clean("lin_comb_eval", |mut seed| {
        let poly = poly(&mut seed);
        let terms = [7, 9].map(|at| (Scalar::random(&mut seed), Cow::Owned(Scalar::from(at))));
        black_box(poly.lin_comb_eval(terms, &Sequential));
    });
    clean("translate", |mut seed| {
        black_box(poly(&mut seed).translate(|coeff| coeff.clone() * &Scalar::from(7)));
    });
    clean("add", |mut seed| {
        let short = Poly::new(&mut seed, DEGREE / 2);
        black_box(short.clone() + &poly(&mut seed));
        black_box(poly(&mut seed) + &short);
    });
    clean("sub", |mut seed| {
        let short = Poly::new(&mut seed, DEGREE / 2);
        black_box(short.clone() - &poly(&mut seed));
        black_box(poly(&mut seed) - &short);
    });
    clean("neg and mul", |mut seed| {
        black_box(-poly(&mut seed) * &Scalar::from(7));
    });
    clean("codec", |mut seed| {
        let poly = poly(&mut seed);
        let mut encoded = Zeroizing::new([0u8; 1 + (DEGREE as usize + 1) * PRIVATE_KEY_LENGTH]);
        poly.write(&mut &mut encoded[..]);
        let cfg = (
            (NZU32!(1)..=NZU32!(DEGREE + 1)).into(),
            ScalarReadCfg::AllowZero,
        );
        black_box(Poly::<Scalar>::read_cfg(&mut Copying(&encoded[..]), &cfg).unwrap());
    });
    clean("interpolate", |mut seed| {
        let poly = poly(&mut seed);
        // The interpolator pairs each key with a scalar. A key as wide as the alignment of a scalar
        // leaves no padding, which could hold what other code left on the stack.
        let keys: Set<u64> = (1..=u64::from(DEGREE) + 1).try_collect().unwrap();
        let at = |key: &u64| Scalar::from(*key);
        let mut values = Vec::with_capacity(keys.len());
        for key in &keys {
            values.push(poly.eval(&at(key)));
        }
        let interpolator = Interpolator::new(keys.iter().map(|key| (*key, at(key))));
        let evals = Map::from_parts(keys, values).unwrap();
        let constant = interpolator.interpolate(&evals, &Sequential).unwrap();
        assert!(constant == *poly.constant());
    });
}

/// Only the block of the commitment itself depends on the polynomial.
///
/// The block holds the points in projective form, as the multiplication of the generator by each
/// coefficient left them. Only the affine form is known to be public. The projective coordinates of
/// such a product can reveal bits of the scalar (Naccache, Smart and Stern, Eurocrypt 2004).
#[test]
fn commitment() {
    let points = DEGREE as usize + 1;
    let found = residue(nothing, |mut seed| {
        black_box(Poly::<G1>::commit(poly(&mut seed)));
    })
    .unwrap();
    let size = points * size_of::<G1>();
    let sizes: Vec<_> = found.iter().map(|block| block.size).collect();
    assert_eq!(sizes, [size]);

    // That block holds the commitment and nothing else.
    let commit = || Poly::<G1>::commit(poly(&mut TestRng::new(0)));
    let commitment = commit();
    let expected = read((&raw const *commitment.constant()).addr(), size).unwrap();
    let blocks = freed(|| {
        black_box(commit());
    });
    let found: Vec<_> = blocks.iter().filter(|block| block.len() == size).collect();
    assert_eq!(found, [&expected]);
}
