use super::*;
use crate::{
    PrivateKey, SlhDsaBlake3_128f, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f,
    SlhDsaShake128f,
};
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_cryptography::{Signer as _, Verifier as _};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use rstest::rstest;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SLH_DSA_DISTRIBUTED_TEST";
const MESSAGE: &[u8] = b"test-message";

struct Fixture<V: Variant> {
    public_key: PublicKey<V>,
    signature: Signature<V>,
}

fn fixture<V: Variant>() -> Fixture<V> {
    let signer = PrivateKey::<V>::random(TestRng::new(0));
    Fixture {
        public_key: signer.public_key(),
        signature: signer.sign(NAMESPACE, MESSAGE),
    }
}

/// Returns the acceptance of every verifier.
fn accepts<V: Variant>(
    fx: &Fixture<V>,
    msg: &[u8],
    assignment: &Assignment<V>,
    header: &Header<V>,
    components: &[Vec<u8>],
) -> Vec<bool> {
    (0..assignment.n())
        .map(|i| verify(&fx.public_key, NAMESPACE, msg, assignment, i, header, &components[i]))
        .collect()
}

/// Offset of part `j` within verifier `i`'s component.
fn offset<V: Variant>(assignment: &Assignment<V>, i: usize, j: usize) -> usize {
    assignment
        .parts(i)
        .iter()
        .take_while(|&&x| x != j)
        .map(|&x| Assignment::<V>::part_len(x))
        .sum()
}

fn assignments<V: Variant>() -> Vec<Assignment<V>> {
    vec![
        Assignment::by_size(16, 11).unwrap(),
        Assignment::cyclic(16, 11).unwrap(),
        Assignment::by_size(256, 154).unwrap(),
        Assignment::by_size(256, 86).unwrap(),
        Assignment::cyclic(256, 86).unwrap(),
    ]
}

/// Honest components verify, and one accepted copy of each part rebuilds the signature.
#[rstest]
#[case::sha2_128s(PhantomData::<SlhDsaSha2_128s>)]
#[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>)]
#[case::sha2_192f(PhantomData::<SlhDsaSha2_192f>)]
#[case::shake_128f(PhantomData::<SlhDsaShake128f>)]
#[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>)]
fn honest_split_verifies<V: Variant>(#[case] _variant: PhantomData<V>) {
    let fx = fixture::<V>();
    for assignment in assignments::<V>() {
        let (header, components) =
            split(&fx.public_key, NAMESPACE, MESSAGE, &fx.signature, &assignment).unwrap();
        assert_eq!(header.as_ref().len(), Header::<V>::SIZE);
        assert!(accepts(&fx, MESSAGE, &assignment, &header, &components).iter().all(|&b| b));

        // Each part goes to exactly n - t + 1 verifiers.
        for j in 0..Assignment::<V>::PARTS {
            assert_eq!(assignment.holders(j).len(), assignment.n() - assignment.t() + 1);
        }

        // Take each part from its last holder and prepend R from the header.
        let mut rebuilt = header.as_ref()[..V::SPEC.n].to_vec();
        for j in 0..Assignment::<V>::PARTS {
            let i = *assignment.holders(j).last().unwrap();
            let start = offset(&assignment, i, j);
            rebuilt.extend_from_slice(&components[i][start..start + Assignment::<V>::part_len(j)]);
        }
        let rebuilt = Signature::<V>::decode(rebuilt).unwrap();
        assert_eq!(rebuilt, fx.signature);
        assert!(fx.public_key.verify(NAMESPACE, MESSAGE, &rebuilt));
    }
}

/// A corrupted part is rejected by exactly the verifiers that hold it.
#[rstest]
#[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>)]
#[case::shake_128f(PhantomData::<SlhDsaShake128f>)]
#[case::blake3_128f(PhantomData::<SlhDsaBlake3_128f>)]
fn corrupted_part_rejected_by_holders<V: Variant>(#[case] _variant: PhantomData<V>) {
    let fx = fixture::<V>();
    let assignment = Assignment::<V>::by_size(64, 40).unwrap();
    let (header, components) =
        split(&fx.public_key, NAMESPACE, MESSAGE, &fx.signature, &assignment).unwrap();
    for j in [0, 1, V::SPEC.d / 2, V::SPEC.d] {
        let mut corrupted = components.clone();
        for &i in assignment.holders(j) {
            corrupted[i][offset(&assignment, i, j) + 3] ^= 0x80;
        }
        let result = accepts(&fx, MESSAGE, &assignment, &header, &corrupted);
        for (i, ok) in result.into_iter().enumerate() {
            assert_eq!(ok, !assignment.parts(i).contains(&j), "part {j} verifier {i}");
        }
    }
}

/// A wrong root r_j in the header is rejected by the holders of parts j and j + 1.
#[rstest]
#[case::sha2_128f(PhantomData::<SlhDsaSha2_128f>)]
#[case::shake_128f(PhantomData::<SlhDsaShake128f>)]
fn corrupted_root_rejected_by_neighbors<V: Variant>(#[case] _variant: PhantomData<V>) {
    let fx = fixture::<V>();
    let assignment = Assignment::<V>::by_size(64, 40).unwrap();
    let (header, components) =
        split(&fx.public_key, NAMESPACE, MESSAGE, &fx.signature, &assignment).unwrap();
    let n = V::SPEC.n;
    for j in [0, V::SPEC.d - 1] {
        let mut raw = header.encode().to_vec();
        raw[(j + 1) * n] ^= 1;
        let corrupted = Header::<V>::decode(raw).unwrap();
        let result = accepts(&fx, MESSAGE, &assignment, &corrupted, &components);
        for (i, ok) in result.into_iter().enumerate() {
            let parts = assignment.parts(i);
            assert_eq!(ok, !(parts.contains(&j) || parts.contains(&(j + 1))), "root {j} verifier {i}");
        }
    }
}

/// A different message, namespace or randomizer is rejected by every verifier holding a part.
#[test]
fn rebinding_rejected() {
    let fx = fixture::<SlhDsaSha2_128f>();
    let assignment = Assignment::by_size(64, 40).unwrap();
    let (header, components) =
        split(&fx.public_key, NAMESPACE, MESSAGE, &fx.signature, &assignment).unwrap();
    let mut raw = header.encode().to_vec();
    raw[0] ^= 1;
    let other_r = Header::decode(raw).unwrap();
    for (i, c) in components.iter().enumerate() {
        let pk = &fx.public_key;
        assert!(!verify(pk, NAMESPACE, b"other", &assignment, i, &header, c));
        assert!(!verify(pk, b"other", MESSAGE, &assignment, i, &header, c));
        assert!(!verify(pk, NAMESPACE, MESSAGE, &assignment, i, &other_r, c));
    }
}

/// Malformed components, indices and headers are rejected.
#[test]
fn malformed_rejected() {
    let fx = fixture::<SlhDsaSha2_128f>();
    let assignment = Assignment::by_size(16, 11).unwrap();
    let (header, components) =
        split(&fx.public_key, NAMESPACE, MESSAGE, &fx.signature, &assignment).unwrap();
    let pk = &fx.public_key;
    for (i, component) in components.iter().enumerate() {
        let mut long = component.clone();
        long.push(0);
        assert!(!verify(pk, NAMESPACE, MESSAGE, &assignment, i, &header, &long));
        if !component.is_empty() {
            let short = &component[1..];
            assert!(!verify(pk, NAMESPACE, MESSAGE, &assignment, i, &header, short));
        }
    }
    assert!(!verify(pk, NAMESPACE, MESSAGE, &assignment, 16, &header, &[]));
    let raw = header.encode();
    assert!(Header::<SlhDsaSha2_128f>::decode(Copying(&raw[1..])).is_err());

    // An invalid signature is not split.
    let mut sig = fx.signature.encode().to_vec();
    let mid = sig.len() / 2;
    sig[mid] ^= 1;
    let sig = Signature::decode(sig).unwrap();
    assert!(split(pk, NAMESPACE, MESSAGE, &sig, &assignment).is_none());
    assert!(split(pk, NAMESPACE, b"other", &fx.signature, &assignment).is_none());
}

/// Any t verifiers hold every part.
#[test]
fn every_quorum_covers_every_part() {
    fn check<V: Variant>(assignment: Assignment<V>) {
        let (n, t) = (assignment.n(), assignment.t());
        for mask in 0u32..(1 << n) {
            if mask.count_ones() as usize >= t {
                for j in 0..Assignment::<V>::PARTS {
                    assert!(assignment.holders(j).iter().any(|&i| (mask >> i) & 1 == 1));
                }
            }
        }
    }
    check(Assignment::<SlhDsaSha2_128s>::by_size(12, 8).unwrap());
    check(Assignment::<SlhDsaSha2_128s>::cyclic(12, 8).unwrap());
    check(Assignment::<SlhDsaSha2_128f>::cyclic(12, 8).unwrap());
    check(Assignment::<SlhDsaSha2_128f>::balanced(12, 8, |j| j as u64).unwrap());
}

/// Assignments must give each part to exactly n - t + 1 distinct verifiers below n.
/// Assignments must give each part to exactly n - t + 1 distinct verifiers below n.
#[test]
fn assignment_validation() {
    type A = Assignment<SlhDsaSha2_128s>;
    let parts = A::PARTS;
    let good: Vec<Vec<usize>> = (0..parts).map(|_| vec![0, 1, 2]).collect();
    assert!(A::new(5, 3, good.clone()).is_some());
    assert!(A::new(5, 0, good.clone()).is_none());
    assert!(A::new(2, 3, good.clone()).is_none());
    assert!(A::new(5, 3, good[1..].to_vec()).is_none());
    let mut dup = good.clone();
    dup[0] = vec![0, 0, 1];
    assert!(A::new(5, 3, dup).is_none());
    let mut out_of_range = good;
    out_of_range[0] = vec![0, 1, 5];
    assert!(A::new(5, 3, out_of_range).is_none());
    assert!(A::by_size(5, 0).is_none() && A::cyclic(5, 6).is_none());

    // Balancing by size keeps the largest component within one XMSS signature of the average.
    let a = A::by_size(256, 154).unwrap();
    let max = (0..256).map(|i| a.component_len(i)).max().unwrap();
    let avg = (0..256).map(|i| a.component_len(i)).sum::<usize>() / 256;
    assert!(max <= avg.max(A::part_len(0)) + A::part_len(1));
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use crate::{SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s};
    use commonware_codec::conformance::CodecConformance;

    // Headers hold (d + 1) * n bytes, which depends only on the parameter profile.
    commonware_conformance::conformance_tests! {
        CodecConformance<Header<SlhDsaSha2_128s>> => 64,
        CodecConformance<Header<SlhDsaSha2_128f>> => 64,
        CodecConformance<Header<SlhDsaSha2_192s>> => 64,
        CodecConformance<Header<SlhDsaSha2_192f>> => 64,
        CodecConformance<Header<SlhDsaSha2_256s>> => 64,
        CodecConformance<Header<SlhDsaSha2_256f>> => 64,
    }
}
