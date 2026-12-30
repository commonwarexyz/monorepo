use commonware_codec::{Buf, FixedSize, Read, Write, util::ensure_zeros};
use commonware_cryptography::{Digest, Hasher, Sha256, StridedLayout, sha256};
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_storage::merkle::{
    Bagging,
    hasher::{Hasher as MerkleHasher, Standard},
    mmr,
};
use commonware_utils::{Array, NZUsize, Span};
use core::{fmt, ops::Deref};

/// The codec appends one padding byte to the digest. Merkle nodes hash the digest bytes.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Debug, Hash)]
struct Padded(sha256::Digest);

impl Span for Padded {}
impl Array for Padded {}

impl Digest for Padded {
    const EMPTY: Self = Self(sha256::Digest::EMPTY);
}

impl Random for Padded {
    fn random(rng: &mut impl rand::CryptoRng) -> Self {
        Self(sha256::Digest::random(rng))
    }
}

impl fmt::Display for Padded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl AsRef<[u8]> for Padded {
    fn as_ref(&self) -> &[u8] {
        // One reserved value has a shorter byte view with the same fixed codec.
        if self.0 == sha256::Digest::from([u8::MAX; 32]) {
            &self.0[..31]
        } else {
            &self.0
        }
    }
}

impl Deref for Padded {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

impl FixedSize for Padded {
    const SIZE: usize = sha256::Digest::SIZE + 1;
}

impl Write for Padded {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
        buf.put_u8(0);
    }
}

impl Read for Padded {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        let digest = sha256::Digest::read_cfg(buf, &())?;
        ensure_zeros(buf, 1)?;
        Ok(Self(digest))
    }
}

#[derive(Default)]
struct PaddedHasher(Sha256);

impl Hasher for PaddedHasher {
    type Digest = Padded;

    fn hash(parts: &[&[u8]]) -> Padded {
        Padded(Sha256::hash(parts))
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Padded, Padded) {
        (Self::hash(left), Self::hash(right))
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        (len <= 128).then(|| StridedLayout::new(128, NZUsize!(2), NZUsize!(2)))
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    fn finalize(self) -> (Self, Padded) {
        let (inner, digest) = self.0.finalize();
        (Self(inner), Padded(digest))
    }
}

#[test]
fn batched_nodes_hash_digest_bytes() {
    let h = Standard::<PaddedHasher>::new(Bagging::ForwardFold);
    let a = PaddedHasher::hash(&[b"a"]);
    let b = PaddedHasher::hash(&[b"b"]);
    let nodes = [(mmr::Position::new(2), a, b), (mmr::Position::new(5), b, a)];
    let mut out = [Padded::EMPTY; 2];
    h.node_digest_many(&nodes, &mut out);
    assert_eq!(out, nodes.map(|(p, a, b)| h.node_digest(p, &a, &b)));
}

#[test]
fn batched_nodes_with_different_child_widths() {
    let h = Standard::<PaddedHasher>::new(Bagging::ForwardFold);
    let a = PaddedHasher::hash(&[b"a"]);
    let b = PaddedHasher::hash(&[b"b"]);
    let short = Padded(sha256::Digest::from([u8::MAX; 32]));

    // A short right child and a short left child each affect one group.
    // The final group must still produce both digests.
    let nodes = [
        (mmr::Position::new(2), a, b),
        (mmr::Position::new(5), a, short),
        (mmr::Position::new(9), short, b),
        (mmr::Position::new(12), b, a),
        (mmr::Position::new(17), a, b),
        (mmr::Position::new(20), b, a),
    ];
    let mut out = [Padded::EMPTY; 6];
    h.node_digest_many(&nodes, &mut out);
    assert_eq!(out, nodes.map(|(p, a, b)| h.node_digest(p, &a, &b)));
}
