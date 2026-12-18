use crate::{Digest as _, Sha256, sha256};
use commonware_cryptography_traits::{
    Hasher, StridedLayout,
    strided::{hash, layout},
};
use commonware_parallel::Strategy;
use core::cell::Cell;

std::thread_local! {
    static SCALARS: Cell<usize> = const { Cell::new(0) };
}

/// A fixed layout makes the group boundaries independent of CPU features.
#[derive(Default)]
struct Hinted(Sha256);

impl Hasher for Hinted {
    type Digest = sha256::Digest;

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        layout(len, 4, 3)
    }

    fn hash(parts: &[&[u8]]) -> Self::Digest {
        SCALARS.set(SCALARS.get() + 1);
        Sha256::hash(parts)
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        Sha256::hash_pair(left, right, strategy)
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    fn finalize(self) -> (Self, Self::Digest) {
        let (hasher, digest) = self.0.finalize();
        (Self(hasher), digest)
    }
}

#[rstest::rstest]
// Three messages meet the minimum for a second group.
#[case::batched_tail(7, &[4, 3], 0)]
// Two messages fall below the minimum and hash individually.
#[case::scalar_tail(6, &[4], 2)]
fn test_strided_callback_groups_and_scalar_tail(
    #[case] count: usize,
    #[case] groups: &[usize],
    #[case] scalars: usize,
) {
    // Each slot contains one distinct message byte and one scratch byte.
    let buffer: Vec<_> = (0..count).flat_map(|i| [i as u8, 0xff]).collect();
    let mut out = vec![sha256::Digest::EMPTY; count];
    let mut calls = Vec::new();
    hash::<Hinted, 4>(&buffer, 2, 1, &mut out, |inputs, dst| {
        calls.push(inputs.len());
        for (input, digest) in inputs.iter().zip(dst) {
            *digest = Sha256::hash(&[input]);
        }
    });

    // Check dispatch separately from the digest in each slot.
    assert_eq!(calls, groups);
    assert_eq!(SCALARS.replace(0), scalars);
    for (i, digest) in out.iter().enumerate() {
        assert_eq!(*digest, Sha256::hash(&[&[i as u8]]));
    }
}
