use crate::{Hasher, native};
use commonware_parallel::mocks::explore;
use core::marker::PhantomData;

#[rstest::rstest]
#[case::blake3(PhantomData::<(native::Blake3, crate::Blake3)>)]
#[case::keccak256(PhantomData::<(native::Keccak256, crate::Keccak256)>)]
#[case::sha256(PhantomData::<(native::Sha256, crate::Sha256)>)]
#[case::sha512(PhantomData::<(native::Sha512, crate::Sha512)>)]
fn same_digest<N, H>(#[case] _hashers: PhantomData<(N, H)>)
where
    N: Hasher,
    H: Hasher<Digest = N::Digest>,
{
    // Cover the padding boundaries of both SHA-2 variants, the Keccak rate and a BLAKE3 chunk.
    let data: Vec<_> = (0..4097).map(|i| (i % 251) as u8).collect();
    let messages = [
        0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 135, 136, 137, 1023, 1024, 1025, 4097,
    ]
    .map(|len| &data[..len]);
    let expected = messages.map(|message| H::hash(&[message]));

    // Reuse the returned state so a missed reset changes the next digest.
    let mut state = N::default();
    for (message, digest) in messages.iter().zip(expected) {
        let (a, b) = message.split_at(message.len() / 3);
        state.update(a).update(&[]).update(b);
        let (fresh, actual) = state.finalize();
        assert_eq!(actual, digest);
        assert_eq!(N::hash(&[a, &[], b]), digest);
        state = fresh;
    }

    // Each batch and pair must preserve both the digest type and message order.
    let last = messages.len() - 1;
    explore(|strategy| {
        assert!(N::hash_many::<&[u8]>(&[], strategy).is_empty());
        assert_eq!(N::hash_many(&messages[last..], strategy), expected[last..]);
        assert_eq!(N::hash_many(&messages, strategy), expected);
        for (pair, digests) in messages.windows(2).zip(expected.windows(2)) {
            let (a, b) = pair[0].split_at(pair[0].len() / 2);
            assert_eq!(
                N::hash_pair(&[a, b], &[pair[1]], strategy),
                (digests[0], digests[1])
            );
        }
    });
}
