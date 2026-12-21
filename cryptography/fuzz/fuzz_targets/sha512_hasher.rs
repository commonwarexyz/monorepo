#![no_main]

use arbitrary::{Arbitrary as _, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode, FixedSize};
use commonware_cryptography::{
    Digest as _, Hasher as _, Sha512,
    fuzz::{BatchPlan, Plan},
    sha512::Digest,
};
use commonware_math::algebra::Random as _;
use commonware_parallel::{Rayon, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_utils::{FuzzRng, NZUsize};
use libfuzzer_sys::fuzz_target;
use sha2::Digest as _;
use std::{cmp::Ordering, fmt::Write as _, sync::LazyLock};
use zeroize::Zeroize as _;

/// Most messages hashed in place, past the widest kernel group.
const MAX_SLOTS: usize = 9;

/// Longest message hashed in place: one byte past three SHA-512 blocks, so messages end inside,
/// exactly on, and past block boundaries.
const MAX_STRIDED_LEN: usize = 3 * 128 + 1;

/// Longest message `Digest::arbitrary` hashes.
const MAX_ARBITRARY_MESSAGE: usize = 256;

/// A four-worker explorer that takes every split a hasher offers it. It is built once and reused
/// across invocations because starting a thread pool is expensive.
static STRATEGY: LazyLock<Explorer> =
    LazyLock::new(|| Explorer::parallel(&Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap()));

/// A digest decodes from its encoding, and raw bytes decode exactly when they are one digest long.
fn check_codec(data: &[u8]) {
    let digest = Sha512::hash(&[data]);
    let decoded = Digest::decode(digest.encode()).expect("an encoded digest decodes");
    assert_eq!(decoded, digest);

    match Digest::decode(Copying(data)) {
        Ok(decoded) => {
            assert_eq!(data.len(), Digest::SIZE);
            assert_eq!(decoded.encode().as_ref(), data);
        }
        Err(_) => assert_ne!(data.len(), Digest::SIZE),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

/// A digest shows its bytes through `AsRef`, `Deref`, `Display` and `Debug`, the last two as
/// lowercase hex, and zeroizes to the empty digest.
fn check_views(digest: &Digest) {
    assert_eq!(digest.as_ref(), &digest.0[..]);
    assert_eq!(&**digest, &digest.0[..]);
    assert_eq!(digest.to_string(), hex(&digest.0));
    assert_eq!(format!("{digest:?}"), hex(&digest.0));
    let mut zeroized = *digest;
    zeroized.zeroize();
    assert_eq!(zeroized, Digest::EMPTY);
}

/// Digests order as their bytes do, digests drawn from `data` by `Random` keep every view, and
/// `Arbitrary` hashes what it reads.
fn check_digest(data: &[u8]) {
    let digest = Sha512::hash(&[data]);
    let other = Sha512::hash(&[digest.as_ref()]);
    for (a, b) in [(digest, other), (other, digest), (digest, digest)] {
        let expected = a.0.cmp(&b.0);
        assert_eq!(a.cmp(&b), expected);
        assert_eq!(a.partial_cmp(&b), Some(expected));
        assert_eq!(a == b, expected == Ordering::Equal);
        check_views(&a);
    }

    let random = Digest::random(FuzzRng::new(data.to_vec()));
    assert_eq!(random, Digest::random(FuzzRng::new(data.to_vec())));
    check_views(&random);

    check_arbitrary(data);
}

/// An arbitrary digest is the SHA-512 of the message it reads after its length: drawing the
/// same length and bytes from a second cursor and hashing them with the `sha2` crate must give
/// the same digest, leave the same bytes unread, and run out of input exactly when it does.
fn check_arbitrary(data: &[u8]) {
    let mut model = Unstructured::new(data);
    let expected = model
        .int_in_range(0..=MAX_ARBITRARY_MESSAGE)
        .and_then(|len| model.bytes(len))
        .map(sha2::Sha512::digest);
    let mut u = Unstructured::new(data);
    match (Digest::arbitrary(&mut u), expected) {
        (Ok(drawn), Ok(expected)) => {
            assert_eq!(
                drawn.0[..],
                expected[..],
                "{drawn} is not the message's digest"
            );
            assert_eq!(u.len(), model.len(), "the draw read another length");
            check_views(&drawn);
        }
        (Err(arbitrary::Error::NotEnoughData), Err(arbitrary::Error::NotEnoughData)) => {}
        (drawn, expected) => panic!(
            "{} bytes drew {drawn:?}, expected {:?}",
            data.len(),
            expected.map(|digest| digest.to_vec())
        ),
    }
}

/// Copies of `data`, each with its first byte offset by its slot, hash in place to the digests
/// of the copies and stay unchanged, laid out in the hasher's preferred stride when it has one.
fn check_strided(data: &[u8], slots: usize) {
    let len = data.len();
    let layout = Sha512::strided_layout(len);
    if let Some(layout) = layout {
        assert!(layout.stride() >= len);
        assert!(layout.min_width() <= layout.width());
    }
    let stride = layout.map_or(len, |layout| layout.stride());
    let messages: Vec<Vec<u8>> = (0..slots)
        .map(|slot| {
            let mut message = data.to_vec();
            if let Some(first) = message.first_mut() {
                *first = first.wrapping_add(slot as u8);
            }
            message
        })
        .collect();
    let mut buffer = vec![0; slots * stride];
    for (slot, message) in messages.iter().enumerate() {
        buffer[slot * stride..][..len].copy_from_slice(message);
    }
    let mut out = vec![Digest::EMPTY; slots];
    Sha512::hash_strided(&mut buffer, stride, len, &mut out);
    for (slot, message) in messages.iter().enumerate() {
        assert_eq!(
            out[slot],
            Sha512::hash(&[message]),
            "slot {slot} has a wrong digest"
        );
        assert_eq!(
            &buffer[slot * stride..][..len],
            message,
            "slot {slot} changed"
        );
    }
}

// The trailing bytes follow both plans, so they do not change how the plans decode.
fuzz_target!(|input: (Plan<Sha512>, BatchPlan<Sha512>, Vec<u8>)| {
    let (plan, batch_plan, data) = input;
    plan.run();
    batch_plan.run(&*STRATEGY);
    check_codec(&data);
    check_digest(&data);
    let strided = &data[..data.len().min(MAX_STRIDED_LEN)];
    check_strided(strided, data.len() % (MAX_SLOTS + 1));
});
