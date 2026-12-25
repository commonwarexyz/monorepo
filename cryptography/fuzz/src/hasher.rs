//! Differential checks for [Hasher] implementations.
//!
//! [Differential] runs each [Hasher] entry point on the hasher under test and asserts that an
//! independent reference hasher computes the same digests. Run through the shared [Plan] and
//! [BatchPlan] drivers and [check_strided], it compares two implementations of one hash function,
//! not only one hasher's entry points with each other.

use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography::{
    Digest as _, Hasher, StridedLayout,
    fuzz::{BatchPlan, Plan},
    strided,
};
use commonware_parallel::Strategy;
use commonware_utils::FuzzRng;
use core::fmt;
use rand_core::Rng as _;

/// The widest group a hasher's layout may report: two 16-lane vectors of BLAKE3 messages.
pub const MAX_GROUP: usize = 32;

/// More than a [Plan] draws: two messages of up to 1024 bytes and their shape choices.
const PLAN_BYTES: usize = 4096;
/// More than a [BatchPlan] draws: 40 messages of up to 256 bytes and their lengths.
const BATCH_BYTES: usize = 12 * 1024;
/// Longer than two SHA-512 or SHA3-256 blocks, so messages end in every block position.
const MAX_STRIDED_LEN: usize = 300;
const MAX_SCRATCH: usize = 16;
/// More than two groups of the widest kernel, so a run has whole groups and a tail.
const MAX_SLOTS: usize = 2 * MAX_GROUP + 4;
const MAX_SEED: usize = 32;
/// More than a strided check draws: its sizes and a seed of up to `MAX_SEED` bytes.
const STRIDED_BYTES: usize = 64;

/// A [Hasher] that returns what `T` computes after asserting that `R`, an independent
/// implementation of the same hash function, computes the same digest. Layouts are `T`'s.
#[derive(Default)]
pub struct Differential<T, R>(T, R);

impl<T: Hasher, R: Hasher<Digest = T::Digest>> Hasher for Differential<T, R> {
    type Digest = T::Digest;

    fn hash(parts: &[&[u8]]) -> Self::Digest {
        let digest = T::hash(parts);
        assert_eq!(digest, R::hash(parts), "hash differs from the reference");
        digest
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Self::Digest {
        let digest = T::hash_across(parts, strategy);
        assert_eq!(
            digest,
            R::hash(parts),
            "hash_across differs from the reference"
        );
        digest
    }

    fn hash_pair(
        left: &[&[u8]],
        right: &[&[u8]],
        strategy: &impl Strategy,
    ) -> (Self::Digest, Self::Digest) {
        let pair = T::hash_pair(left, right, strategy);
        assert_eq!(
            pair,
            (R::hash(left), R::hash(right)),
            "hash_pair differs from the reference"
        );
        pair
    }

    fn hash_many<M: AsRef<[u8]> + Sync>(
        messages: &[M],
        strategy: &impl Strategy,
    ) -> Vec<Self::Digest> {
        let digests = T::hash_many(messages, strategy);
        assert_eq!(digests.len(), messages.len(), "one digest per message");
        for (i, (message, digest)) in messages.iter().zip(&digests).enumerate() {
            assert_eq!(
                *digest,
                R::hash(&[message.as_ref()]),
                "message {i} of hash_many differs from the reference"
            );
        }
        digests
    }

    fn strided_layout(len: usize) -> Option<StridedLayout> {
        T::strided_layout(len)
    }

    fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
        T::strided_pair_layout(len)
    }

    fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Self::Digest]) {
        let messages: Vec<Vec<u8>> = (0..out.len())
            .map(|i| buffer[i * stride..][..len].to_vec())
            .collect();
        T::hash_strided(buffer, stride, len, out);
        for (i, (message, digest)) in messages.iter().zip(out.iter()).enumerate() {
            assert_eq!(
                *digest,
                R::hash(&[message]),
                "slot {i} of hash_strided differs from the reference"
            );
        }
    }

    fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self.1.update(bytes);
        self
    }

    fn finalize(self) -> (Self, Self::Digest) {
        let (hasher, digest) = self.0.finalize();
        let (reference, expected) = self.1.finalize();
        assert_eq!(digest, expected, "finalize differs from the reference");
        (Self(hasher, reference), digest)
    }
}

/// Asserts the rules every reported layout follows.
pub fn check_layout(layout: StridedLayout, len: usize) {
    assert!(
        layout.stride() >= len,
        "a layout's stride is shorter than its messages"
    );
    assert!(layout.min_width() <= layout.width());
    assert!(
        layout
            .width()
            .get()
            .checked_mul(layout.stride())
            .is_some_and(|size| size <= isize::MAX as usize),
        "a layout's group does not fit in a slice"
    );
}

/// Hashes `slots` messages of `len` bytes in place. With `preferred`, the slots use the stride of
/// the hasher's layout when it reports one; otherwise each slot has `scratch` extra bytes.
///
/// Strided hashing writes the digest of every slot's message, as one-shot hashing computes it,
/// and leaves the messages unchanged. Through a byte-array kernel, it hands the kernel the slot
/// messages in order, in groups between the layout's minimum and full width, and agrees with the
/// hasher.
pub fn check_strided<H: Hasher, const BYTES: usize>(
    len: usize,
    scratch: usize,
    slots: usize,
    preferred: bool,
    seed: &[u8],
) where
    H::Digest: From<[u8; BYTES]>,
{
    let layout = H::strided_layout(len);
    if let Some(layout) = layout {
        check_layout(layout, len);
    }
    if let Some(layout) = H::strided_pair_layout(len) {
        check_layout(layout, len);
    }
    let stride = match layout {
        Some(layout) if preferred => layout.stride(),
        _ => len + scratch,
    };

    let mut buffer = vec![0u8; slots * stride];
    FuzzRng::new(seed.to_vec()).fill_bytes(&mut buffer);
    let messages: Vec<Vec<u8>> = (0..slots)
        .map(|i| buffer[i * stride..][..len].to_vec())
        .collect();
    let original = buffer.clone();
    let mut out = vec![H::Digest::EMPTY; slots];
    H::hash_strided(&mut buffer, stride, len, &mut out);
    for (i, message) in messages.iter().enumerate() {
        assert_eq!(
            out[i],
            H::hash(&[message]),
            "slot {i} of {slots} has a wrong digest"
        );
        assert_eq!(
            &buffer[i * stride..][..len],
            message,
            "slot {i} message changed"
        );
    }

    // A byte-array kernel receives the slot messages in order, in groups the layout allows,
    // and the messages it does not receive are hashed one at a time.
    let mut next = 0;
    let mut bytes_out = vec![H::Digest::EMPTY; slots];
    strided::hash_bytes::<H, MAX_GROUP, BYTES>(
        &original,
        stride,
        len,
        &mut bytes_out,
        |inputs, dst| {
            let layout = layout.expect("a kernel call without a layout");
            assert_eq!(inputs.len(), dst.len());
            assert!(inputs.len() <= layout.width().get());
            assert!(inputs.len() >= layout.min_width().get());
            for (input, dst) in inputs.iter().zip(dst.iter_mut()) {
                assert_eq!(
                    *input,
                    messages[next].as_slice(),
                    "a kernel input is out of order"
                );
                next += 1;
                let digest = H::hash(&[input]);
                dst.copy_from_slice(digest.as_ref());
            }
        },
    );
    assert_eq!(bytes_out, out);
}

/// The next `len` bytes of `u`, extended to `len` bytes by a [FuzzRng] seeded with them when `u`
/// has fewer, so a short input still draws a whole check and its own bytes still steer the start.
/// Later draws from `u` still succeed: `arbitrary` fills integers from an empty input with zeros.
fn stream(u: &mut Unstructured<'_>, len: usize) -> arbitrary::Result<Vec<u8>> {
    let mut bytes = u.bytes(u.len().min(len))?.to_vec();
    if bytes.len() < len {
        let mut tail = vec![0; len - bytes.len()];
        FuzzRng::new(bytes.clone()).fill_bytes(&mut tail);
        bytes.extend(tail);
    }
    Ok(bytes)
}

/// One check of a hasher's entry points. Run on a [Differential], each one also compares the
/// hasher with its reference.
pub enum Check<H: Hasher> {
    /// One-shot, multipart, paired and streaming hashing of two messages.
    Plan(Plan<H>),
    /// Batches of messages, on the calling thread and across a strategy.
    Batch(BatchPlan<H>),
    /// Layouts and strided hashing, as [check_strided] runs them.
    Strided {
        len: usize,
        scratch: usize,
        slots: usize,
        preferred: bool,
        seed: Vec<u8>,
    },
}

impl<H: Hasher> fmt::Debug for Check<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(plan) => f.debug_tuple("Plan").field(plan).finish(),
            Self::Batch(plan) => f.debug_tuple("Batch").field(plan).finish(),
            Self::Strided {
                len,
                scratch,
                slots,
                preferred,
                seed,
            } => f
                .debug_struct("Strided")
                .field("len", len)
                .field("scratch", scratch)
                .field("slots", slots)
                .field("preferred", preferred)
                .field("seed", seed)
                .finish(),
        }
    }
}

impl<'a, H: Hasher> Arbitrary<'a> for Check<H> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=2u8)? {
            0 => Self::Plan(Unstructured::new(&stream(u, PLAN_BYTES)?).arbitrary()?),
            1 => Self::Batch(Unstructured::new(&stream(u, BATCH_BYTES)?).arbitrary()?),
            _ => {
                let bytes = stream(u, STRIDED_BYTES)?;
                let u = &mut Unstructured::new(&bytes);
                Self::Strided {
                    len: u.int_in_range(0..=MAX_STRIDED_LEN)?,
                    scratch: u.int_in_range(0..=MAX_SCRATCH)?,
                    // At least one slot, so every strided check compares a digest.
                    slots: u.int_in_range(1..=MAX_SLOTS)?,
                    preferred: u.arbitrary()?,
                    seed: {
                        let len = u.int_in_range(0..=MAX_SEED)?;
                        u.bytes(len)?.to_vec()
                    },
                }
            }
        })
    }
}

impl<H: Hasher> Check<H> {
    /// Runs the check. Batches also run across `strategy`.
    pub fn run<const BYTES: usize>(self, strategy: &impl Strategy)
    where
        H::Digest: From<[u8; BYTES]>,
    {
        match self {
            Self::Plan(plan) => plan.run(),
            Self::Batch(plan) => plan.run(strategy),
            Self::Strided {
                len,
                scratch,
                slots,
                preferred,
                seed,
            } => check_strided::<H, BYTES>(len, scratch, slots, preferred, &seed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_parallel::Sequential;

    /// SHA-256 with one bit of the digest flipped for messages of `FAULTY_LEN` bytes.
    #[derive(Default)]
    struct Faulty(Sha256);

    const FAULTY_LEN: usize = 3;

    fn plant(len: usize, mut digest: Digest) -> Digest {
        if len == FAULTY_LEN {
            digest.0[0] ^= 1;
        }
        digest
    }

    impl Hasher for Faulty {
        type Digest = Digest;

        fn hash(parts: &[&[u8]]) -> Digest {
            plant(
                parts.iter().map(|part| part.len()).sum(),
                Sha256::hash(parts),
            )
        }

        fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
            (Self::hash(left), Self::hash(right))
        }

        fn update(&mut self, bytes: &[u8]) -> &mut Self {
            self.0.update(bytes);
            self
        }

        fn finalize(self) -> (Self, Digest) {
            let (hasher, digest) = self.0.finalize();
            (Self(hasher), digest)
        }
    }

    /// The sha2 crate's SHA-256 checked against the `sha2`-backed one.
    type Agreeing = Differential<commonware_cryptography_sha2::Sha256, Sha256>;

    #[test]
    fn agreeing_hashers_pass() {
        Plan::<Agreeing>::new(vec![b"ab".to_vec(), vec![]], vec![]).run();
        check_strided::<Agreeing, 32>(FAULTY_LEN, 1, 5, true, b"seed");
    }

    #[test]
    fn stream_takes_at_most_its_length() {
        let long = vec![7u8; BATCH_BYTES + 100];
        let mut u = Unstructured::new(&long);
        assert_eq!(stream(&mut u, BATCH_BYTES).unwrap(), long[..BATCH_BYTES]);
        assert_eq!(u.len(), 100);
        let mut u = Unstructured::new(&long[..3]);
        assert_eq!(stream(&mut u, PLAN_BYTES).unwrap().len(), PLAN_BYTES);
    }

    #[test]
    fn strided_check_has_a_slot_from_an_exhausted_input() {
        // Selector 2 takes the strided check and leaves nothing for its fields.
        let mut u = Unstructured::new(&[2]);
        assert!(matches!(
            u.arbitrary::<Check<Agreeing>>(),
            Ok(Check::Strided { slots: 1.., .. })
        ));
    }

    #[test]
    fn checks_leave_later_draws_decodable() {
        // Selectors 0 and 1 take the plan and the batch, which consume the rest of the input.
        for selector in [0u8, 1] {
            let data = [selector];
            let mut u = Unstructured::new(&data);
            assert!(matches!(
                u.arbitrary::<Check<Agreeing>>(),
                Ok(Check::Plan(_) | Check::Batch(_))
            ));
            assert!(u.arbitrary::<u64>().is_ok());
        }
    }

    #[test]
    #[should_panic(expected = "hash_many differs from the reference")]
    fn hash_many_fault_is_caught() {
        let messages: [&[u8]; 2] = [b"ab", b"abc"];
        Differential::<Faulty, Sha256>::hash_many(&messages, &Sequential);
    }

    #[test]
    #[should_panic(expected = "hash_strided differs from the reference")]
    fn hash_strided_fault_is_caught() {
        check_strided::<Differential<Faulty, Sha256>, 32>(FAULTY_LEN, 1, 5, false, b"seed");
    }
}
