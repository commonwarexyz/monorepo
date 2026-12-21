#![no_main]

//! Runs one operation on the shared hashing interfaces, across the workspace hashers. Each
//! operation is checked against what the interfaces promise:
//! - strided hashing writes the digest of every slot's message, as one-shot hashing computes it,
//!   and leaves the messages unchanged, whether or not the slots follow the hasher's layout;
//! - strided hashing through a byte-array kernel hands the kernel the slot messages in order, in
//!   groups between the layout's minimum and full width, and agrees with the hasher;
//! - a layout a hasher reports, and one `strided::layout` builds, follows the layout rules;
//! - a digest encodes as its bytes, decodes back, orders and compares as its bytes, formats as
//!   their lowercase hex, and zeroizes to the empty digest;
//! - a digested value carries the digest of its contents, compares by it, encodes as its
//!   contents through every writer, and debug-prints both; an arbitrary one pairs the contents
//!   drawn from the same bytes with their digest;
//! - hashing many messages through a byte-array kernel returns one digest per message, in order.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt, Encode, EncodeSize, FixedSize, Write};
use commonware_cryptography::{
    Blake3, Digest, Digested, Digestible, Hasher, Keccak256, Sha256, Sha512, StridedLayout,
    hash::hash_many_bytes, strided,
};
use commonware_math::algebra::Random;
use commonware_parallel::{Sequential, Strategy as _};
use commonware_runtime::iobuf::EncodeExt as _;
use commonware_utils::{FuzzRng, sync::Mutex};
use core::num::NonZeroUsize;
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use std::{fmt::Write as _, sync::Arc};
use zeroize::Zeroize;

/// Longer than two SHA-512 blocks, so messages end in every block position.
const MAX_LEN: usize = 300;
const MAX_SCRATCH: usize = 16;
/// More than two groups of the widest kernel, so a run has whole groups and a tail.
const MAX_SLOTS: usize = 20;
const MAX_MESSAGE: usize = 256;
const MAX_MESSAGES: usize = 20;
/// Messages hashed through a kernel are shorter, so a whole batch fits in the stream.
const MAX_KERNEL_MESSAGE: usize = 32;
const MAX_KERNEL_LANES: usize = 16;
/// The widest group a hasher's layout may report.
const MAX_GROUP: usize = 16;

/// Bytes the operation is drawn from: the largest operation, a digest check, takes under 700.
/// A longer input is cut to this length.
const STREAM_LEN: usize = 1024;

#[derive(Clone, Copy, Debug)]
enum Kind {
    Sha256,
    Sha512,
    Blake3,
    Keccak256,
}

#[derive(Debug)]
enum Op {
    /// Hashes `slots` messages of `len` bytes. With `preferred`, the slots use the stride of the
    /// hasher's layout when it reports one; otherwise each slot has `scratch` extra bytes.
    Strided {
        kind: Kind,
        len: usize,
        scratch: usize,
        slots: usize,
        preferred: bool,
        seed: Vec<u8>,
    },
    Layout {
        len: usize,
        width: usize,
        minimum: usize,
    },
    Digest {
        kind: Kind,
        a: Vec<u8>,
        b: Vec<u8>,
        bytes: Vec<u8>,
        seed: Vec<u8>,
    },
    Digested {
        message: Vec<u8>,
        other: Vec<u8>,
    },
    HashMany {
        lanes: usize,
        messages: Vec<Vec<u8>>,
    },
}

fn bounded_bytes(u: &mut Unstructured<'_>, max: usize) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(0..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

// The variant selectors below take one byte, so short inputs reach every variant.

impl<'a> Arbitrary<'a> for Kind {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=3)? {
            0 => Self::Sha256,
            1 => Self::Sha512,
            2 => Self::Blake3,
            _ => Self::Keccak256,
        })
    }
}

impl<'a> Arbitrary<'a> for Op {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(match u.int_in_range(0..=4)? {
            0 => Self::Strided {
                kind: u.arbitrary()?,
                len: u.int_in_range(0..=MAX_LEN)?,
                scratch: u.int_in_range(0..=MAX_SCRATCH)?,
                slots: u.int_in_range(0..=MAX_SLOTS)?,
                preferred: u.arbitrary()?,
                seed: bounded_bytes(u, 32)?,
            },
            1 => Self::Layout {
                // Lengths and widths reach the overflow bound only from a full-width draw.
                len: u.arbitrary()?,
                width: u.arbitrary()?,
                minimum: u.arbitrary()?,
            },
            2 => Self::Digest {
                kind: u.arbitrary()?,
                a: bounded_bytes(u, MAX_MESSAGE)?,
                b: bounded_bytes(u, MAX_MESSAGE)?,
                bytes: bounded_bytes(u, 2 * <Sha512 as Hasher>::Digest::SIZE)?,
                seed: bounded_bytes(u, 32)?,
            },
            3 => Self::Digested {
                message: bounded_bytes(u, MAX_MESSAGE)?,
                other: bounded_bytes(u, MAX_MESSAGE)?,
            },
            _ => {
                let lanes = u.int_in_range(1..=MAX_KERNEL_LANES)?;
                let count = u.int_in_range(0..=MAX_MESSAGES)?;
                let messages = (0..count)
                    .map(|_| bounded_bytes(u, MAX_KERNEL_MESSAGE))
                    .collect::<arbitrary::Result<_>>()?;
                Self::HashMany { lanes, messages }
            }
        })
    }
}

#[derive(Debug)]
struct FuzzInput {
    op: Op,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        // The input is the start of the bytes the operation is drawn from. A short input is
        // extended by `FuzzRng` from its own bytes, so it still draws a whole operation.
        let mut stream = u.bytes(u.len().min(STREAM_LEN))?.to_vec();
        if stream.len() < STREAM_LEN {
            let mut tail = vec![0u8; STREAM_LEN - stream.len()];
            FuzzRng::new(stream.clone()).fill_bytes(&mut tail);
            stream.extend(tail);
        }
        let op = Unstructured::new(&stream).arbitrary()?;
        Ok(Self { op })
    }
}

fn check_layout(layout: StridedLayout, len: usize) {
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

fn check_strided<H: Hasher, const BYTES: usize>(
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

fn check_strided_layout(len: usize, width: usize, minimum: usize) {
    let valid = width >= 2
        && minimum != 0
        && minimum <= width
        && len
            .checked_mul(width)
            .is_some_and(|size| size <= isize::MAX as usize);
    match strided::layout(len, width, minimum) {
        Some(layout) => {
            assert!(valid, "an invalid layout was built");
            assert_eq!(layout.stride(), len);
            assert_eq!(layout.width().get(), width);
            assert_eq!(layout.min_width().get(), minimum);
            check_layout(layout, len);
            assert_eq!(
                layout,
                StridedLayout::new(
                    len,
                    NonZeroUsize::new(width).unwrap(),
                    NonZeroUsize::new(minimum).unwrap()
                )
            );
        }
        None => assert!(!valid, "a valid layout was refused"),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn check_digest_value<D: Digest>(d: &D) {
    let encoded = d.encode();
    assert_eq!(encoded.len(), D::SIZE);
    assert_eq!(encoded.as_ref(), d.as_ref());
    assert_eq!(&**d, d.as_ref());
    assert_eq!(D::decode(encoded).expect("an encoded digest decodes"), *d);
    assert_eq!(format!("{d}"), hex(d.as_ref()));
    assert_eq!(format!("{d:?}"), hex(d.as_ref()));
}

fn check_digest<H: Hasher>(a: &[u8], b: &[u8], bytes: &[u8], seed: &[u8])
where
    H::Digest: Zeroize + for<'a> Arbitrary<'a>,
{
    let da = H::hash(&[a]);
    let db = H::hash(&[b]);
    check_digest_value(&da);
    check_digest_value(&db);
    assert_eq!(da.cmp(&db), da.as_ref().cmp(db.as_ref()));
    assert_eq!(da.partial_cmp(&db), Some(da.cmp(&db)));
    assert_eq!(da == db, da.as_ref() == db.as_ref());

    match H::Digest::decode(Copying(bytes)) {
        Ok(d) => {
            assert_eq!(bytes.len(), H::Digest::SIZE);
            assert_eq!(d.encode().as_ref(), bytes);
            check_digest_value(&d);
        }
        Err(_) => assert_ne!(bytes.len(), H::Digest::SIZE),
    }

    let random = H::Digest::random(FuzzRng::new(seed.to_vec()));
    check_digest_value(&random);
    assert_eq!(random, H::Digest::random(FuzzRng::new(seed.to_vec())));

    // Some digests draw a fixed number of bytes, and a short seed leaves them none.
    if let Ok(drawn) = Unstructured::new(seed).arbitrary::<H::Digest>() {
        check_digest_value(&drawn);
    }

    let mut zeroized = da;
    zeroized.zeroize();
    assert!(zeroized.iter().all(|&byte| byte == 0));
    assert_eq!(zeroized, H::Digest::EMPTY);
}

/// Bytes whose digest is their SHA-256 hash.
#[derive(Arbitrary, Clone, Debug, PartialEq, Eq)]
struct Message(Vec<u8>);

impl Digestible for Message {
    type Digest = <Sha256 as Hasher>::Digest;

    fn digest(&self) -> Self::Digest {
        Sha256::hash(&[&self.0])
    }
}

impl Write for Message {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
    }
}

impl EncodeSize for Message {
    fn encode_size(&self) -> usize {
        self.0.encode_size()
    }
}

fn check_digested(message: Vec<u8>, other: Vec<u8>) {
    let message = Message(message);
    let other = Message(other);
    let digest = message.digest();

    let computed = Sequential.block_on(Digested::compute(message.clone(), &Sequential));
    assert_eq!(computed.digest(), digest);
    assert_eq!(computed.inner(), &message);
    assert_eq!(computed.encode(), message.encode());
    assert_eq!(computed.encode_size(), message.encode_size());

    let clone = computed.clone();
    assert!(Arc::ptr_eq(&clone.inner_shared(), &computed.inner_shared()));
    assert!(clone == computed);

    // Equality follows the digest, whatever the contents.
    let claimed = Digested::precomputed(other.clone(), digest);
    assert!(claimed == computed);
    let honest = Digested::precomputed(other.clone(), other.digest());
    assert_eq!(honest == computed, other.digest() == digest);

    let shared = Arc::new(message.clone());
    assert_eq!(shared.digest(), digest);
    assert_eq!(shared.digest_across(&Sequential), digest);

    // Writers that may append chunks see the contents' encoding and inline size.
    assert_eq!(computed.encode_inline_size(), message.encode_inline_size());
    assert_eq!(
        computed.encode_iobufs().coalesce().as_ref(),
        message.encode().as_ref()
    );

    let debug = format!("{computed:?}");
    assert!(
        debug.contains(&format!("{digest:?}")),
        "{debug} omits the digest"
    );
    assert!(
        debug.contains(&format!("{message:?}")),
        "{debug} omits the value"
    );

    // An arbitrary digested value holds the contents drawn from the same bytes, with their digest.
    let mut u = Unstructured::new(&other.0);
    let mut model = Unstructured::new(&other.0);
    match (
        Digested::<Message>::arbitrary(&mut u),
        Message::arbitrary(&mut model),
    ) {
        (Ok(drawn), Ok(expected)) => {
            assert_eq!(drawn.digest(), expected.digest());
            assert_eq!(drawn.inner(), &expected);
            assert_eq!(u.len(), model.len());
        }
        (drawn, expected) => assert_eq!(drawn.err(), expected.err()),
    }

    let inner: Arc<Message> = computed.into();
    assert!(Arc::ptr_eq(&inner, &clone.inner_shared()));
}

fn check_hash_many(lanes: usize, messages: &[Vec<u8>]) {
    let lanes = NonZeroUsize::new(lanes).unwrap();
    let calls = Mutex::new(Vec::new());
    let digests: Vec<<Sha256 as Hasher>::Digest> = hash_many_bytes::<_, _, 32>(
        messages,
        lanes,
        &Sequential,
        |batch, out: &mut [[u8; 32]]| {
            assert_eq!(batch.len(), out.len());
            calls.lock().push(batch.len());
            for (message, out) in batch.iter().zip(out.iter_mut()) {
                out.copy_from_slice(&Sha256::hash(&[message]));
            }
        },
    );
    // Every kernel call but the last holds whole groups of lanes.
    let calls = calls.into_inner();
    if let Some((_, whole)) = calls.split_last() {
        assert!(whole.iter().all(|len| len % lanes.get() == 0));
    }
    assert_eq!(calls.iter().sum::<usize>(), messages.len());
    assert_eq!(digests.len(), messages.len());
    for (message, digest) in messages.iter().zip(&digests) {
        assert_eq!(*digest, Sha256::hash(&[message]));
    }
}

fn fuzz(input: FuzzInput) {
    match input.op {
        Op::Strided {
            kind,
            len,
            scratch,
            slots,
            preferred,
            seed,
        } => match kind {
            Kind::Sha256 => check_strided::<Sha256, 32>(len, scratch, slots, preferred, &seed),
            Kind::Sha512 => check_strided::<Sha512, 64>(len, scratch, slots, preferred, &seed),
            Kind::Blake3 => check_strided::<Blake3, 32>(len, scratch, slots, preferred, &seed),
            Kind::Keccak256 => {
                check_strided::<Keccak256, 32>(len, scratch, slots, preferred, &seed)
            }
        },
        Op::Layout {
            len,
            width,
            minimum,
        } => check_strided_layout(len, width, minimum),
        Op::Digest {
            kind,
            a,
            b,
            bytes,
            seed,
        } => match kind {
            Kind::Sha256 => check_digest::<Sha256>(&a, &b, &bytes, &seed),
            Kind::Sha512 => check_digest::<Sha512>(&a, &b, &bytes, &seed),
            Kind::Blake3 => check_digest::<Blake3>(&a, &b, &bytes, &seed),
            Kind::Keccak256 => check_digest::<Keccak256>(&a, &b, &bytes, &seed),
        },
        Op::Digested { message, other } => check_digested(message, other),
        Op::HashMany { lanes, messages } => check_hash_many(lanes, &messages),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
