//! Run the operations of the `iobuf` harness and the public `runtime/src/iobuf/` behaviour that
//! it does not reach, against the same model.
//!
//! Every input starts with a baseline of one `IoBufMut`, one `IoBuf`, one `IoBufs` and one
//! `IoBufsMut`, then runs one extension operation ([`FuzzInput::first`]) and up to 63 more
//! operations ([`FuzzInput::ops`]), each an operation of `iobuf` or an extension operation. After every operation the base checks of `iobuf` run, then the checks of
//! [`Invariant::I15`]. The specification is the part "Target `iobuf_ops`" of
//! `runtime/fuzz/SPEC.md`; the ids of [`Invariant`] are its rows.

use crate::{
    decode,
    iobuf::{
        Amount, BufModel, BufSource, BufsModel, BufsMutModel, Check, Collect, Harness, Kind,
        MAX_CHUNKS, MAX_OBJECTS, MAX_OPS, MAX_SIZE, MutChunk, MutModel, MutSource, Obj, Op, POOL,
        POOL_LEN, Tag, buf_sources, chunks_of, mut_chunks, size,
    },
};
use arbitrary::{Arbitrary, Unstructured};
use bytes::{Buf as _, BufMut as _, Bytes, BytesMut, TryGetError};
use commonware_codec::{Buf as _, Decode as _, Encode as _, EncodeSize as _, Error};
use commonware_runtime::{
    IoBuf, IoBufMut, IoBufs, IoBufsMut, Runner as _, deterministic, iobuf::EncodeExt as _,
};
use commonware_utils::{Entropy, FuzzRng};
use std::{collections::BTreeSet, fmt::Display, ops::Bound};

/// Samples the chunks of [`ExtOp::NewBufsMutInit`]: 1 to [`MAX_CHUNKS`] items.
fn init_chunks(u: &mut Unstructured<'_>) -> arbitrary::Result<Vec<InitChunk>> {
    (0..u.int_in_range(1..=MAX_CHUNKS)?)
        .map(|_| u.arbitrary())
        .collect()
}

/// The sizes of the baseline that every run builds before [`FuzzInput::first`].
///
/// The baseline is four operations of `iobuf`, in this order:
/// `NewMut(MutSource::Vec { len: mut_len, spare: mut_spare })`,
/// `NewBuf(BufSource::Copy { len: buf_len })`,
/// `NewBufs { sources: [Copy { len: bufs_front }, Copy { len: bufs_back }], collect: Vec }`, and
/// `NewBufsMut { chunks: [New { source: WithCapacity { cap: cap_front }, fill },
/// New { source: WithCapacity { cap: cap_back }, fill }], collect: Vec }`.
/// Each always places its object, so after them the harness holds exactly one live object of
/// each of the four types.
#[derive(Arbitrary, Clone, Debug)]
pub struct Start {
    /// Readable length of the baseline `IoBufMut`.
    #[arbitrary(with = size)]
    pub mut_len: usize,
    /// Spare capacity of the baseline `IoBufMut`, clamped as the `Vec` source of `iobuf` clamps it.
    #[arbitrary(with = size)]
    pub mut_spare: usize,
    /// Length of the baseline `IoBuf`.
    #[arbitrary(with = size)]
    pub buf_len: usize,
    /// Length of the first chunk of the baseline `IoBufs`.
    #[arbitrary(with = size)]
    pub bufs_front: usize,
    /// Length of the second chunk of the baseline `IoBufs`.
    #[arbitrary(with = size)]
    pub bufs_back: usize,
    /// Capacity of the first chunk of the baseline `IoBufsMut`.
    #[arbitrary(with = size)]
    pub cap_front: usize,
    /// Capacity of the second chunk of the baseline `IoBufsMut`.
    #[arbitrary(with = size)]
    pub cap_back: usize,
    /// How much of each baseline `IoBufsMut` chunk is filled, resolved against its capacity.
    pub fill: Amount,
}

/// The object type a reading operation selects with its `pick`.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum Reader {
    /// A live `IoBufMut`.
    Mut,
    /// A live `IoBuf`.
    Buf,
}

/// The length a read or a take asks for, resolved against the readable length `len`.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum Request {
    /// `a.resolve(len)`: a request that fits.
    Fits(Amount),
    /// `len + 1 + k`: a request over the readable length.
    Over(u8),
}

/// The type a take from an `IoBufs` builds.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum Owned {
    /// The take returns an `IoBuf`, which is placed as a new object.
    IoBuf,
    /// The take returns `Bytes`, which is dropped at the end of the operation.
    Bytes,
}

/// An array length `N`.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum ArrayLen {
    /// `N = 0`.
    L0,
    /// `N = 1`.
    L1,
    /// `N = 4`.
    L4,
    /// `N = 16`.
    L16,
    /// `N = 64`.
    L64,
}

/// How the `Bytes` of [`MutFrom::Bytes`] is held when it converts.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum Share {
    /// `Bytes::from` a `Vec` that no other handle shares.
    Unique,
    /// The same, with a clone of the `Bytes` alive until the conversion ends.
    Cloned,
    /// `Bytes::from_static` of a prefix of the static pool.
    Static,
}

/// A conversion into `IoBufMut` ([`ExtOp::NewMutFrom`]).
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum MutFrom {
    /// `IoBufMut::from([u8; N])`: capacity exactly `N`.
    Array(ArrayLen),
    /// `IoBufMut::from(&[u8; N])`: capacity exactly `N`.
    ArrayRef(ArrayLen),
    /// `IoBufMut::from(BytesMut)`. The `BytesMut` holds `len` bytes with `spare` more capacity,
    /// is advanced by `skip.resolve(len)`, and with `split: Some(a)` splits off its tail at
    /// `r + a.resolve(c - r)` (readable length `r`, capacity `c`), the tail staying alive until
    /// the conversion ends. The capacity is at least that of the `BytesMut`; without a split
    /// and with a capacity above 0 the buffer starts at the `BytesMut`'s first allocated byte.
    BytesMut {
        #[arbitrary(with = size)]
        len: usize,
        #[arbitrary(with = size)]
        spare: usize,
        skip: Amount,
        split: Option<Amount>,
    },
    /// `IoBufMut::from(Bytes)`. The `Bytes` holds `len` bytes, advanced by `skip.resolve`
    /// of its length. `Unique` keeps the `Vec`'s allocation and capacity, `Cloned` and `Static`
    /// copy into exactly the readable length.
    Bytes {
        #[arbitrary(with = size)]
        len: usize,
        #[arbitrary(with = size)]
        spare: usize,
        skip: Amount,
        share: Share,
    },
}

/// A conversion into `IoBufs` ([`ExtOp::NewBufsFrom`]).
#[derive(Arbitrary, Clone, Debug)]
pub enum BufsFrom {
    /// `IoBufs::from(BytesMut)`, the `BytesMut` built as the `BytesMut` source of `iobuf` builds it.
    BytesMut {
        #[arbitrary(with = size)]
        len: usize,
        #[arbitrary(with = size)]
        spare: usize,
    },
    /// `IoBufs::from([IoBuf; N])`, the buffers built as `NewBufs` of `iobuf` builds them.
    Array {
        #[arbitrary(with = buf_sources)]
        sources: Vec<BufSource>,
    },
    /// `IoBufs::from(&'static [u8; N])` at `POOL[s..s + N]`, `s = start % (POOL_LEN - N + 1)`.
    Static { start: u16, n: ArrayLen },
}

/// A conversion into `IoBufsMut` ([`ExtOp::NewBufsMutFrom`]).
#[derive(Arbitrary, Clone, Debug)]
pub enum BufsMutFrom {
    /// `IoBufsMut::from(Vec<u8>)`: one chunk that adopts the vec's allocation and capacity.
    Vec {
        #[arbitrary(with = size)]
        len: usize,
        #[arbitrary(with = size)]
        spare: usize,
    },
    /// `IoBufsMut::from(BytesMut)`, the `BytesMut` built as [`MutFrom::BytesMut`] builds it.
    BytesMut {
        #[arbitrary(with = size)]
        len: usize,
        #[arbitrary(with = size)]
        spare: usize,
        skip: Amount,
        split: Option<Amount>,
    },
    /// `IoBufsMut::from([IoBufMut; N])`, the chunks built as `NewBufsMut` of `iobuf` builds them.
    Array {
        #[arbitrary(with = mut_chunks)]
        chunks: Vec<MutChunk>,
    },
    /// `IoBufsMut::from([u8; N])`: one chunk of capacity `N`.
    Bytes(ArrayLen),
}

/// One chunk of [`ExtOp::NewBufsMutInit`]: built from `source`, its spare capacity written,
/// then truncated to `keep.resolve(length)`.
#[derive(Arbitrary, Clone, Copy, Debug)]
pub struct InitChunk {
    /// How the chunk is built, as `NewMut` of `iobuf` builds it.
    pub source: MutSource,
    /// How many of the written bytes stay readable.
    pub keep: Amount,
}

/// The input type of a decode ([`ExtOp::BufCodec`]).
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum DecodeInput {
    /// The `encode_iobufs` container.
    Bufs,
    /// The coalesced container.
    Buf,
    /// `Bytes`.
    Bytes,
    /// An `IoBufMut`.
    Mut,
    /// An `IoBufsMut` of two chunks, split after the length prefix.
    BufsMut,
}

/// A change to the encoding before it is decoded ([`ExtOp::BufCodec`]).
#[derive(Arbitrary, Clone, Copy, Debug)]
pub enum Tamper {
    /// The encoding as is.
    None,
    /// Removes `1 + a.resolve(t - 1)` bytes from the end, with `t` the encoded length.
    Cut(Amount),
    /// Appends `e + 1` bytes.
    Extra(u8),
}

/// An extension operation. `pick` selects a live object of the operation's type as `iobuf`
/// selects one; an operation with no such object is skipped, and so is one on an `IoBufsMut`
/// that has been read.
#[derive(Arbitrary, Clone, Debug)]
pub enum ExtOp {
    /// Reads `request` bytes of a live `IoBufMut` or `IoBuf` into a slice, with
    /// `try_copy_to_slice` for an over request or with `fallible`, and `copy_to_slice` otherwise
    /// ([`Invariant::I1`], [`Invariant::I2`]).
    ReadSlice {
        target: Reader,
        pick: u8,
        request: Request,
        fallible: bool,
    },
    /// `put` into a live `IoBufMut` of `bytes::Buf::take` of a clone of the live `IoBufs` that
    /// `from` picks, or of new bytes when there is none ([`Invariant::I3`]).
    MutPutBuf { pick: u8, from: u8, len: Amount },
    /// Builds an `IoBufMut` by a conversion ([`Invariant::I4`]).
    NewMutFrom(MutFrom),
    /// Builds an `IoBufs` by a conversion ([`Invariant::I5`]).
    NewBufsFrom(BufsFrom),
    /// Builds an `IoBufsMut` by a conversion ([`Invariant::I6`]).
    NewBufsMutFrom(BufsMutFrom),
    /// Builds an `IoBufsMut` whose chunks have known bytes past their readable length, and
    /// keeps them for [`ExtOp::BufsMutAdvanceMut`] ([`Invariant::I6`]).
    NewBufsMutInit {
        #[arbitrary(with = init_chunks)]
        chunks: Vec<InitChunk>,
        collect: Collect,
    },
    /// `advance_mut` over the known bytes of the container [`ExtOp::NewBufsMutInit`] built just
    /// before, or `advance_mut(0)` on a picked `IoBufsMut` ([`Invariant::I7`]).
    BufsMutAdvanceMut { pick: u8, cnt: Amount },
    /// `chunk_mut` of a live `IoBufsMut` ([`Invariant::I8`]).
    BufsMutChunkMut { pick: u8 },
    /// `take_owned` or `try_take_owned` of a prefix of a live `IoBufs` ([`Invariant::I2`],
    /// [`Invariant::I9`]).
    BufsTakeOwned {
        pick: u8,
        request: Request,
        owned: Owned,
        fallible: bool,
    },
    /// Encodes a live `IoBuf` and decodes it from `input`, changed as `tamper` says
    /// ([`Invariant::I10`], [`Invariant::I11`]).
    BufCodec {
        pick: u8,
        input: DecodeInput,
        tamper: Tamper,
    },
    /// Compares a live `IoBuf` or `IoBufMut` with byte slices and arrays; `flip: Some(k)` flips
    /// one bit of the probe ([`Invariant::I12`]).
    Eq {
        target: Reader,
        pick: u8,
        flip: Option<u16>,
    },
    /// Formats a live `IoBuf` or `IoBufMut` with `Debug` ([`Invariant::I13`]).
    Debug { target: Reader, pick: u8 },
    /// Slices a live `IoBuf` with an excluded start bound ([`Invariant::I14`]).
    BufSliceExcluded {
        pick: u8,
        start: Amount,
        end: Amount,
        inclusive: bool,
    },
}

/// An operation after [`FuzzInput::first`]: an operation of `iobuf` or an extension operation.
#[derive(Arbitrary, Debug)]
pub enum AnyOp {
    /// An operation of `iobuf`, run through its harness.
    Base(Op),
    /// An extension operation.
    Ext(ExtOp),
}

/// The input of `iobuf_ops`.
///
/// [`Arbitrary`] decodes it with the shared decoder of the crate, then draws `start`, `first`,
/// and 0 to `MAX_OPS - 1` further operations, so every input, the empty one included, decodes
/// to the baseline and at least one extension operation.
#[derive(Debug)]
pub struct FuzzInput {
    /// The baseline, operations 0 to 3.
    pub start: Start,
    /// Operation 4, which always finds an object to act on.
    pub first: ExtOp,
    /// The operations after `first`.
    pub ops: Vec<AnyOp>,
    /// The entropy of the deterministic runtime.
    pub entropy: Entropy,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let (session, entropy) = decode(u)?;
        let u = &mut Unstructured::new(&session);

        let start = u.arbitrary()?;
        let first = u.arbitrary()?;
        let ops = (0..u.int_in_range(0..=MAX_OPS - 1)?)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            start,
            first,
            ops,
            entropy,
        })
    }
}

/// One row of the invariant table of `iobuf_ops`. A violation message starts with the row's
/// class tag and, after the context, with [`Invariant::id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Invariant {
    /// A read into a slice that fits gives the model's first `n` bytes, and the object then
    /// equals the model advanced by `n`.
    I1,
    /// An over request returns exactly `TryGetError { requested, available }` and changes
    /// nothing; a request that fits with `fallible` returns `Ok`.
    I2,
    /// `put` of a `bytes::Buf` source appends exactly its bytes and consumes it.
    I3,
    /// A conversion into `IoBufMut` holds the readable bytes of its source, with the capacity
    /// and start its rule gives.
    I4,
    /// A conversion into `IoBufs` equals its model.
    I5,
    /// A new `IoBufsMut` equals its model, with the capacity and start its rule gives.
    I6,
    /// `advance_mut(n)` makes the next `n` initialized bytes in fill order readable.
    I7,
    /// `chunk_mut` is empty exactly when no chunk has spare capacity, and otherwise starts at
    /// the write position of the first chunk with spare capacity and ends within it.
    I8,
    /// A take returns the model prefix, as a view of the front chunk when that chunk holds it,
    /// and leaves the container equal to the model rest.
    I9,
    /// The encoding of an `IoBuf` is the length prefix then the content, with the sizes and the
    /// zero-copy push its rule gives.
    I10,
    /// Decoding gives the content back as a view of the input; a cut input gives
    /// `EndOfBuffer`, and extra bytes give `ExtraData` with their count.
    I11,
    /// Comparisons with a byte slice and a byte array give the model's answer.
    I12,
    /// The `Debug` text is `IoBuf { len: L }` or `IoBufMut { len: L, cap: C }`.
    I13,
    /// A slice with an excluded start bound equals the model sub-range.
    I14,
    /// After every operation, `chunks_vectored` into an empty destination returns 0 for every
    /// live container, and `has_remaining` matches the model length for every live buffer.
    I15,
    /// No panic, abort or sanitizer report outside the oracle. Never in [`Measured`].
    I16,
}

impl Invariant {
    /// The row's id in the specification, such as `IB-I1`.
    pub const fn id(self) -> &'static str {
        match self {
            Self::I1 => "IB-I1",
            Self::I2 => "IB-I2",
            Self::I3 => "IB-I3",
            Self::I4 => "IB-I4",
            Self::I5 => "IB-I5",
            Self::I6 => "IB-I6",
            Self::I7 => "IB-I7",
            Self::I8 => "IB-I8",
            Self::I9 => "IB-I9",
            Self::I10 => "IB-I10",
            Self::I11 => "IB-I11",
            Self::I12 => "IB-I12",
            Self::I13 => "IB-I13",
            Self::I14 => "IB-I14",
            Self::I15 => "IB-I15",
            Self::I16 => "IB-I16",
        }
    }
}

impl Display for Invariant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// The invariants a run measured: their condition occurred, and their check ran and passed.
/// Holds only [`Invariant::I1`] to [`Invariant::I15`].
pub type Measured = BTreeSet<Invariant>;

/// A change to one measurement, for the negative controls only.
///
/// [`Seam::default`] changes nothing. [`Seam::corrupt`] changes the first measurement of one
/// invariant in the run, so that its check fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seam {
    corrupt: Option<Invariant>,
}

impl Seam {
    /// A seam that changes the first measurement of `id` in the run, and nothing else:
    /// the expected value of that check, or for [`Invariant::I16`] the call of the first
    /// `ReadSlice` with an over request, which becomes `copy_to_slice`.
    pub const fn corrupt(id: Invariant) -> Self {
        Self { corrupt: Some(id) }
    }
}

/// The failure classes `iobuf_ops` adds to those of `iobuf`.
#[derive(Clone, Copy)]
enum NewCheck {
    TryGetError,
    DecodeResult,
    EqResult,
    DebugText,
}

/// One failure function per class that `iobuf_ops` adds.
mod oracle {
    use std::fmt::Display;

    #[cold]
    #[inline(never)]
    pub(super) fn try_get_error(ctx: &str, msg: &dyn Display) -> ! {
        panic!("[try_get_error] iobuf oracle violated at {ctx}: {msg}");
    }

    #[cold]
    #[inline(never)]
    pub(super) fn decode_result(ctx: &str, msg: &dyn Display) -> ! {
        panic!("[decode_result] iobuf oracle violated at {ctx}: {msg}");
    }

    #[cold]
    #[inline(never)]
    pub(super) fn eq_result(ctx: &str, msg: &dyn Display) -> ! {
        panic!("[eq_result] iobuf oracle violated at {ctx}: {msg}");
    }

    #[cold]
    #[inline(never)]
    pub(super) fn debug_text(ctx: &str, msg: &dyn Display) -> ! {
        panic!("[debug_text] iobuf oracle violated at {ctx}: {msg}");
    }
}

/// The bytes past the readable length of each chunk of the container [`ExtOp::NewBufsMutInit`]
/// placed, in chunk order, for chunks with capacity above 0.
struct TailRecord {
    slot: usize,
    tails: Vec<Vec<u8>>,
}

/// Returns the length prefix of `len`: its Protocol Buffers varint.
fn length_prefix(len: usize) -> Vec<u8> {
    let mut value = len as u64;
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// Returns the bytes of the readable chunks of `bufs`, in order.
fn bufs_content(bufs: &IoBufs) -> Vec<u8> {
    chunks_of(bufs).concat()
}

/// The address of the write position of a model chunk: its first byte past the readable ones.
fn write_position(harness: &Harness, chunk: &MutModel) -> Option<usize> {
    chunk
        .alloc
        .map(|(group, off)| harness.groups[group].base + off + chunk.content.len())
}

/// Builds `IoBufs::from` an array of the buffers, which number 1 to [`MAX_CHUNKS`].
fn bufs_from_array(bufs: Vec<IoBuf>) -> IoBufs {
    fn array<const N: usize>(bufs: Vec<IoBuf>) -> IoBufs {
        let array: [IoBuf; N] = bufs.try_into().expect("the length matches");
        IoBufs::from(array)
    }
    match bufs.len() {
        1 => array::<1>(bufs),
        2 => array::<2>(bufs),
        3 => array::<3>(bufs),
        4 => array::<4>(bufs),
        5 => array::<5>(bufs),
        n => unreachable!("{n} buffers"),
    }
}

/// Builds `IoBufsMut::from` an array of the chunks, which number 0 to [`MAX_CHUNKS`].
fn bufs_mut_from_array(chunks: Vec<IoBufMut>) -> IoBufsMut {
    fn array<const N: usize>(chunks: Vec<IoBufMut>) -> IoBufsMut {
        let array: [IoBufMut; N] = chunks.try_into().expect("the length matches");
        IoBufsMut::from(array)
    }
    match chunks.len() {
        0 => array::<0>(chunks),
        1 => array::<1>(chunks),
        2 => array::<2>(chunks),
        3 => array::<3>(chunks),
        4 => array::<4>(chunks),
        5 => array::<5>(chunks),
        n => unreachable!("{n} chunks"),
    }
}

/// The value of an [`ArrayLen`].
const fn array_len(n: ArrayLen) -> usize {
    match n {
        ArrayLen::L0 => 0,
        ArrayLen::L1 => 1,
        ArrayLen::L4 => 4,
        ArrayLen::L16 => 16,
        ArrayLen::L64 => 64,
    }
}

/// Runs `$body` with `N` bound to the `const` length of an [`ArrayLen`].
macro_rules! with_len {
    ($n:expr, $body:ident) => {
        match $n {
            ArrayLen::L0 => $body::<0>,
            ArrayLen::L1 => $body::<1>,
            ArrayLen::L4 => $body::<4>,
            ArrayLen::L16 => $body::<16>,
            ArrayLen::L64 => $body::<64>,
        }
    };
}

/// The run state of `iobuf_ops`: the harness of `iobuf`, the seam and what the run measured.
struct Ops {
    harness: Harness,
    seam: Seam,
    /// Whether the seam has changed its measurement.
    used: bool,
    record: Option<TailRecord>,
    measured: Measured,
}

impl Ops {
    fn fail(&self, check: Check, id: Invariant, msg: impl Display) -> ! {
        self.harness.fail(check, format_args!("{id} {msg}"))
    }

    fn fail_new(&self, check: NewCheck, id: Invariant, msg: impl Display) -> ! {
        let msg = format!("{id} {msg}");
        let ctx = &self.harness.ctx;
        match check {
            NewCheck::TryGetError => oracle::try_get_error(ctx, &msg),
            NewCheck::DecodeResult => oracle::decode_result(ctx, &msg),
            NewCheck::EqResult => oracle::eq_result(ctx, &msg),
            NewCheck::DebugText => oracle::debug_text(ctx, &msg),
        }
    }

    /// Returns whether the seam changes this measurement of `id`: only its first one.
    fn tamper(&mut self, id: Invariant) -> bool {
        if self.used || self.seam.corrupt != Some(id) {
            return false;
        }
        self.used = true;
        true
    }

    fn measure(&mut self, id: Invariant) {
        self.measured.insert(id);
    }

    fn pattern(&mut self, len: usize) -> Vec<u8> {
        self.harness.pattern(len)
    }

    fn apply(&mut self, op: &ExtOp) {
        match op {
            ExtOp::ReadSlice {
                target,
                pick,
                request,
                fallible,
            } => self.read_slice(*target, *pick, *request, *fallible),
            ExtOp::MutPutBuf { pick, from, len } => self.mut_put_buf(*pick, *from, *len),
            ExtOp::NewMutFrom(from) => self.new_mut_from(*from),
            ExtOp::NewBufsFrom(from) => self.new_bufs_from(from),
            ExtOp::NewBufsMutFrom(from) => self.new_bufs_mut_from(from),
            ExtOp::NewBufsMutInit { chunks, collect } => self.new_bufs_mut_init(chunks, *collect),
            ExtOp::BufsMutAdvanceMut { pick, cnt } => self.bufs_mut_advance_mut(*pick, *cnt),
            ExtOp::BufsMutChunkMut { pick } => self.bufs_mut_chunk_mut(*pick),
            ExtOp::BufsTakeOwned {
                pick,
                request,
                owned,
                fallible,
            } => self.bufs_take_owned(*pick, *request, *owned, *fallible),
            ExtOp::BufCodec {
                pick,
                input,
                tamper,
            } => self.buf_codec(*pick, *input, *tamper),
            ExtOp::Eq { target, pick, flip } => self.eq(*target, *pick, *flip),
            ExtOp::Debug { target, pick } => self.debug(*target, *pick),
            ExtOp::BufSliceExcluded {
                pick,
                start,
                end,
                inclusive,
            } => self.buf_slice_excluded(*pick, *start, *end, *inclusive),
        }
    }

    /// Checks the result of a `try_*` call: an over request must return exactly
    /// `TryGetError { requested: n, available: len }`, and one that fits must return `Ok`.
    fn check_try_get(&mut self, what: &str, n: usize, len: usize, result: Result<(), TryGetError>) {
        let over = n > len;
        let mut available = len;
        if over && self.tamper(Invariant::I2) {
            available += 1;
        }
        let expected = if over {
            Err(TryGetError {
                requested: n,
                available,
            })
        } else {
            Ok(())
        };
        if result != expected {
            self.fail_new(
                NewCheck::TryGetError,
                Invariant::I2,
                format_args!("{what}: returned {result:?}, expected {expected:?}"),
            );
        }
    }

    /// Checks that a refused request changed nothing.
    fn check_unchanged<T: PartialEq + std::fmt::Debug>(&self, what: &str, before: T, after: T) {
        if before != after {
            self.fail_new(
                NewCheck::TryGetError,
                Invariant::I2,
                format_args!(
                    "{what}: an over request changed (len, capacity, start, content) from \
                     {before:?} to {after:?}"
                ),
            );
        }
    }

    fn read_slice(&mut self, target: Reader, pick: u8, request: Request, fallible: bool) {
        let tag = match target {
            Reader::Mut => Tag::Mut,
            Reader::Buf => Tag::Buf,
        };
        let Some((i, obj)) = self.harness.take(tag, pick) else {
            return;
        };
        let len = match &obj {
            Obj::Mut(_, model) => model.content.len(),
            Obj::Buf(_, model) => model.content.len(),
            _ => unreachable!("take returned an object of another type"),
        };
        let (n, over) = match request {
            Request::Fits(a) => (a.resolve(len), false),
            Request::Over(k) => (len + 1 + usize::from(k), true),
        };
        let panic_call = over && self.tamper(Invariant::I16);
        let mut dst = vec![0u8; n];
        let what = format!("ReadSlice slot {i}");
        let obj = match obj {
            Obj::Mut(mut buf, mut model) => {
                let state = |b: &IoBufMut| {
                    (
                        b.len(),
                        b.capacity(),
                        b.as_ref().as_ptr(),
                        b.as_ref().to_vec(),
                    )
                };
                let before = state(&buf);
                if panic_call || !(over || fallible) {
                    buf.copy_to_slice(&mut dst);
                } else {
                    let result = buf.try_copy_to_slice(&mut dst);
                    self.check_try_get(&format!("{what} IoBufMut"), n, len, result);
                    self.measure(Invariant::I2);
                }
                if over {
                    self.check_unchanged(&format!("{what} IoBufMut"), before, state(&buf));
                } else {
                    self.check_read(&mut dst, &model.content, &format!("{what} IoBufMut"));
                    model.advance(n);
                    self.harness.check_mut(
                        &format!("{} {what} IoBufMut", Invariant::I1),
                        &buf,
                        &model,
                    );
                    self.measure(Invariant::I1);
                }
                Obj::Mut(buf, model)
            }
            Obj::Buf(mut buf, mut model) => {
                let state = |b: &IoBuf| (b.len(), b.as_ptr(), b.as_ref().to_vec());
                let before = state(&buf);
                if panic_call || !(over || fallible) {
                    buf.copy_to_slice(&mut dst);
                } else {
                    let result = buf.try_copy_to_slice(&mut dst);
                    self.check_try_get(&format!("{what} IoBuf"), n, len, result);
                    self.measure(Invariant::I2);
                }
                if over {
                    self.check_unchanged(&format!("{what} IoBuf"), before, state(&buf));
                } else {
                    self.check_read(&mut dst, &model.content, &format!("{what} IoBuf"));
                    model.advance(n);
                    self.harness.check_buf(
                        &format!("{} {what} IoBuf", Invariant::I1),
                        &buf,
                        &model,
                    );
                    self.measure(Invariant::I1);
                }
                Obj::Buf(buf, model)
            }
            _ => unreachable!("take returned an object of another type"),
        };
        self.harness.slots[i] = Some(obj);
    }

    /// Checks that `dst` holds the first bytes of `content`.
    fn check_read(&mut self, dst: &mut [u8], content: &[u8], what: &str) {
        if !dst.is_empty() && self.tamper(Invariant::I1) {
            dst[0] ^= 0xff;
        }
        self.harness.check_bytes(
            Check::ConversionContent,
            &format!("{} {what} destination", Invariant::I1),
            &content[..dst.len()],
            dst,
        );
    }

    fn mut_put_buf(&mut self, pick: u8, from: u8, len: Amount) {
        let Some((i, Obj::Mut(mut buf, mut model))) = self.harness.take(Tag::Mut, pick) else {
            return;
        };
        let spare = model.spare();
        let source = match self.harness.find(Some(Tag::Bufs), from) {
            Some(k) => match &self.harness.slots[k] {
                Some(Obj::Bufs(bufs, _)) => bufs.clone(),
                _ => unreachable!("find returned a slot of another type"),
            },
            None => IoBufs::from(Bytes::from(self.pattern(spare))),
        };
        let content = bufs_content(&source);
        let n = len.resolve(spare.min(content.len()));
        let mut take = bytes::Buf::take(source, n);
        buf.put(&mut take);
        let start = model.content.len();
        model.content.extend_from_slice(&content[..n]);
        if n > 0 && self.tamper(Invariant::I3) {
            model.content[start] ^= 0xff;
        }
        let what = format!("{} MutPutBuf slot {i}", Invariant::I3);
        if take.remaining() != 0 {
            self.fail(
                Check::LenOrCapacity,
                Invariant::I3,
                format_args!(
                    "MutPutBuf slot {i}: the source has {} bytes left",
                    take.remaining()
                ),
            );
        }
        self.harness.check_mut(&what, &buf, &model);
        self.measure(Invariant::I3);
        self.harness.slots[i] = Some(Obj::Mut(buf, model));
    }

    /// Builds a `BytesMut` as [`MutFrom::BytesMut`] says. Returns it, its first allocated byte,
    /// and the tail split off from it, which the caller keeps alive until the conversion ends.
    fn bytes_mut_source(
        &mut self,
        len: usize,
        spare: usize,
        skip: Amount,
        split: Option<Amount>,
    ) -> (BytesMut, *const u8, Option<BytesMut>) {
        let mut bytes = BytesMut::with_capacity(len + spare.min(MAX_SIZE - len));
        bytes.extend_from_slice(&self.pattern(len));
        let base = bytes.as_ptr();
        bytes.advance(skip.resolve(len));
        let tail = split.map(|a| {
            let (r, c) = (bytes.len(), bytes.capacity());
            bytes.split_off(r + a.resolve(c - r))
        });
        (bytes, base, tail)
    }

    /// Checks a buffer built by a conversion: its content is `content`, its capacity is
    /// `exact` when given and at least `at_least`, and it starts at `base` when given.
    #[allow(clippy::too_many_arguments)]
    fn check_converted(
        &mut self,
        id: Invariant,
        what: &str,
        buf: &IoBufMut,
        content: &[u8],
        exact: Option<usize>,
        at_least: usize,
        base: Option<*const u8>,
    ) {
        self.harness.check_bytes(
            Check::ConversionContent,
            &format!("{id} {what}"),
            content,
            buf.as_ref(),
        );
        let cap = buf.capacity();
        if let Some(mut exact) = exact {
            if id == Invariant::I4 && self.tamper(id) {
                exact += 1;
            }
            if cap != exact {
                self.fail(
                    Check::LenOrCapacity,
                    id,
                    format_args!("{what}: capacity {cap}, expected {exact}"),
                );
            }
        }
        if cap < at_least {
            self.fail(
                Check::LenOrCapacity,
                id,
                format_args!("{what}: capacity {cap}, below {at_least}"),
            );
        }
        if let Some(base) = base
            && buf.as_ref().as_ptr() != base
        {
            self.fail(
                Check::PointerIdentity,
                id,
                format_args!(
                    "{what}: starts at {:#x}, expected {:#x}",
                    buf.as_ref().as_ptr() as usize,
                    base as usize
                ),
            );
        }
    }

    fn new_mut_from(&mut self, from: MutFrom) {
        let id = Invariant::I4;
        let (buf, what) = match from {
            MutFrom::Array(n) | MutFrom::ArrayRef(n) => {
                fn convert<const N: usize>(data: &[u8], by_ref: bool) -> IoBufMut {
                    let array: [u8; N] = data.try_into().expect("the length matches");
                    if by_ref {
                        IoBufMut::from(&array)
                    } else {
                        IoBufMut::from(array)
                    }
                }
                let len = array_len(n);
                let data = self.pattern(len);
                let by_ref = matches!(from, MutFrom::ArrayRef(_));
                let buf = with_len!(n, convert)(&data, by_ref);
                let what = format!("IoBufMut::from array of {len}");
                self.check_converted(id, &what, &buf, &data, Some(len), 0, None);
                (buf, what)
            }
            MutFrom::BytesMut {
                len,
                spare,
                skip,
                split,
            } => {
                let (bytes, base, tail) = self.bytes_mut_source(len, spare, skip, split);
                let (content, cap) = (bytes.to_vec(), bytes.capacity());
                let buf = IoBufMut::from(bytes);
                drop(tail);
                let base = (split.is_none() && buf.capacity() > 0).then_some(base);
                let what = String::from("IoBufMut::from(BytesMut)");
                self.check_converted(id, &what, &buf, &content, None, cap, base);
                (buf, what)
            }
            MutFrom::Bytes {
                len,
                spare,
                skip,
                share,
            } => {
                let (mut bytes, vec) = match share {
                    Share::Unique | Share::Cloned => {
                        let mut vec = Vec::with_capacity(len + spare.min(MAX_SIZE - len));
                        vec.extend_from_slice(&self.pattern(len));
                        let vec_info = (vec.as_ptr(), vec.capacity());
                        (Bytes::from(vec), Some(vec_info))
                    }
                    Share::Static => (Bytes::from_static(&POOL[..len.min(POOL_LEN)]), None),
                };
                bytes.advance(skip.resolve(bytes.len()));
                let content = bytes.to_vec();
                let clone = matches!(share, Share::Cloned).then(|| bytes.clone());
                let buf = IoBufMut::from(bytes);
                drop(clone);
                let what = format!("IoBufMut::from(Bytes) {share:?}");
                match (share, vec) {
                    (Share::Unique, Some((base, vcap))) => {
                        let base = (vcap > 0).then_some(base);
                        self.check_converted(id, &what, &buf, &content, Some(vcap), 0, base);
                    }
                    _ => {
                        let exact = Some(content.len());
                        self.check_converted(id, &what, &buf, &content, exact, 0, None);
                    }
                }
                (buf, what)
            }
        };
        let content = buf.as_ref().to_vec();
        let model = self.harness.adopt_mut(&buf, content);
        self.harness
            .check_mut(&format!("{id} NewMutFrom {what}"), &buf, &model);
        self.measure(id);
        self.harness.place(Obj::Mut(buf, model), None);
    }

    fn new_bufs_from(&mut self, from: &BufsFrom) {
        let id = Invariant::I5;
        let (bufs, mut model) = match from {
            BufsFrom::BytesMut { len, spare } => {
                let (len, spare) = (*len, *spare);
                let mut bytes = BytesMut::with_capacity(len + spare.min(MAX_SIZE - len));
                bytes.extend_from_slice(&self.pattern(len));
                let (base, content) = (bytes.as_ptr(), bytes.to_vec());
                let bufs = IoBufs::from(bytes);
                let model = if content.is_empty() {
                    BufModel::detached()
                } else {
                    let group = self.harness.group(Kind::External, base, Some(len), len, 1);
                    BufModel::view(content, group, 0)
                };
                (bufs, BufsModel::new([model]))
            }
            BufsFrom::Array { sources } => {
                let (bufs, models): (Vec<IoBuf>, Vec<BufModel>) = sources
                    .iter()
                    .map(|source| self.harness.new_buf(*source))
                    .unzip();
                (bufs_from_array(bufs), BufsModel::new(models))
            }
            BufsFrom::Static { start, n } => {
                fn convert<const N: usize>(at: usize) -> IoBufs {
                    let array: &'static [u8; N] =
                        POOL[at..at + N].try_into().expect("the length matches");
                    IoBufs::from(array)
                }
                let len = array_len(*n);
                let at = usize::from(*start) % (POOL_LEN - len + 1);
                let bufs = with_len!(n, convert)(at);
                let slice = &POOL[at..at + len];
                let model = if len == 0 {
                    BufModel::detached()
                } else {
                    let group = self
                        .harness
                        .group(Kind::Static, slice.as_ptr(), Some(len), len, 1);
                    BufModel::view(slice.to_vec(), group, 0)
                };
                (bufs, BufsModel::new([model]))
            }
        };
        if let Some(chunk) = model.chunks.first_mut()
            && self.tamper(id)
        {
            chunk.content[0] ^= 0xff;
        }
        self.harness
            .check_bufs(&format!("{id} NewBufsFrom"), &bufs, &model);
        self.measure(id);
        self.harness.place(Obj::Bufs(bufs, model), None);
    }

    /// Builds the model of a container built from chunks whose models are `models`: the chunks
    /// with capacity above 0, in order.
    fn bufs_mut_model(models: Vec<MutModel>) -> BufsMutModel {
        let chunks: Vec<MutModel> = models.into_iter().filter(|m| m.cap > 0).collect();
        let groups = chunks
            .iter()
            .filter_map(|chunk| chunk.alloc.map(|(group, _)| group))
            .collect();
        let mut model = BufsMutModel {
            chunks: Some(chunks),
            content: Vec::new(),
            groups,
        };
        model.sync_content();
        model
    }

    /// Checks the single chunk of a container built by a conversion and returns its model.
    fn single_chunk(
        &mut self,
        what: &str,
        bufs: &IoBufsMut,
        content: Vec<u8>,
        exact: Option<usize>,
        at_least: usize,
        base: Option<*const u8>,
    ) -> MutModel {
        let Some(chunk) = bufs.as_single() else {
            self.fail(
                Check::ChunkShape,
                Invariant::I6,
                format_args!("{what}: not a single chunk"),
            );
        };
        self.check_converted(Invariant::I6, what, chunk, &content, exact, at_least, base);
        self.harness.adopt_mut(chunk, content)
    }

    fn new_bufs_mut_from(&mut self, from: &BufsMutFrom) {
        let id = Invariant::I6;
        let (bufs, models) = match from {
            BufsMutFrom::Vec { len, spare } => {
                let (len, spare) = (*len, *spare);
                let mut vec = Vec::with_capacity(len + spare.min(MAX_SIZE - len));
                vec.extend_from_slice(&self.pattern(len));
                let (base, vcap, content) = (vec.as_ptr(), vec.capacity(), vec.clone());
                let bufs = IoBufsMut::from(vec);
                let base = (vcap > 0).then_some(base);
                let what = "IoBufsMut::from(Vec<u8>)";
                let model = self.single_chunk(what, &bufs, content, Some(vcap), 0, base);
                (bufs, vec![model])
            }
            BufsMutFrom::BytesMut {
                len,
                spare,
                skip,
                split,
            } => {
                let (bytes, base, tail) = self.bytes_mut_source(*len, *spare, *skip, *split);
                let (content, cap) = (bytes.to_vec(), bytes.capacity());
                let bufs = IoBufsMut::from(bytes);
                drop(tail);
                let single_cap = bufs.as_single().map_or(0, IoBufMut::capacity);
                let base = (split.is_none() && single_cap > 0).then_some(base);
                let what = "IoBufsMut::from(BytesMut)";
                let model = self.single_chunk(what, &bufs, content, None, cap, base);
                (bufs, vec![model])
            }
            BufsMutFrom::Array { chunks } => {
                let mut bufs = Vec::new();
                let mut models = Vec::new();
                for chunk in chunks {
                    let (buf, model) = match *chunk {
                        MutChunk::New { source, fill } => {
                            let (mut buf, mut model) = self.harness.new_mut(source);
                            let data = self.pattern(fill.resolve(model.spare()));
                            buf.put_slice(&data);
                            model.content.extend_from_slice(&data);
                            (buf, model)
                        }
                        MutChunk::Take { pick } => match self.harness.take(Tag::Mut, pick) {
                            Some((_, Obj::Mut(buf, model))) => (buf, model),
                            _ => continue,
                        },
                    };
                    bufs.push(buf);
                    models.push(model);
                }
                (bufs_mut_from_array(bufs), models)
            }
            BufsMutFrom::Bytes(n) => {
                fn convert<const N: usize>(data: &[u8]) -> IoBufsMut {
                    let array: [u8; N] = data.try_into().expect("the length matches");
                    IoBufsMut::from(array)
                }
                let len = array_len(*n);
                let data = self.pattern(len);
                let bufs = with_len!(n, convert)(&data);
                let what = format!("IoBufsMut::from array of {len}");
                let model = self.single_chunk(&what, &bufs, data, Some(len), 0, None);
                (bufs, vec![model])
            }
        };
        let mut model = Self::bufs_mut_model(models);
        if !model.content.is_empty() && self.tamper(id) {
            model.content[0] ^= 0xff;
        }
        self.harness
            .check_bufs_mut(&format!("{id} NewBufsMutFrom"), &bufs, &model);
        self.measure(id);
        self.harness.place(Obj::BufsMut(bufs, model), None);
    }

    fn new_bufs_mut_init(&mut self, chunks: &[InitChunk], collect: Collect) {
        let id = Invariant::I6;
        let mut bufs = Vec::new();
        let mut models = Vec::new();
        let mut tails = Vec::new();
        for chunk in chunks {
            let (mut buf, mut model) = self.harness.new_mut(chunk.source);
            let data = self.pattern(model.spare());
            buf.put_slice(&data);
            model.content.extend_from_slice(&data);
            let keep = chunk.keep.resolve(model.content.len());
            buf.truncate(keep);
            let tail = model.content.split_off(keep);
            if model.cap > 0 {
                tails.push(tail);
            }
            bufs.push(buf);
            models.push(model);
        }
        let bufs = match collect {
            Collect::Vec => IoBufsMut::from(bufs),
            Collect::Iter => bufs.into_iter().collect(),
        };
        let mut model = Self::bufs_mut_model(models);
        if !model.content.is_empty() && self.tamper(id) {
            model.content[0] ^= 0xff;
        }
        self.harness
            .check_bufs_mut(&format!("{id} NewBufsMutInit"), &bufs, &model);
        self.measure(id);
        // `place` takes the first free slot, or the slot of the operation index when none is free.
        let slot = self
            .harness
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.harness.index % MAX_OBJECTS);
        self.harness.place(Obj::BufsMut(bufs, model), None);
        self.record = Some(TailRecord { slot, tails });
    }

    fn bufs_mut_advance_mut(&mut self, pick: u8, cnt: Amount) {
        let id = Invariant::I7;
        let (i, mut tails) = match self.record.take() {
            Some(record) => (record.slot, Some(record.tails)),
            None => match self.harness.find(Some(Tag::BufsMut), pick) {
                Some(i) => (i, None),
                None => return,
            },
        };
        let Some(Obj::BufsMut(mut bufs, mut model)) = self.harness.slots[i].take() else {
            unreachable!("the slot holds an IoBufsMut");
        };
        if model.chunks.is_none() {
            self.harness.slots[i] = Some(Obj::BufsMut(bufs, model));
            return;
        }
        let chunks = model
            .chunks
            .as_mut()
            .expect("an unread container keeps its chunks");
        let avail = if tails.is_some() {
            bufs.remaining_mut()
        } else {
            0
        };
        let n = cnt.resolve(avail);
        // SAFETY: with a tail record, the `n <= remaining_mut()` bytes past the readable bytes
        // of the chunks, in fill order, are the initialized tails `NewBufsMutInit` wrote and
        // then truncated; without one, `n` is 0.
        unsafe { bufs.advance_mut(n) };
        let mut last = None;
        if let Some(tails) = tails.as_mut() {
            let mut left = n;
            for (k, (chunk, tail)) in chunks.iter_mut().zip(tails.iter_mut()).enumerate() {
                let given = chunk.spare().min(left);
                if given > 0 {
                    chunk.content.extend(tail.drain(..given));
                    last = Some(k);
                }
                left -= given;
            }
        }
        if let Some(k) = last
            && self.tamper(id)
        {
            let byte = chunks[k]
                .content
                .last_mut()
                .expect("the chunk was given bytes");
            *byte ^= 0xff;
        }
        model.sync_content();
        self.harness
            .check_bufs_mut(&format!("{id} BufsMutAdvanceMut slot {i}"), &bufs, &model);
        self.measure(id);
        self.harness.slots[i] = Some(Obj::BufsMut(bufs, model));
        if let Some(tails) = tails {
            self.record = Some(TailRecord { slot: i, tails });
        }
    }

    fn bufs_mut_chunk_mut(&mut self, pick: u8) {
        let id = Invariant::I8;
        let Some((i, Obj::BufsMut(mut bufs, model))) = self.harness.take(Tag::BufsMut, pick) else {
            return;
        };
        if model.chunks.is_none() {
            self.harness.slots[i] = Some(Obj::BufsMut(bufs, model));
            return;
        }
        let chunks = model
            .chunks
            .as_ref()
            .expect("an unread container keeps its chunks");
        let first = chunks.iter().find(|chunk| chunk.spare() > 0);
        let expected = first.map(|chunk| (write_position(&self.harness, chunk), chunk.spare()));
        let remaining_mut = bufs.remaining_mut();
        let slice = bufs.chunk_mut();
        let (start, len) = (slice.as_mut_ptr() as usize, slice.len());
        let what = format!("BufsMutChunkMut slot {i}");
        match expected {
            None => {
                if len != 0 {
                    self.fail(
                        Check::LenOrCapacity,
                        id,
                        format_args!(
                            "{what}: no chunk has spare capacity, chunk_mut has {len} bytes"
                        ),
                    );
                }
            }
            Some((position, spare)) => {
                if len == 0 || len > spare {
                    self.fail(
                        Check::LenOrCapacity,
                        id,
                        format_args!(
                            "{what}: chunk_mut has {len} bytes, expected 1 to {spare} \
                             (remaining_mut {remaining_mut})"
                        ),
                    );
                }
                if let Some(mut position) = position {
                    if self.tamper(id) {
                        position += 1;
                    }
                    if start != position {
                        self.fail(
                            Check::PointerIdentity,
                            id,
                            format_args!(
                                "{what}: chunk_mut starts at {start:#x}, expected {position:#x}"
                            ),
                        );
                    }
                }
            }
        }
        self.measure(id);
        self.harness.slots[i] = Some(Obj::BufsMut(bufs, model));
    }

    fn bufs_take_owned(&mut self, pick: u8, request: Request, owned: Owned, fallible: bool) {
        let Some((i, Obj::Bufs(mut bufs, mut model))) = self.harness.take(Tag::Bufs, pick) else {
            return;
        };
        let len = model.len();
        let (n, over) = match request {
            Request::Fits(a) => (a.resolve(len), false),
            Request::Over(k) => (len + 1 + usize::from(k), true),
        };
        let front = bufs.chunk_at(0).map(<[u8]>::as_ptr);
        let front_len = bufs.chunk_at(0).map_or(0, <[u8]>::len);
        let what = format!("BufsTakeOwned slot {i} {owned:?}");
        let state = |b: &IoBufs| (b.len(), b.chunk().as_ptr(), bufs_content(b));
        let before = state(&bufs);
        let result = match (owned, over || fallible) {
            (Owned::IoBuf, true) => bufs.try_take_owned::<IoBuf>(n).map(Ok),
            (Owned::Bytes, true) => bufs.try_take_owned::<Bytes>(n).map(Err),
            (Owned::IoBuf, false) => Ok(Ok(bufs.take_owned::<IoBuf>(n))),
            (Owned::Bytes, false) => Ok(Err(bufs.take_owned::<Bytes>(n))),
        };
        if over || fallible {
            let outcome = match &result {
                Ok(_) => Ok(()),
                Err(error) => Err(TryGetError {
                    requested: error.requested,
                    available: error.available,
                }),
            };
            self.check_try_get(&what, n, len, outcome);
            self.measure(Invariant::I2);
        }
        let taken = match result {
            Ok(taken) => taken,
            Err(_) => {
                self.check_unchanged(&what, before, state(&bufs));
                self.harness.slots[i] = Some(Obj::Bufs(bufs, model));
                return;
            }
        };
        let id = Invariant::I9;
        let prefix = model.split_to(n);
        let mut content = prefix.content();
        if !content.is_empty() && self.tamper(id) {
            content[0] ^= 0xff;
        }
        let (actual, start): (&[u8], *const u8) = match &taken {
            Ok(buf) => (buf.as_ref(), buf.as_ptr()),
            Err(bytes) => (bytes.as_ref(), bytes.as_ptr()),
        };
        self.harness.check_bytes(
            Check::ConversionContent,
            &format!("{id} {what} result"),
            &content,
            actual,
        );
        if n > 0 && front_len >= n && front != Some(start) {
            self.fail(
                Check::PointerIdentity,
                id,
                format_args!("{what}: the take copied a prefix the front chunk holds"),
            );
        }
        self.harness
            .check_bufs(&format!("{id} {what} rest"), &bufs, &model);
        self.measure(id);
        self.harness.slots[i] = Some(Obj::Bufs(bufs, model));
        if let Ok(buf) = taken {
            let buf_model =
                self.harness
                    .single(prefix, front, &buf, &format!("{id} {what} result"));
            self.harness.place(Obj::Buf(buf, buf_model), Some(i));
        }
    }

    fn buf_codec(&mut self, pick: u8, input: DecodeInput, tamper: Tamper) {
        let Some(i) = self.harness.find(Some(Tag::Buf), pick) else {
            return;
        };
        let Some(Obj::Buf(buf, model)) = &self.harness.slots[i] else {
            unreachable!("find returned a slot of another type");
        };
        let buf = buf.clone();
        let c = model.content.clone();
        let p = length_prefix(c.len());
        let what = format!("BufCodec slot {i}");

        // Encoding.
        let id = Invariant::I10;
        let encoded: Vec<u8> = p.iter().chain(&c).copied().collect();
        let mut size = encoded.len();
        if self.tamper(id) {
            size += 1;
        }
        if buf.encode_size() != size {
            self.fail(
                Check::LenOrCapacity,
                id,
                format_args!("{what}: encode_size {}, expected {size}", buf.encode_size()),
            );
        }
        if buf.encode_inline_size() != p.len() {
            self.fail(
                Check::LenOrCapacity,
                id,
                format_args!(
                    "{what}: encode_inline_size {}, expected {}",
                    buf.encode_inline_size(),
                    p.len()
                ),
            );
        }
        let bytes = buf.encode();
        self.harness.check_bytes(
            Check::ConversionContent,
            &format!("{id} {what} encode"),
            &encoded,
            &bytes,
        );
        let bufs = buf.encode_iobufs();
        self.harness.check_bytes(
            Check::ConversionContent,
            &format!("{id} {what} encode_iobufs"),
            &encoded,
            &bufs_content(&bufs),
        );
        if !c.is_empty() {
            if bufs.chunk_count() != 2 {
                self.fail(
                    Check::ChunkShape,
                    id,
                    format_args!(
                        "{what}: encode_iobufs has {} chunks, expected 2",
                        bufs.chunk_count()
                    ),
                );
            }
            if bufs.chunk_at(1).map(<[u8]>::as_ptr) != Some(buf.as_ptr()) {
                self.fail(
                    Check::PointerIdentity,
                    id,
                    format_args!("{what}: encode_iobufs copied the buffer"),
                );
            }
        }
        self.measure(id);

        // The input.
        let id = Invariant::I11;
        let t = encoded.len();
        let mut tampered = encoded.clone();
        match tamper {
            Tamper::None => {}
            Tamper::Cut(a) => tampered.truncate(t - 1 - a.resolve(t - 1)),
            Tamper::Extra(e) => {
                let extra = self.pattern(usize::from(e) + 1);
                tampered.extend_from_slice(&extra);
            }
        }
        let u = tampered.len();
        let range = (..).into();
        let mut bufs = bufs;
        let (decoded, start) = match input {
            DecodeInput::Bufs | DecodeInput::Buf => {
                match tamper {
                    Tamper::None => {}
                    Tamper::Cut(_) => bufs = bufs.split_to(u),
                    Tamper::Extra(_) => bufs.append(IoBuf::from(tampered[t..].to_vec())),
                }
                if matches!(input, DecodeInput::Bufs) {
                    (IoBuf::decode_cfg(bufs, &range), Some(buf.as_ptr()))
                } else {
                    let single = bufs.coalesce();
                    let start = single.as_ptr().wrapping_add(p.len());
                    (IoBuf::decode_cfg(single, &range), Some(start))
                }
            }
            DecodeInput::Bytes => {
                let bytes = match tamper {
                    Tamper::None => bytes,
                    _ => Bytes::from(tampered),
                };
                let start = bytes.as_ptr().wrapping_add(p.len());
                (IoBuf::decode_cfg(bytes, &range), Some(start))
            }
            DecodeInput::Mut => {
                let input = IoBufMut::from(tampered);
                let start = input.as_ref().as_ptr().wrapping_add(p.len());
                (IoBuf::decode_cfg(input, &range), Some(start))
            }
            DecodeInput::BufsMut => {
                let k = p.len().min(u);
                let rest = IoBufMut::from(tampered[k..].to_vec());
                let start = rest.as_ref().as_ptr();
                let input = IoBufsMut::from([IoBufMut::from(tampered[..k].to_vec()), rest]);
                (IoBuf::decode_cfg(input, &range), Some(start))
            }
        };
        let mut expected = match tamper {
            Tamper::None => None,
            Tamper::Cut(_) => Some(Error::EndOfBuffer),
            Tamper::Extra(e) => Some(Error::ExtraData(usize::from(e) + 1)),
        };
        if let Some(Error::ExtraData(count)) = &mut expected
            && self.tamper(id)
        {
            *count += 1;
        }
        match (decoded, expected) {
            (Ok(decoded), None) => {
                self.harness.check_bytes(
                    Check::ConversionContent,
                    &format!("{id} {what} decode from {input:?}"),
                    &c,
                    decoded.as_ref(),
                );
                if !c.is_empty()
                    && let Some(start) = start
                    && decoded.as_ptr() != start
                {
                    self.fail(
                        Check::PointerIdentity,
                        id,
                        format_args!("{what}: decode from {input:?} copied the content"),
                    );
                }
            }
            (Err(Error::EndOfBuffer), Some(Error::EndOfBuffer)) => {}
            (Err(Error::ExtraData(got)), Some(Error::ExtraData(want))) if got == want => {}
            (decoded, expected) => self.fail_new(
                NewCheck::DecodeResult,
                id,
                format_args!(
                    "{what}: decode from {input:?} with {tamper:?} returned {:?}, expected {}",
                    decoded.map(|buf| buf.len()),
                    expected.map_or_else(|| String::from("Ok"), |e| format!("{e:?}"))
                ),
            ),
        }
        self.measure(id);
    }

    /// The content of a live `IoBuf` or `IoBufMut` the reader picks, and its slot.
    fn read_target(&self, target: Reader, pick: u8) -> Option<(usize, Vec<u8>)> {
        let tag = match target {
            Reader::Mut => Tag::Mut,
            Reader::Buf => Tag::Buf,
        };
        let i = self.harness.find(Some(tag), pick)?;
        match &self.harness.slots[i] {
            Some(Obj::Mut(_, model)) => Some((i, model.content.clone())),
            Some(Obj::Buf(_, model)) => Some((i, model.content.clone())),
            _ => unreachable!("find returned a slot of another type"),
        }
    }

    fn eq(&mut self, target: Reader, pick: u8, flip: Option<u16>) {
        let id = Invariant::I12;
        let Some((i, c)) = self.read_target(target, pick) else {
            return;
        };
        let probe = match flip {
            None => c.clone(),
            Some(_) if c.is_empty() => vec![0],
            Some(k) => {
                let mut probe = c.clone();
                probe[usize::from(k) % c.len()] ^= 1;
                probe
            }
        };
        let mut q = [0u8; 4];
        let head = probe.len().min(4);
        q[..head].copy_from_slice(&probe[..head]);
        let mut slice_answer = c == probe;
        if self.tamper(id) {
            slice_answer = false;
        }
        let array_answer = c[..] == q[..];
        let actual = match &self.harness.slots[i] {
            Some(Obj::Mut(buf, _)) => [
                <IoBufMut as PartialEq<[u8]>>::eq(buf, probe.as_slice()),
                <IoBufMut as PartialEq<&[u8]>>::eq(buf, &probe.as_slice()),
                <IoBufMut as PartialEq<[u8; 4]>>::eq(buf, &q),
                <IoBufMut as PartialEq<&[u8; 4]>>::eq(buf, &&q),
            ],
            Some(Obj::Buf(buf, _)) => [
                <IoBuf as PartialEq<[u8]>>::eq(buf, probe.as_slice()),
                <IoBuf as PartialEq<&[u8]>>::eq(buf, &probe.as_slice()),
                <IoBuf as PartialEq<[u8; 4]>>::eq(buf, &q),
                <IoBuf as PartialEq<&[u8; 4]>>::eq(buf, &&q),
            ],
            _ => unreachable!("find returned a slot of another type"),
        };
        let expected = [slice_answer, slice_answer, array_answer, array_answer];
        if actual != expected {
            self.fail_new(
                NewCheck::EqResult,
                id,
                format_args!(
                    "Eq slot {i} with {flip:?}: [u8], &[u8], [u8; 4], &[u8; 4] gave {actual:?}, \
                     expected {expected:?}"
                ),
            );
        }
        self.measure(id);
    }

    fn debug(&mut self, target: Reader, pick: u8) {
        let id = Invariant::I13;
        let Some((i, c)) = self.read_target(target, pick) else {
            return;
        };
        let mut len = c.len();
        if self.tamper(id) {
            len = 1;
        }
        let (actual, expected) = match &self.harness.slots[i] {
            Some(Obj::Mut(buf, model)) => (
                format!("{buf:?}"),
                format!("IoBufMut {{ len: {len}, cap: {} }}", model.cap),
            ),
            Some(Obj::Buf(buf, _)) => (format!("{buf:?}"), format!("IoBuf {{ len: {len} }}")),
            _ => unreachable!("find returned a slot of another type"),
        };
        if actual != expected {
            self.fail_new(
                NewCheck::DebugText,
                id,
                format_args!("Debug slot {i}: {actual:?}, expected {expected:?}"),
            );
        }
        self.measure(id);
    }

    fn buf_slice_excluded(&mut self, pick: u8, start: Amount, end: Amount, inclusive: bool) {
        let id = Invariant::I14;
        let Some(i) = self.harness.find(Some(Tag::Buf), pick) else {
            return;
        };
        let Some(Obj::Buf(buf, model)) = &self.harness.slots[i] else {
            unreachable!("find returned a slot of another type");
        };
        let (buf, model) = (buf.clone(), model.clone());
        let len = model.content.len();
        let a = start.resolve(len);
        let b = a + end.resolve(len - a);
        let lower = if a == 0 {
            Bound::Unbounded
        } else {
            Bound::Excluded(a - 1)
        };
        let upper = if inclusive && b > a {
            Bound::Included(b - 1)
        } else {
            Bound::Excluded(b)
        };
        let sliced = buf.slice((lower, upper));
        // An empty range returns a detached buffer, as `BufSlice` of `iobuf` models it.
        let mut sliced_model = if a == b {
            BufModel::detached()
        } else {
            model.sub(a, b)
        };
        if !sliced_model.content.is_empty() && self.tamper(id) {
            sliced_model.content[0] ^= 0xff;
        }
        self.harness.check_buf(
            &format!("{id} BufSliceExcluded slot {i} {lower:?}..{upper:?}"),
            &sliced,
            &sliced_model,
        );
        self.measure(id);
        self.harness.place(Obj::Buf(sliced, sliced_model), Some(i));
    }

    /// The checks of [`Invariant::I15`], after every operation.
    fn check_remaining(&mut self) {
        let id = Invariant::I15;
        let mut negate = self.tamper(id);
        for (i, slot) in self.harness.slots.iter().enumerate() {
            let (len, has_remaining, vectored) = match slot {
                Some(Obj::Mut(buf, model)) => (model.content.len(), buf.has_remaining(), None),
                Some(Obj::Buf(buf, model)) => (model.content.len(), buf.has_remaining(), None),
                Some(Obj::Bufs(bufs, model)) => (
                    model.len(),
                    bufs.has_remaining(),
                    Some(bufs.chunks_vectored(&mut [])),
                ),
                Some(Obj::BufsMut(bufs, model)) => (
                    model.content.len(),
                    bufs.has_remaining(),
                    Some(bufs.chunks_vectored(&mut [])),
                ),
                Some(Obj::Builder(..)) | None => continue,
            };
            if let Some(filled) = vectored
                && filled != 0
            {
                self.fail(
                    Check::ChunkShape,
                    id,
                    format_args!("slot {i}: chunks_vectored into no slices returned {filled}"),
                );
            }
            let expected = (len > 0) != std::mem::take(&mut negate);
            if has_remaining != expected {
                self.fail(
                    Check::LenOrCapacity,
                    id,
                    format_args!("slot {i}: has_remaining is {has_remaining}, model length {len}"),
                );
            }
        }
        self.measure(id);
    }

    /// Runs one operation of the run: index, context, the operation, the base checks, then
    /// the checks of [`Invariant::I15`].
    fn step(&mut self, index: usize, op: OpRef<'_>) {
        self.harness.index = index;
        self.harness.ctx = match op {
            OpRef::Base(op) => format!("op {index} {op:?}"),
            OpRef::Ext(op) => format!("op {index} {op:?}"),
        };
        if !matches!(op, OpRef::Ext(ExtOp::BufsMutAdvanceMut { .. })) {
            self.record = None;
        }
        match op {
            OpRef::Base(op) => self.harness.apply(op),
            OpRef::Ext(op) => self.apply(op),
        }
        self.harness.check_all();
        self.check_remaining();
    }
}

/// An operation of the run, borrowed.
#[derive(Clone, Copy)]
enum OpRef<'a> {
    Base(&'a Op),
    Ext(&'a ExtOp),
}

/// The four base operations of the baseline that `start` gives (see [`Start`]).
fn baseline(start: &Start) -> [Op; 4] {
    [
        Op::NewMut(MutSource::Vec {
            len: start.mut_len,
            spare: start.mut_spare,
        }),
        Op::NewBuf(BufSource::Copy { len: start.buf_len }),
        Op::NewBufs {
            sources: vec![
                BufSource::Copy {
                    len: start.bufs_front,
                },
                BufSource::Copy {
                    len: start.bufs_back,
                },
            ],
            collect: Collect::Vec,
        },
        Op::NewBufsMut {
            chunks: vec![
                MutChunk::New {
                    source: MutSource::WithCapacity {
                        cap: start.cap_front,
                    },
                    fill: start.fill,
                },
                MutChunk::New {
                    source: MutSource::WithCapacity {
                        cap: start.cap_back,
                    },
                    fill: start.fill,
                },
            ],
            collect: Collect::Vec,
        },
    ]
}

/// Runs `input` and returns the invariants it measured.
///
/// The operations run in the root task of a `deterministic::Runner` seeded with the input's
/// entropy: the baseline as operations 0 to 3, `first` as operation 4, then `ops`. Each sets the
/// context `op <index> <operation Debug>`, runs, and is followed by the base checks of `iobuf`
/// and the checks of [`Invariant::I15`]. A violation panics with its class tag and ends the run.
/// The harness reads no wall clock and no OS randomness, so two runs of one input end the same.
pub fn run(input: &FuzzInput, seam: Seam) -> Measured {
    let cfg = deterministic::Config::new().with_rng(FuzzRng::from(input.entropy.clone()));
    deterministic::Runner::new(cfg).start(|_context| async move {
        let mut ops = Ops {
            harness: Harness::new(),
            seam,
            used: false,
            record: None,
            measured: Measured::new(),
        };
        let baseline = baseline(&input.start);
        let all = baseline
            .iter()
            .map(OpRef::Base)
            .chain([OpRef::Ext(&input.first)])
            .chain(input.ops.iter().map(|op| match op {
                AnyOp::Base(op) => OpRef::Base(op),
                AnyOp::Ext(op) => OpRef::Ext(op),
            }));
        for (index, op) in all.enumerate() {
            ops.step(index, op);
        }
        ops.measured
    })
}

/// Runs `input` with no seam: the entry of the `iobuf_ops` fuzz target.
pub fn fuzz(input: FuzzInput) {
    run(&input, Seam::default());
}
