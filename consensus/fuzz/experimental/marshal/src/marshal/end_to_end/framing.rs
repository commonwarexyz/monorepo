//! The composable static-extension input format of the framed Marshal targets.
//!
//! A framed input is a fixed list of typed configuration extensions, each at a
//! fixed offset from byte 0, then an optional 16-byte fault-plan slot, then the
//! runtime tape. No tag or length goes on the wire, so a mutation of one field
//! never shifts another. The format is that of
//! [`commonware_consensus_fuzz_core::framing`], with the Marshal extensions and
//! tags.
//!
//! With `P` the length of the extensions and the slot, an input decodes by its
//! length:
//!
//! - The empty input gives every config extension its mild default, the plan
//!   extension its empty baseline, and an empty tape.
//! - A short input (`1 <= len < P + MIN_TAPE_LEN`) fills each region it does
//!   not cover from a [`FuzzRng`] over the input XOR the region's tag, then
//!   puts back the literal bytes that do cover it. Its tape is
//!   [`MIN_TAPE_LEN`] bytes ([`index_aligned_pad`] under
//!   [`MARSHAL_TAPE_PAD_TAG`]).
//! - A normal input (`len >= P + MIN_TAPE_LEN`) reads every region literally;
//!   the tape is the rest of the input, capped at [`MAX_RAW_BYTES`].

use super::{
    Crash, Crashed, MarshalDisrupterInput, MarshalMultiEpochInput, MarshalTwinsInput,
    RingDisrupterInput, RingTwinsInput,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::simplex::ForwardPolicy;
use commonware_consensus_fuzz_core::{
    FAULT_INJECTION_RATIO, MAX_RAW_BYTES, MIN_NUMBER_OF_FAULTS,
    clog::{ClogPlan, Clogged},
    fault_envelope::{FaultEnvelope, PLAN_SLOT_BYTES, Plans},
    framing::{MAX_CONFIG_LEN, MIN_TAPE_LEN, index_aligned_pad},
    slow::{SlowPlan, Slowed},
    utils::SetPartition,
};
use commonware_utils::FuzzRng;
use rand::Rng as _;

/// The tag of the bytes that complete the runtime tape of a short framed
/// Marshal input.
pub(crate) const MARSHAL_TAPE_PAD_TAG: u8 = 0x4c;

/// The tag of the bytes that complete the runtime tape of a short
/// notarization/block-split scenario input.
pub(crate) const SPLIT_TAPE_TAG: u8 = 0x4d;

/// The tag of the bytes that complete the fault-plan slot of a short input.
pub(crate) const MARSHAL_PLAN_TAG: u8 = 0x4a;

/// The non-trivial four-node partitions a static partition draws from.
pub(crate) const STATIC_PARTITIONS: u8 = SetPartition::N4.len() as u8 - 1;

/// The forwarding policy of each two-bit selector.
pub(crate) const FORWARDING: [ForwardPolicy; 4] = [
    ForwardPolicy::Disabled,
    ForwardPolicy::SilentVoters,
    ForwardPolicy::SilentLeader,
    ForwardPolicy::SilentVoters,
];

/// The two-bit selector [`FORWARDING`] maps to `policy`.
pub(crate) const fn forwarding_selector(policy: ForwardPolicy) -> u8 {
    match policy {
        ForwardPolicy::Disabled => 0,
        ForwardPolicy::SilentVoters => 1,
        ForwardPolicy::SilentLeader => 2,
    }
}

/// The fault-rounds bound of each two-bit selector, in quarters of the
/// rounds it bounds.
const BOUND_QUARTERS: [u64; 4] = [4, 3, 2, 1];

/// The fault rounds and their bound for the selectors `bound` and `rounds`
/// over `limit` rounds: the bound is `BOUND_QUARTERS[bound]` quarters of
/// `limit`, at least 1, and the fault rounds interpolate linearly from
/// `MIN_NUMBER_OF_FAULTS` (at most the bound) to a `FAULT_INJECTION_RATIO`-th
/// of the bound.
pub(crate) fn fault_rounds(bound: u8, rounds: u8, limit: u64) -> (u64, u64) {
    let fault_rounds_bound =
        (limit * BOUND_QUARTERS[usize::from(bound & 0x03)] / 4).clamp(1, limit);
    let min = MIN_NUMBER_OF_FAULTS.min(fault_rounds_bound);
    let max = (fault_rounds_bound / FAULT_INJECTION_RATIO).max(min);
    (
        min + (max - min) * u64::from(rounds & 0x03) / 3,
        fault_rounds_bound,
    )
}

/// The first selectors [`fault_rounds`] maps to `(fault_rounds, bound)` over
/// `limit` rounds, if any.
pub(crate) fn fault_selectors(fault_rounds_: u64, bound: u64, limit: u64) -> Option<(u8, u8)> {
    (0..4u8)
        .flat_map(|b| (0..4u8).map(move |r| (b, r)))
        .find(|&(b, r)| fault_rounds(b, r, limit) == (fault_rounds_, bound))
}

/// A bit-packed Marshal configuration extension.
///
/// `Self::decode(&[0; Self::LEN])` is `Self::mild_default()`, and decoding the
/// bytes `encode` writes gives the same value back.
pub(crate) trait MarshalConfigExt: Sized {
    /// Bytes on the wire, at most [`MAX_CONFIG_LEN`].
    const LEN: usize;

    /// Mixed into a short input to complete the extension's bytes.
    const FALLBACK_TAG: u8;

    /// The value of the empty input and of all-zero bytes.
    fn mild_default() -> Self;

    /// Decodes `LEN` bytes.
    fn decode(bytes: &[u8]) -> Self;

    /// Encodes into `LEN` bytes.
    fn encode(&self, out: &mut [u8]);
}

/// A Marshal fault-plan extension drawn from a raw 16-byte slot.
///
/// The empty input gives the empty baseline; any other input decodes its slot,
/// all-zero or not. The value keeps the slot, so `encode_slot` writes the
/// bytes it was decoded from.
pub(crate) trait MarshalPlanExt: Sized {
    /// Bytes on the wire.
    const LEN: usize = PLAN_SLOT_BYTES;

    /// Mixed into a short input to complete the slot.
    const FALLBACK_TAG: u8;

    /// The value of the empty input.
    fn empty_baseline() -> Self;

    /// Decodes a slot.
    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self;

    /// Writes the slot.
    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]);
}

/// A fixed list of Marshal config extensions, laid out one after another from
/// offset 0. Implemented for tuples of 1 to 6 extensions.
pub(crate) trait MarshalConfigTuple: Sized {
    /// The total length of the extensions.
    const LEN: usize;

    /// Every extension's mild default.
    fn mild_default() -> Self;

    /// Decodes every extension of a non-empty input.
    fn decode_input(raw: &[u8]) -> Self;

    /// Encodes every extension into `LEN` bytes.
    fn encode_into(&self, out: &mut [u8]);
}

/// Copies the `out.len()` bytes of `raw` from `offset` into `out`. When `raw`
/// ends before them, the missing bytes come from a [`FuzzRng`] over `raw` XOR
/// `tag`, and the literal bytes keep their places.
pub(crate) fn region(raw: &[u8], offset: usize, out: &mut [u8], tag: u8) {
    let literal = raw.get(offset..).unwrap_or_default();
    if literal.len() >= out.len() {
        out.copy_from_slice(&literal[..out.len()]);
        return;
    }
    FuzzRng::new(raw.iter().map(|byte| byte ^ tag).collect()).fill_bytes(out);
    out[..literal.len()].copy_from_slice(literal);
}

/// The extension `E` of `raw` at `offset`.
pub(crate) fn extension<E: MarshalConfigExt>(raw: &[u8], offset: usize) -> E {
    const { assert!(E::LEN <= MAX_CONFIG_LEN) };
    let mut bytes = [0u8; MAX_CONFIG_LEN];
    let bytes = &mut bytes[..E::LEN];
    region(raw, offset, bytes, E::FALLBACK_TAG);
    E::decode(bytes)
}

/// The runtime tape of a non-empty `raw` whose tape starts at `start`: the
/// rest of `raw` from `start`, capped at [`MAX_RAW_BYTES`], when it holds at
/// least [`MIN_TAPE_LEN`] bytes; else [`index_aligned_pad`] of those bytes
/// under `tag`. Empty for the empty input.
pub(crate) fn tape_from(raw: &[u8], start: usize, tag: u8) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let literal = raw.get(start..).unwrap_or_default();
    if literal.len() >= MIN_TAPE_LEN {
        literal[..literal.len().min(MAX_RAW_BYTES)].to_vec()
    } else {
        index_aligned_pad(raw, literal, tag)
    }
}

macro_rules! config_tuple {
    ($($ext:ident),+) => {
        impl<$($ext: MarshalConfigExt),+> MarshalConfigTuple for ($($ext,)+) {
            const LEN: usize = 0 $(+ $ext::LEN)+;

            fn mild_default() -> Self {
                ($($ext::mild_default(),)+)
            }

            #[allow(unused_assignments)]
            fn decode_input(raw: &[u8]) -> Self {
                let mut offset = 0;
                ($({
                    let value = extension::<$ext>(raw, offset);
                    offset += $ext::LEN;
                    value
                },)+)
            }

            #[allow(non_snake_case, unused_assignments)]
            fn encode_into(&self, out: &mut [u8]) {
                let ($($ext,)+) = self;
                let mut offset = 0;
                $(
                    $ext.encode(&mut out[offset..offset + <$ext as MarshalConfigExt>::LEN]);
                    offset += <$ext as MarshalConfigExt>::LEN;
                )+
            }
        }
    };
}

config_tuple!(A);
config_tuple!(A, B);
config_tuple!(A, B, C);
config_tuple!(A, B, C, D);
config_tuple!(A, B, C, D, E);
config_tuple!(A, B, C, D, E, F);

/// A framed input of the config extensions `C` and the runtime tape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarshalFramed<C> {
    /// The extensions.
    pub(crate) extensions: C,
    /// The runtime tape: empty for the empty input, at least
    /// [`MIN_TAPE_LEN`] bytes otherwise.
    pub(crate) tape: Vec<u8>,
}

impl<C: MarshalConfigTuple> MarshalFramed<C> {
    /// The length of the extensions; the tape starts here.
    pub(crate) const PREFIX_LEN: usize = C::LEN;

    /// Decodes `raw`.
    pub(crate) fn decode(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self {
                extensions: C::mild_default(),
                tape: Vec::new(),
            };
        }
        Self {
            extensions: C::decode_input(raw),
            tape: tape_from(raw, Self::PREFIX_LEN, MARSHAL_TAPE_PAD_TAG),
        }
    }
}

impl<'a, C: MarshalConfigTuple> Arbitrary<'a> for MarshalFramed<C> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.bytes(u.len())?))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.take_rest()))
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

/// A framed input of the config extensions `C`, one plan extension `P` and the
/// runtime tape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarshalSlottedFramed<C, P> {
    /// The config extensions.
    pub(crate) extensions: C,
    /// The plan extension, after the config extensions.
    pub(crate) plan: P,
    /// The runtime tape: empty for the empty input, at least
    /// [`MIN_TAPE_LEN`] bytes otherwise.
    pub(crate) tape: Vec<u8>,
}

impl<C: MarshalConfigTuple, P: MarshalPlanExt> MarshalSlottedFramed<C, P> {
    /// The length of the extensions and the slot; the tape starts here.
    pub(crate) const PREFIX_LEN: usize = C::LEN + P::LEN;

    /// Decodes `raw`.
    pub(crate) fn decode(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self {
                extensions: C::mild_default(),
                plan: P::empty_baseline(),
                tape: Vec::new(),
            };
        }
        let mut slot = [0u8; PLAN_SLOT_BYTES];
        region(raw, C::LEN, &mut slot, P::FALLBACK_TAG);
        Self {
            extensions: C::decode_input(raw),
            plan: P::decode_slot(&slot),
            tape: tape_from(raw, Self::PREFIX_LEN, MARSHAL_TAPE_PAD_TAG),
        }
    }
}

impl<'a, C: MarshalConfigTuple, P: MarshalPlanExt> Arbitrary<'a> for MarshalSlottedFramed<C, P> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.bytes(u.len())?))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.take_rest()))
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

/// The clogs of a clogged target: [`ClogPlan::draw_some`] over the slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarshalClogExt {
    /// The raw slot.
    pub(crate) slot: [u8; PLAN_SLOT_BYTES],
    /// The clogs.
    pub(crate) plan: ClogPlan,
}

impl MarshalPlanExt for MarshalClogExt {
    const FALLBACK_TAG: u8 = MARSHAL_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            plan: ClogPlan::default(),
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            plan: ClogPlan::draw_some(slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

/// The slow links of a slowed target: [`SlowPlan::draw`] over the slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarshalSlowExt {
    /// The raw slot.
    pub(crate) slot: [u8; PLAN_SLOT_BYTES],
    /// The slow links.
    pub(crate) plan: SlowPlan,
}

impl MarshalPlanExt for MarshalSlowExt {
    const FALLBACK_TAG: u8 = MARSHAL_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            plan: SlowPlan::default(),
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            plan: SlowPlan::draw(slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

/// The crash of a crashed target: [`Crash::draw`] over the slot, so every
/// non-empty input has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarshalCrashExt {
    /// The raw slot.
    pub(crate) slot: [u8; PLAN_SLOT_BYTES],
    /// The crash; `None` only for the empty input.
    pub(crate) crash: Option<Crash>,
}

impl MarshalPlanExt for MarshalCrashExt {
    const FALLBACK_TAG: u8 = MARSHAL_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            crash: None,
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            crash: Crash::draw(slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

/// The stacked fault plans of a compound target: [`Plans::from_slot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MarshalCompoundExt {
    /// The raw slot.
    pub(crate) slot: [u8; PLAN_SLOT_BYTES],
    /// The plans; no axis only for the empty input.
    pub(crate) plans: Plans,
}

impl MarshalPlanExt for MarshalCompoundExt {
    const FALLBACK_TAG: u8 = MARSHAL_PLAN_TAG;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            plans: Plans::default(),
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        Self {
            slot: *slot,
            plans: Plans::from_slot(*slot),
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

/// A runtime input decoded from the config extensions of a framed input and
/// its tape.
pub(crate) trait FramedInput: Sized {
    /// The config extensions.
    type Config: MarshalConfigTuple;

    /// The input of `extensions` and `tape`, decoded from `raw`.
    fn from_frame(extensions: Self::Config, tape: Vec<u8>, raw: &[u8]) -> Self;

    /// The canonical extensions and the tape of this input.
    ///
    /// # Panics
    ///
    /// Panics if no extensions decode to this input.
    fn to_frame(&self) -> (Self::Config, Vec<u8>);

    /// The stream a ring input reads from byte 0 of the input it was decoded
    /// from, at most [`MAX_RAW_BYTES`] bytes, which `encode` keeps.
    fn stream(&self) -> Option<&[u8]> {
        None
    }
}

/// The canonical bytes of `input`'s extensions, then `slot` when given, then
/// its tape: empty for the empty input.
///
/// # Panics
///
/// Panics if no input decodes to `input`'s fields: an empty tape with other
/// than the mild extensions or with a slot, or a tape of one to
/// `MIN_TAPE_LEN - 1` or more than [`MAX_RAW_BYTES`] bytes.
fn canonical<T: FramedInput>(input: &T, slot: Option<&[u8; PLAN_SLOT_BYTES]>) -> Vec<u8> {
    let (extensions, tape) = input.to_frame();
    let mut out = vec![0u8; T::Config::LEN];
    extensions.encode_into(&mut out);
    if tape.is_empty() {
        let mut mild = vec![0u8; T::Config::LEN];
        T::Config::mild_default().encode_into(&mut mild);
        assert!(out == mild, "only the empty input has an empty tape");
        assert!(slot.is_none(), "the empty input has no plan slot");
        return Vec::new();
    }
    assert!(
        (MIN_TAPE_LEN..=MAX_RAW_BYTES).contains(&tape.len()),
        "no input has a tape of {} bytes",
        tape.len()
    );
    if let Some(slot) = slot {
        out.extend_from_slice(slot);
    }
    out.extend_from_slice(&tape);
    out
}

/// The input a ring input with `stream` and a tape after `prefix_len` bytes
/// was decoded from: the stream when it is shorter than [`MAX_RAW_BYTES`],
/// else its first `prefix_len` bytes and then the whole tape, which reaches
/// past the stream.
fn stream_input<T: FramedInput>(input: &T, stream: &[u8], prefix_len: usize) -> Vec<u8> {
    if stream.len() < MAX_RAW_BYTES {
        return stream.to_vec();
    }
    let (_, tape) = input.to_frame();
    [&stream[..prefix_len], &tape[..]].concat()
}

/// Decodes `raw` as a [`MarshalFramed`] input of `T`.
pub(crate) fn decode_framed<T: FramedInput>(raw: &[u8]) -> T {
    let frame = MarshalFramed::<T::Config>::decode(raw);
    T::from_frame(frame.extensions, frame.tape, raw)
}

/// The bytes of `input`, which [`decode_framed`] reads back to it.
///
/// # Panics
///
/// Panics if no input decodes to `input`'s fields, or, for a ring input, if
/// its stream does not decode to its other fields.
pub(crate) fn encode_framed<T: FramedInput>(input: &T) -> Vec<u8> {
    let Some(stream) = input.stream() else {
        return canonical(input, None);
    };
    let raw = stream_input(input, stream, T::Config::LEN);
    let decoded = decode_framed::<T>(&raw);
    assert!(
        decoded.stream() == Some(stream) && canonical(&decoded, None) == canonical(input, None),
        "the stream does not decode to this input"
    );
    raw
}

/// Gives a [`FramedInput`] its public `decode` and `encode` and an
/// [`Arbitrary`] implementation that decodes every byte.
macro_rules! framed_input {
    ($input:ty) => {
        impl $input {
            /// Decodes `raw` in the framed format: the configuration extensions
            /// at fixed offsets, then the runtime tape.
            pub fn decode(raw: &[u8]) -> Self {
                $crate::marshal::end_to_end::framing::decode_framed(raw)
            }

            /// The bytes of this input, which [`Self::decode`] reads back to
            /// it: empty for the empty input, else the canonical extensions
            /// and then the tape.
            ///
            /// # Panics
            ///
            /// Panics if no input decodes to this input's fields.
            pub fn encode(&self) -> Vec<u8> {
                $crate::marshal::end_to_end::framing::encode_framed(self)
            }
        }

        impl<'a> ::arbitrary::Arbitrary<'a> for $input {
            fn arbitrary(u: &mut ::arbitrary::Unstructured<'a>) -> ::arbitrary::Result<Self> {
                Ok(Self::decode(u.bytes(u.len())?))
            }

            fn arbitrary_take_rest(u: ::arbitrary::Unstructured<'a>) -> ::arbitrary::Result<Self> {
                Ok(Self::decode(u.take_rest()))
            }

            fn size_hint(_depth: usize) -> (usize, Option<usize>) {
                (0, None)
            }
        }
    };
}
pub(crate) use framed_input;

/// A fault-wrapped framed input: the config extensions of `$input`, the
/// 16-byte slot of `$plan`, then the tape, converting into `$wrapped`.
macro_rules! framed_fault {
    ($(#[$doc:meta])* $name:ident: $input:ty, $plan:ty => $wrapped:ty, |$inner:ident, $ext:ident| $wrap:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            inner: $input,
            plan: $plan,
        }

        impl $name {
            /// Decodes `raw`: the configuration extensions at fixed offsets,
            /// then the 16-byte fault-plan slot, then the runtime tape.
            pub fn decode(raw: &[u8]) -> Self {
                let frame =
                    MarshalSlottedFramed::<<$input as FramedInput>::Config, $plan>::decode(raw);
                Self {
                    inner: <$input>::from_frame(frame.extensions, frame.tape, raw),
                    plan: frame.plan,
                }
            }

            /// The canonical bytes of `inner`'s configuration, then `slot`,
            /// then `inner`'s tape. A ring input reads these bytes as its
            /// stream.
            ///
            /// # Panics
            ///
            /// Panics if no input decodes to `inner`'s fields with a slot,
            /// the empty input included.
            pub fn encode_with_slot(inner: &$input, slot: &[u8; PLAN_SLOT_BYTES]) -> Vec<u8> {
                canonical(inner, Some(slot))
            }

            /// The bytes of this input, which [`Self::decode`] reads back to
            /// it: empty for the empty input, the input a ring input was
            /// decoded from, else the canonical extensions, the slot and then
            /// the tape.
            pub fn encode(&self) -> Vec<u8> {
                const PREFIX_LEN: usize =
                    MarshalSlottedFramed::<<$input as FramedInput>::Config, $plan>::PREFIX_LEN;
                if let Some(stream) = self.inner.stream() {
                    return stream_input(&self.inner, stream, PREFIX_LEN);
                }
                if self.inner.to_frame().1.is_empty() {
                    return canonical(&self.inner, None);
                }
                let mut slot = [0u8; PLAN_SLOT_BYTES];
                self.plan.encode_slot(&mut slot);
                canonical(&self.inner, Some(&slot))
            }

            /// The fault-wrapped input the target runs.
            pub fn into_inner(self) -> $wrapped {
                let ($inner, $ext) = (self.inner, self.plan);
                $wrap
            }
        }

        impl<'a> Arbitrary<'a> for $name {
            fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
                Ok(Self::decode(u.bytes(u.len())?))
            }

            fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
                Ok(Self::decode(u.take_rest()))
            }

            fn size_hint(_depth: usize) -> (usize, Option<usize>) {
                (0, None)
            }
        }
    };
}

framed_fault!(
    /// A clogged disrupter input.
    FramedCloggedDisrupter: MarshalDisrupterInput, MarshalClogExt => Clogged<MarshalDisrupterInput>,
    |inner, ext| Clogged::new(inner, ext.plan)
);

framed_fault!(
    /// A slowed disrupter input.
    FramedSlowedDisrupter: MarshalDisrupterInput, MarshalSlowExt => Slowed<MarshalDisrupterInput>,
    |inner, ext| Slowed::new(inner, ext.plan)
);

framed_fault!(
    /// A crashed disrupter input; every non-empty input has a crash.
    FramedCrashedDisrupter: MarshalDisrupterInput, MarshalCrashExt => Crashed<MarshalDisrupterInput>,
    |inner, ext| Crashed { inner, crash: ext.crash }
);

framed_fault!(
    /// A disrupter input under stacked fault plans.
    FramedCompoundDisrupter: MarshalDisrupterInput, MarshalCompoundExt => FaultEnvelope<MarshalDisrupterInput>,
    |inner, ext| FaultEnvelope::new(inner, ext.plans)
);

framed_fault!(
    /// A clogged Twins input.
    FramedCloggedTwins: MarshalTwinsInput, MarshalClogExt => Clogged<MarshalTwinsInput>,
    |inner, ext| Clogged::new(inner, ext.plan)
);

framed_fault!(
    /// A ring-workload disrupter input under stacked fault plans. Its ring
    /// stream is the whole input, capped at `MAX_RAW_BYTES`.
    FramedRingCompoundDisrupter: RingDisrupterInput, MarshalCompoundExt => FaultEnvelope<RingDisrupterInput>,
    |inner, ext| FaultEnvelope::new(inner, ext.plans)
);

framed_fault!(
    /// A clogged ring-workload disrupter input. Its ring stream is the whole
    /// input, capped at `MAX_RAW_BYTES`.
    FramedRingCloggedDisrupter: RingDisrupterInput, MarshalClogExt => Clogged<RingDisrupterInput>,
    |inner, ext| Clogged::new(inner, ext.plan)
);

framed_fault!(
    /// A clogged ring-workload Twins input. Its ring stream is the whole
    /// input, capped at `MAX_RAW_BYTES`.
    FramedRingCloggedTwins: RingTwinsInput, MarshalClogExt => Clogged<RingTwinsInput>,
    |inner, ext| Clogged::new(inner, ext.plan)
);

framed_fault!(
    /// A multi-epoch input under stacked fault plans.
    FramedMultiEpoch: MarshalMultiEpochInput, MarshalCompoundExt => FaultEnvelope<MarshalMultiEpochInput>,
    |inner, ext| FaultEnvelope::new(inner, ext.plans)
);

#[cfg(test)]
mod tests {
    use super::{
        super::{
            HeightOffset, MarshalMode, NotarizationBlockSplitScenarioInput,
            app::ApplicationChoice,
            input::{MarshalDisrupterExt, MarshalTwinsExt, NotarizationSplitExt},
            multi_epoch::MarshalMultiEpochExt,
            scenario::{DropRule, PreGstAction, Role, ScenarioTemplate},
        },
        *,
    };
    use crate::scenarios::input::{MarshalScenarioPrefixExt, MarshalScenarioPrefixInput};
    use commonware_consensus::{
        Handoff,
        types::{TermLength, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        N4F0C4, N4F1C3,
        fault_envelope::{CLOG_SUBSLOT, FaultEnvelope, SLOW_SUBSLOT, THIRD_SUBSLOT},
        network::ByzantinePolicy,
        strategy::StrategyChoice,
        utils::{Partition, SetPartition},
    };
    use std::{collections::BTreeSet, fmt::Debug};

    /// `count` inputs of `len` deterministic bytes each.
    fn inputs(len: usize, count: u64) -> impl Iterator<Item = Vec<u8>> {
        (0..count).map(move |index| {
            (0..len as u64)
                .map(|i| commonware_utils::rng::mix64(index * 100_000 + i) as u8)
                .collect()
        })
    }

    fn debug(value: &impl Debug) -> String {
        format!("{value:?}")
    }

    /// The fields of a disrupter input with the mild configuration.
    fn assert_mild_disrupter(input: &MarshalDisrupterInput) {
        assert_eq!(input.partition, Partition::Connected);
        assert!(!input.degraded_network);
        assert_eq!(input.degraded_victim, 3);
        assert_eq!(input.required_containers, 1);
        assert_eq!(input.term_length, TermLength::ONE);
        assert_eq!(input.optimistic_views, ViewDelta::zero());
        assert_eq!(input.handoff, Handoff::Wait);
        assert_eq!(input.height_offset, HeightOffset::Zero);
        assert_eq!(input.application, ApplicationChoice::AlwaysAccept);
        assert!(matches!(input.strategy, StrategyChoice::AnyScope));
        assert!(matches!(input.forwarding, ForwardPolicy::Disabled));
    }

    /// The tape of an all-zero input of `len` bytes with extensions of
    /// `prefix` bytes.
    fn zero_tape(len: usize, prefix: usize, tag: u8) -> Vec<u8> {
        let raw = vec![0u8; len];
        index_aligned_pad(&raw, raw.get(prefix..).unwrap_or_default(), tag)
    }

    #[test]
    fn every_config_extension_decodes_zero_to_its_mild_default() {
        fn check<E: MarshalConfigExt + Debug + PartialEq>() {
            assert_eq!(E::decode(&vec![0u8; E::LEN]), E::mild_default());
        }
        check::<MarshalDisrupterExt>();
        check::<MarshalMultiEpochExt>();
        check::<MarshalTwinsExt>();
        check::<MarshalScenarioPrefixExt>();
        check::<NotarizationSplitExt>();
    }

    #[test]
    fn the_disrupter_input_has_zero_baselines() {
        let empty = MarshalDisrupterInput::decode(&[]);
        assert_mild_disrupter(&empty);
        assert!(empty.raw_bytes.is_empty());
        let zero = MarshalDisrupterInput::decode(&[0; 6]);
        assert_mild_disrupter(&zero);
        assert_eq!(zero.raw_bytes, zero_tape(6, 6, MARSHAL_TAPE_PAD_TAG));
        let zero = MarshalDisrupterInput::decode(&[0; 14]);
        assert_mild_disrupter(&zero);
        assert_eq!(zero.raw_bytes, vec![0; 8]);
        for len in [0, 6, 14] {
            let raw = vec![0u8; len];
            let ring = RingDisrupterInput::decode(&raw);
            assert_eq!(ring.bytes, raw);
            assert_eq!(
                debug(&ring.base),
                debug(&MarshalDisrupterInput::decode(&raw))
            );
        }
    }

    #[test]
    fn the_twins_input_has_zero_baselines() {
        for (len, tape) in [
            (0, Vec::new()),
            (6, zero_tape(6, 6, MARSHAL_TAPE_PAD_TAG)),
            (14, vec![0; 8]),
        ] {
            let raw = vec![0u8; len];
            let input = MarshalTwinsInput::decode(&raw);
            assert_eq!(input.marshal, MarshalMode::StandardDeferred);
            assert_eq!(input.rounds, 1);
            assert_eq!(input.case_selector, 0);
            assert!(!input.sustained);
            assert!(matches!(input.strategy, StrategyChoice::AnyScope));
            assert_eq!(input.trailing_blocks, 1);
            assert!(matches!(input.forwarding, ForwardPolicy::Disabled));
            assert_eq!(input.floor, None);
            assert_eq!(input.term_length, TermLength::ONE);
            assert_eq!(input.optimistic_views, ViewDelta::zero());
            assert_eq!(input.handoff, Handoff::Wait);
            assert_eq!(input.raw_bytes, tape);
            let ring = RingTwinsInput::decode(&raw);
            assert_eq!(ring.bytes, raw);
            assert_eq!(debug(&ring.base), debug(&input));
        }
    }

    #[test]
    fn the_multi_epoch_input_has_zero_baselines() {
        for (len, tape) in [
            (0, Vec::new()),
            (8, zero_tape(8, 8, MARSHAL_TAPE_PAD_TAG)),
            (16, vec![0; 8]),
        ] {
            let input = MarshalMultiEpochInput::decode(&vec![0u8; len]);
            assert_eq!(
                (
                    input.epoch_length,
                    input.boundaries,
                    input.post_boundary_blocks,
                    input.prune_completed_epochs
                ),
                (2, 1, 1, false)
            );
            assert_eq!(input.base.required_containers, input.target_height().get());
            assert_eq!(input.base.raw_bytes, tape);
            let mut base = input.base.clone();
            base.required_containers = 1;
            assert_mild_disrupter(&base);
        }
    }

    #[test]
    fn the_scenario_prefix_input_has_zero_baselines() {
        for (len, tape) in [
            (0, Vec::new()),
            (5, zero_tape(5, 5, MARSHAL_TAPE_PAD_TAG)),
            (13, vec![0; 8]),
        ] {
            let input = MarshalScenarioPrefixInput::decode(&vec![0u8; len]);
            assert_eq!(input.config, N4F1C3);
            assert_eq!(input.partition, Partition::Connected);
            assert!(!input.degraded_network);
            assert_eq!(input.degraded_victim, 3);
            assert_eq!(input.required_containers, 1);
            assert!(matches!(input.forwarding, ForwardPolicy::Disabled));
            assert_eq!(input.raw_bytes, tape);
        }
    }

    #[test]
    fn the_split_scenario_input_has_zero_baselines() {
        for len in [0, 3, 11, 12] {
            let raw = vec![0u8; len];
            let input = NotarizationBlockSplitScenarioInput::decode(&raw);
            assert_eq!(input.template, ScenarioTemplate::SplitNotarization);
            assert!(matches!(input.forwarding, ForwardPolicy::SilentVoters));
            assert_eq!(input.byzantine_policy, ByzantinePolicy::ALL);
            assert!(input.actions.is_empty());
            let tape = match len {
                0 => Vec::new(),
                12 => vec![0; 8],
                _ => index_aligned_pad(&raw, raw.get(4..).unwrap_or_default(), SPLIT_TAPE_TAG),
            };
            assert_eq!(input.raw_bytes, tape);
        }
    }

    #[test]
    fn the_fault_wrappers_have_zero_baselines() {
        let empty = FramedCloggedDisrupter::decode(&[]).into_inner();
        assert!(empty.plan.is_empty());
        assert_mild_disrupter(&empty.inner);
        assert!(empty.inner.raw_bytes.is_empty());
        assert!(
            FramedSlowedDisrupter::decode(&[])
                .into_inner()
                .plan
                .is_empty()
        );
        assert_eq!(FramedCrashedDisrupter::decode(&[]).into_inner().crash, None);
        let envelope = FramedCompoundDisrupter::decode(&[]).into_inner();
        assert_eq!(envelope.axes.bits(), 0);
        assert!(FramedCloggedTwins::decode(&[]).into_inner().plan.is_empty());
        assert_eq!(FramedMultiEpoch::decode(&[]).into_inner().axes.bits(), 0);
        for (len, tape) in [
            (22, zero_tape(22, 22, MARSHAL_TAPE_PAD_TAG)),
            (30, vec![0; 8]),
        ] {
            let raw = vec![0u8; len];
            let slot = [0u8; PLAN_SLOT_BYTES];
            let clogged = FramedCloggedDisrupter::decode(&raw).into_inner();
            assert_mild_disrupter(&clogged.inner);
            assert_eq!(clogged.inner.raw_bytes, tape);
            assert_eq!(clogged.plan, ClogPlan::draw_some(&slot));
            let slowed = FramedSlowedDisrupter::decode(&raw).into_inner();
            assert_eq!(slowed.plan, SlowPlan::draw(&slot));
            let crashed = FramedCrashedDisrupter::decode(&raw).into_inner();
            assert_eq!(crashed.crash, Crash::draw(&slot));
            assert!(crashed.crash.is_some());
            let envelope = FramedCompoundDisrupter::decode(&raw).into_inner();
            assert_eq!(envelope.axes, Plans::from_slot(slot).axes);
            assert_eq!(debug(&envelope.inner), debug(&clogged.inner));
            let twins = FramedCloggedTwins::decode(&raw).into_inner();
            assert_eq!(debug(&twins.inner.raw_bytes), debug(&tape));
            let ring = FramedRingCompoundDisrupter::decode(&raw).into_inner();
            assert_eq!(ring.inner.bytes, raw);
            assert_eq!(debug(&ring.inner.base), debug(&clogged.inner));
        }
        let multi = FramedMultiEpoch::decode(&[0; 24]).into_inner();
        assert_eq!(
            multi.inner.base.raw_bytes,
            zero_tape(24, 24, MARSHAL_TAPE_PAD_TAG)
        );
        assert_eq!(multi.axes, Plans::from_slot([0; PLAN_SLOT_BYTES]).axes);
        let multi = FramedMultiEpoch::decode(&[0; 32]).into_inner();
        assert_eq!(multi.inner.base.raw_bytes, vec![0; 8]);
        assert_eq!(multi.axes, Plans::from_slot([0; PLAN_SLOT_BYTES]).axes);
    }

    /// Every extension value decoded from bytes encodes to bytes that decode
    /// to it.
    #[test]
    fn config_extensions_round_trip() {
        fn check<E: MarshalConfigExt + Debug + PartialEq>() {
            for raw in inputs(E::LEN, 2_000) {
                let ext = E::decode(&raw);
                let mut encoded = vec![0u8; E::LEN];
                ext.encode(&mut encoded);
                assert_eq!(E::decode(&encoded), ext, "{raw:?}");
            }
        }
        check::<MarshalDisrupterExt>();
        check::<MarshalMultiEpochExt>();
        check::<MarshalTwinsExt>();
        check::<MarshalScenarioPrefixExt>();
        check::<NotarizationSplitExt>();
    }

    #[test]
    fn plan_extensions_keep_their_slot() {
        fn check<P: MarshalPlanExt>() {
            for raw in inputs(PLAN_SLOT_BYTES, 200) {
                let slot: [u8; PLAN_SLOT_BYTES] = raw.try_into().unwrap();
                let mut encoded = [0u8; PLAN_SLOT_BYTES];
                P::decode_slot(&slot).encode_slot(&mut encoded);
                assert_eq!(encoded, slot);
            }
        }
        check::<MarshalClogExt>();
        check::<MarshalSlowExt>();
        check::<MarshalCrashExt>();
        check::<MarshalCompoundExt>();
    }

    /// Every decoded input, the empty and short ones included, encodes to
    /// bytes that decode to it, for every framed input type.
    #[test]
    fn framed_inputs_round_trip() {
        for len in [0, 1, 5, 13, 14, 16, 21, 22, 24, 29, 30, 31, 32, 64, 300] {
            for raw in inputs(len, 300) {
                macro_rules! check {
                    ($t:ty) => {{
                        let input = <$t>::decode(&raw);
                        assert_eq!(
                            debug(&<$t>::decode(&input.encode())),
                            debug(&input),
                            "{raw:?}"
                        );
                    }};
                }
                check!(MarshalDisrupterInput);
                check!(MarshalTwinsInput);
                check!(MarshalMultiEpochInput);
                check!(MarshalScenarioPrefixInput);
                check!(NotarizationBlockSplitScenarioInput);
                check!(RingDisrupterInput);
                check!(RingTwinsInput);
                check!(FramedCloggedDisrupter);
                check!(FramedSlowedDisrupter);
                check!(FramedCrashedDisrupter);
                check!(FramedCompoundDisrupter);
                check!(FramedCloggedTwins);
                check!(FramedRingCompoundDisrupter);
                check!(FramedRingCloggedDisrupter);
                check!(FramedRingCloggedTwins);
                check!(FramedMultiEpoch);
            }
        }
    }

    /// The empty input of every framed input type encodes to the empty input.
    #[test]
    fn empty_inputs_encode_to_the_empty_input() {
        assert!(MarshalDisrupterInput::decode(&[]).encode().is_empty());
        assert!(MarshalTwinsInput::decode(&[]).encode().is_empty());
        assert!(MarshalMultiEpochInput::decode(&[]).encode().is_empty());
        assert!(MarshalScenarioPrefixInput::decode(&[]).encode().is_empty());
        assert!(
            NotarizationBlockSplitScenarioInput::decode(&[])
                .encode()
                .is_empty()
        );
        assert!(RingDisrupterInput::decode(&[]).encode().is_empty());
        assert!(RingTwinsInput::decode(&[]).encode().is_empty());
        assert!(FramedCloggedDisrupter::decode(&[]).encode().is_empty());
        assert!(FramedSlowedDisrupter::decode(&[]).encode().is_empty());
        assert!(FramedCrashedDisrupter::decode(&[]).encode().is_empty());
        assert!(FramedCompoundDisrupter::decode(&[]).encode().is_empty());
        assert!(FramedCloggedTwins::decode(&[]).encode().is_empty());
        assert!(FramedRingCompoundDisrupter::decode(&[]).encode().is_empty());
        assert!(FramedRingCloggedDisrupter::decode(&[]).encode().is_empty());
        assert!(FramedRingCloggedTwins::decode(&[]).encode().is_empty());
        assert!(FramedMultiEpoch::decode(&[]).encode().is_empty());
    }

    /// A ring input longer than its stream encodes to bytes that keep both
    /// its stream and its whole tape.
    #[test]
    fn ring_inputs_round_trip_across_the_stream_cap() {
        for len in [
            MAX_RAW_BYTES - 1,
            MAX_RAW_BYTES,
            MAX_RAW_BYTES + 1,
            MAX_RAW_BYTES + 30,
        ] {
            let raw: Vec<u8> = inputs(len, 1).next().unwrap();
            let ring = RingDisrupterInput::decode(&raw);
            let again = RingDisrupterInput::decode(&ring.encode());
            assert_eq!(again.bytes, ring.bytes, "{len}");
            assert_eq!(debug(&again.base), debug(&ring.base), "{len}");
            let twins = RingTwinsInput::decode(&raw);
            let again = RingTwinsInput::decode(&twins.encode());
            assert_eq!(again.bytes, twins.bytes, "{len}");
            assert_eq!(debug(&again.base), debug(&twins.base), "{len}");
            let clogged = FramedRingCloggedDisrupter::decode(&raw);
            assert_eq!(
                debug(&FramedRingCloggedDisrupter::decode(&clogged.encode())),
                debug(&clogged),
                "{len}"
            );
            let compound = FramedRingCompoundDisrupter::decode(&raw);
            assert_eq!(
                debug(&FramedRingCompoundDisrupter::decode(&compound.encode())),
                debug(&compound),
                "{len}"
            );
        }
    }

    /// `encode` panics on fields no input decodes to.
    #[test]
    fn unrepresentable_fields_do_not_encode() {
        fn message(encode: impl FnOnce() -> Vec<u8>) -> String {
            let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(encode))
                .expect_err("no input decodes to these fields");
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_owned())
                })
                .unwrap_or_default()
        }
        let disrupter = MarshalDisrupterInput::decode(&[0; 14]);
        let split = NotarizationBlockSplitScenarioInput::decode(&[0; 12]);
        let long = RingDisrupterInput::decode(&[0; MAX_RAW_BYTES]);
        let multi = MarshalMultiEpochInput::decode(&[0; 16]);
        type Case = (&'static str, Box<dyn FnOnce() -> Vec<u8>>);
        let cases: [Case; 14] = [
            ("degraded links on", {
                let input = MarshalDisrupterInput {
                    partition: Partition::Static(SetPartition::n4(1)),
                    degraded_network: true,
                    ..disrupter.clone()
                };
                Box::new(move || input.encode())
            }),
            ("degraded victim 4", {
                let input = MarshalDisrupterInput {
                    degraded_victim: 4,
                    ..disrupter.clone()
                };
                Box::new(move || input.encode())
            }),
            ("no input has a tape of 3 bytes", {
                let input = MarshalDisrupterInput {
                    raw_bytes: vec![0; 3],
                    ..disrupter.clone()
                };
                Box::new(move || input.encode())
            }),
            ("only the empty input has an empty tape", {
                let input = MarshalDisrupterInput {
                    raw_bytes: Vec::new(),
                    required_containers: 2,
                    ..disrupter.clone()
                };
                Box::new(move || input.encode())
            }),
            ("the empty input has no plan slot", {
                let input = MarshalDisrupterInput::decode(&[]);
                Box::new(move || FramedCloggedDisrupter::encode_with_slot(&input, &[0; 16]))
            }),
            ("degraded links on", {
                let mut input = MarshalScenarioPrefixInput::decode(&[0; 13]);
                input.partition = Partition::Static(SetPartition::n4(1));
                input.degraded_network = true;
                Box::new(move || input.encode())
            }),
            ("17 actions", {
                let mut input = split.clone();
                input.actions = vec![PreGstAction::DisableDrop(DropRule::HolderNotarizeSplit); 17];
                Box::new(move || input.encode())
            }),
            ("advance of 5001 ms", {
                let mut input = split.clone();
                input.actions = vec![PreGstAction::AdvanceTime(5_001)];
                Box::new(move || input.encode())
            }),
            ("latency of 5001 ms", {
                let mut input = split.clone();
                input.actions = vec![PreGstAction::SetLink {
                    from: Role::HolderA,
                    to: Role::Victim,
                    latency_ms: 5_001,
                }];
                Box::new(move || input.encode())
            }),
            ("the stream does not decode to this input", {
                let input = RingDisrupterInput {
                    bytes: vec![0; MAX_RAW_BYTES],
                    base: disrupter.clone(),
                };
                Box::new(move || input.encode())
            }),
            ("the stream does not decode to this input", {
                let mut input = long.clone();
                input.bytes[MarshalDisrupterExt::LEN] = 0xff;
                Box::new(move || input.encode())
            }),
            ("the stream does not decode to this input", {
                let mut input = long.clone();
                input.bytes.push(0xaa);
                Box::new(move || input.encode())
            }),
            ("required containers 2 other than the target height 6", {
                let mut input = multi.clone();
                input.boundaries = 3;
                Box::new(move || input.encode())
            }),
            ("required containers 99 other than the target height", {
                let mut input = MarshalMultiEpochInput::decode(&[]);
                input.base.required_containers = 99;
                Box::new(move || input.encode())
            }),
        ];
        for (expected, encode) in cases {
            let message = message(encode);
            assert!(message.starts_with(expected), "{expected}: {message}");
        }
    }

    /// A mutation of one sub-slot of a compound plan slot changes no other
    /// axis, no extension and not the tape.
    #[test]
    fn a_plan_sub_slot_mutation_changes_only_its_axis() {
        type Compound = MarshalSlottedFramed<(MarshalDisrupterExt,), MarshalCompoundExt>;
        let start = MarshalDisrupterExt::LEN;
        let third = |plans: &Plans| FaultEnvelope::new((), plans.clone()).third(0);
        for mut raw in inputs(Compound::PREFIX_LEN + MIN_TAPE_LEN, 50) {
            // Every axis.
            raw[start] = 6;
            let base = Compound::decode(&raw);
            assert_eq!(base.plan.plans.axes.bits(), 7);
            for (axis, range) in [CLOG_SUBSLOT, SLOW_SUBSLOT, THIRD_SUBSLOT]
                .into_iter()
                .enumerate()
            {
                for index in range {
                    let mut mutated = raw.clone();
                    mutated[start + index] ^= 0xff;
                    let after = Compound::decode(&mutated);
                    assert_eq!(after.extensions, base.extensions);
                    assert_eq!(after.tape, base.tape);
                    assert_eq!(after.plan.plans.axes, base.plan.plans.axes);
                    if axis != 0 {
                        assert_eq!(after.plan.plans.clogs, base.plan.plans.clogs, "{index}");
                    }
                    if axis != 1 {
                        assert_eq!(after.plan.plans.slow, base.plan.plans.slow, "{index}");
                    }
                    if axis != 2 {
                        assert_eq!(third(&after.plan.plans), third(&base.plan.plans), "{index}");
                    }
                }
            }
        }
    }

    #[test]
    fn split_scenario_actions_round_trip_and_stop_at_a_truncated_action() {
        let actions = vec![
            PreGstAction::AdvanceTime(1_234),
            PreGstAction::RemoveLink {
                from: Role::HolderA,
                to: Role::Victim,
            },
            PreGstAction::SetLink {
                from: Role::Byzantine,
                to: Role::HolderB,
                latency_ms: 4_321,
            },
            PreGstAction::EnableDrop(DropRule::HolderNotarizeSplit),
            PreGstAction::DisableDrop(DropRule::VictimNotarizationRebroadcast),
        ];
        let input = NotarizationBlockSplitScenarioInput {
            raw_bytes: (1..=9).collect(),
            template: ScenarioTemplate::Connected,
            actions: actions.clone(),
            byzantine_policy: ByzantinePolicy {
                omit_future_notarize_votes: true,
                ignore_inbound_notarize_votes: false,
                omit_certificate_announcements: true,
                omit_notarized_responses: false,
            },
            forwarding: ForwardPolicy::SilentLeader,
        };
        let encoded = input.encode();
        assert_eq!(
            debug(&NotarizationBlockSplitScenarioInput::decode(&encoded)),
            debug(&input)
        );
        // A count past the actions present: a set-link action whose latency
        // bytes are missing is dropped, and its bytes stay in the tape.
        let mut truncated = encoded[..4].to_vec();
        truncated[3] = 2;
        truncated.extend_from_slice(&[0, 0x10, 0x00]);
        truncated.extend_from_slice(&[50, 1, 2]);
        let decoded = NotarizationBlockSplitScenarioInput::decode(&truncated);
        assert_eq!(
            debug(&decoded.actions),
            debug(&vec![PreGstAction::AdvanceTime(0x10)])
        );
        assert_eq!(
            decoded.raw_bytes,
            index_aligned_pad(&truncated, &[50, 1, 2], SPLIT_TAPE_TAG)
        );
    }

    /// The forged-run band decodes as a connected band with its drawn
    /// containers and degraded links, which a runner that forges no height
    /// runs; only `forge` pins the forged run, and it changes no other input.
    #[test]
    fn a_forged_band_keeps_its_drawn_fields_until_forged() {
        // Band 3, degraded draw 7, victim selector 0; 5 containers.
        let mut raw = [0u8; 14];
        raw[0] = 3 | (7 << 3);
        raw[2] = 4;
        let input = MarshalDisrupterInput::decode(&raw);
        assert_eq!(input.height_offset, HeightOffset::ForgedRun);
        assert_eq!(input.partition, Partition::Connected);
        assert!(input.degraded_network);
        assert_eq!(input.required_containers, 5);
        let forged = input.clone().forge();
        assert_eq!(forged.required_containers, super::super::MAX_REQUIRED);
        assert_eq!(forged.height_offset, HeightOffset::Two);
        assert!(!forged.degraded_network);
        assert_eq!(debug(&forged.strategy), debug(&input.strategy));
        // The same bytes on band 0 are an ordinary connected run that `forge`
        // leaves alone.
        raw[0] = 7 << 3;
        let plain = MarshalDisrupterInput::decode(&raw);
        assert_eq!(plain.height_offset, HeightOffset::Zero);
        assert!(plain.degraded_network);
        assert_eq!(debug(&plain.clone().forge()), debug(&plain));
        // Both encode back to themselves.
        for input in [input, plain] {
            let bytes = input.encode();
            assert_eq!(debug(&MarshalDisrupterInput::decode(&bytes)), debug(&input));
        }
    }

    #[test]
    fn disrupter_fields_reach_every_value() {
        let mut required = BTreeSet::new();
        let mut victims = BTreeSet::new();
        let mut strategies = BTreeSet::new();
        let mut mutations = BTreeSet::new();
        let mut handoffs = [0usize; 3];
        for byte in 0..=u8::MAX {
            let mut raw = [0u8; 14];
            raw[0] = byte;
            let input = MarshalDisrupterInput::decode(&raw);
            let forged = byte & 0x07 == 3;
            assert_eq!(
                forged,
                input.height_offset == HeightOffset::ForgedRun,
                "{byte}"
            );
            let run = input.clone().forge();
            assert_eq!(
                forged,
                run.required_containers == super::super::MAX_REQUIRED
                    && run.height_offset == HeightOffset::Two
                    && !run.degraded_network,
                "{byte}"
            );
            victims.insert(input.degraded_victim);
            raw = [0; 14];
            raw[2] = byte;
            required.insert(MarshalDisrupterInput::decode(&raw).required_containers);
            raw = [0; 14];
            raw[2] = 18;
            raw[3] = byte;
            raw[4] = byte;
            let input = MarshalDisrupterInput::decode(&raw);
            strategies.insert(
                debug(&input.strategy)
                    .split([' ', '{'])
                    .next()
                    .map(str::to_owned),
            );
            if let StrategyChoice::HeaderScope { mutation, .. } = input.strategy {
                mutations.insert(debug(&mutation));
            }
            raw = [0; 14];
            raw[5] = byte;
            match MarshalDisrupterInput::decode(&raw).handoff {
                Handoff::Wait => handoffs[0] += 1,
                Handoff::Stage(()) => handoffs[1] += 1,
                Handoff::Vote(()) => handoffs[2] += 1,
            }
        }
        assert_eq!(required, (1..=19).collect());
        assert_eq!(victims, BTreeSet::from([1, 2, 3]));
        assert_eq!(strategies.len(), 4);
        assert_eq!(mutations.len(), 3);
        assert_eq!(handoffs, [86, 85, 85]);
    }

    #[test]
    fn twins_fields_reach_every_value() {
        let mut floors = BTreeSet::new();
        let mut cases = BTreeSet::new();
        let mut floored = 0;
        for byte in 0..=u8::MAX {
            let mut raw = [0u8; 14];
            raw[0] = byte;
            let expected = if byte & 1 == 0 {
                MarshalMode::StandardDeferred
            } else {
                MarshalMode::StandardInline
            };
            assert_eq!(MarshalTwinsInput::decode(&raw).marshal, expected);
            raw = [0; 14];
            raw[1] = byte;
            cases.insert(MarshalTwinsInput::decode(&raw).case_selector);
            raw = [0; 14];
            raw[3] = byte;
            if let Some(floor) = MarshalTwinsInput::decode(&raw).floor {
                floored += 1;
                floors.insert((floor.slot, floor.height));
            }
        }
        assert_eq!(floored, 64);
        assert_eq!(floors.len(), 3 * 6);
        assert_eq!(cases, (0..=63).collect());
    }

    #[test]
    fn scenario_prefix_victims_are_honest_validators() {
        let mut adversarial = BTreeSet::new();
        let mut honest = BTreeSet::new();
        for bits in 0..4u8 {
            let mut raw = [0u8; 13];
            raw[3] = bits << 5;
            adversarial.insert(MarshalScenarioPrefixInput::decode(&raw).degraded_victim);
            raw[1] = 1;
            let input = MarshalScenarioPrefixInput::decode(&raw);
            assert_eq!(input.config, N4F0C4);
            honest.insert(input.degraded_victim);
        }
        assert_eq!(adversarial, BTreeSet::from([1, 2, 3]));
        assert_eq!(honest, BTreeSet::from([0, 1, 2, 3]));
    }

    /// At every boundary length the input decodes with a tape of at least
    /// eight bytes, and the literal bytes keep their places.
    #[test]
    fn short_inputs_keep_their_literal_bytes() {
        for prefix in [6, 22] {
            for len in [
                1,
                prefix - 1,
                prefix,
                prefix + 1,
                prefix + 7,
                prefix + 8,
                64,
            ] {
                for raw in inputs(len, 20) {
                    let tape = if prefix == 6 {
                        MarshalDisrupterInput::decode(&raw).raw_bytes
                    } else {
                        FramedCloggedDisrupter::decode(&raw)
                            .into_inner()
                            .inner
                            .raw_bytes
                    };
                    assert!(tape.len() >= MIN_TAPE_LEN);
                    let literal = raw.get(prefix..).unwrap_or_default();
                    assert_eq!(
                        &tape[..literal.len().min(tape.len())],
                        &literal[..literal.len().min(tape.len())]
                    );
                    let mut region = [0u8; 6];
                    super::region(&raw, 0, &mut region, 0x45);
                    let kept = raw.len().min(6);
                    assert_eq!(&region[..kept], &raw[..kept]);
                }
            }
        }
        // Two short inputs differ in their tapes.
        let tapes: BTreeSet<_> = (0..=u8::MAX)
            .map(|byte| MarshalDisrupterInput::decode(&[byte]).raw_bytes)
            .collect();
        assert_eq!(tapes.len(), 256);
    }

    /// On a normal input, a change to one extension or to the slot leaves
    /// every other extension, the slot and the tape as they were.
    #[test]
    fn a_mutation_stays_in_its_region() {
        type Disrupter = MarshalFramed<(MarshalDisrupterExt,)>;
        for len in [Disrupter::PREFIX_LEN + MIN_TAPE_LEN, 64] {
            for raw in inputs(len, 50) {
                let base = Disrupter::decode(&raw);
                for index in 0..len {
                    let mut mutated = raw.clone();
                    mutated[index] ^= 0xff;
                    let after = Disrupter::decode(&mutated);
                    if index < Disrupter::PREFIX_LEN {
                        assert_eq!(after.tape, base.tape);
                    } else {
                        assert_eq!(after.extensions, base.extensions);
                    }
                }
            }
        }
        type Multi =
            MarshalSlottedFramed<(MarshalMultiEpochExt, MarshalDisrupterExt), MarshalCompoundExt>;
        for len in [32, 64] {
            for raw in inputs(len, 50) {
                let base = Multi::decode(&raw);
                for index in 0..Multi::PREFIX_LEN {
                    let mut mutated = raw.clone();
                    mutated[index] ^= 0xff;
                    let after = Multi::decode(&mutated);
                    assert_eq!(after.tape, base.tape);
                    if index >= 2 {
                        assert_eq!(after.extensions.0, base.extensions.0);
                    }
                    if !(2..8).contains(&index) {
                        assert_eq!(after.extensions.1, base.extensions.1);
                    }
                    if index < 8 {
                        assert_eq!(after.plan, base.plan);
                    }
                }
            }
        }
    }
}
