//! The composable static-extension input format of the stateful targets.
//!
//! A framed input is a fixed list of typed config extensions, each at a fixed
//! offset from byte 0, and then the run's byte tape. No tag or length goes on
//! the wire, so a mutation of one field never shifts another. The extensions
//! live beside the inputs that read them ([`super::input`],
//! `multi_epoch::MultiEpochExt`, `net_faults::NetFaultsExt`,
//! `cluster_n7::ClusterExt`).
//!
//! With `P` the length of the extensions, an input decodes by its length:
//!
//! - The empty input gives every config extension its mild default, every plan
//!   extension its empty baseline, and an empty tape.
//! - A short input (`1 <= len < P + MIN_TAPE_LEN`) fills each region it does
//!   not cover from a [`FuzzRng`] over the input XOR the region's tag, then
//!   puts back the literal bytes that do cover it. Its tape has
//!   [`MIN_TAPE_LEN`] bytes.
//! - A normal input (`len >= P + MIN_TAPE_LEN`) reads every region literally;
//!   the tape is the rest of the input, capped at [`MAX_RAW_BYTES`].

use super::input::MAX_RAW_BYTES;
use commonware_utils::FuzzRng;
use rand::Rng as _;

/// The fewest tape bytes a non-empty input gets.
pub(crate) const MIN_TAPE_LEN: usize = 8;

/// The longest config extension.
pub(crate) const MAX_CONFIG_LEN: usize = 8;

/// The bytes of a plan extension's slot.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub(crate) const PLAN_SLOT_BYTES: usize = 16;

/// The tag of the bytes that complete the tape of a short framed input.
pub(crate) const TAPE_PAD_TAG: u8 = 0x3e;

/// The tag of the bytes that complete the tape of a short probe input.
pub(crate) const PROBE_TAPE_TAG: u8 = 0x3f;

/// A bit-packed configuration extension.
///
/// `Self::decode(&[0; Self::LEN])` is `Self::mild_default()`, and decoding the
/// bytes `encode` writes gives the same value back.
pub(crate) trait ConfigExtension: Sized {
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

/// A fixed list of config extensions, laid out one after another from offset
/// 0. Implemented for tuples of 1 to 6 extensions.
pub(crate) trait ConfigTuple: Sized {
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

/// The extension `E` of the non-empty input `raw` at `offset`.
pub(crate) fn extension<E: ConfigExtension>(raw: &[u8], offset: usize) -> E {
    const { assert!(E::LEN <= MAX_CONFIG_LEN) };
    let mut bytes = [0u8; MAX_CONFIG_LEN];
    let bytes = &mut bytes[..E::LEN];
    region(raw, offset, bytes, E::FALLBACK_TAG);
    E::decode(bytes)
}

/// [`MIN_TAPE_LEN`] bytes from a [`FuzzRng`] over `raw` XOR `tag`, with the
/// first bytes of `literal` in place at the start: the tape of a short input
/// whose literal tape bytes are `literal`.
pub(crate) fn index_aligned_pad(raw: &[u8], literal: &[u8], tag: u8) -> Vec<u8> {
    let mut tape = vec![0u8; MIN_TAPE_LEN];
    FuzzRng::new(raw.iter().map(|byte| byte ^ tag).collect()).fill_bytes(&mut tape);
    let kept = literal.len().min(MIN_TAPE_LEN);
    tape[..kept].copy_from_slice(&literal[..kept]);
    tape
}

/// The tape of the non-empty input `raw` with extensions of `prefix` bytes.
fn tape(raw: &[u8], prefix: usize) -> Vec<u8> {
    let literal = raw.get(prefix..).unwrap_or_default();
    if literal.len() >= MIN_TAPE_LEN {
        literal[..literal.len().min(MAX_RAW_BYTES)].to_vec()
    } else {
        index_aligned_pad(raw, literal, TAPE_PAD_TAG)
    }
}

macro_rules! config_tuple {
    ($($ext:ident),+) => {
        impl<$($ext: ConfigExtension),+> ConfigTuple for ($($ext,)+) {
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
                    $ext.encode(&mut out[offset..offset + <$ext as ConfigExtension>::LEN]);
                    offset += <$ext as ConfigExtension>::LEN;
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

/// A framed input of the config extensions `C` and the tape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FramedInput<C> {
    /// The extensions.
    pub(crate) extensions: C,
    /// The tape: empty for the empty input, at least [`MIN_TAPE_LEN`] bytes
    /// otherwise.
    pub(crate) tape: Vec<u8>,
}

impl<C: ConfigTuple> FramedInput<C> {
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
            tape: tape(raw, Self::PREFIX_LEN),
        }
    }

    /// The extensions and then the tape. Decodes back to `self` when the tape
    /// has [`MIN_TAPE_LEN`] to [`MAX_RAW_BYTES`] bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; Self::PREFIX_LEN];
        self.extensions.encode_into(&mut out);
        out.extend_from_slice(&self.tape);
        out
    }
}

/// Implements `Arbitrary` for inputs that decode with `decode(&[u8])`: the
/// input is every byte left.
macro_rules! framed_arbitrary {
    ($($input:ty),+ $(,)?) => {$(
        impl<'a> arbitrary::Arbitrary<'a> for $input {
            fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
                Ok(Self::decode(u.bytes(u.len())?))
            }

            fn arbitrary_take_rest(u: arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
                Ok(Self::decode(u.take_rest()))
            }
        }
    )+};
}
pub(crate) use framed_arbitrary;

/// A fault-plan extension drawn from a raw slot of [`PLAN_SLOT_BYTES`].
///
/// The empty input gives the empty baseline; any other input decodes its slot,
/// all-zero or not. The value keeps the slot, so `encode_slot` writes the
/// bytes it was decoded from.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub(crate) trait PlanExtension: Sized {
    /// Mixed into a short input to complete the slot.
    const FALLBACK_TAG: u8;

    /// The value of the empty input.
    fn empty_baseline() -> Self;

    /// Decodes a slot.
    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self;

    /// Writes the slot.
    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]);
}

/// A framed input of the config extensions `C`, one plan extension `P` right
/// after them, and the tape.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SlottedFramedInput<C, P> {
    /// The config extensions.
    pub(crate) extensions: C,
    /// The plan extension.
    pub(crate) plan: P,
    /// The tape: empty for the empty input, at least [`MIN_TAPE_LEN`] bytes
    /// otherwise.
    pub(crate) tape: Vec<u8>,
}

#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
impl<C: ConfigTuple, P: PlanExtension> SlottedFramedInput<C, P> {
    /// The length of the extensions and the slot; the tape starts here.
    pub(crate) const PREFIX_LEN: usize = C::LEN + PLAN_SLOT_BYTES;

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
            tape: tape(raw, Self::PREFIX_LEN),
        }
    }

    /// The extensions, the slot and then the tape. Decodes back to `self`
    /// when the tape has [`MIN_TAPE_LEN`] to [`MAX_RAW_BYTES`] bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; Self::PREFIX_LEN];
        self.extensions.encode_into(&mut out[..C::LEN]);
        let mut slot = [0u8; PLAN_SLOT_BYTES];
        self.plan.encode_slot(&mut slot);
        out[C::LEN..].copy_from_slice(&slot);
        out.extend_from_slice(&self.tape);
        out
    }
}

/// A framed input that `NetFaults` pairs with its plan slot.
#[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
pub(crate) trait FramedInner: Sized {
    /// The input's config extensions.
    type Config: ConfigTuple;

    /// The input of decoded extensions and a tape.
    fn from_framed(framed: FramedInput<Self::Config>) -> Self;

    /// The input's extensions and tape.
    fn into_framed(self) -> FramedInput<Self::Config>;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use arbitrary::{Arbitrary, Unstructured};
    use rand::RngExt as _;
    use std::{collections::BTreeSet, fmt, ops::Range};

    /// The `len` bytes the format defines for the region at `offset` of a
    /// short input under fallback tag `tag`: a `FuzzRng` over every input byte
    /// XOR `tag`, then the literal bytes in place.
    pub(crate) fn defined_region(raw: &[u8], offset: usize, len: usize, tag: u8) -> Vec<u8> {
        let mut region = vec![0u8; len];
        FuzzRng::new(raw.iter().map(|byte| byte ^ tag).collect()).fill_bytes(&mut region);
        for (place, byte) in region.iter_mut().zip(raw.iter().skip(offset)) {
            *place = *byte;
        }
        region
    }

    /// `len` bytes of `rng`.
    pub(crate) fn random_bytes(rng: &mut impl rand::Rng, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        rng.fill_bytes(&mut data);
        data
    }

    /// Checks a config extension: all-zero bytes decode to its mild default,
    /// which encodes to all-zero bytes, and every value decoded from any bytes
    /// encodes to bytes that decode back to it. Extensions of at most two
    /// bytes are checked on every byte string.
    pub(crate) fn extension_round_trips<E: ConfigExtension + PartialEq + fmt::Debug>() {
        let zeros = vec![0u8; E::LEN];
        assert_eq!(E::decode(&zeros), E::mild_default());
        let mut out = vec![0xffu8; E::LEN];
        E::mild_default().encode(&mut out);
        assert_eq!(out, zeros);

        let check = |bytes: &[u8]| {
            let value = E::decode(bytes);
            let mut encoded = vec![0u8; E::LEN];
            value.encode(&mut encoded);
            assert_eq!(E::decode(&encoded), value, "{bytes:?}");
        };
        if E::LEN <= 2 {
            for word in 0..1u32 << (8 * E::LEN) {
                check(&word.to_le_bytes()[..E::LEN]);
            }
        } else {
            let mut rng = commonware_utils::test_rng();
            for _ in 0..4_096 {
                check(&random_bytes(&mut rng, E::LEN));
            }
        }
    }

    /// A target input under test.
    pub(crate) trait Framed: for<'a> Arbitrary<'a> {
        /// The bytes before the tape of an input without events.
        const PREFIX: usize;
        /// Whether the tape of a normal input starts at `PREFIX`.
        const FIXED: bool = true;
        /// The tag that completes the tape of a short input.
        const TAPE_TAG: u8 = TAPE_PAD_TAG;
        /// The most bytes a variable section between the prefix and the tape
        /// can take.
        const MAX_VARIABLE: usize = 0;

        /// Decodes `raw`.
        fn decode(raw: &[u8]) -> Self;

        /// The canonical bytes of this input, decoded from `raw`.
        fn encode_from(&self, raw: &[u8]) -> Vec<u8>;

        /// The decoded tape.
        fn tape(&self) -> Vec<u8>;

        /// Whether this input decoded the same plans as `other`; inputs
        /// without plans have none to differ in. The canonical bytes of a plan
        /// slot are its input bytes, so they do not show the plans.
        fn same_plans(&self, _other: &Self) -> bool {
            true
        }
    }

    /// Checks the format's contract on `T`: the zero baselines, canonical
    /// round trips of normal inputs, the `Arbitrary` entry points and the tape
    /// cap.
    pub(crate) fn framed_contract<T: Framed>() {
        let prefix = T::PREFIX;
        let empty = T::decode(&[]);
        assert!(empty.tape().is_empty());
        assert_eq!(empty.encode_from(&[]), vec![0u8; prefix]);

        let zeros = vec![0u8; prefix];
        let short = T::decode(&zeros);
        let tape = defined_region(&zeros, prefix, MIN_TAPE_LEN, T::TAPE_TAG);
        assert_eq!(short.tape(), tape);
        assert_ne!(short.tape(), [0; MIN_TAPE_LEN]);
        assert_eq!(short.encode_from(&zeros)[..prefix], zeros);

        let zeros = vec![0u8; prefix + MIN_TAPE_LEN];
        assert_eq!(T::decode(&zeros).encode_from(&zeros), zeros);

        let mut rng = commonware_utils::test_rng();
        for _ in 0..512 {
            let len = rng.random_range(prefix + MIN_TAPE_LEN..prefix + 96);
            let raw = random_bytes(&mut rng, len);
            let input = T::decode(&raw);
            if T::FIXED {
                assert_eq!(input.tape(), &raw[prefix..]);
            }
            let encoded = input.encode_from(&raw);
            let again = T::decode(&encoded);
            assert_eq!(again.tape(), input.tape());
            assert_eq!(again.encode_from(&encoded), encoded);
            assert!(again.same_plans(&input));
        }

        for len in 0..prefix + 48 {
            let raw = random_bytes(&mut rng, len);
            let input = T::decode(&raw);
            let decoded = input.encode_from(&raw);
            let mut u = Unstructured::new(&raw);
            let arbitrary = T::arbitrary(&mut u).expect("every input decodes");
            assert!(u.is_empty(), "{len} bytes left bytes unread");
            assert_eq!(arbitrary.encode_from(&raw), decoded);
            assert!(arbitrary.same_plans(&input));
            let rest = T::arbitrary_take_rest(Unstructured::new(&raw)).expect("decodes");
            assert_eq!(rest.encode_from(&raw), decoded);
            assert!(rest.same_plans(&input));
        }

        // Every byte string of this length has at least `MAX_RAW_BYTES` tape
        // bytes left after its variable section.
        let raw = random_bytes(&mut rng, prefix + T::MAX_VARIABLE + MAX_RAW_BYTES + 64);
        let input = T::decode(&raw);
        assert_eq!(input.tape().len(), MAX_RAW_BYTES);
        if T::FIXED {
            assert_eq!(input.tape(), &raw[prefix..prefix + MAX_RAW_BYTES]);
        }
    }

    /// The input lengths at the boundaries of an input with `prefix` bytes
    /// before its tape.
    fn boundary_lengths(prefix: usize) -> [usize; 7] {
        [
            1,
            prefix - 1,
            prefix,
            prefix + 1,
            prefix + MIN_TAPE_LEN - 1,
            prefix + MIN_TAPE_LEN,
            64,
        ]
    }

    /// Checks that the canonical bytes of every region of `regions`, and the
    /// tape, vary across inputs of each boundary length of `T`, and that on
    /// normal inputs whose tape is literal a mutation of one region, or of the
    /// tape, changes no canonical byte outside it and no decoded plan. Plan
    /// slots are not regions here: their canonical bytes are their input
    /// bytes.
    pub(crate) fn boundary_reach_and_locality<T: Framed>(regions: &[Range<usize>]) {
        let mut rng = commonware_utils::test_rng();
        for len in boundary_lengths(T::PREFIX) {
            let mut seen = vec![BTreeSet::new(); regions.len()];
            let mut tapes = BTreeSet::new();
            for _ in 0..2_048 {
                let raw = random_bytes(&mut rng, len);
                let input = T::decode(&raw);
                let encoded = input.encode_from(&raw);
                for (values, region) in seen.iter_mut().zip(regions) {
                    values.insert(encoded[region.clone()].to_vec());
                }
                tapes.insert(input.tape());
            }
            for (values, region) in seen.iter().zip(regions) {
                assert!(values.len() > 1, "{len} bytes: {region:?} is fixed");
            }
            assert!(tapes.len() > 1, "{len} bytes: the tape is fixed");

            if len < T::PREFIX + MIN_TAPE_LEN {
                continue;
            }
            let mut checked = 0;
            for _ in 0..256 {
                let raw = random_bytes(&mut rng, len);
                let input = T::decode(&raw);
                // A completed tape depends on every input byte.
                if input.tape() != raw[raw.len() - input.tape().len()..] {
                    continue;
                }
                checked += 1;
                let encoded = input.encode_from(&raw);
                for region in regions {
                    let mut other = raw.clone();
                    other[rng.random_range(region.clone())] ^= rng.random_range(1..=u8::MAX);
                    let decoded = T::decode(&other);
                    assert!(decoded.same_plans(&input), "{region:?} moved a plan");
                    let moved = decoded.encode_from(&other);
                    assert_eq!(moved.len(), encoded.len());
                    for index in (0..encoded.len()).filter(|index| !region.contains(index)) {
                        assert_eq!(moved[index], encoded[index], "{region:?} moved {index}");
                    }
                }
                let tape_start = encoded.len() - input.tape().len();
                let mut other = raw.clone();
                *other.last_mut().unwrap() ^= rng.random_range(1..=u8::MAX);
                let decoded = T::decode(&other);
                assert!(decoded.same_plans(&input), "the tape moved a plan");
                let moved = decoded.encode_from(&other);
                assert_eq!(moved[..tape_start], encoded[..tape_start]);
            }
            assert!(checked > 0, "{len} bytes: no input has a literal tape");
        }
    }

    /// No two fallback tags, tape tags or tape-stream tags are equal.
    #[test]
    fn framing_tags_are_unique_and_disjoint() {
        use super::super::input::{
            DatabaseExt, DbSyncExt, ProbeHeaderExt, PruneExt, RestartsExt, RunBaseExt,
            StateSyncExt, TwinsExt,
        };

        let mut tags = vec![
            RunBaseExt::FALLBACK_TAG,
            DatabaseExt::FALLBACK_TAG,
            PruneExt::<false>::FALLBACK_TAG,
            RestartsExt::FALLBACK_TAG,
            TwinsExt::FALLBACK_TAG,
            StateSyncExt::FALLBACK_TAG,
            DbSyncExt::FALLBACK_TAG,
            ProbeHeaderExt::FALLBACK_TAG,
            TAPE_PAD_TAG,
            PROBE_TAPE_TAG,
            super::super::stack::PIPELINE_TAG,
            super::super::sizes::SIZES_TAG,
        ];
        assert_eq!(
            PruneExt::<true>::FALLBACK_TAG,
            PruneExt::<false>::FALLBACK_TAG
        );
        #[cfg(feature = "stateful-cert-mock-rollback-db")]
        tags.push(super::super::rollback::ROLLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-multi-epoch")]
        tags.push(super::super::multi_epoch::MultiEpochExt::FALLBACK_TAG);
        #[cfg(feature = "stateful-cert-mock-cluster-n7")]
        tags.extend([
            super::super::cluster_n7::ClusterExt::FALLBACK_TAG,
            commonware_consensus_fuzz_core::disrupter::PLAN_TAG,
        ]);
        #[cfg(feature = "stateful-cert-mock-restarts-db-clog")]
        tags.extend([
            super::super::net_faults::NetFaultsExt::FALLBACK_TAG,
            commonware_consensus_fuzz_core::clog::PLAN_TAG,
            commonware_consensus_fuzz_core::slow::PLAN_TAG,
        ]);
        let unique: BTreeSet<u8> = tags.iter().copied().collect();
        assert_eq!(unique.len(), tags.len(), "{tags:02x?}");
    }

    /// A short region keeps its literal bytes and completes the rest from the
    /// tagged input; a covered region is copied.
    #[test]
    fn regions_and_tapes_follow_the_length_rules() {
        let mut rng = commonware_utils::test_rng();
        for len in 1..40 {
            let raw = random_bytes(&mut rng, len);
            for offset in 0..len + 2 {
                let mut out = [0u8; 16];
                region(&raw, offset, &mut out, 0x30);
                assert_eq!(out.to_vec(), defined_region(&raw, offset, 16, 0x30));
            }
            for prefix in 0..len + 2 {
                let expected = if len >= prefix + MIN_TAPE_LEN {
                    raw[prefix..].to_vec()
                } else {
                    defined_region(&raw, prefix, MIN_TAPE_LEN, TAPE_PAD_TAG)
                };
                assert_eq!(tape(&raw, prefix), expected);
            }
        }
        // The same short input completes its regions differently under
        // different tags.
        let mut one = [0u8; 8];
        let mut other = [0u8; 8];
        region(&[7], 1, &mut one, 0x30);
        region(&[7], 1, &mut other, 0x31);
        assert_ne!(one, other);
    }
}
