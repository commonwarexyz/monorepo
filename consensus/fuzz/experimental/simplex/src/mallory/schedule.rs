//! The Mallory fault schedule, carried after the input's config extensions.
//!
//! Every Mallory decision comes from the input, so a replayed input reproduces its
//! episode exactly on the deterministic runtime: nothing that persists across inputs
//! (the campaign Q-table, the role bandit, the trace cache) influences execution.
//! Those campaign structures only steer the custom mutator ([`super::mutator`]),
//! which writes new schedules into inputs.
//!
//! Layout of a Mallory input ([`MalloryFuzzInput`]), whose `FuzzInput::raw_bytes`
//! are the bytes after its config extensions:
//!
//! ```text
//! data[..PAYLOAD_OFFSET]           config extensions: (BaseExt<StandardN4>, TermExt)
//! raw_bytes[0]                     role byte:    Schedule::role
//! raw_bytes[1 ..= SCHEDULE_STEPS]  action bytes: step k enacts legal_ids[b_k % legal_ids.len()]
//! raw_bytes[SCHEDULE_LEN ..]       runtime entropy: the runtime tape, `FuzzInput::tape`
//! ```
//!
//! Missing schedule bytes read as zero: the Honest role and `NoFault` (catalog id 0,
//! always legal and first among the legal ids). An action byte is
//! decoded against the step's legal mask, so every byte value names a legal fault
//! and the same byte can name a different fault under a different mask; the mutator
//! encodes a chosen fault against the mask it observed at that step.

use super::{adversary::AdversaryRole, fault::N_FAULTS, policy::ActionId};
use commonware_consensus_fuzz_core::{
    FuzzInput, MAX_RAW_BYTES, MAX_REQUIRED_CONTAINERS,
    framing::{FramedInput, MALLORY_ENTROPY_TAG, MIN_TAPE_LEN, catalog, index_aligned_pad},
};

/// Number of per-step action bytes: one per possible episode step. The step cap is
/// `max(MALLORY_EPISODE_STEPS, required_containers)`, which never exceeds this.
pub(crate) const SCHEDULE_STEPS: usize = MAX_REQUIRED_CONTAINERS as usize;
/// Length of the schedule prefix: the role byte plus the action bytes.
pub(crate) const SCHEDULE_LEN: usize = 1 + SCHEDULE_STEPS;
/// Offset of the schedule in a Mallory input: the length of its config extensions.
pub(crate) const PAYLOAD_OFFSET: usize = FramedInput::<catalog::Campaign>::PREFIX_LEN;
/// Length of a Mallory input whose schedule and runtime tape take no fallback: the
/// config extensions, the schedule and [`MIN_TAPE_LEN`] bytes of entropy.
pub(crate) const MIN_INPUT_LEN: usize = PAYLOAD_OFFSET + SCHEDULE_LEN + MIN_TAPE_LEN;
/// Modulus for role bytes at or past [`AdversaryRole::COUNT`]: the role count the
/// stored corpora were written with, so those bytes keep their meaning and each
/// newer role takes only the byte equal to its index.
const BASE_ROLE_COUNT: usize = 7;

const _: () = assert!(N_FAULTS <= 256, "an action byte must index every fault");
const _: () = assert!(
    AdversaryRole::COUNT <= 256,
    "a role byte must index every role"
);
const _: () = assert!(BASE_ROLE_COUNT <= AdversaryRole::COUNT);

/// The decoded schedule prefix of one input, zero-padded to [`SCHEDULE_LEN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Schedule {
    bytes: [u8; SCHEDULE_LEN],
}

impl Schedule {
    /// The schedule of the first [`SCHEDULE_LEN`] bytes of `raw`, zero-padded.
    pub(crate) fn decode(raw: &[u8]) -> Self {
        let mut bytes = [0u8; SCHEDULE_LEN];
        let n = raw.len().min(SCHEDULE_LEN);
        bytes[..n].copy_from_slice(&raw[..n]);
        Self { bytes }
    }

    /// The episode role the role byte selects: a byte below
    /// [`AdversaryRole::COUNT`] is the role's index, a larger byte is taken modulo
    /// [`BASE_ROLE_COUNT`].
    pub(crate) fn role(&self) -> AdversaryRole {
        let byte = usize::from(self.bytes[0]);
        if byte < AdversaryRole::COUNT {
            AdversaryRole::from_index(byte)
        } else {
            AdversaryRole::from_index(byte % BASE_ROLE_COUNT)
        }
    }

    /// The raw action byte of `step`, decoded against the step's legal mask by
    /// [`decode_action`]. Panics past [`SCHEDULE_STEPS`], a caller bug: the runner's
    /// step cap never exceeds it.
    pub(crate) fn action_byte(&self, step: usize) -> u8 {
        self.bytes[1 + step]
    }
}

/// The legal action ids in catalog order. At least one fault must be legal.
pub(crate) fn legal_ids(legal: &[bool]) -> Vec<ActionId> {
    let ids: Vec<ActionId> = legal
        .iter()
        .enumerate()
        .filter_map(|(id, &ok)| ok.then_some(id))
        .collect();
    assert!(!ids.is_empty(), "at least one fault must be legal");
    ids
}

/// The fault a schedule byte selects under `legal`: the byte indexes the legal ids
/// modulo their count, so every byte value is legal.
pub(crate) fn decode_action(byte: u8, legal: &[bool]) -> ActionId {
    let ids = legal_ids(legal);
    ids[usize::from(byte) % ids.len()]
}

/// The smallest schedule byte that selects `action` under `legal`. `action` must be
/// legal, else this is a caller bug.
pub(crate) fn encode_action(action: ActionId, legal: &[bool]) -> u8 {
    let position = legal_ids(legal)
        .iter()
        .position(|&id| id == action)
        .expect("only a legal action can be encoded");
    u8::try_from(position).expect("N_FAULTS fits a byte")
}

/// The role byte that selects `role`.
pub(crate) fn encode_role(role: AdversaryRole) -> u8 {
    u8::try_from(role.index()).expect("AdversaryRole::COUNT fits a byte")
}

/// The input of the Mallory target: the shared input its config extensions decode
/// to, whose raw bytes hold the schedule and then the entropy, and whose runtime
/// tape is the entropy.
#[derive(Clone, Debug)]
pub struct MalloryFuzzInput(pub FuzzInput);

impl MalloryFuzzInput {
    /// Decodes a raw Mallory input. The config extensions decode as a framed
    /// input's do, short inputs included. The raw bytes are the literal bytes after
    /// the extensions, capped at [`MAX_RAW_BYTES`]. The runtime tape is the literal
    /// entropy after the schedule, capped at [`MAX_RAW_BYTES`]; entropy shorter than
    /// [`MIN_TAPE_LEN`] bytes is completed from a `FuzzRng` over the input XOR
    /// [`MALLORY_ENTROPY_TAG`], with its literal bytes in place. The empty input
    /// has no raw bytes and an empty tape.
    pub fn decode_raw(data: &[u8]) -> Self {
        let mut input =
            FramedInput::<catalog::Campaign>::decode_header_only(data).into_fuzz_input();
        let payload = data.get(PAYLOAD_OFFSET..).unwrap_or_default();
        input.raw_bytes = payload[..payload.len().min(MAX_RAW_BYTES)].to_vec();
        let entropy = data
            .get(PAYLOAD_OFFSET + SCHEDULE_LEN..)
            .unwrap_or_default();
        input.tape = if data.is_empty() {
            Vec::new()
        } else if entropy.len() < MIN_TAPE_LEN {
            index_aligned_pad(data, entropy, MALLORY_ENTROPY_TAG)
        } else {
            entropy[..entropy.len().min(MAX_RAW_BYTES)].to_vec()
        };
        Self(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mallory::fault;
    use commonware_utils::FuzzRng;
    use rand::Rng as _;

    /// Every input length decodes: the empty input to the mild Campaign input
    /// with no raw bytes and an empty tape, a shorter-than-header input to its
    /// filled extensions, and a longer one to the bytes after the extensions as
    /// raw bytes and the bytes after the schedule as the tape. A tape shorter
    /// than [`MIN_TAPE_LEN`] bytes is completed to it from a `FuzzRng` over the
    /// input XOR 0x1d, with its literal bytes in place.
    #[test]
    fn decode_raw_follows_the_short_input_fallback() {
        let empty = MalloryFuzzInput::decode_raw(&[]).0;
        let mild = FramedInput::<catalog::Campaign>::decode(&[]).into_fuzz_input();
        assert_eq!(format!("{empty:?}"), format!("{mild:?}"));
        assert!(empty.raw_bytes.is_empty() && empty.tape.is_empty());

        let entropy_offset = PAYLOAD_OFFSET + SCHEDULE_LEN;
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(MAX_RAW_BYTES + 64).collect();
        let mut completions = 0;
        for len in [
            1,
            PAYLOAD_OFFSET - 1,
            PAYLOAD_OFFSET,
            PAYLOAD_OFFSET + 1,
            entropy_offset - 1,
            entropy_offset,
            entropy_offset + 1,
            entropy_offset + 4,
            MIN_INPUT_LEN - 1,
            MIN_INPUT_LEN,
            MIN_INPUT_LEN + 1,
            PAYLOAD_OFFSET + MAX_RAW_BYTES + 1,
            data.len(),
        ] {
            let raw = &data[..len];
            let input = MalloryFuzzInput::decode_raw(raw).0;
            let header = FramedInput::<catalog::Campaign>::decode_header_only(raw);
            let expected = header.into_fuzz_input();
            assert_eq!(input.configuration, expected.configuration, "{len}");
            assert_eq!(
                input.required_containers, expected.required_containers,
                "{len}"
            );
            assert_eq!(input.handoff, expected.handoff, "{len}");
            assert_eq!(input.sizes_enable, expected.sizes_enable, "{len}");

            let payload = raw.get(PAYLOAD_OFFSET..).unwrap_or_default();
            let payload = &payload[..payload.len().min(MAX_RAW_BYTES)];
            assert_eq!(input.raw_bytes, payload, "{len}");

            let entropy = raw.get(entropy_offset..).unwrap_or_default();
            let entropy = &entropy[..entropy.len().min(MAX_RAW_BYTES)];
            assert_eq!(input.tape.len(), entropy.len().max(MIN_TAPE_LEN), "{len}");
            assert_eq!(&input.tape[..entropy.len()], entropy, "{len}");
            assert_eq!(input.runtime_tape(), &input.tape[..], "{len}");
            if entropy.len() < MIN_TAPE_LEN {
                let mut completed = vec![0u8; MIN_TAPE_LEN];
                FuzzRng::new(raw.iter().map(|byte| byte ^ 0x1d).collect())
                    .fill_bytes(&mut completed);
                completed[..entropy.len()].copy_from_slice(entropy);
                assert_eq!(input.tape, completed, "{len}");
                completions += 1;
            }
        }
        // Every length up to and including `MIN_INPUT_LEN - 1`.
        assert_eq!(completions, 9);
    }

    #[test]
    fn decode_zero_pads_and_ignores_the_entropy_tail() {
        // A short schedule ends in NoFault steps; a long one reads only its own bytes.
        assert_eq!(Schedule::decode(&[]), Schedule::decode(&[0; SCHEDULE_LEN]));
        let short = Schedule::decode(&[3, 7]);
        assert_eq!(short.role(), AdversaryRole::Nuller);
        assert_eq!(short.action_byte(0), 7);
        assert_eq!(short.action_byte(1), 0);

        let raw: Vec<u8> = (0..(SCHEDULE_LEN as u8 + 4)).collect();
        let long = Schedule::decode(&raw);
        assert_eq!(long, Schedule::decode(&raw[..SCHEDULE_LEN]));
        assert_eq!(long.action_byte(SCHEDULE_STEPS - 1), SCHEDULE_LEN as u8 - 1);
    }

    #[test]
    fn role_bytes_keep_their_meaning_except_the_nullify_only_byte() {
        for byte in 0..=u8::MAX {
            let schedule = Schedule::decode(&[byte]);
            let expected = if byte == 7 {
                AdversaryRole::NullifyOnly
            } else {
                AdversaryRole::from_index(usize::from(byte) % 7)
            };
            assert_eq!(schedule.role(), expected, "role byte {byte}");
        }
    }

    #[test]
    fn every_byte_decodes_to_a_legal_fault_and_zero_is_nofault() {
        for mask in [
            fault::legal_mask(false, false, false, false),
            fault::legal_mask(true, false, false, false),
            fault::legal_mask(false, true, false, false),
            fault::legal_mask(false, true, false, true),
            fault::legal_mask(false, false, true, false),
        ] {
            assert_eq!(decode_action(0, &mask), fault::Fault::NoFault.id());
            for byte in 0..=u8::MAX {
                assert!(
                    mask[decode_action(byte, &mask)],
                    "byte {byte} must be legal"
                );
            }
        }
    }

    #[test]
    fn encode_then_decode_round_trips_under_the_same_mask() {
        // The mutator encodes against the mask it observed; the runner decodes against
        // the same mask, so the chosen fault is enacted exactly.
        let mask = fault::legal_mask(false, true, false, false);
        for id in 0..fault::N_FAULTS {
            if mask[id] {
                assert_eq!(decode_action(encode_action(id, &mask), &mask), id);
            }
        }
        for i in 0..AdversaryRole::COUNT {
            let role = AdversaryRole::from_index(i);
            let schedule = Schedule::decode(&[encode_role(role)]);
            assert_eq!(schedule.role(), role);
        }
    }
}
