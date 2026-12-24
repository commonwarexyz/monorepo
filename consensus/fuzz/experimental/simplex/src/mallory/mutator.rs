//! The Mallory custom libFuzzer mutator: the campaign's learned policy steers which
//! schedules the fuzzer tries next, without touching how an input executes.
//!
//! Execution reads its whole schedule from the input ([`super::schedule`]), so the
//! campaign-persistent Q-table and role bandit can act only here, when libFuzzer
//! asks for a mutation of a parent input. Each executed episode records a trace,
//! per step the Q-state the runner learned in and the legal mask it decoded that
//! step's action byte against, keyed by the hash of the parent's raw input bytes (the fuzz target announces them via
//! [`set_current_input`] before running). A mutation of that parent then either
//! replays the policy over the recorded states, rewriting the action bytes by
//! masked softmax over the campaign Q-rows (an off-policy form of Mallory's
//! Algorithm 1 selection: once a changed action diverges the child's run, later
//! choices still follow the parent's recorded states), or re-draws the role byte from the bandit,
//! or defers to libFuzzer's own mutator, which is also what a parent without a
//! trace gets and what explores the config extensions and the entropy tail byte-wise.
//! Whichever path runs, a child shorter than [`MIN_INPUT_LEN`] grows to it with
//! zero bytes when `max_size` allows, so it carries a whole schedule and literal
//! entropy.

use super::{
    adversary,
    fault::N_FAULTS,
    policy,
    schedule::{self, MIN_INPUT_LEN, PAYLOAD_OFFSET},
};
use commonware_utils::{FuzzRng, sync::Mutex};
use rand::{Rng, RngExt as _};
use std::{
    collections::{HashMap, VecDeque},
    hash::{DefaultHasher, Hash as _, Hasher as _},
    sync::OnceLock,
};

/// Bound on cached traces; the oldest is evicted past it.
const TRACE_CACHE_CAP: usize = 4096;

/// One executed step: the Q-state the runner learned in and the legal mask it
/// decoded the step's action byte against. The mutator selects over these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TraceStep {
    pub(crate) state: u64,
    pub(crate) legal: [bool; N_FAULTS],
}

/// How a mutation rewrites the parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Rewrite every traced step's action byte by the campaign policy; keep the role.
    PolicyRollout,
    /// Redraw the role byte from the role bandit; keep the action bytes.
    RoleRedraw,
    /// Defer to libFuzzer's default mutator.
    Default,
}

struct TraceCache {
    traces: HashMap<u64, Vec<TraceStep>>,
    order: VecDeque<u64>,
}

static CURRENT: OnceLock<Mutex<Option<u64>>> = OnceLock::new();
static TRACES: OnceLock<Mutex<TraceCache>> = OnceLock::new();

fn current() -> &'static Mutex<Option<u64>> {
    CURRENT.get_or_init(|| Mutex::new(None))
}

fn traces() -> &'static Mutex<TraceCache> {
    TRACES.get_or_init(|| {
        Mutex::new(TraceCache {
            traces: HashMap::new(),
            order: VecDeque::new(),
        })
    })
}

/// The trace key of a raw input: a process-local hash of its bytes.
fn key_of(data: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    hasher.finish()
}

/// Announce the raw bytes of the input about to run, so the episode's trace is
/// recorded under the key a later mutation of those bytes looks up.
pub(crate) fn set_current_input(data: &[u8]) {
    *current().lock() = Some(key_of(data));
}

/// The trace key announced for the running input, if any (none under unit tests).
pub(crate) fn current_key() -> Option<u64> {
    *current().lock()
}

/// Record the executed steps of the input keyed by `key`, evicting the oldest trace
/// past the cache bound.
pub(crate) fn record_trace(key: u64, steps: Vec<TraceStep>) {
    let mut cache = traces().lock();
    if cache.traces.insert(key, steps).is_none() {
        cache.order.push_back(key);
    }
    while cache.order.len() > TRACE_CACHE_CAP {
        if let Some(old) = cache.order.pop_front() {
            cache.traces.remove(&old);
        }
    }
}

fn trace_of(key: u64) -> Option<Vec<TraceStep>> {
    traces().lock().traces.get(&key).cloned()
}

/// The custom mutator body: mutate `data[..size]` in place into at most `max_size`
/// bytes and return the new size. See the module docs for the strategy.
pub(crate) fn mutate(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> usize {
    mutate_with(data, size, max_size, seed, libfuzzer_sys::fuzzer_mutate)
}

/// [`mutate`] with `default` as libFuzzer's own mutator.
fn mutate_with(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    seed: u32,
    default: impl FnOnce(&mut [u8], usize, usize) -> usize,
) -> usize {
    let mut rng = FuzzRng::new(seed.to_le_bytes().to_vec());
    let mode = match rng.random_range(0..5u8) {
        0 | 1 => Mode::PolicyRollout,
        2 => Mode::RoleRedraw,
        _ => Mode::Default,
    };
    let rewritten = match mode {
        Mode::Default => None,
        Mode::PolicyRollout | Mode::RoleRedraw => trace_of(key_of(&data[..size.min(data.len())]))
            .and_then(|trace| rewrite(data, size, max_size, &trace, mode, &mut rng)),
    };
    let new_size = rewritten.unwrap_or_else(|| default(data, size, max_size));
    grow_to_minimum(data, new_size, max_size)
}

/// Grows a child of `size` bytes shorter than [`MIN_INPUT_LEN`] to it with zero
/// bytes when `max_size` allows, keeping its bytes, and returns the new size.
fn grow_to_minimum(data: &mut [u8], size: usize, max_size: usize) -> usize {
    if size >= MIN_INPUT_LEN || max_size.min(data.len()) < MIN_INPUT_LEN {
        return size;
    }
    data[size..MIN_INPUT_LEN].fill(0);
    MIN_INPUT_LEN
}

/// Rewrite the schedule of `data[..size]` under `mode`, at [`PAYLOAD_OFFSET`]. An
/// input shorter than [`MIN_INPUT_LEN`] grows to it with zero bytes when `max_size`
/// allows, and to the end of the schedule otherwise. Returns the new size, or
/// `None` when there is no room for the role byte, in which case the caller falls
/// back to the default mutator.
fn rewrite(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    trace: &[TraceStep],
    mode: Mode,
    rng: &mut impl Rng,
) -> Option<usize> {
    let max_size = max_size.min(data.len());
    let offset = PAYLOAD_OFFSET;
    let wanted = if max_size >= MIN_INPUT_LEN {
        MIN_INPUT_LEN
    } else {
        offset + schedule::SCHEDULE_LEN
    };
    let new_size = size.max(wanted).min(max_size);
    // No room for even the role byte.
    if new_size <= offset {
        return None;
    }
    if size < new_size {
        data[size..new_size].fill(0);
    }
    match mode {
        Mode::RoleRedraw => {
            data[offset] = schedule::encode_role(adversary::role_bandit().lock().select(rng));
        }
        Mode::PolicyRollout => {
            let campaign = policy::campaign(N_FAULTS).lock();
            let writable = (new_size - offset - 1).min(schedule::SCHEDULE_STEPS);
            for (step, observed) in trace.iter().enumerate().take(writable) {
                let action = campaign.policy.select(observed.state, &observed.legal, rng);
                data[offset + 1 + step] = schedule::encode_action(action, &observed.legal);
            }
        }
        Mode::Default => unreachable!("the default mode never rewrites"),
    }
    Some(new_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mallory::{adversary::AdversaryRole, fault};

    /// A parent input of [`MIN_INPUT_LEN`] bytes: config extensions, a full
    /// schedule and entropy, plus the schedule offset.
    fn parent() -> (Vec<u8>, usize) {
        let mut data = vec![0x11u8; PAYLOAD_OFFSET];
        data.extend(std::iter::repeat_n(0x33u8, schedule::SCHEDULE_LEN + 8));
        assert_eq!(data.len(), MIN_INPUT_LEN);
        (data, PAYLOAD_OFFSET)
    }

    fn honest_trace(steps: usize) -> Vec<TraceStep> {
        (0..steps)
            .map(|step| TraceStep {
                state: 0x1000 + step as u64,
                legal: fault::legal_mask(false, false, false, false),
            })
            .collect()
    }

    #[test]
    fn rollout_rewrites_only_traced_action_bytes_and_keeps_everything_else() {
        let (mut data, offset) = parent();
        let original = data.clone();
        let size = data.len();
        let trace = honest_trace(5);
        let mut rng = FuzzRng::new(vec![7, 7, 7, 7]);
        let new_size = rewrite(&mut data, size, size, &trace, Mode::PolicyRollout, &mut rng)
            .expect("a decodable parent with room is rewritten");
        assert_eq!(new_size, size);
        assert_eq!(
            &data[..=offset],
            &original[..=offset],
            "prefix and role byte kept"
        );
        for step in 0..5 {
            let byte = data[offset + 1 + step];
            assert!(
                usize::from(byte) < schedule::legal_ids(&trace[step].legal).len(),
                "a rewritten byte is a legal-id position"
            );
        }
        assert_eq!(
            &data[offset + 6..],
            &original[offset + 6..],
            "untraced steps and the entropy tail are untouched"
        );
    }

    #[test]
    fn rollout_extends_a_short_parent_to_the_minimum_length() {
        // A parent shorter than the minimum grows to it (within `max_size`); the
        // grown region is zeroed apart from the rewritten action bytes, and the
        // schedule stays at the fixed offset.
        let (data, _) = parent();
        for short in [0, 3, PAYLOAD_OFFSET + 1, MIN_INPUT_LEN - 1] {
            let mut buffer = vec![0xEEu8; 96];
            buffer[..short].copy_from_slice(&data[..short]);
            let trace = honest_trace(schedule::SCHEDULE_STEPS);
            let mut rng = FuzzRng::new(vec![1, 2, 3]);
            let new_size = rewrite(
                &mut buffer,
                short,
                96,
                &trace,
                Mode::PolicyRollout,
                &mut rng,
            )
            .expect("room to extend");
            assert_eq!(new_size, MIN_INPUT_LEN, "{short}");
            let kept = short.min(PAYLOAD_OFFSET + 1);
            assert_eq!(&buffer[..kept], &data[..kept], "extensions and role kept");
            let actions = PAYLOAD_OFFSET + 1..PAYLOAD_OFFSET + schedule::SCHEDULE_LEN;
            for (at, byte) in buffer[..new_size].iter().enumerate().skip(short) {
                assert!(actions.contains(&at) || *byte == 0, "{short}: byte {at}");
            }
        }

        // Without room for the entropy, the parent grows to the end of the schedule.
        let mut buffer = vec![0xEEu8; 96];
        let max_size = PAYLOAD_OFFSET + schedule::SCHEDULE_LEN + 2;
        let new_size = rewrite(
            &mut buffer,
            0,
            max_size,
            &honest_trace(1),
            Mode::RoleRedraw,
            &mut FuzzRng::new(vec![4]),
        )
        .expect("room for the schedule");
        assert_eq!(new_size, PAYLOAD_OFFSET + schedule::SCHEDULE_LEN);
    }

    /// A rewritten schedule is what the target decodes: the role byte the rewrite
    /// wrote is the role of the decoded input's schedule.
    #[test]
    fn the_target_reads_the_rewritten_schedule() {
        let (mut data, offset) = parent();
        let size = data.len();
        let mut rng = FuzzRng::new(vec![9, 9]);
        let new_size = rewrite(
            &mut data,
            size,
            size,
            &honest_trace(1),
            Mode::RoleRedraw,
            &mut rng,
        )
        .unwrap();
        let input = schedule::MalloryFuzzInput::decode_raw(&data[..new_size]).0;
        assert_eq!(
            schedule::Schedule::decode(&input.raw_bytes),
            schedule::Schedule::decode(&data[offset..])
        );
        assert_eq!(
            input.runtime_tape(),
            &data[offset + schedule::SCHEDULE_LEN..]
        );
    }

    #[test]
    fn role_redraw_writes_a_valid_role_byte_only() {
        let (mut data, offset) = parent();
        let original = data.clone();
        let size = data.len();
        let mut rng = FuzzRng::new(vec![9, 9]);
        let new_size = rewrite(
            &mut data,
            size,
            size,
            &honest_trace(1),
            Mode::RoleRedraw,
            &mut rng,
        )
        .unwrap();
        assert_eq!(new_size, size);
        assert!(usize::from(data[offset]) < AdversaryRole::COUNT);
        assert_eq!(&data[..offset], &original[..offset]);
        assert_eq!(&data[offset + 1..], &original[offset + 1..]);
    }

    #[test]
    fn no_room_defers_to_the_default_mutator() {
        // A maximum size within the config extensions leaves no room for a role byte.
        let (mut data, offset) = parent();
        let size = data.len();
        let mut rng = FuzzRng::new(vec![5]);
        assert!(
            rewrite(
                &mut data,
                size,
                offset,
                &honest_trace(1),
                Mode::PolicyRollout,
                &mut rng
            )
            .is_none()
        );
    }

    #[test]
    fn trace_cache_is_keyed_by_input_bytes_and_bounded() {
        let a = b"input-a".to_vec();
        set_current_input(&a);
        let key = current_key().expect("announced");
        record_trace(key, honest_trace(2));
        assert_eq!(trace_of(key_of(&a)).map(|t| t.len()), Some(2));
        assert!(trace_of(key_of(b"input-b")).is_none());
        for i in 0..(TRACE_CACHE_CAP as u64 + 8) {
            record_trace(u64::MAX - i, honest_trace(1));
        }
        assert!(
            traces().lock().traces.len() <= TRACE_CACHE_CAP,
            "cache stays bounded"
        );
    }

    /// Every mutation of a short parent without a trace, whichever mode the
    /// seed selects, defers to the default mutator and grows a short child to
    /// [`MIN_INPUT_LEN`] when `max_size` allows: the child's bytes stay in place
    /// and the grown bytes are zero. Without room, or when the child is long
    /// enough, the child keeps its size.
    #[test]
    fn every_mutation_grows_a_short_child_to_the_minimum_length() {
        // A parent no test records a trace for, and the default mutator's child.
        let parent = [0xc5u8, 0x5c, 0xa3];
        let child = [0x9du8, 0x7e];
        let start = || {
            let mut data = vec![0xeeu8; 96];
            data[..parent.len()].copy_from_slice(&parent);
            data
        };
        for seed in 0..32u32 {
            let mut data = start();
            let mut deferred = false;
            let new_size =
                mutate_with(&mut data, parent.len(), 96, seed, |data, size, max_size| {
                    assert_eq!((size, max_size), (parent.len(), 96));
                    deferred = true;
                    data[..child.len()].copy_from_slice(&child);
                    child.len()
                });
            assert!(
                deferred,
                "a parent without a trace gets the default mutator"
            );
            assert_eq!(new_size, MIN_INPUT_LEN);
            assert_eq!(&data[..child.len()], &child);
            assert!(
                data[child.len()..MIN_INPUT_LEN]
                    .iter()
                    .all(|&byte| byte == 0)
            );

            let mut data = start();
            let max_size = MIN_INPUT_LEN - 1;
            let new_size = mutate_with(&mut data, parent.len(), max_size, seed, |_, _, _| {
                child.len()
            });
            assert_eq!(new_size, child.len(), "no room for the minimum");

            let mut data = start();
            let new_size = mutate_with(&mut data, parent.len(), 96, seed, |_, _, _| {
                MIN_INPUT_LEN + 5
            });
            assert_eq!(new_size, MIN_INPUT_LEN + 5, "a long child keeps its size");
        }
    }
}
