//! The scenario and the key-value model shared by the QMDB staged batch targets.
//!
//! A [`Scenario`] seeds a database, optionally leaves a parent batch pending, then builds one
//! batch through the staged API: writes before staging, the staged reads, any expansions, one
//! [`SlotChoice`] per staged read, and unstaged writes. [`Scenario::writes`] gives the same
//! batch as plain writes, so a target can build a twin without the staged API and compare the
//! two.

use crate::{floor::Plan, stream};
use arbitrary::{Arbitrary, Unstructured};
use commonware_utils::sequence::FixedBytes;
use std::collections::BTreeMap;

/// The key type of the staged batch targets.
pub type Key = FixedBytes<32>;

/// The value type of the staged batch targets.
pub type Value = FixedBytes<32>;

/// Values of the first key byte, the only byte the targets' translator keeps, so keys that share
/// it collide in the index.
pub const COLLISION_GROUPS: u8 = 4;

/// Keys in one collision group.
pub const KEYS_PER_GROUP: u8 = 12;

const MAX_INITIAL_WRITES: usize = 24;
const MAX_PARENT_WRITES: usize = 12;
const MAX_PRE_WRITES: usize = 6;
const MAX_STAGED_KEYS: usize = 12;
const MAX_EXPANSIONS: usize = 3;
const MAX_EXPANSION_KEYS: usize = 6;
const MAX_UNSTAGED_WRITES: usize = 6;

/// A write of `value` to `key`, or a delete of `key` when `value` is `None`.
#[derive(Clone, Debug)]
pub struct Write {
    pub key: Key,
    pub value: Option<Value>,
}

/// What the staged merkleize does with the key of one staged read slot.
#[derive(Clone, Debug)]
pub enum SlotChoice {
    Put(Value),
    Delete,
    Keep,
}

/// One staged batch and the state it is built on.
#[derive(Debug)]
pub struct Scenario {
    /// Use the ordered database instead of the unordered one.
    pub ordered: bool,
    /// Commit the seeded state before the batch is built, so the batch is built on a flushed
    /// store.
    pub commit_base: bool,
    /// The seeded state and the floor plan of its batch.
    pub initial: Vec<Write>,
    pub initial_plan: Plan,
    /// The writes and the floor plan of a parent batch that stays pending while the staged batch
    /// is built on it.
    pub parent: Option<(Vec<Write>, Plan)>,
    /// Metadata set on the batch before it is staged.
    pub metadata: Option<Value>,
    /// Writes made to the batch before it is staged.
    pub pre: Vec<Write>,
    /// The keys of the initial staged reads.
    pub staged: Vec<Key>,
    /// The keys of each expansion.
    pub expansions: Vec<Vec<Key>>,
    /// Metadata set on the staged batch, replacing [`Self::metadata`].
    pub staged_metadata: Option<Option<Value>>,
    /// One choice per staged read slot.
    pub slots: Vec<SlotChoice>,
    /// Writes to merkleize with the slots.
    pub unstaged: Vec<Write>,
    /// The floor plan of the staged batch, or `None` to merkleize with the default policy.
    pub plan: Option<Plan>,
}

/// The key at `index` of collision group `group`.
pub fn key(group: u8, index: u8) -> Key {
    let mut bytes = [0u8; 32];
    bytes[0] = group;
    bytes[31] = index;
    Key::new(bytes)
}

/// Every key a scenario can name.
pub fn keys() -> Vec<Key> {
    (0..COLLISION_GROUPS)
        .flat_map(|group| (0..KEYS_PER_GROUP).map(move |index| key(group, index)))
        .collect()
}

/// The value a floor policy writes when it replaces an update with `seed`.
pub fn replacement(seed: u8) -> Value {
    Value::new([seed; 32])
}

fn sample_key(u: &mut Unstructured<'_>) -> arbitrary::Result<Key> {
    Ok(key(
        u.int_in_range(0..=COLLISION_GROUPS - 1)?,
        u.int_in_range(0..=KEYS_PER_GROUP - 1)?,
    ))
}

fn sample_value(u: &mut Unstructured<'_>) -> arbitrary::Result<Value> {
    Ok(replacement(u.arbitrary()?))
}

/// Sample `min..=max` writes. One write in four is a delete when `deletes` is set.
fn sample_writes(
    u: &mut Unstructured<'_>,
    min: usize,
    max: usize,
    deletes: bool,
) -> arbitrary::Result<Vec<Write>> {
    (0..u.int_in_range(min..=max)?)
        .map(|_| {
            let key = sample_key(u)?;
            let delete = deletes && u.ratio(1, 4)?;
            let value = if delete { None } else { Some(sample_value(u)?) };
            Ok(Write { key, value })
        })
        .collect()
}

fn sample_keys(u: &mut Unstructured<'_>, min: usize, max: usize) -> arbitrary::Result<Vec<Key>> {
    (0..u.int_in_range(min..=max)?)
        .map(|_| sample_key(u))
        .collect()
}

impl<'a> Arbitrary<'a> for Scenario {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let stream = stream(u)?;
        let u = &mut Unstructured::new(&stream);
        let ordered = u.arbitrary()?;
        let commit_base = u.ratio(1, 4)?;
        let has_parent = u.ratio(1, 2)?;
        let plan = if u.ratio(1, 4)? {
            None
        } else {
            Some(u.arbitrary()?)
        };
        let initial_plan = u.arbitrary()?;
        let initial = sample_writes(u, 0, MAX_INITIAL_WRITES, false)?;
        let parent = if has_parent {
            Some((
                sample_writes(u, 1, MAX_PARENT_WRITES, true)?,
                u.arbitrary()?,
            ))
        } else {
            None
        };
        let metadata = if u.ratio(1, 2)? {
            Some(sample_value(u)?)
        } else {
            None
        };
        let pre = sample_writes(u, 0, MAX_PRE_WRITES, true)?;
        let staged = sample_keys(u, 1, MAX_STAGED_KEYS)?;
        let expansions = (0..u.int_in_range(0..=MAX_EXPANSIONS)?)
            .map(|_| sample_keys(u, 0, MAX_EXPANSION_KEYS))
            .collect::<arbitrary::Result<Vec<_>>>()?;
        let staged_metadata = if u.ratio(1, 2)? {
            Some(if u.ratio(1, 4)? {
                None
            } else {
                Some(sample_value(u)?)
            })
        } else {
            None
        };
        let slot_count = staged.len() + expansions.iter().map(Vec::len).sum::<usize>();
        let slots = (0..slot_count)
            .map(|_| {
                Ok(match u.int_in_range(0..=3u8)? {
                    0 | 1 => SlotChoice::Put(sample_value(u)?),
                    2 => SlotChoice::Delete,
                    _ => SlotChoice::Keep,
                })
            })
            .collect::<arbitrary::Result<Vec<_>>>()?;
        let unstaged = sample_writes(u, 0, MAX_UNSTAGED_WRITES, true)?;

        Ok(Self {
            ordered,
            commit_base,
            initial,
            initial_plan,
            parent,
            metadata,
            pre,
            staged,
            expansions,
            staged_metadata,
            slots,
            unstaged,
            plan,
        })
    }
}

impl Scenario {
    /// The key of every staged read slot: the initial reads, then each expansion.
    pub fn slot_keys(&self) -> impl Iterator<Item = &Key> {
        self.staged.iter().chain(self.expansions.iter().flatten())
    }

    /// The staged batch as plain writes in the order the staged merkleize applies them: the
    /// writes before staging, each slot's put or delete, then the unstaged writes.
    pub fn writes(&self) -> Vec<Write> {
        let slots = self.slot_keys().zip(&self.slots).filter_map(|(key, slot)| {
            let value = match slot {
                SlotChoice::Put(value) => Some(value.clone()),
                SlotChoice::Delete => None,
                SlotChoice::Keep => return None,
            };
            Some(Write {
                key: key.clone(),
                value,
            })
        });
        self.pre
            .iter()
            .cloned()
            .chain(slots)
            .chain(self.unstaged.iter().cloned())
            .collect()
    }

    /// The metadata the staged batch commits.
    pub fn committed_metadata(&self) -> Option<Value> {
        self.staged_metadata
            .clone()
            .unwrap_or_else(|| self.metadata.clone())
    }
}

/// Apply `writes` to `model` in order.
pub fn apply(model: &mut BTreeMap<Key, Value>, writes: &[Write]) {
    for write in writes {
        match &write.value {
            Some(value) => model.insert(write.key.clone(), value.clone()),
            None => model.remove(&write.key),
        };
    }
}

/// The model's value for each of `keys`, in order.
pub fn read(model: &BTreeMap<Key, Value>, keys: &[Key]) -> Vec<Option<Value>> {
    keys.iter().map(|key| model.get(key).cloned()).collect()
}
