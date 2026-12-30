//! A cursor borrows one partition exclusively. Edits to a collision chain leave the
//! head's slot in place. Deleting the last value can merge leaves, so reinsertion
//! must locate the key again.

use super::{
    IndexState,
    handle::{CounterHandle, GaugeHandle},
    partition::Partition,
};
use crate::index::Cursor as CursorTrait;
use commonware_runtime::telemetry::metrics::{Counter, Gauge};

const MUST_CALL_NEXT: &str = "must call Cursor::next()";
const NO_ACTIVE_ITEM: &str = "no active item in Cursor";

/// Public cursors start before the first item. An edit determines where iteration resumes.
///
/// ```text
/// NeedNext(i) -- next --> Active(i) -- delete --> NeedNext(i)
///      |                      |
///      | end                  +-- insert --> NeedNext(i + 2)
///      v
///     Done -- append --> Done
/// ```
enum State {
    NeedNext { from: usize },
    Active { offset: usize },
    Done,
}

/// A [crate::index::Cursor] over one translated key's values.
pub struct Cursor<'a, K: Ord + Copy, V, G = Gauge, C = Counter> {
    partition: &'a mut Partition<K, V>,
    index: &'a mut IndexState<G, C>,
    key: K,
    // Only deleting the last value can invalidate the head's slot.
    slot: Option<usize>,
    state: State,
}

impl<'a, K: Ord + Copy, V, G, C> Cursor<'a, K, V, G, C> {
    pub(super) const fn new(
        partition: &'a mut Partition<K, V>,
        index: &'a mut IndexState<G, C>,
        key: K,
        slot: usize,
    ) -> Self {
        Self {
            partition,
            index,
            key,
            slot: Some(slot),
            state: State::NeedNext { from: 0 },
        }
    }

    /// Continue a lookup with the first value already selected.
    pub(super) const fn at_head(
        partition: &'a mut Partition<K, V>,
        index: &'a mut IndexState<G, C>,
        key: K,
        slot: usize,
    ) -> Self {
        let mut cursor = Self::new(partition, index, key, slot);
        cursor.state = State::Active { offset: 0 };
        cursor
    }

    fn active(&self) -> usize {
        match self.state {
            State::NeedNext { .. } => panic!("{MUST_CALL_NEXT}"),
            State::Done => panic!("{NO_ACTIVE_ITEM}"),
            State::Active { offset } => offset,
        }
    }
}

impl<K: Ord + Copy + Send + Sync, V: Send + Sync, G: GaugeHandle, C: CounterHandle> CursorTrait
    for Cursor<'_, K, V, G, C>
{
    type Value = V;

    fn next(&mut self) -> Option<&V> {
        let offset = match self.state {
            State::Done => return None,
            State::NeedNext { from } => from,
            State::Active { offset } => offset + 1,
        };

        // Offset zero names the head. The remaining offsets start at one.
        let value = if offset == 0 {
            self.slot
                .map(|slot| &*self.partition.head_mut(self.key, slot))
        } else {
            self.partition
                .tail(self.key)
                .and_then(|tail| tail.get(offset - 1))
        };
        self.state = if value.is_some() {
            State::Active { offset }
        } else {
            State::Done
        };
        value
    }

    fn update(&mut self, value: V) {
        let offset = self.active();
        if offset == 0 {
            *self.partition.head_mut(self.key, self.slot.unwrap()) = value;
        } else {
            self.partition.tail_mut(self.key)[offset - 1] = value;
        }
    }

    fn insert(&mut self, value: V) {
        match self.state {
            State::NeedNext { .. } => panic!("{MUST_CALL_NEXT}"),
            State::Active { offset } => {
                // Skip the inserted value when iteration resumes.
                self.partition.tail_mut(self.key).insert(offset, value);
                self.index.items.inc();
                self.state = State::NeedNext { from: offset + 2 };
            }
            // A surviving head already owns the slot. Only a deleted key needs
            // to go through tree insertion again.
            State::Done if self.slot.is_some() => {
                self.partition.tail_mut(self.key).push_back(value);
                self.index.items.inc();
            }
            State::Done => self.index.insert(self.partition, self.key, value),
        }
    }

    fn delete(&mut self) {
        // Promote the first extra value before removing the key's slot.
        let offset = self.active();
        if offset != 0 {
            self.partition.remove_extra(self.key, offset - 1).unwrap();
        } else if let Some(next) = self.partition.remove_extra(self.key, 0) {
            *self.partition.head_mut(self.key, self.slot.unwrap()) = next;
        } else {
            self.partition.heads_mut().remove(&self.key).unwrap();
            self.slot = None;
            self.index.keys.dec();
        }

        // Resume at the value that moved into the deleted position.
        self.index.items.dec();
        self.index.pruned.inc();
        self.state = State::NeedNext { from: offset };
    }
}
