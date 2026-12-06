//! In-memory [`Store`] implementation for deterministic runtime tests.

use crate::publish::store::{Batch, Error, Store, Subscription};
use bytes::Bytes;
use commonware_utils::sync::Mutex;
use futures::future::poll_fn;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    task::{Poll, Waker},
};

struct State {
    kv: BTreeMap<Bytes, Bytes>,
    batches: Vec<Batch>,
    dropped_batches: usize,
    next_seq: u64,
    evicted_below: u64,
    generation: u64,
    down: bool,
    fail_next_put_after_commit: bool,
    fail_next_last: bool,
    hang_next_last: bool,
    hang_next_put: Option<bool>,
    pending_subscribe_errors: VecDeque<Error>,
    pending_stream_errors: VecDeque<Error>,
    merge_next_two: bool,
    staged_merge: Option<Vec<(Bytes, Bytes)>>,
    put_history: Vec<Vec<(Bytes, Bytes)>>,
    subscribe_calls: Vec<Option<u64>>,
    wakers: Vec<Waker>,
}

impl State {
    fn new() -> Self {
        Self {
            kv: BTreeMap::new(),
            batches: Vec::new(),
            dropped_batches: 0,
            next_seq: 1,
            evicted_below: 0,
            generation: 0,
            down: false,
            fail_next_put_after_commit: false,
            fail_next_last: false,
            hang_next_last: false,
            hang_next_put: None,
            pending_subscribe_errors: VecDeque::new(),
            pending_stream_errors: VecDeque::new(),
            merge_next_two: false,
            staged_merge: None,
            put_history: Vec::new(),
            subscribe_calls: Vec::new(),
            wakers: Vec::new(),
        }
    }

    fn oldest_retained(&self) -> Option<u64> {
        self.batches.first().map(|batch| batch.sequence)
    }

    fn wake_all(&mut self) -> Vec<Waker> {
        std::mem::take(&mut self.wakers)
    }

    fn commit_entries(&mut self, entries: Vec<(Bytes, Bytes)>) -> u64 {
        for (key, value) in &entries {
            self.kv.insert(key.clone(), value.clone());
        }
        let sequence = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1).expect("sequence overflow");
        self.batches.push(Batch { sequence, entries });
        sequence
    }
}

/// Deterministic in-memory [`Store`] with fault-injection controls for tests.
#[derive(Clone)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    /// Creates an empty in-memory store.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::new())),
        }
    }

    /// Toggles store availability. When down, every store and subscription call fails.
    pub fn set_down(&self, down: bool) {
        let wakers = {
            let mut st = self.state.lock();
            st.down = down;
            st.wake_all()
        };
        wake(wakers);
    }

    /// Clears all keys and log batches, failing active subscriptions.
    pub fn wipe(&self) {
        let wakers = {
            let mut st = self.state.lock();
            st.kv.clear();
            st.batches.clear();
            st.dropped_batches = 0;
            st.next_seq = 1;
            st.evicted_below = 0;
            st.generation += 1;
            st.merge_next_two = false;
            st.staged_merge = None;
            st.wake_all()
        };
        wake(wakers);
    }

    /// Writes arbitrary key-value entries directly to the store and log, bypassing `down`.
    pub fn raw_put(&self, entries: Vec<(Bytes, Bytes)>) -> u64 {
        let (seq, wakers) = {
            let mut st = self.state.lock();
            let seq = st.commit_entries(entries);
            let wakers = st.wake_all();
            (seq, wakers)
        };
        wake(wakers);
        seq
    }

    /// Appends a raw log batch with an explicit sequence number for hostile-stream tests.
    pub fn raw_emit_batch(&self, sequence: u64, entries: Vec<(Bytes, Bytes)>) {
        let wakers = {
            let mut st = self.state.lock();
            st.batches.push(Batch { sequence, entries });
            st.wake_all()
        };
        wake(wakers);
    }

    /// Makes the next `put` commit to state and log before returning `Unavailable`.
    pub fn fail_next_put_after_commit(&self) {
        self.state.lock().fail_next_put_after_commit = true;
    }

    /// Makes the next `last` call return `Unavailable`.
    pub fn fail_next_last(&self) {
        self.state.lock().fail_next_last = true;
    }

    /// Makes the next `last` call pend forever.
    pub fn hang_next_last(&self) {
        self.state.lock().hang_next_last = true;
    }

    /// Makes the next `put` call pend forever, optionally committing first.
    pub fn hang_next_put(&self, commit_first: bool) {
        self.state.lock().hang_next_put = Some(commit_first);
    }

    /// Enqueues an error returned by a subsequent `subscribe` call.
    pub fn fail_next_subscribe(&self, err: Error) {
        self.state.lock().pending_subscribe_errors.push_back(err);
    }

    /// Enqueues an error returned by the next `Subscription::next` poll.
    pub fn fail_next_stream_next(&self, err: Error) {
        let wakers = {
            let mut st = self.state.lock();
            st.pending_stream_errors.push_back(err);
            st.wake_all()
        };
        wake(wakers);
    }

    /// Combines the next two `put` calls into one log batch under a single sequence number.
    pub fn merge_next_two_puts(&self) {
        let mut st = self.state.lock();
        st.merge_next_two = true;
        st.staged_merge = None;
    }

    /// Evicts all retained batches with sequence strictly below `floor` (clamped to next_seq).
    pub fn evict_below(&self, floor: u64) {
        let wakers = {
            let mut st = self.state.lock();
            st.evicted_below = st.evicted_below.max(floor.min(st.next_seq));
            let cutoff = st.evicted_below;
            let before = st.batches.len();
            st.batches.retain(|batch| batch.sequence >= cutoff);
            st.dropped_batches += before - st.batches.len();
            st.wake_all()
        };
        wake(wakers);
    }

    /// Returns the stored value for `key`, if present.
    pub fn get(&self, key: &[u8]) -> Option<Bytes> {
        self.state.lock().kv.get(key).cloned()
    }

    /// Returns every `put` call's entries recorded since creation or the last clear.
    pub fn put_history(&self) -> Vec<Vec<(Bytes, Bytes)>> {
        self.state.lock().put_history.clone()
    }

    /// Clears the recorded `put` history.
    pub fn clear_put_history(&self) {
        self.state.lock().put_history.clear();
    }

    /// Returns every `since` argument passed to `subscribe`.
    pub fn subscribe_calls(&self) -> Vec<Option<u64>> {
        self.state.lock().subscribe_calls.clone()
    }

    /// Returns the highest assigned sequence number, or 0 if empty.
    pub fn latest_sequence(&self) -> u64 {
        self.state.lock().next_seq.saturating_sub(1)
    }
}

fn wake(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

/// Active subscription against a [`MemoryStore`].
pub struct MemorySubscription {
    state: Arc<Mutex<State>>,
    prefix: Bytes,
    generation: u64,
    logical_idx: usize,
    min_seq: Option<u64>,
    dropped_batches_seen: usize,
    terminal_error: Option<Error>,
}

impl Subscription for MemorySubscription {
    async fn next(&mut self) -> Result<Batch, Error> {
        if let Some(err) = &self.terminal_error {
            return Err(err.clone());
        }
        let res = poll_fn(|cx| {
            let mut st = self.state.lock();
            if st.down {
                return Poll::Ready(Err(Error::Unavailable("store down".to_string())));
            }
            if st.generation != self.generation {
                return Poll::Ready(Err(Error::Unavailable("store wiped".to_string())));
            }
            if let Some(err) = st.pending_stream_errors.pop_front() {
                return Poll::Ready(Err(err));
            }
            let dropped = self.dropped_batches_seen.max(st.dropped_batches);
            if let Some(min_seq) = self.min_seq {
                if min_seq < st.evicted_below {
                    return Poll::Ready(Err(Error::Evicted {
                        oldest_retained: st.oldest_retained(),
                    }));
                }
                // Evicting batches strictly below min_seq never affects this subscriber.
                self.logical_idx = self.logical_idx.max(dropped);
            }
            if self.logical_idx < dropped {
                return Poll::Ready(Err(Error::Evicted {
                    oldest_retained: st.oldest_retained(),
                }));
            }
            self.dropped_batches_seen = dropped;

            while self.logical_idx - dropped < st.batches.len() {
                let offset = self.logical_idx - dropped;
                self.logical_idx += 1;
                let batch = &st.batches[offset];
                if let Some(min_seq) = self.min_seq {
                    if batch.sequence < min_seq {
                        continue;
                    }
                    self.min_seq = None;
                }
                let matched: Vec<(Bytes, Bytes)> = batch
                    .entries
                    .iter()
                    .filter(|(key, _)| key.starts_with(&self.prefix))
                    .cloned()
                    .collect();
                if !matched.is_empty() {
                    return Poll::Ready(Ok(Batch {
                        sequence: batch.sequence,
                        entries: matched,
                    }));
                }
            }

            st.wakers.push(cx.waker().clone());
            Poll::Pending
        })
        .await;
        if let Err(err) = &res {
            self.terminal_error = Some(err.clone());
        }
        res
    }
}

impl Store for MemoryStore {
    type Subscription = MemorySubscription;

    async fn put(&self, entries: Vec<(Bytes, Bytes)>) -> Result<(), Error> {
        if entries.is_empty() {
            return Err(Error::Unavailable("empty put batch".to_string()));
        }
        let (hang, result, wakers) = {
            let mut st = self.state.lock();
            if st.down {
                return Err(Error::Unavailable("store down".to_string()));
            }
            let hang_mode = st.hang_next_put.take();
            if hang_mode == Some(false) {
                (true, Ok(()), Vec::new())
            } else {
                st.put_history.push(entries.clone());

                if st.merge_next_two {
                    for (key, value) in &entries {
                        st.kv.insert(key.clone(), value.clone());
                    }
                    match st.staged_merge.take() {
                        None => {
                            st.staged_merge = Some(entries);
                            return Ok(());
                        }
                        Some(mut first) => {
                            st.merge_next_two = false;
                            first.extend(entries);
                            st.commit_entries(first);
                        }
                    }
                } else {
                    st.commit_entries(entries);
                }

                let fail = std::mem::take(&mut st.fail_next_put_after_commit);
                let wakers = st.wake_all();
                let res = if fail {
                    Err(Error::Unavailable(
                        "injected post-commit put error".to_string(),
                    ))
                } else {
                    Ok(())
                };
                (hang_mode == Some(true), res, wakers)
            }
        };
        wake(wakers);
        if hang {
            std::future::pending::<()>().await;
        }
        result
    }

    async fn last(&self, start: Bytes, end: Bytes) -> Result<Option<(Bytes, Bytes)>, Error> {
        if end.is_empty() {
            return Err(Error::Unavailable(
                "end bound must not be empty".to_string(),
            ));
        }
        if start > end {
            return Ok(None);
        }
        let res = {
            let mut st = self.state.lock();
            if st.down {
                return Err(Error::Unavailable("store down".to_string()));
            }
            if std::mem::take(&mut st.hang_next_last) {
                None
            } else if std::mem::take(&mut st.fail_next_last) {
                return Err(Error::Unavailable("injected last error".to_string()));
            } else {
                let found = st
                    .kv
                    .range(start..=end)
                    .next_back()
                    .map(|(k, v)| (k.clone(), v.clone()));
                Some(found)
            }
        };
        match res {
            Some(found) => Ok(found),
            None => std::future::pending().await,
        }
    }

    async fn subscribe(
        &self,
        prefix: Bytes,
        since: Option<u64>,
    ) -> Result<Self::Subscription, Error> {
        let mut st = self.state.lock();
        st.subscribe_calls.push(since);
        if st.down {
            return Err(Error::Unavailable("store down".to_string()));
        }
        if let Some(err) = st.pending_subscribe_errors.pop_front() {
            return Err(err);
        }

        let dropped = st.dropped_batches;
        let (logical_idx, min_seq) = match since {
            None | Some(0) => (dropped + st.batches.len(), None),
            Some(n) => {
                if n < st.evicted_below {
                    return Err(Error::Evicted {
                        oldest_retained: st.oldest_retained(),
                    });
                }
                let pos = st
                    .batches
                    .iter()
                    .position(|batch| batch.sequence >= n)
                    .unwrap_or(st.batches.len());
                (dropped + pos, Some(n))
            }
        };

        Ok(MemorySubscription {
            state: Arc::clone(&self.state),
            prefix,
            generation: st.generation,
            logical_idx,
            min_seq,
            dropped_batches_seen: dropped,
            terminal_error: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_macros::select;
    use commonware_runtime::{Clock as _, Runner as _, deterministic};
    use std::time::Duration;

    fn k(bytes: &[u8]) -> Bytes {
        Bytes::copy_from_slice(bytes)
    }

    #[test]
    fn subscription_semantics_live_replay_and_past_tip() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let store = MemoryStore::new();
            store.put(vec![(k(b"a"), k(b"v1"))]).await.unwrap();
            store.put(vec![(k(b"b"), k(b"other"))]).await.unwrap();
            store.put(vec![(k(b"c"), k(b"v3"))]).await.unwrap();

            // Live subscriptions (None and Some(0)) ignore earlier batches.
            let mut live_none = store.subscribe(k(b""), None).await.unwrap();
            let mut live_zero = store.subscribe(k(b""), Some(0)).await.unwrap();
            // Replay from 1 sees matching batches in ascending order, then continues live.
            let mut replay = store.subscribe(k(b""), Some(1)).await.unwrap();
            // Starting past the tip (seq 5) waits silently until seq 5 arrives.
            let mut future = store.subscribe(k(b""), Some(5)).await.unwrap();

            assert_eq!(
                replay.next().await.unwrap(),
                Batch {
                    sequence: 1,
                    entries: vec![(k(b"a"), k(b"v1"))],
                }
            );
            assert_eq!(
                replay.next().await.unwrap(),
                Batch {
                    sequence: 3,
                    entries: vec![(k(b"c"), k(b"v3"))],
                }
            );

            // Nothing ready on live or future subscriptions before seq 4.
            let none_pending = select! {
                _ = context.sleep(Duration::from_millis(10)) => true,
                _ = live_none.next() => false,
            };
            assert!(none_pending);
            let zero_pending = select! {
                _ = context.sleep(Duration::from_millis(10)) => true,
                _ = live_zero.next() => false,
            };
            assert!(zero_pending);

            // Seq 4 wakes live_none, live_zero, and replay, but future (since=5) stays silent.
            store.put(vec![(k(b"d"), k(b"v4"))]).await.unwrap();
            let expected4 = Batch {
                sequence: 4,
                entries: vec![(k(b"d"), k(b"v4"))],
            };
            assert_eq!(live_none.next().await.unwrap(), expected4);
            assert_eq!(live_zero.next().await.unwrap(), expected4);
            assert_eq!(replay.next().await.unwrap(), expected4);
            let future_pending = select! {
                _ = context.sleep(Duration::from_millis(10)) => true,
                _ = future.next() => false,
            };
            assert!(future_pending);

            // Seq 5 arrives and wakes future with the whole key preserved.
            store.put(vec![(k(b"e"), k(b"v5"))]).await.unwrap();
            assert_eq!(
                future.next().await.unwrap(),
                Batch {
                    sequence: 5,
                    entries: vec![(k(b"e"), k(b"v5"))],
                }
            );
        });
    }

    #[test]
    fn controls_last_merge_evict_down_and_wipe() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let store = MemoryStore::new();
            store.put(vec![(k(b"a"), k(b"1"))]).await.unwrap();
            store.put(vec![(k(b"c"), k(b"3"))]).await.unwrap();
            store.put(vec![(k(b"b"), k(b"2"))]).await.unwrap();

            // Inclusive bounds on last().
            assert_eq!(
                store.last(k(b"a"), k(b"b")).await.unwrap(),
                Some((k(b"b"), k(b"2")))
            );
            assert_eq!(
                store.last(k(b"a"), k(b"c")).await.unwrap(),
                Some((k(b"c"), k(b"3")))
            );
            assert!(store.last(k(b"a"), Bytes::new()).await.is_err());

            // Merging two puts emits one sequence carrying both entries.
            let mut sub = store.subscribe(k(b""), None).await.unwrap();
            store.merge_next_two_puts();
            store.put(vec![(k(b"d"), k(b"4"))]).await.unwrap();
            store.put(vec![(k(b"e"), k(b"5"))]).await.unwrap();
            let merged = sub.next().await.unwrap();
            assert_eq!(merged.sequence, 4);
            assert_eq!(
                merged.entries,
                vec![(k(b"d"), k(b"4")), (k(b"e"), k(b"5"))]
            );

            // Eviction produces both Some(oldest) and None forms.
            store.evict_below(3);
            assert_eq!(
                store.subscribe(k(b""), Some(1)).await.err(),
                Some(Error::Evicted {
                    oldest_retained: Some(3)
                })
            );
            store.evict_below(10);
            assert_eq!(
                store.subscribe(k(b""), Some(1)).await.err(),
                Some(Error::Evicted {
                    oldest_retained: None
                })
            );

            // Down fails every call and active subscriptions.
            store.set_down(true);
            assert!(matches!(
                store.last(k(b"a"), k(b"z")).await,
                Err(Error::Unavailable(_))
            ));
            assert!(matches!(sub.next().await, Err(Error::Unavailable(_))));
            store.set_down(false);
            // A subscription that returned an error stays terminal even after store recovers.
            assert!(matches!(sub.next().await, Err(Error::Unavailable(_))));

            // Wipe clears state and closes prior subscriptions.
            let mut pre_wipe = store.subscribe(k(b""), None).await.unwrap();
            store.wipe();
            assert!(matches!(pre_wipe.next().await, Err(Error::Unavailable(_))));
            assert_eq!(store.last(k(b"a"), k(b"z")).await.unwrap(), None);
        });
    }

    #[test]
    fn evict_clamps_to_next_seq_and_preserves_future_subscribers() {
        let runner = deterministic::Runner::default();
        runner.start(|_| async move {
            let store = MemoryStore::new();
            for i in 1..=3u8 {
                store.put(vec![(k(&[0x01, i]), k(&[i]))]).await.unwrap();
            }

            // Subscriber starting past tip (seq 5) is unaffected when batches 1..=4 are evicted.
            let mut future = store.subscribe(k(&[0x01]), Some(5)).await.unwrap();
            store.put(vec![(k(&[0x01, 4]), k(b"4"))]).await.unwrap();
            // Clamp evict_below(10) to next_seq = 5 so seq 5 is not considered evicted.
            store.evict_below(10);

            let mut also_future = store.subscribe(k(&[0x01]), Some(5)).await.unwrap();
            store.put(vec![(k(&[0x01, 5]), k(b"5"))]).await.unwrap();
            assert_eq!(future.next().await.unwrap().sequence, 5);
            assert_eq!(also_future.next().await.unwrap().sequence, 5);

            // Terminal error sticks across subsequent polls.
            store.fail_next_stream_next(Error::Unavailable("once".to_string()));
            let first_err = future.next().await.unwrap_err();
            assert_eq!(future.next().await.unwrap_err(), first_err);
        });
    }
}
