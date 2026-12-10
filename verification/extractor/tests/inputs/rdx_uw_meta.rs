// The shapes of Metadata under unwind edges (storage/src/metadata/storage.rs). A method that
// borrows the store by &mut owns a key and a value when the clone of the key fails, then the
// previous value and the key when a checked step fails after the insert (Inner::put). A method
// owns the removed value when a checked step fails (Inner::remove). A constructor owns the blob
// handle when a later step fails (Wrapper::empty). Each unwind drops the locals of the frame that
// panicked first, then the frames above.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

/// A key whose clone fails at its arithmetic when n is u64::MAX. A clone of key i is key i + 4.
pub struct K {
    pub d: D,
    pub n: u64,
}

impl Clone for K {
    fn clone(&self) -> Self {
        let n = self.n + 1;
        K {
            d: D {
                log: self.d.log,
                id: self.d.id + 4,
            },
            n,
        }
    }
}

/// A store: one slot for an entry, the cursor of the copy that is written next, and a mark.
pub struct St {
    pub slot: Option<(K, D)>,
    pub cursor: u64,
    pub mark: u64,
}

impl St {
    /// The shape of Inner::put: the clone of the key, the insert that returns the previous
    /// entry, then the cursor of the other copy.
    fn put(&mut self, key: K, value: D) -> Option<(K, D)> {
        let k = key.clone();
        let previous = core::mem::replace(&mut self.slot, Some((k, value)));
        if previous.is_some() {
            self.mark = 1 - self.cursor;
        }
        previous
    }

    /// The shape of Inner::remove: the removed entry is live at the checked step after it.
    fn remove(&mut self, n: u64) -> Option<(K, D)> {
        let past = core::mem::replace(&mut self.slot, None);
        if past.is_some() {
            self.mark = self.cursor;
        }
        let _len = n + 1;
        past
    }
}

/// A copy: its blob handle and its buffer.
pub struct Wrap {
    pub blob: D,
    pub data: Vec<u8>,
    pub n: u64,
}

/// The shape of Wrapper::empty: the blob handle is live when a later step fails.
fn empty(blob: D, n: u64) -> Wrap {
    let data = Vec::new();
    let n = n + 1;
    Wrap { blob, data, n }
}

/// A put into a store that holds entry (1, 2), with key 3 and value 4, under a guard 9.
pub fn f(log: &'static AtomicUsize, n: u64, cursor: u64) {
    let _g = D { log, id: 9 };
    let mut s = St {
        slot: Some((K { d: D { log, id: 1 }, n: 0 }, D { log, id: 2 })),
        cursor,
        mark: 0,
    };
    let _prev = s.put(K { d: D { log, id: 3 }, n }, D { log, id: 4 });
}

/// A remove from a store that holds entry (1, 2), under a guard 9.
pub fn remove_at(log: &'static AtomicUsize, n: u64) {
    let _g = D { log, id: 9 };
    let mut s = St {
        slot: Some((K { d: D { log, id: 1 }, n: 0 }, D { log, id: 2 })),
        cursor: 0,
        mark: 0,
    };
    let _past = s.remove(n);
}

/// A copy made from blob handle 5, under a guard 9.
pub fn empty_at(log: &'static AtomicUsize, n: u64) {
    let _g = D { log, id: 9 };
    let _w = empty(D { log, id: 5 }, n);
}
