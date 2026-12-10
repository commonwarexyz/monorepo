//! The residency lists of the paged page cache (runtime/src/utils/buffer/paged/cache.rs,
//! Residency): one doubly linked list of cache slots per blob, with the first slot of each blob
//! in an ahash::AHashMap, read with get, written with insert and remove, and popped through a
//! std hash_map entry of the map the AHashMap dereferences to. Rust: f() = 9992110.
use ahash::AHashMap;
use std::{collections::hash_map::Entry, mem};

const NONE: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Link {
    prev: u32,
    next: u32,
}

const UNLINKED: Link = Link {
    prev: NONE,
    next: NONE,
};

struct Residency {
    links: Vec<Link>,
    heads: AHashMap<u64, u32>,
}

impl Residency {
    fn new(capacity: usize) -> Self {
        Self {
            links: vec![UNLINKED; capacity],
            heads: AHashMap::new(),
        }
    }

    fn link(&mut self, index: u32, blob_id: u64, prior: Option<u64>) {
        let slot = index as usize;
        match prior {
            Some(prior) if prior == blob_id => return,
            Some(prior) => self.unlink(slot, prior),
            None => {}
        }
        let head = self.heads.insert(blob_id, index).unwrap_or(NONE);
        if head != NONE {
            self.links[head as usize].prev = index;
        }
        self.links[slot] = Link {
            prev: NONE,
            next: head,
        };
    }

    fn unlink(&mut self, slot: usize, blob_id: u64) {
        let Link { prev, next } = mem::replace(&mut self.links[slot], UNLINKED);
        if prev != NONE {
            self.links[prev as usize].next = next;
        } else if next != NONE {
            self.heads.insert(blob_id, next);
        } else {
            self.heads.remove(&blob_id);
        }
        if next != NONE {
            self.links[next as usize].prev = prev;
        }
    }

    fn head(&self, blob_id: u64) -> Option<usize> {
        self.heads.get(&blob_id).map(|&head| head as usize)
    }

    fn pop_head(&mut self, blob_id: u64) -> Option<usize> {
        let Entry::Occupied(mut head) = self.heads.entry(blob_id) else {
            return None;
        };
        let slot = *head.get() as usize;
        let Link { next, .. } = mem::replace(&mut self.links[slot], UNLINKED);
        if next == NONE {
            head.remove();
        } else {
            head.insert(next);
            self.links[next as usize].prev = NONE;
        }
        Some(slot)
    }
}

pub fn f() -> u64 {
    let mut r = Residency::new(4);
    r.link(0, 7, None);
    r.link(1, 7, None);
    r.link(2, 8, None);
    r.link(1, 8, Some(7));
    let h7 = r.head(7).unwrap_or(9) as u64;
    let h8 = r.head(8).unwrap_or(9) as u64;
    let p1 = r.pop_head(8).unwrap_or(9) as u64;
    let p2 = r.pop_head(8).unwrap_or(9) as u64;
    let p3 = r.pop_head(8).unwrap_or(9) as u64;
    let h8b = r.head(8).unwrap_or(9) as u64;
    r.unlink(0, 7);
    let h7b = r.head(7).unwrap_or(9) as u64;
    h7 + 10 * h8 + 100 * p1 + 1000 * p2 + 10000 * p3 + 100000 * h8b + 1000000 * h7b
}
